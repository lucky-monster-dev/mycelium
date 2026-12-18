import math
import re
import time
from urllib.parse import urlsplit

from mycelium_node import Observation
from mycelium_protocol import MAX_TEXT_BYTES, RpcError
from mycelium_transport import MAX_RESPONSE_BYTES, RpcClient, ThrottledError


NATIVE_ID = re.compile(r'task-[0-9a-f]{16}\Z')


# Hermes A2A serializes exhausted provider turns as successful text artifacts.
# Match its complete turn_failure_copy envelope, never a status code in prose.
_EXHAUSTED = re.compile(
    r"[\w./:+ -]{1,80}? (?:is rate-limiting requests right now|"
    r"rate-limited every one of \d+ attempts|reported it was overloaded on all \d+ attempts|"
    r"returned a server error on all \d+ attempts|didn't respond in time on any of \d+ attempts|"
    r"didn't answer after \d+ attempts) — "
    r"(?:it looks temporarily unavailable\. Wait a minute and send /retry|"
    r"its usage limit resets in [^\n]{1,100}\. Send /retry after that), or switch models with /model\. "
    r"To avoid this in future, add a backup provider with `hermes fallback add`\."
    r"\n\nProvider said: .+?\n\nYour request was not processed\. "
    r"Send it again if you still want me to carry it out\.", re.DOTALL)


class HermesAdapter:
    def __init__(self, gateway_url, token, *, poll_interval=1.5, clock=None):
        parts = urlsplit(gateway_url)
        if parts.scheme != 'http' or parts.hostname != '127.0.0.1' or parts.port is None:
            raise ValueError('Expected an explicitly configured local Hermes A2A listener')
        if (isinstance(poll_interval, bool) or not isinstance(poll_interval, (int, float))
                or not math.isfinite(poll_interval) or poll_interval < 0):
            raise ValueError('Expected a finite nonnegative poll interval')
        self.client = RpcClient(gateway_url, token, timeout=2, response_limit=1024 * 1024)
        if self.client.response_limit > MAX_RESPONSE_BYTES:
            raise ValueError('Hermes response limit exceeds transport bound')
        self.poll_interval = poll_interval
        self.clock = clock or time.monotonic
        self._next_poll_at = 0.0
        self._poll_seen = {}

    @staticmethod
    def context(task):
        return 'mycelium-' + task['attempt_id']

    def _view(self, native_task, task):
        if not isinstance(native_task, dict) or native_task.get('contextId') != self.context(task):
            return Observation('unknown')
        native_id = native_task.get('id')
        if (not isinstance(native_id, str) or not NATIVE_ID.fullmatch(native_id)
                or task.get('native_ref') not in (None, native_id)):
            return Observation('unknown')
        status = native_task.get('status')
        state = status.get('state') if isinstance(status, dict) else None
        if state in ('TASK_STATE_SUBMITTED', 'TASK_STATE_WORKING'):
            return Observation('running', native_id)
        if state != 'TASK_STATE_COMPLETED':
            return Observation('unknown')
        artifacts = native_task.get('artifacts')
        if not isinstance(artifacts, list):
            return Observation('unknown')
        texts = []
        for artifact in artifacts:
            parts = artifact.get('parts') if isinstance(artifact, dict) else None
            if not isinstance(parts, list):
                return Observation('unknown')
            for part in parts:
                if (not isinstance(part, dict) or set(part) - {'text', 'mediaType'}
                        or part.get('mediaType', 'text/plain') != 'text/plain'
                        or not isinstance(part.get('text'), str)):
                    return Observation('unknown')
                texts.append(part['text'])
        answer = '\n'.join(texts)
        try:
            if not answer.strip() or len(answer.encode('utf-8')) > MAX_TEXT_BYTES:
                return Observation('unknown')
        except UnicodeEncodeError:
            return Observation('unknown')
        if _EXHAUSTED.fullmatch(answer.strip().replace('\r\n', '\n')):
            return Observation('provider_failed', native_id)
        return Observation('completed', native_id, answer)

    def start(self, task):
        try:
            response = self.client.call('SendMessage', {'message': {
                'messageId': task['attempt_id'], 'contextId': self.context(task),
                'role': 'ROLE_USER', 'parts': [{'text': task['text']}],
            }})
        except (OSError, RpcError):
            return Observation('unknown')
        return self._view(response.get('task') if isinstance(response, dict) else None, task)

    def retain_observations(self, active_attempts):
        self._poll_seen = {attempt: seen for attempt, seen in self._poll_seen.items() if attempt in active_attempts}

    def observe(self, task):
        native_id = task.get('native_ref')
        if native_id and (not isinstance(native_id, str) or not NATIVE_ID.fullmatch(native_id)):
            return Observation('unknown')
        now = self.clock()
        attempt_id = task.get('attempt_id')
        if not isinstance(attempt_id, str):
            return Observation('unknown')
        self._poll_seen = {queued: seen for queued, seen in self._poll_seen.items() if now - seen <= 30}
        self._poll_seen[attempt_id] = now
        if now < self._next_poll_at or next(iter(self._poll_seen)) != attempt_id:
            return Observation('deferred')
        self._poll_seen.pop(attempt_id, None)
        self._next_poll_at = now + self.poll_interval
        try:
            if native_id:
                return self._view(self.client.call('GetTask', {'id': native_id}), task)
            response = self.client.call('ListTasks', {'contextId': self.context(task), 'pageSize': 2,
                                                      'includeArtifacts': True})
        except ThrottledError as error:
            delay = 1 if error.retry_after is None else min(30, max(0.25, error.retry_after))
            self._next_poll_at = max(self._next_poll_at, self.clock() + delay)
            return Observation('deferred')
        except (OSError, RpcError):
            return Observation('unknown')
        tasks = response.get('tasks') if isinstance(response, dict) and not response.get('nextPageToken') else None
        if tasks == []:
            return Observation('missing')
        if not isinstance(tasks, list) or len(tasks) != 1:
            return Observation('unknown')
        return self._view(tasks[0], task)
