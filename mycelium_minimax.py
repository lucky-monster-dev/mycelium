"""Internal text-only MiniMax Code adapter for an explicitly enrolled route."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

from mycelium_node import Observation
from mycelium_protocol import MAX_TEXT_BYTES

_NOTICE = ('This request needs tools, which are unavailable in lightweight mode. '
           'Start a new standard Session with `mcode --mode standard`; standard is also '
           'the default when `--mode` is omitted.')


class MiniMaxAdapter:
    """One fresh CLI execution per journal attempt; no native session resume."""

    def __init__(self, node, cli, *, data_dir, provider, model, clock=time.time):
        self.node, self.cli = Path(node), Path(cli)
        if not all(p.is_absolute() and p.is_file() for p in (self.node, self.cli)):
            raise ValueError('Expected absolute paths to Node and MiniMax Code')
        self.clock = clock
        self.data_dir = Path(data_dir)
        if not self.data_dir.is_absolute() or not self.data_dir.is_dir():
            raise ValueError('Select the enrolled MiniMax data directory')
        if not all(isinstance(s, str) and s.strip() for s in (provider, model)):
            raise ValueError('Expected an enrolled provider and model')
        self.identity = provider, model

    def start(self, task):
        budget = min(40, task['attempt_deadline'] - self.clock())
        if budget < 1:
            return Observation('missing')
        env = {k: os.environ[k] for k in ('SystemRoot', 'WINDIR', 'ComSpec', 'PATHEXT') if k in os.environ}
        env.update(MINIMAX_DATA_DIR=str(self.data_dir), PATH=str(self.node.parent))
        args = [str(self.node), str(self.cli), 'exec', '--input', '-', '--mode', 'lightweight',
                '--permission', 'off', '--no-ptc', '--advisor', 'off', '--max-steps', '1',
                '--timeout', f'{max(1, int(budget) - 1)}s', '--output-format', 'json']
        try:
            with tempfile.TemporaryDirectory(prefix='mycelium-turn-') as root:
                cwd = Path(root) / 'work'
                cwd.mkdir()
                env.update(HOME=root, USERPROFILE=root, TEMP=root, TMP=root, TMPDIR=root,
                           APPDATA=root, LOCALAPPDATA=root, XDG_CONFIG_HOME=root)
                proc = subprocess.run(args, input=task['text'].encode('utf8'), env=env, cwd=cwd,
                                      timeout=budget, capture_output=True)
            data = json.loads(proc.stdout)
            if (not isinstance(data, dict) or type(data.get('schemaVersion')) is not int
                    or data['schemaVersion'] != 1 or data.get('type') != 'exec.result'
                    or not all(isinstance(data.get(key), str) and 0 < len(data[key].strip()) <= 256
                               for key in ('sessionId', 'turnId', 'runId'))):
                return Observation('unknown')
            ref = f"minimax:{task['attempt_id']}:{data['turnId']}"
            ref.encode('utf8')  # Reject unpaired JSON surrogates before the SQLite callback.
            if task.get('native_ref') not in (None, ref) or self.clock() >= task['attempt_deadline']:
                return Observation('unknown')
            output = data.get('output')
            model = data.get('model')
            if (proc.returncode or data.get('status') != 'succeeded' or data.get('error')
                    or not isinstance(model, dict)
                    or (model.get('providerId'), model.get('modelId')) != self.identity
                    or not isinstance(output, str) or not output.strip()
                    or len(output.encode('utf8')) > MAX_TEXT_BYTES
                    or output.strip() == _NOTICE):
                return Observation('provider_failed', ref)
            return Observation('completed', ref, output)
        except (OSError, ValueError, TypeError, RecursionError, subprocess.SubprocessError):
            return Observation('unknown')

    def observe(self, task):
        return Observation('missing')
