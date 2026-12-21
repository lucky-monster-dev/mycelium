"""Protocol adapters with bounded, tuple-checked native boundaries.

These adapters intentionally do not discover products or read their config. A
profile supplies one fixed executable/argv or one already authenticated ACP
transport. Ambiguous or malformed responses become ``unknown``.
"""

from __future__ import annotations

import json
import math
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import time
from typing import Any, Callable, Mapping

from mycelium_node import Observation
from mycelium_protocol import MAX_TEXT_BYTES


MAX_OUTPUT_BYTES = 64 * 1024
_WINDOWS_SHELL_SUFFIXES = {".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".wsf"}
_INHERITED_ENV_KEYS = ("SystemRoot", "WINDIR", "ComSpec", "PATHEXT", "PATH")
_CORRELATION_KEYS = ("operation_id", "attempt_id", "generation", "digest")
_CANCEL_CORRELATION_KEYS = ("operation_id", "attempt_id", "generation")
_RESPONSE_STATES = {"running", "completed", "provider_failed"}


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _reject_constant(value):
    raise ValueError(f"invalid JSON constant: {value}")


def _valid_correlation(task: Mapping[str, Any]) -> bool:
    if not isinstance(task, Mapping):
        return False
    if type(task.get("generation")) is not int:
        return False
    for key in ("operation_id", "attempt_id", "digest"):
        if not isinstance(task.get(key), str):
            return False
    return True


def _valid_task(task: Mapping[str, Any]) -> bool:
    return _valid_correlation(task) and isinstance(task.get("text"), str)


def _request_payload(task: Mapping[str, Any]) -> dict[str, Any]:
    if not _valid_task(task):
        raise ValueError("invalid task tuple")
    return {
        "schema": "mycelium.cli.v1",
        "method": "start",
        "operation_id": task["operation_id"],
        "attempt_id": task["attempt_id"],
        "generation": task["generation"],
        "digest": task["digest"],
        "text": task["text"],
    }


def _kill_and_reap(process: subprocess.Popen) -> None:
    try:
        process.kill()
    except (OSError, ProcessLookupError):
        pass
    try:
        process.communicate(timeout=1)
    except subprocess.TimeoutExpired:
        try:
            process.kill()
        except (OSError, ProcessLookupError):
            pass
        try:
            process.wait(timeout=1)
        except subprocess.TimeoutExpired:
            pass


def _parse_single_ndjson(raw: bytes) -> Any:
    if len(raw) > MAX_OUTPUT_BYTES:
        return None
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None
    if "\n" in text:
        lines = text.split("\n")
        if len(lines) != 2 or lines[1] != "":
            return None
        line = lines[0]
        if line.endswith("\r"):
            line = line[:-1]
    else:
        line = text
    if not line or "\r" in line:
        return None
    try:
        return json.loads(line, object_pairs_hook=_reject_duplicate_keys,
                          parse_constant=_reject_constant)
    except (TypeError, ValueError, json.JSONDecodeError):
        return None


class StrictCliAdapter:
    def __init__(self, executable: str | os.PathLike[str], argv: tuple[str, ...] = (), *,
                 timeout: float = 10.0, env: Mapping[str, str] | None = None):
        path = Path(executable)
        if not path.is_absolute() or not path.is_file():
            raise ValueError("CLI executable must be an existing absolute file")
        if path.suffix.casefold() in _WINDOWS_SHELL_SUFFIXES:
            raise ValueError("CLI executable must not be a Windows shell script")
        if type(argv) is not tuple or any(not isinstance(item, str) or "\x00" in item for item in argv):
            raise ValueError("CLI argv must be a fixed tuple of text")
        if (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
                or not math.isfinite(timeout) or timeout <= 0 or timeout > 120):
            raise ValueError("CLI timeout must be between 0 and 120 seconds")
        if env is not None and not isinstance(env, Mapping):
            raise ValueError("CLI env must be a text mapping")
        self.executable = str(path.resolve())
        self.argv = argv
        self.timeout = float(timeout)
        self.env = {}
        for key, value in (env or {}).items():
            if (not isinstance(key, str) or not isinstance(value, str)
                    or not key or "=" in key or "\x00" in key or "\x00" in value):
                raise ValueError("CLI env must be a text mapping")
            self.env[key] = value

    def _child_env(self) -> dict[str, str]:
        child_env = {key: os.environ[key] for key in _INHERITED_ENV_KEYS if key in os.environ}
        child_env.update(self.env)
        return child_env

    def start(self, task: Mapping[str, Any]) -> Observation:
        process = None
        try:
            payload = _request_payload(task)
            request = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8") + b"\n"
            with tempfile.SpooledTemporaryFile(max_size=MAX_OUTPUT_BYTES, mode="w+b") as output:
                process = subprocess.Popen(
                    [self.executable, *self.argv], stdin=subprocess.PIPE, stdout=output,
                    stderr=subprocess.DEVNULL, shell=False, env=self._child_env(),
                )
                process.communicate(request, timeout=self.timeout)
                if process.returncode not in (0, None):
                    return Observation("unknown")
                output.seek(0)
                response = _parse_single_ndjson(output.read(MAX_OUTPUT_BYTES + 1))
            return _observation(response, payload)
        except (OSError, ValueError, TypeError, UnicodeError, subprocess.TimeoutExpired):
            if process is not None:
                _kill_and_reap(process)
            return Observation("unknown")

    def observe(self, task: Mapping[str, Any]) -> Observation:
        return Observation("unknown")

    def cancel(self, task: Mapping[str, Any]) -> bool | None:
        return None


def _observation(response: Any, request: Mapping[str, Any]) -> Observation:
    if not isinstance(response, dict) or not _valid_correlation(request):
        return Observation("unknown")
    required = {"schema", *_CORRELATION_KEYS, "state"}
    if not required.issubset(response) or response["schema"] != "mycelium.cli.v1":
        return Observation("unknown")
    for key in _CORRELATION_KEYS:
        if type(response[key]) is not type(request[key]) or response[key] != request[key]:
            return Observation("unknown")
    state = response["state"]
    if type(state) is not str or state not in _RESPONSE_STATES:
        return Observation("unknown")
    native_ref = response.get("native_ref")
    if not isinstance(native_ref, str) or not native_ref:
        return Observation("unknown")
    try:
        native_ref.encode("utf-8")
    except UnicodeEncodeError:
        return Observation("unknown")
    native_identity = response.get("native_identity", native_ref)
    if not isinstance(native_identity, str) or not native_identity:
        return Observation("unknown")
    result = response.get("result")
    if result is not None:
        if not isinstance(result, str) or not result.strip():
            return Observation("unknown")
        try:
            if len(result.encode("utf-8")) > MAX_TEXT_BYTES:
                return Observation("unknown")
        except UnicodeEncodeError:
            return Observation("unknown")
    if state == "completed" and result is None:
        return Observation("unknown")
    try:
        native_identity.encode("utf-8")
    except UnicodeEncodeError:
        return Observation("unknown")
    return Observation(state, native_ref=native_ref, result=result,
                       native_identity=native_identity, payload_digest=request["digest"],
                       generation=request["generation"], dispatch_proof="cli:response",
                       retry_disposition="same_attempt_observe")


class AcpAdapter:
    """Small ACP JSON-RPC facade over a caller-owned transport."""

    def __init__(self, call: Callable[[str, dict[str, Any]], dict[str, Any]], *, timeout: float = 10.0):
        if not callable(call):
            raise ValueError("ACP transport must be callable")
        if (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
                or not math.isfinite(timeout) or timeout <= 0 or timeout > 120):
            raise ValueError("ACP timeout must be between 0 and 120 seconds")
        self.call = call
        self.timeout = float(timeout)
        self._initialized = False
        self._busy = threading.Lock()

    def _rpc(self, deadline, method, params):
        # A caller-owned transport can outlive our wait. Never overlap it or
        # enqueue a later dispatch behind a stalled negotiation.
        if time.monotonic() >= deadline or not self._busy.acquire(blocking=False):
            raise TimeoutError
        replies = []

        def invoke():
            try:
                if time.monotonic() < deadline:
                    replies.append(self.call(method, params))
            except Exception:
                pass  # An ambiguous transport failure is never proof of non-dispatch.
            finally:
                self._busy.release()

        try:
            worker = threading.Thread(target=invoke, daemon=True)
            worker.start()
        except RuntimeError as error:
            self._busy.release()
            raise OSError('Cannot start ACP call') from error
        worker.join(max(0, deadline - time.monotonic()))
        if worker.is_alive() or not replies or time.monotonic() >= deadline:
            raise TimeoutError
        return replies[0]

    def _initialize(self, deadline) -> None:
        if self._initialized:
            return
        result = self._rpc(deadline, "initialize", {"protocolVersion": "1", "capabilities": {"mycelium": "v1"}})
        if not isinstance(result, dict) or result.get("mycelium") != "v1":
            raise ValueError("ACP peer did not negotiate MYCELIUM v1")
        self._initialized = True

    def start(self, task: Mapping[str, Any]) -> Observation:
        try:
            request = _request_payload(task)
            deadline = time.monotonic() + self.timeout
            self._initialize(deadline)
            response = self._rpc(deadline, "mycelium/start", {
                key: request[key] for key in _CORRELATION_KEYS
            } | {"text": request["text"]})
            if not isinstance(response, dict):
                return Observation("unknown")
            return _observation({"schema": "mycelium.cli.v1", **response}, request)
        except (OSError, TimeoutError, ValueError, TypeError, KeyError):
            return Observation("unknown")

    def observe(self, task: Mapping[str, Any]) -> Observation:
        return Observation("unknown")

    def cancel(self, task: Mapping[str, Any]) -> bool | None:
        try:
            if not isinstance(task, Mapping) or type(task.get("generation")) is not int:
                return None
            if any(not isinstance(task.get(key), str) for key in _CANCEL_CORRELATION_KEYS[:2]):
                return None
            deadline = time.monotonic() + self.timeout
            self._initialize(deadline)
            result = self._rpc(deadline, "mycelium/cancel", {
                key: task[key] for key in _CANCEL_CORRELATION_KEYS
            })
            if not isinstance(result, dict) or type(result.get("canceled")) is not bool:
                return None
            if any(type(result.get(key)) is not type(task[key]) or result.get(key) != task[key]
                   for key in _CANCEL_CORRELATION_KEYS):
                return None
            return result["canceled"]
        except (OSError, TimeoutError, ValueError, TypeError, KeyError):
            return None
