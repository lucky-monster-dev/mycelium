import json
import os
import stat
import sys
import tempfile
import time
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from mycelium_backends import AcpAdapter, MAX_OUTPUT_BYTES, StrictCliAdapter
from mycelium_protocol import MAX_TEXT_BYTES


class BackendTests(unittest.TestCase):
    @staticmethod
    def _task():
        return {"operation_id": "op", "attempt_id": "attempt", "generation": 2,
                "digest": "digest", "text": "hello"}

    @staticmethod
    def _script(root, name, source):
        script = root / name
        script.write_text(source, encoding="utf-8")
        script.chmod(script.stat().st_mode | stat.S_IXUSR)
        return script

    def test_strict_cli_checks_full_tuple(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            script = self._script(
                root, "runner.py",
                "import json,sys\n"
                "r=json.loads(sys.stdin.readline())\n"
                "r.update(schema='mycelium.cli.v1',state='completed',native_ref='native-1',result='ok')\n"
                "print(json.dumps(r),flush=True)\n",
            )
            python = Path(sys.executable).resolve()
            adapter = StrictCliAdapter(python, argv=(str(script),), timeout=2)
            self.assertEqual(adapter.start(self._task()).state, "completed")

            bad = root / "bad.py"
            bad.write_text(script.read_text(encoding="utf-8").replace(
                "r.update(", "r['operation_id']='other';r.update("), encoding="utf-8")
            self.assertEqual(StrictCliAdapter(python, argv=(str(bad),), timeout=2)
                             .start(self._task()).state, "unknown")

    def test_cli_requires_tuple_argv_and_rejects_windows_shell_scripts(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            python = Path(sys.executable).resolve()
            with self.assertRaises(ValueError):
                StrictCliAdapter(python, argv=["runner.py"])
            shell_script = root / "runner.cmd"
            shell_script.write_text("echo nope", encoding="utf-8")
            with self.assertRaises(ValueError):
                StrictCliAdapter(shell_script)

    def test_cli_requires_one_ndjson_response_and_drops_inherited_secrets(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            script = self._script(
                root, "runner.py",
                "import json,os,sys\n"
                "r=json.loads(sys.stdin.readline())\n"
                "r.update(schema='mycelium.cli.v1',state='completed',native_ref='native-1',\n"
                "         result=str('MYCELIUM_SECRET' in os.environ))\n"
                "print(json.dumps(r),flush=True)\n",
            )
            python = Path(sys.executable).resolve()
            with patch.dict(os.environ, {"MYCELIUM_SECRET": "must-not-cross"}, clear=False):
                result = StrictCliAdapter(python, argv=(str(script),), timeout=2).start(self._task())
            self.assertEqual((result.state, result.result), ("completed", "False"))

            two_lines = self._script(
                root, "two_lines.py", "print('{}')\nprint('{}')\n"
            )
            self.assertEqual(StrictCliAdapter(python, argv=(str(two_lines),), timeout=2)
                             .start(self._task()).state, "unknown")

    def test_cli_caps_output_and_reaps_timed_out_process(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            python = Path(sys.executable).resolve()
            huge = self._script(
                root, "huge.py",
                f"import sys\nsys.stdin.readline()\nsys.stdout.write('x' * {MAX_OUTPUT_BYTES + 1})\n",
            )
            self.assertEqual(StrictCliAdapter(python, argv=(str(huge),), timeout=2)
                             .start(self._task()).state, "unknown")

            sleeper = self._script(
                root, "sleeper.py", "import sys,time\nsys.stdin.readline()\ntime.sleep(10)\n"
            )
            started = time.monotonic()
            result = StrictCliAdapter(python, argv=(str(sleeper),), timeout=0.1).start(self._task())
            self.assertEqual(result.state, "unknown")
            self.assertLess(time.monotonic() - started, 3)

    def test_cli_bounds_utf8_result_and_rejects_malformed_json(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            python = Path(sys.executable).resolve()

            def response_script(name, response):
                return self._script(
                    root, name,
                    "import json,sys\n"
                    "request=json.loads(sys.stdin.readline())\n"
                    f"response={json.dumps(response, ensure_ascii=False)!r}\n"
                    "print(json.dumps({**request, **response}, ensure_ascii=False),flush=True)\n",
                )

            oversized = response_script(
                "oversized.py",
                {"schema": "mycelium.cli.v1", "state": "completed", "native_ref": "n",
                 "result": "я" * (MAX_TEXT_BYTES // 2 + 1)},
            )
            self.assertEqual(StrictCliAdapter(python, argv=(str(oversized),), timeout=2)
                             .start(self._task()).state, "unknown")

            malformed = self._script(root, "malformed.py", "print('{not-json}',flush=True)\n")
            self.assertEqual(StrictCliAdapter(python, argv=(str(malformed),), timeout=2)
                             .start(self._task()).state, "unknown")

    def test_acp_requires_negotiation_and_preserves_correlation(self):
        calls = []

        def call(method, params):
            calls.append((method, params))
            if method == "initialize":
                return {"mycelium": "v1"}
            return {"operation_id": params["operation_id"], "attempt_id": params["attempt_id"],
                    "generation": params["generation"], "digest": params["digest"],
                    "state": "completed", "native_ref": "acp-1", "result": "ok"}

        task = self._task()
        adapter = AcpAdapter(call)
        self.assertEqual(adapter.start(task).state, "completed")
        self.assertEqual([item[0] for item in calls], ["initialize", "mycelium/start"])

    def test_acp_stalled_transport_is_bounded_and_not_reentered(self):
        for stalled in ("initialize", "mycelium/start", "mycelium/cancel"):
            release = threading.Event()
            calls = []

            def transport(method, params, release=release, calls=calls, stalled=stalled):
                calls.append(method)
                if method == stalled:
                    release.wait(3)
                return {"mycelium": "v1", "canceled": True, **params}

            adapter = AcpAdapter(transport, timeout=0.15)
            try:
                before = time.monotonic()
                if stalled == "mycelium/cancel":
                    self.assertIsNone(adapter.cancel(self._task()))
                else:
                    self.assertEqual(adapter.start(self._task()).state, "unknown")
                self.assertEqual(adapter.start(self._task()).state, "unknown")
                self.assertLess(time.monotonic() - before, 2)
                self.assertEqual(calls, ["initialize"] + ([] if stalled == "initialize" else [stalled]))
            finally:
                release.set()

    def test_acp_cancel_does_not_claim_uncorrelated_reply(self):
        task = self._task()

        def uncorrelated(method, params):
            if method == "initialize":
                return {"mycelium": "v1"}
            return {"canceled": True, "operation_id": "other", "attempt_id": "attempt",
                    "generation": 2, "digest": "digest"}

        self.assertIsNone(AcpAdapter(uncorrelated).cancel(task))

        def correlated(method, params):
            if method == "initialize":
                return {"mycelium": "v1"}
            return {"canceled": True, **params}

        self.assertTrue(AcpAdapter(correlated).cancel(task))


if __name__ == "__main__":
    unittest.main()
