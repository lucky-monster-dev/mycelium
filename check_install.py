"""Build and exercise the portable MYCELIUM package from a clean directory."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import textwrap
import zipfile


MODULES = (
    "mycelium",
    "mycelium_credentials",
    "mycelium_enrollment",
    "mycelium_pairing",
    "mycelium_store",
    "mycelium_outbox",
    "mycelium_node", "mycelium_harness", "mycelium_backends",
    "mycelium_setup",
    "mycelium_hermes",
    "mycelium_protocol",
    "mycelium_transport",
    "mycelium_pull",
    "mycelium_pull_client",
    "mycelium_chat", "mycelium_group_cli", "mycelium_hermes_mcp", "mycelium_room", "mycelium_boot",
    "mycelium_minimax", "mycelium_s3e_clock", "mycelium_s3e_route", "mycelium_s3e_receiver",
    "mycelium_mailbox", "mycelium_mailbox_inbox", "mycelium_mailbox_worker",
    "mycelium_mailbox_v2", "mycelium_mailbox_sender", "mycelium_mailbox_cli",
)
PACKAGE_FILES = {*(name + ".py" for name in MODULES), "__main__.py"}


def run(command: list[str], *, cwd: Path, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    clean_env = os.environ.copy()
    clean_env.pop("PYTHONPATH", None)
    if env:
        clean_env.update(env)
    result = subprocess.run(command, cwd=cwd, env=clean_env,
                            capture_output=True, text=True, timeout=30)
    if result.returncode:
        raise RuntimeError(f"check subprocess failed ({result.returncode}):\n{result.stderr}")
    return result


def assert_json_init(package: Path, home: Path, cwd: Path) -> str:
    result = run([sys.executable, "-B", str(package), "--home", str(home),
                  "init", "node/portable"], cwd=cwd)
    payload = json.loads(result.stdout)
    if payload.get("profile") != "node/portable" or not payload.get("epoch"):
        raise AssertionError(f"unexpected init result: {payload!r}")
    return payload["epoch"]


def loopback_roundtrip(package: Path, root: Path) -> None:
    harness = textwrap.dedent(
        """
        import sys
        import threading
        import time
        from uuid import uuid4

        sys.path.insert(0, sys.argv[1])
        from mycelium_node import EchoAdapter, MyceliumNode, make_server
        from mycelium_store import Journal
        from mycelium_transport import RpcClient

        state = sys.argv[2]
        journal = Journal.initialize(state, "ci-epoch", "node/portable")
        journal.set_grant("portable-client", "node/portable", "consult", True)
        journal.set_grant("portable-client", "node/portable", "status.read", True)
        node = MyceliumNode(journal, {"portable-client": "loopback-token"}, EchoAdapter(),
                            profile="node/portable")
        server = make_server(node, 0)
        worker = threading.Thread(target=node.run, daemon=True)
        worker.start()
        server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        server_thread.start()
        try:
            client = RpcClient(f"http://127.0.0.1:{server.server_port}/rpc", "loopback-token")
            operation = "ci:" + str(uuid4())
            params = {
                "message": {
                    "messageId": operation,
                    "role": "ROLE_USER",
                    "parts": [{"text": "portable loopback"}],
                    "metadata": {"mycelium": {
                        "destination": "node/portable",
                        "receiver_epoch": "ci-epoch",
                        "operation": "consult",
                        "expires_at": int(time.time()) + 60,
                    }},
                },
                "configuration": {"returnImmediately": True},
            }
            accepted = client.call("SendMessage", params)["task"]
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                receipt = client.call("GetTask", {"id": accepted["id"]})
                if receipt["status"]["state"] == "TASK_STATE_COMPLETED":
                    text = receipt["artifacts"][0]["parts"][0]["text"]
                    if text != "portable loopback" or receipt["contextId"] != operation:
                        raise AssertionError("receipt correlation failed")
                    found = client.call("FindReceipt", {"operation_id": operation,
                                                        "receiver_epoch": "ci-epoch"})
                    if found != receipt:
                        raise AssertionError("stored receipt differs from completed task")
                    print("roundtrip-ok")
                    break
                time.sleep(0.05)
            else:
                raise AssertionError("loopback receipt did not complete")
        finally:
            node.close()
            server.shutdown()
            server.server_close()
            worker.join(5)
            server_thread.join(5)
        """
    )
    state = root / "loopback.sqlite"
    run([sys.executable, "-B", "-c", harness, str(package), str(state)], cwd=root)


def main() -> int:
    source = Path(__file__).resolve().parent
    builder = source / "build_mycelium.py"
    sources = [source / (name + ".py") for name in MODULES]
    if not builder.is_file() or any(not path.is_file() for path in sources):
        raise SystemExit("check_install.py must run beside build_mycelium.py and its allowlisted modules")

    with tempfile.TemporaryDirectory(prefix="mycelium-install-") as temporary:
        root = Path(temporary)
        build = root / "build"
        install = root / "install"
        build.mkdir()
        install.mkdir()
        package = build / "MYCELIUM.pyz"
        run([sys.executable, "-B", str(builder), str(package)], cwd=source)

        with zipfile.ZipFile(package) as archive:
            entries = archive.namelist()
            names = set(entries)
            if names != PACKAGE_FILES or len(entries) != len(names):
                raise AssertionError(f"package allowlist mismatch: {sorted(names)!r}")
            if any(name.endswith("/") for name in names):
                raise AssertionError("package contains a directory entry")
            for name in MODULES:
                packaged = archive.read(name + ".py")
                source_bytes = (source / (name + ".py")).read_bytes()
                if packaged != source_bytes:
                    raise AssertionError(f"package source mismatch: {name}.py")

        installed = install / package.name
        shutil.copyfile(package, installed)
        for action in (["group", "create", "--help"], ["group", "chat", "--help"],
                       ["chat", "--help"], ["mail", "--help"], ["serve", "--help"]):
            run([sys.executable, "-I", "-B", str(installed), *action], cwd=install)
        run([sys.executable, "-I", "-B", str(installed), "--home", "network",
             "init", "--network", "node/network"], cwd=install)
        state = install / "state"
        epoch = assert_json_init(installed, state, install)
        marker = state / "synthetic-marker.txt"
        marker.write_text("state survives package lifecycle\n", encoding="utf-8")
        journal_before = (state / "journal.sqlite").read_bytes()

        loopback_roundtrip(installed, root)

        upgraded = build / "MYCELIUM-upgraded.pyz"
        run([sys.executable, "-B", str(builder), str(upgraded)], cwd=source)
        shutil.copyfile(upgraded, installed)
        journal_check = textwrap.dedent("""
            import sys
            sys.path.insert(0, sys.argv[1])
            from mycelium_store import Journal
            journal = Journal(sys.argv[2], sys.argv[3], "node/portable")
            with journal.transaction() as connection:
                identity = connection.execute("SELECT epoch, profile FROM identity").fetchone()
                if tuple(identity) != (sys.argv[3], "node/portable"):
                    raise AssertionError("upgraded package read unexpected journal identity")
            """)
        run([sys.executable, "-B", "-c", journal_check, str(installed),
             str(state / "journal.sqlite"), epoch], cwd=install)
        if marker.read_text(encoding="utf-8") != "state survives package lifecycle\n":
            raise AssertionError("upgrade changed portable state")
        if (state / "journal.sqlite").read_bytes() != journal_before:
            raise AssertionError("upgrade changed the receiver journal")

        installed.unlink()
        if not marker.is_file() or (state / "journal.sqlite").read_bytes() != journal_before:
            raise AssertionError("removing the package removed or changed state")
        print("MYCELIUM install check: PASS")
    return 0


if __name__ == "__main__":
    main()
