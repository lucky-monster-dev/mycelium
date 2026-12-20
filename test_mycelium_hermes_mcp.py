import argparse
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

import mycelium_hermes_mcp as hermes_mcp
import mycelium as mycelium_cli


class HermesMcpContractTests(unittest.TestCase):
    def test_same_server_accepts_exact_record_and_rejects_conflict(self):
        expected = {
            "command": r"C:\Tools\python.exe",
            "args": ["-B", r"C:\Tools\MYCELIUM.pyz", "--home", r"C:\State", "chat"],
        }
        self.assertTrue(hermes_mcp.same_server(dict(expected), expected))
        changed = dict(expected, args=[*expected["args"], "--label", "other"])
        self.assertFalse(hermes_mcp.same_server(changed, expected))
        self.assertFalse(hermes_mcp.same_server({"command": expected["command"]}, expected))
        self.assertFalse(hermes_mcp.same_server(
            dict(expected, args=["-B", expected["args"][1], "--HOME", r"C:\State", "chat"]),
            expected,
        ))

    def test_explicit_missing_paths_fail_instead_of_falling_back(self):
        with self.assertRaises(hermes_mcp.HermesMcpError):
            hermes_mcp._find_hermes(Path("C:\\missing-hermes.exe"))
        with self.assertRaises(hermes_mcp.HermesMcpError):
            hermes_mcp._find_python(Path("C:\\missing-python.exe"))
        with self.assertRaises(hermes_mcp.HermesMcpError):
            hermes_mcp._package(Path("C:\\missing-mycelium.pyz"))

    def test_filters_require_both_tools_to_remain_visible(self):
        self.assertTrue(hermes_mcp._filters_ok({"tools": {"include": ["ask_agent", "read_receipt"]}}))
        self.assertFalse(hermes_mcp._filters_ok({"tools": {"include": ["*"]}}))
        self.assertFalse(hermes_mcp._filters_ok({"tools": {"exclude": ["ask_*"]}}))

    def test_platform_validation_rejects_typo_before_config_mutation(self):
        self.assertEqual(hermes_mcp._validate_platform("cli"), "cli")
        for platform in ("whatsapp_cloud", "bluebubbles", "email", "mattermost", "matrix", "api_server", "cron"):
            self.assertEqual(hermes_mcp._validate_platform(platform), platform)
        with self.assertRaises(hermes_mcp.HermesMcpError):
            hermes_mcp._validate_platform("clii")

    def test_effective_entry_must_be_exact_enabled_and_unfiltered(self):
        expected = {"command": r"C:\Tools\python.exe", "args": ["-B", r"C:\Tools\MYCELIUM.pyz"]}
        self.assertTrue(hermes_mcp._effective_ok(dict(expected, enabled=True), expected))
        self.assertFalse(hermes_mcp._effective_ok(dict(expected, enabled=False), expected))
        self.assertFalse(hermes_mcp._effective_ok(dict(expected, enabled="false"), expected))
        self.assertFalse(hermes_mcp._effective_ok(dict(expected, url="https://example.test"), expected))
        self.assertFalse(hermes_mcp._effective_ok(dict(expected, url=None), expected))
        self.assertFalse(hermes_mcp._effective_ok(dict(expected, cwd="C:\\missing"), expected))
        self.assertFalse(hermes_mcp.same_server(dict(expected, url=None), dict(expected, url=None)))
        self.assertFalse(hermes_mcp._effective_ok(dict(expected, enabled=0), expected))
        self.assertFalse(hermes_mcp._effective_ok(dict(expected, disabled=1), expected))
        self.assertFalse(hermes_mcp._effective_ok(
            dict(expected, tools={"include": ["ask_agent"]}), expected))
        self.assertFalse(hermes_mcp._effective_ok(
            dict(expected, tools={"include": "ask_agent"}), expected))

    def test_failed_probe_report_has_nonzero_cli_exit_code(self):
        self.assertEqual(mycelium_cli._result_exit_code({"state": "test_failed"}), 1)
        self.assertEqual(mycelium_cli._result_exit_code({"state": "inactive"}), 1)
        for state in ("missing", "conflict", "disabled", "filtered"):
            self.assertEqual(mycelium_cli._result_exit_code({"state": state}), 1)
        self.assertEqual(mycelium_cli._result_exit_code({"state": "healthy"}), 0)
        self.assertEqual(mycelium_cli._result_exit_code(None), 0)

    @unittest.skipUnless(
        os.environ.get("LOCALAPPDATA") and
        (Path(os.environ["LOCALAPPDATA"]) / "hermes" / "hermes-agent" / "venv" / "Scripts" / "python.exe").is_file(),
        "Hermes runtime is not installed",
    )
    def test_installed_hermes_runtime_updates_catalog_and_preserves_malformed_config(self):
        hermes_python = Path(os.environ["LOCALAPPDATA"]) / "hermes" / "hermes-agent" / "venv" / "Scripts" / "python.exe"
        expected = {"command": "python", "args": ["-B", "MYCELIUM.pyz"], "enabled": True}
        with tempfile.TemporaryDirectory() as root:
            home = Path(root)
            config = home / "config.yaml"
            config.write_text(json.dumps({
                "mcp_servers": {"mycelium": expected},
                "platform_toolsets": {"cli": ["hermes-cli"]},
            }), encoding="utf-8")
            self.assertEqual(hermes_mcp._atomic_enable(hermes_python, home, "mycelium", "cli", expected), 0)
            parsed = subprocess.run(
                [str(hermes_python), "-c", "import json, sys, yaml; print(json.dumps(yaml.safe_load(open(sys.argv[1], encoding='utf-8'))))", str(config)],
                capture_output=True, text=True, check=True,
            )
            saved = json.loads(parsed.stdout)
            self.assertIn("mycelium", saved["platform_toolsets"]["cli"])

            config.write_text(json.dumps({
                "mcp_servers": {"mycelium": expected},
                "platform_toolsets": [],
            }), encoding="utf-8")
            before = config.read_bytes()
            self.assertEqual(hermes_mcp._atomic_enable(hermes_python, home, "mycelium", "cli", expected), 8)
            self.assertEqual(config.read_bytes(), before)

    def test_expected_server_keeps_home_agent_and_ca_in_bridge_args(self):
        args = argparse.Namespace(
            package=Path("MYCELIUM.pyz"),
            home=Path("C:\\State"),
            agent="musya",
            ca=Path("cert.pem"),
            label=None,
            name="mycelium",
            python=Path("C:\\Python\\python.exe"),
        )
        original_package = hermes_mcp._package
        original_python = hermes_mcp._find_python
        try:
            hermes_mcp._package = lambda _: Path("C:\\MYCELIUM.pyz")
            hermes_mcp._find_python = lambda _: Path("C:\\Python\\python.exe")
            result = hermes_mcp.expected_server(args)
        finally:
            hermes_mcp._package = original_package
            hermes_mcp._find_python = original_python
        self.assertEqual(result["command"], r"C:\Python\python.exe")
        self.assertEqual(result["args"][0:2], ["-B", r"C:\MYCELIUM.pyz"])
        self.assertIn("--agent", result["args"])
        self.assertIn("musya", result["args"])
        self.assertIn("--ca", result["args"])
        self.assertEqual(result["args"][-1], str(Path("cert.pem").resolve()))

    def test_explicit_hermes_requires_matching_python(self):
        args = argparse.Namespace(
            package=Path("MYCELIUM.pyz"), home=Path("state"), agent="default",
            ca=None, label=None, name="mycelium", python=None,
            hermes=Path("hermes.exe"),
        )
        with self.assertRaises(hermes_mcp.HermesMcpError):
            hermes_mcp.expected_server(args)

    def test_report_does_not_expose_config_or_paths(self):
        args = argparse.Namespace(profile="default", name="mycelium", home=Path("state"), agent="default")
        report = hermes_mcp._report(
            args,
            {"command": "python", "args": []},
            {"command": "python", "args": [], "enabled": True},
            tested=True,
            tools=["ask_agent", "read_receipt"],
            install_state="healthy",
        )
        self.assertEqual(report["state"], "healthy")
        self.assertNotIn("command", report)
        self.assertEqual(report["expected_tools"], ["ask_agent", "read_receipt"])

    def test_report_preserves_inactive_reason(self):
        args = argparse.Namespace(profile="default", name="mycelium", home=Path("state"), agent="default")
        report = hermes_mcp._report(
            args, {"command": "python", "args": []}, None, tested=False, tools=[],
            install_state="inactive", inactive_reason="platform_toolsets",
        )
        self.assertEqual(report["inactive_reason"], "platform_toolsets")


if __name__ == "__main__":
    unittest.main()
