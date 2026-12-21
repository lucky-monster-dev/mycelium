import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path

import mycelium
import mycelium_harness


class HarnessRegistryTests(unittest.TestCase):
    expected_profiles = {
        "hermes",
        "codex",
        "minimax-code",
        "z-code",
        "cursor",
        "grok-build",
        "claude-code",
        "opencode",
        "deepseek-harness",
        "orca",
        "t3-code",
    }

    def test_list_contains_all_profiles_in_stable_order(self):
        result = mycelium_harness.list_profiles()
        self.assertEqual(
            [profile["profile_id"] for profile in result["profiles"]],
            sorted(self.expected_profiles),
        )
        self.assertEqual({profile["profile_id"] for profile in result["profiles"]},
                         self.expected_profiles)
        self.assertTrue(all({"protocol", "direction", "launch", "config", "auth",
                             "capability_evidence"}.issubset(profile)
                            for profile in result["profiles"]))
        self.assertEqual(result, mycelium.main(["harness", "list"]))
        self.assertEqual(mycelium_harness.dumps(result),
                         mycelium_harness.dumps(mycelium_harness.list_profiles()))

    def test_unknown_profile_is_explicit_error(self):
        with self.assertRaisesRegex(mycelium_harness.UnknownHarnessProfile,
                                    r"Unknown harness profile: missing"):
            mycelium_harness.doctor_profile("missing")
        with redirect_stderr(io.StringIO()) as stderr:
            with self.assertRaises(SystemExit) as error:
                mycelium.main(["harness", "doctor", "missing"])
        self.assertEqual(error.exception.code, 2)
        self.assertIn("Unknown harness profile: missing", stderr.getvalue())

    def test_doctor_transitions_from_discovered_to_configured(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            initial = mycelium_harness.doctor_profile("hermes", root=root)
            self.assertEqual(initial["state"], "discovered")
            self.assertFalse(initial["checks"]["configured"])

            config = root / ".config" / "hermes" / "config.toml"
            config.parent.mkdir(parents=True)
            config.write_text("synthetic = true\n", encoding="utf-8")
            configured = mycelium.main([
                "--home", str(root / ".mycelium"),
                "harness", "doctor", "hermes", "--root", str(root),
            ])
            self.assertEqual(configured["state"], "configured")
            self.assertTrue(configured["checks"]["configured"])
            self.assertEqual(configured["config_present"], [str(config)])

            marker_root = root / ".mycelium" / "harness" / "hermes"
            marker_root.mkdir(parents=True)
            for state in ("paired", "probed", "verified"):
                (marker_root / state).write_bytes(b"marker")
            verified = mycelium_harness.doctor_profile("hermes", root=root)
            self.assertEqual(verified["state"], "configured")
            self.assertFalse(verified["checks"]["paired"])
            self.assertFalse(verified["checks"]["verified"])

    def test_reference_probe_is_separate_from_product_and_expires(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cmd = ["--home", str(root), "harness"]
            self.assertFalse(root.joinpath("harness").exists())
            self.assertEqual(len(mycelium.main(cmd + ["inventory", "--root", str(root)])["profiles"]), 11)
            self.assertFalse(root.joinpath("harness").exists())
            args = cmd + ["install", "hermes"]
            saved = Path(mycelium.main(args)["descriptor"]).read_bytes()
            self.assertEqual(Path(mycelium.main(args)["backup"]).read_bytes(), saved)
            mycelium.main(cmd + ["probe", "hermes", "--synthetic"])
            doctor = cmd + ["doctor", "hermes", "--root", str(root)]
            result = mycelium.main(doctor)
            self.assertEqual(result["synthetic_probe"], "probed")
            self.assertFalse(result["checks"]["paired"] or result["product_verified"])
            path = root / "harness" / "hermes" / "evidence.json"
            payload = json.loads(path.read_text())
            payload.update(expires_at=0, product_verified=True)
            path.write_text(json.dumps(payload))
            self.assertEqual(mycelium.main(doctor)["synthetic_probe"], "unverified")
            self.assertFalse(mycelium.main(doctor)["product_verified"])

    def test_cli_json_is_deterministic(self):
        value = mycelium_harness.list_profiles()
        first = mycelium_harness.dumps(value)
        second = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        self.assertEqual(first, second)


if __name__ == "__main__":
    unittest.main()
