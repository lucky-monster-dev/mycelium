import json
import tempfile
import unittest
from pathlib import Path

import mycelium
import mycelium_harness
import mycelium_setup


class SetupContractTests(unittest.TestCase):
    def test_handoff_is_deterministic_and_persists(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary) / ".mycelium"
            first, path = mycelium_setup.create_handoff("hermes", root=Path(temporary), state_root=state)
            second, same_path = mycelium_setup.create_handoff("hermes", root=Path(temporary), state_root=state)
            self.assertEqual(first, second)
            self.assertEqual(path, same_path)
            self.assertEqual(first["schema"], mycelium_setup.HANDOFF_SCHEMA)
            self.assertTrue(path.is_file())
            self.assertEqual(json.loads(path.read_text(encoding="utf-8")), first)

    def test_pending_protocol_blocks_adapter_selection(self):
        with tempfile.TemporaryDirectory() as temporary:
            handoff, _ = mycelium_setup.create_handoff(
                "claude-code", root=Path(temporary), state_root=Path(temporary) / ".mycelium"
            )
            candidate = handoff["adapter_candidates"][0]
            self.assertTrue(candidate["selection_blocked"])

    def test_markdown_is_derived_from_handoff(self):
        with tempfile.TemporaryDirectory() as temporary:
            handoff, _ = mycelium_setup.create_handoff(
                "hermes", root=Path(temporary), state_root=Path(temporary) / ".mycelium"
            )
            markdown = mycelium_setup.render_markdown(handoff)
            self.assertIn(handoff["handoff_id"], markdown)
            self.assertIn("approval", markdown)
            self.assertIn("не повторяй неизвестный внешний эффект вслепую", markdown.lower())

    def _verified_report(self, handoff_id):
        return {
            "schema": mycelium_setup.REPORT_SCHEMA,
            "handoff_id": handoff_id,
            "profile_id": "hermes",
            "status": "verified",
            "checks": [{
                "id": "live-doctor",
                "status": "pass",
                "evidence_kind": "live",
                "evidence_ref": "fixture://hermes/live-doctor",
            }],
            "planned_changes": [],
            "applied_changes": [],
            "approval": None,
            "remediations": [],
            "next_action": "Use the configured harness.",
        }

    def test_report_persists_and_doctor_exposes_metadata(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary) / ".mycelium"
            handoff, _ = mycelium_setup.create_handoff("hermes", root=Path(temporary), state_root=state)
            report = self._verified_report(handoff["handoff_id"])
            result = mycelium_setup.persist_report(report, state_root=state)
            repeat = mycelium_setup.persist_report(report, state_root=state)
            self.assertFalse(result["idempotent"])
            self.assertTrue(repeat["idempotent"])
            doctor = mycelium_harness.doctor_profile("hermes", root=Path(temporary), state_root=state)
            self.assertEqual(doctor["agent_report_status"], "verified")
            self.assertEqual(len(doctor["agent_reports"]), 1)

    def test_partial_requires_bounded_remediation(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary) / ".mycelium"
            handoff, _ = mycelium_setup.create_handoff("hermes", root=Path(temporary), state_root=state)
            report = self._verified_report(handoff["handoff_id"])
            report.update(status="partial", remediations=[])
            with self.assertRaises(mycelium_setup.SetupContractError):
                mycelium_setup.persist_report(report, state_root=state)
            report["remediations"] = [{
                "id": "repair-catalog",
                "cause": "Tool catalog does not expose MYCELIUM.",
                "scope": "Selected Hermes profile only.",
                "risk": "The tool remains unavailable until refresh.",
                "rollback": "Restore the selected profile entry.",
                "verification": "Run doctor-hermes-mcp again.",
                "status": "proposed",
                "approval_required": True,
            }]
            result = mycelium_setup.persist_report(report, state_root=state)
            self.assertEqual(result["status"], "partial")

    def test_report_rejects_secret_keys_unknown_fields_and_conflicts(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary) / ".mycelium"
            handoff, _ = mycelium_setup.create_handoff("hermes", root=Path(temporary), state_root=state)
            report = self._verified_report(handoff["handoff_id"])
            report["secret_token"] = "never"
            with self.assertRaises(mycelium_setup.SetupContractError):
                mycelium_setup.persist_report(report, state_root=state)
            report = self._verified_report(handoff["handoff_id"])
            report["apiKey"] = "hidden"
            with self.assertRaises(mycelium_setup.SetupContractError):
                mycelium_setup.persist_report(report, state_root=state)
            report = self._verified_report(handoff["handoff_id"])
            report["next_action"] = "Use Bearer abcdefghijklmnop"
            with self.assertRaises(mycelium_setup.SetupContractError):
                mycelium_setup.persist_report(report, state_root=state)
            report = self._verified_report(handoff["handoff_id"])
            report["unknown"] = "field"
            with self.assertRaises(mycelium_setup.SetupContractError):
                mycelium_setup.persist_report(report, state_root=state)

    def test_false_approval_flags_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary) / ".mycelium"
            handoff, _ = mycelium_setup.create_handoff("hermes", root=Path(temporary), state_root=state)
            report = self._verified_report(handoff["handoff_id"])
            report["applied_changes"] = [{
                "id": "change", "scope": "profile", "risk": "low", "rollback": "restore",
                "verification": "doctor", "status": "applied", "approved": False,
            }]
            report["approval"] = {"plan_digest": "plan", "scopes": ["profile"], "confirmed_by": "user"}
            with self.assertRaises(mycelium_setup.SetupContractError):
                mycelium_setup.persist_report(report, state_root=state)

            report = self._verified_report(handoff["handoff_id"])
            report.update(status="partial", remediations=[{
                "id": "repair", "cause": "cause", "scope": "profile", "risk": "low",
                "rollback": "restore", "verification": "doctor", "status": "proposed",
                "approval_required": False,
            }])
            with self.assertRaises(mycelium_setup.SetupContractError):
                mycelium_setup.persist_report(report, state_root=state)

    def test_all_profile_handoff_is_visible_to_profile_doctor(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            state = root / ".mycelium"
            handoff, _ = mycelium_setup.create_handoff(state_root=state, root=root)
            doctor = mycelium_harness.doctor_profile("hermes", root=root, state_root=state)
            self.assertIn(handoff["handoff_id"], {item["handoff_id"] for item in doctor["agent_handoffs"]})
            report = self._verified_report(handoff["handoff_id"])
            mycelium_setup.persist_report(report, state_root=state)
            report["next_action"] = "Different payload"
            with self.assertRaises(mycelium_setup.SetupContractError):
                mycelium_setup.persist_report(report, state_root=state)

    def test_cli_handoff_markdown_is_plain_text(self):
        with tempfile.TemporaryDirectory() as temporary:
            value = mycelium.main([
                "--home", str(Path(temporary) / ".mycelium"),
                "harness", "handoff", "hermes", "--format", "markdown",
            ])
            self.assertIsInstance(value, str)
            self.assertIn("MYCELIUM — Send to Your Agent", value)


if __name__ == "__main__":
    unittest.main()
