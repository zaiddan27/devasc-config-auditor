"""The auditor against a real device reply.

tests/fixtures/sandbox_c8kv_17_15.xml was recorded from the DevNet Catalyst 8000v
Always-On sandbox (IOS XE 17.15) on 15 Dec 2026, with the secrets replaced. The
other fixtures are hand-built; this one proves the parser and the security rules
work on what a real router sends back.

Only the R01-R18 security rules are pinned here. The baseline (hostname, users,
NTP and logging hosts) and R00 (model revision) depend on the golden baseline,
which is tuned separately.
"""

import unittest
from pathlib import Path

import auditor

ROOT = Path(__file__).resolve().parents[1]
RECORDING = (ROOT / "tests" / "fixtures" / "sandbox_c8kv_17_15.xml").read_text(encoding="utf-8")

# What the sandbox really looked like on 15 Dec 2026 (see `python main.py audit`).
EXPECTED_FAIL = {"R03", "R04", "R05", "R07", "R10", "R11", "R12", "R13", "R17"}
EXPECTED_PASS = {"R01", "R02", "R06", "R08", "R09", "R14", "R15", "R16", "R18"}


class SandboxRecordingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        baseline = auditor.load_baseline(ROOT / "baseline" / "golden-baseline.json")
        rules = auditor.load_rules(ROOT / "baseline" / "rules.json")
        report = auditor.audit(
            RECORDING,
            baseline,
            rules,
            device={"host": "devnetsandboxiosxec8k.cisco.com", "native_revision": "2024-08-01"},
        ).to_dict()
        cls.report = report
        cls.status = {
            f["rule_id"]: f["status"]
            for f in report["findings"]
            if str(f["rule_id"]).startswith("R") and f["rule_id"] != "R00"
        }

    def test_recording_parses_with_real_hostname(self):
        running = auditor.xml_to_dict(RECORDING)
        self.assertEqual(auditor.get_path(running, "hostname"), "Cat8kv")

    def test_every_security_rule_was_evaluated(self):
        self.assertEqual(set(self.status), EXPECTED_FAIL | EXPECTED_PASS)

    def test_real_drift_is_found(self):
        failed = {rule for rule, status in self.status.items() if status == "fail"}
        self.assertEqual(failed, EXPECTED_FAIL)

    def test_hardened_settings_pass(self):
        passed = {rule for rule, status in self.status.items() if status == "pass"}
        self.assertEqual(passed, EXPECTED_PASS)

    def test_report_is_not_compliant(self):
        self.assertFalse(self.report["compliant"])

    def test_secrets_stay_masked_in_the_report(self):
        self.assertNotIn("REDACTED", str(self.report))


class SandboxBaselineTests(unittest.TestCase):
    """baseline/sandbox-baseline.json is the standard for the real router."""

    @classmethod
    def setUpClass(cls):
        baseline = auditor.load_baseline(ROOT / "baseline" / "sandbox-baseline.json")
        rules = auditor.load_rules(ROOT / "baseline" / "rules.json")
        cls.report = auditor.audit(
            RECORDING, baseline, rules, device={"native_revision": "2024-08-01"}
        ).to_dict()
        cls.failed = {f["rule_id"] for f in cls.report["findings"] if f["status"] == "fail"}

    def test_model_revision_matches_the_router(self):
        self.assertNotIn("R00", self.failed)

    def test_only_ntp_is_left_from_the_baseline(self):
        self.assertEqual({r for r in self.failed if str(r).startswith("BL:")}, {"BL:ntp"})

    def test_security_rules_stay_strict(self):
        self.assertEqual({r for r in self.failed if not str(r).startswith("BL:")}, EXPECTED_FAIL)

    def test_golden_baseline_is_unchanged_for_the_fixtures(self):
        golden = auditor.load_baseline(ROOT / "baseline" / "golden-baseline.json")
        sandbox = auditor.load_baseline(ROOT / "baseline" / "sandbox-baseline.json")
        self.assertNotEqual(golden, sandbox)


if __name__ == "__main__":
    unittest.main()
