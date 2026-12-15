"""Tests for ui.py: tables, summary panel and exports. No network, no device."""

import copy
import csv
import io
import json
import tempfile
import unittest
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

from rich.console import Console

import ui

FIXTURES = Path(__file__).parent / "fixtures"


def find(report: dict, rule_id: str) -> dict:
    return next(f for f in report["findings"] if f["rule_id"] == rule_id)


def load_report() -> dict:
    return json.loads((FIXTURES / "sample_report.json").read_text(encoding="utf-8"))


def to_dict(el: ET.Element):
    """Tiny stand-in for auditor.xml_to_dict (we must not import auditor here)."""
    kids = list(el)
    if not kids:
        return (el.text or "").strip() or True
    out: dict = {}
    for kid in kids:
        name = kid.tag.rsplit("}", 1)[-1]
        value = to_dict(kid)
        if name in out:
            if not isinstance(out[name], list):
                out[name] = [out[name]]
            out[name].append(value)
        else:
            out[name] = value
    return out


def load_running() -> dict:
    root = ET.parse(FIXTURES / "running_compliant.xml").getroot()
    native = next(e for e in root.iter() if e.tag.endswith("}native"))
    return to_dict(native)


def capture() -> Console:
    return Console(file=io.StringIO(), width=140, color_system=None, record=True)


class RunningConfigTests(unittest.TestCase):
    def setUp(self):
        self.running = load_running()
        self.device = {
            "host": "lab.example",
            "hostname": "cat8kv-ngo",
            "native_revision": "2025-07-01",
        }
        self.con = capture()
        ui.render_running_config(self.running, self.device, console=self.con)
        self.text = self.con.export_text()

    def test_shows_hostname_and_version(self):
        self.assertIn("cat8kv-ngo", self.text)
        self.assertIn("17.18", self.text)
        self.assertIn("2025-07-01", self.text)

    def test_key_settings_summaries(self):
        for expected in ("SSH v2", "HTTP server: off", "VTY transport: ssh", "CDP: off"):
            self.assertIn(expected, self.text)
        self.assertIn("l1-support", self.text)
        self.assertIn("NTP: 1 server, auth on", self.text)
        self.assertIn("Banner: set", self.text)

    def test_never_prints_secrets(self):
        self.assertNotIn("$9$", self.text)
        self.assertNotIn("$8$", self.text)
        self.assertNotIn("ngo-mon-R3ad", self.text)
        self.assertNotIn("FAKE0822455D0A16", self.text)
        self.assertIn("SNMP: 1 community (RO)", self.text)

    def test_empty_running_config_does_not_crash(self):
        con = capture()
        ui.render_running_config({}, {"host": "x"}, console=con)
        self.assertIn("Running-config", con.export_text())


class FindingsTests(unittest.TestCase):
    def test_drift_summary_counts(self):
        report = load_report()
        con = capture()
        ui.render_findings(report, console=con)
        text = con.export_text()
        sev = report["summary"]["by_severity"]
        line = (
            f"DRIFT DETECTED: {report['summary']['failed']} findings "
            f"(High {sev['High']}, Medium {sev['Medium']}, Low {sev['Low']})"
        )
        self.assertIn(line, text)
        self.assertIn("cat8kv-ngo", text)
        self.assertIn("NEVER GROW OLD golden baseline v1", text)

    def test_compliant_summary(self):
        report = load_report()
        report["compliant"] = True
        report["findings"] = [f for f in report["findings"] if f["status"] == "pass"]
        con = capture()
        ui.render_findings(report, console=con)
        text = con.export_text()
        self.assertIn("COMPLIANT", text)
        self.assertNotIn("DRIFT", text)

    def test_failed_findings_come_first(self):
        ordered = ui._sorted_findings(load_report())
        statuses = [f["status"] for f in ordered]
        self.assertEqual(statuses, sorted(statuses))  # "fail" < "pass"
        self.assertEqual(ordered[0]["status"], "fail")
        self.assertEqual(ordered[0]["severity"], "High")

    def test_long_values_are_truncated(self):
        report = load_report()
        report["findings"][0]["actual"] = "x" * 500
        con = capture()
        ui.render_findings(report, console=con)
        self.assertNotIn("x" * 100, con.export_text())

    def test_fmt_handles_nested_lists_and_none(self):
        self.assertEqual(ui._fmt([["ssh", "telnet"], "ssh"]), "ssh, telnet")
        self.assertEqual(ui._fmt(None), "-")


class ExportTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.out = Path(self._tmp.name) / "nested" / "reports"
        self.report = load_report()

    def test_json_export(self):
        path = ui.export_report(self.report, "json", self.out)
        self.assertTrue(path.name.startswith("audit-cat8kv-ngo-"))
        self.assertEqual(path.suffix, ".json")
        self.assertEqual(json.loads(path.read_text(encoding="utf-8")), self.report)

    def test_csv_one_row_per_finding(self):
        path = ui.export_report(self.report, "csv", self.out)
        with path.open(newline="", encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
        self.assertEqual(len(rows), len(self.report["findings"]))
        r02 = next(r for r in rows if r["rule_id"] == "R02")
        self.assertEqual(r02["controls"], "; ".join(find(self.report, "R02")["controls"]))
        self.assertEqual(r02["actual"], ui._csv_cell(find(self.report, "R02")["actual"]))

    def test_html_is_self_contained_and_escaped(self):
        report = copy.deepcopy(self.report)
        report["findings"][0]["title"] = "<script>alert(1)</script>"
        path = ui.export_report(report, "html", self.out)
        text = path.read_text(encoding="utf-8")
        self.assertNotIn("<script>", text)
        self.assertIn("&lt;script&gt;", text)
        self.assertIn("<style>", text)
        self.assertIn("DRIFT DETECTED", text)
        self.assertNotIn("http://", text.replace("&lt;", ""))

    def test_file_name_is_filesystem_safe(self):
        report = copy.deepcopy(self.report)
        report["device"] = {"host": "a/b:c*", "hostname": None}
        path = ui.export_report(report, "json", self.out)
        self.assertRegex(path.name, r"^audit-[A-Za-z0-9._-]+-\d{8}-\d{6}\.json$")
        self.assertEqual(path.parent, self.out)

    def test_file_name_uses_utc(self):
        fixed = datetime(2026, 12, 15, 4, 5, 6, tzinfo=UTC)
        with patch("ui.datetime") as fake:
            fake.now.return_value = fixed
            path = ui.export_report(self.report, "json", self.out)
        fake.now.assert_called_once_with(UTC)
        self.assertEqual(path.name, "audit-cat8kv-ngo-20261215-040506.json")

    def test_unknown_format_raises(self):
        with self.assertRaises(ValueError):
            ui.export_report(self.report, "pdf", self.out)


if __name__ == "__main__":
    unittest.main()


class DescribeExpectedTests(unittest.TestCase):
    def d(self, check, expected, **extra):
        return ui.describe_expected({"check": check, "expected": expected, **extra})

    def test_branches(self):
        self.assertEqual(self.d("not_in", ["telnet", "all"]), "not: telnet, all")
        self.assertEqual(self.d("between", [1, 10]), "1–10")
        self.assertEqual(self.d("max", 10), "≤ 10")
        self.assertEqual(self.d("present", True), "set")
        self.assertEqual(self.d("nonempty", "nonempty"), "any value")
        self.assertEqual(self.d("absent", "absent"), "not set")
        self.assertEqual(self.d("all_present", "secret/secret"), "every item has secret/secret")
        for check in ("equals", "model", "baseline", None):
            self.assertEqual(self.d(check, "2"), "2")

    def test_no_check_key_falls_back_to_plain_value(self):
        self.assertEqual(ui.describe_expected({"expected": ["a", "b"]}), "a, b")

    def test_missing_actual_is_not_set(self):
        self.assertEqual(ui.describe_actual({"actual": None}), "not set")
        self.assertEqual(ui.describe_actual({}), "not set")

    def test_table_and_exports_use_text_json_stays_raw(self):
        report = load_report()
        find(report, "R02")["check"] = "not_in"
        con = capture()
        ui.render_findings(report, console=con)
        self.assertIn("not: telnet", con.export_text())
        with tempfile.TemporaryDirectory() as tmp:
            html_text = ui.export_report(report, "html", tmp).read_text(encoding="utf-8")
            self.assertIn("not: telnet", html_text)
            with ui.export_report(report, "csv", tmp).open(newline="", encoding="utf-8") as fh:
                rows = list(csv.DictReader(fh))
            self.assertEqual(
                next(r for r in rows if r["rule_id"] == "R02")["expected_text"], "not: telnet"
            )
            raw = json.loads(ui.export_report(report, "json", tmp).read_text(encoding="utf-8"))
            self.assertEqual(find(raw, "R02")["expected"], ["telnet"])


class FailedOnlyTests(unittest.TestCase):
    def test_failed_only_hides_passes_keeps_summary(self):
        report = load_report()
        failed = sum(1 for f in report["findings"] if f["status"] == "fail")
        con = capture()
        ui.render_findings(report, console=con, failed_only=True)
        text = con.export_text()
        self.assertIn(f"DRIFT DETECTED: {report['summary']['failed']} findings", text)
        self.assertNotIn("PASS", text)
        self.assertEqual(text.count("FAIL"), failed)
