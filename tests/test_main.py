"""Tests for main.py. The other modules are patched, so no network or device is needed."""

import json
import os
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import config
import main
import netconf_client

FIXTURES = Path(__file__).parent / "fixtures"
DRIFT_XML = str(FIXTURES / "running_drift.xml")
SAMPLE = json.loads((FIXTURES / "sample_report.json").read_text(encoding="utf-8"))


def fake_report(compliant: bool):
    data = dict(SAMPLE, compliant=compliant)
    return SimpleNamespace(to_dict=lambda: data, compliant=compliant)


class MainTestCase(unittest.TestCase):
    def setUp(self):
        for target in (
            "main.config.load_dotenv",
            "main.auditor.load_baseline",
            "main.auditor.load_rules",
            "main.ui.render_findings",
        ):
            p = patch(target)
            p.start()
            self.addCleanup(p.stop)
        self.audit = patch("main.auditor.audit", return_value=fake_report(False)).start()
        self.addCleanup(patch.stopall)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)


class OfflineAuditTests(MainTestCase):
    def test_drift_exits_1(self):
        self.assertEqual(main.main(["audit", "--offline", DRIFT_XML]), 1)

    def test_compliant_exits_0(self):
        self.audit.return_value = fake_report(True)
        self.assertEqual(main.main(["audit", "--offline", DRIFT_XML]), 0)

    def test_offline_device_and_revision_are_passed(self):
        main.main(["audit", "--offline", DRIFT_XML, "--revision", "2025-07-01"])
        device = self.audit.call_args.kwargs["device"]
        self.assertEqual(device["host"], "offline:running_drift.xml")
        self.assertEqual(device["native_revision"], "2025-07-01")
        self.assertEqual(device["hostname"], "cat8kv-ngo")

    def test_revision_defaults_to_none(self):
        main.main(["audit", "--offline", DRIFT_XML])
        self.assertIsNone(self.audit.call_args.kwargs["device"]["native_revision"])

    def test_missing_offline_file_exits_2(self):
        self.assertEqual(main.main(["audit", "--offline", "no-such-file.xml"]), 2)

    def test_default_baseline_and_rules_paths(self):
        main.main(["audit", "--offline", DRIFT_XML])
        main.auditor.load_baseline.assert_called_with(main.DEFAULT_BASELINE)
        main.auditor.load_rules.assert_called_with(main.DEFAULT_RULES)

    def test_generic_error_exits_2(self):
        self.audit.side_effect = RuntimeError("boom")
        self.assertEqual(main.main(["audit", "--offline", DRIFT_XML]), 2)

    def test_malformed_xml_exits_2(self):
        bad = Path(self.tmp.name) / "bad.xml"
        bad.write_text("<data><oops>", encoding="utf-8")
        self.audit.side_effect = ET.ParseError("no element found")
        self.assertEqual(main.main(["audit", "--offline", str(bad)]), 2)

    def test_directory_as_rules_exits_2(self):
        main.auditor.load_rules.side_effect = IsADirectoryError("is a directory")
        self.assertEqual(main.main(["audit", "--offline", DRIFT_XML, "--rules", self.tmp.name]), 2)


class FailedOnlyFlagTests(MainTestCase):
    def test_flag_is_passed_to_ui(self):
        main.main(["audit", "--offline", DRIFT_XML, "--failed-only"])
        main.ui.render_findings.assert_called_once()
        self.assertIs(main.ui.render_findings.call_args.kwargs["failed_only"], True)

    def test_default_is_false(self):
        main.main(["audit", "--offline", DRIFT_XML])
        self.assertIs(main.ui.render_findings.call_args.kwargs["failed_only"], False)


class LiveErrorTests(MainTestCase):
    def test_config_error_exits_2(self):
        with patch("main.config.load_device_settings", side_effect=config.ConfigError("no host")):
            self.assertEqual(main.main(["audit"]), 2)

    def test_netconf_error_exits_2(self):
        with (
            patch("main.config.load_device_settings"),
            patch(
                "main.netconf_client.fetch_running_config",
                side_effect=netconf_client.NetconfError("unreachable"),
            ),
        ):
            self.assertEqual(main.main(["audit"]), 2)

    def test_live_audit_uses_fetch_result(self):
        result = SimpleNamespace(
            xml="<data/>",
            fetched_at="2026-12-11T00:00:00Z",
            device=SimpleNamespace(host="h", hostname="r1", native_revision="2025-07-01"),
        )
        with (
            patch("main.config.load_device_settings"),
            patch("main.netconf_client.fetch_running_config", return_value=result),
        ):
            self.assertEqual(main.main(["audit"]), 1)
        kwargs = self.audit.call_args.kwargs
        self.assertEqual(kwargs["device"]["hostname"], "r1")
        self.assertEqual(kwargs["fetched_at"], "2026-12-11T00:00:00Z")


class ExportAndNotifyTests(MainTestCase):
    def test_export_json_and_csv(self):
        out = Path(self.tmp.name) / "out"
        code = main.main(
            ["audit", "--offline", DRIFT_XML, "--export", "json,csv", "--out-dir", str(out)]
        )
        self.assertEqual(code, 1)
        self.assertEqual(sorted(p.suffix for p in out.iterdir()), [".csv", ".json"])

    def test_bad_export_format_exits_2(self):
        out = Path(self.tmp.name) / "out"
        code = main.main(
            ["audit", "--offline", DRIFT_XML, "--export", "pdf", "--out-dir", str(out)]
        )
        self.assertEqual(code, 2)

    def _notify(self, *extra):
        result = SimpleNamespace(sent=True, reason="sent")
        with (
            patch("main.config.load_webex_settings", return_value="SETTINGS"),
            patch("main.webex_notifier.notify_if_drift", return_value=result) as notify,
        ):
            main.main(["audit", "--offline", DRIFT_XML, "--notify", *extra])
        return notify

    def test_notify_not_forced(self):
        notify = self._notify()
        notify.assert_called_once()
        self.assertIs(notify.call_args.kwargs["force"], False)

    def test_force_notify(self):
        self.assertIs(self._notify("--force-notify").call_args.kwargs["force"], True)

    def test_webex_failure_keeps_audit_result(self):
        for compliant, expected in ((False, 1), (True, 0)):
            self.audit.return_value = fake_report(compliant)
            with (
                patch("main.config.load_webex_settings", return_value="S"),
                patch(
                    "main.webex_notifier.notify_if_drift",
                    side_effect=main.webex_notifier.WebexError("token rejected"),
                ),
                patch.object(main.console, "print") as out,
            ):
                code = main.main(["audit", "--offline", DRIFT_XML, "--notify"])
            self.assertEqual(code, expected)
            shown = " ".join(str(c.args[0]) for c in out.call_args_list)
            self.assertIn("Webex alert not sent: token rejected", shown)

    def test_no_notify_flag_does_not_call_webex(self):
        with patch("main.webex_notifier.notify_if_drift") as notify:
            main.main(["audit", "--offline", DRIFT_XML])
        notify.assert_not_called()


class ShowRecordTests(MainTestCase):
    def test_show_offline_renders(self):
        with (
            patch("main.auditor.xml_to_dict", return_value={"hostname": "x"}),
            patch("main.ui.render_running_config") as render,
        ):
            self.assertEqual(main.main(["show", "--offline", DRIFT_XML]), 0)
        render.assert_called_once()
        self.assertEqual(render.call_args.args[0], {"hostname": "x"})

    def test_record_refuses_to_overwrite_and_skips_the_device(self):
        existing = Path(self.tmp.name) / "old.xml"
        existing.write_text("<keep/>", encoding="utf-8")
        with (
            patch("main.config.load_device_settings") as settings,
            patch("main.netconf_client.fetch_running_config") as fetch,
        ):
            self.assertEqual(main.main(["record", "--out", str(existing)]), 2)
        settings.assert_not_called()
        fetch.assert_not_called()
        self.assertEqual(existing.read_text(encoding="utf-8"), "<keep/>")

    def test_record_force_overwrites(self):
        existing = Path(self.tmp.name) / "old.xml"
        existing.write_text("<keep/>", encoding="utf-8")
        result = SimpleNamespace(xml="<data/>")
        with (
            patch("main.config.load_device_settings"),
            patch("main.netconf_client.fetch_running_config", return_value=result),
            patch("main.netconf_client.save_fixture", return_value=existing) as save,
        ):
            self.assertEqual(main.main(["record", "--out", str(existing), "--force"]), 0)
        save.assert_called_once_with(result, str(existing))

    def test_record_saves_fixture(self):
        result = SimpleNamespace(xml="<data/>")
        with (
            patch("main.config.load_device_settings"),
            patch("main.netconf_client.fetch_running_config", return_value=result),
            patch("main.netconf_client.save_fixture", return_value=Path("f.xml")) as save,
        ):
            self.assertEqual(main.main(["record", "--out", "f.xml"]), 0)
        save.assert_called_once_with(result, "f.xml")

    def test_record_defaults_to_reports_dir_and_warns(self):
        # Run in an empty folder, so an earlier real recording in reports/ cannot block this test.
        cwd = os.getcwd()
        os.chdir(self.tmp.name)
        self.addCleanup(os.chdir, cwd)
        result = SimpleNamespace(xml="<data/>")
        with (
            patch("main.config.load_device_settings"),
            patch("main.netconf_client.fetch_running_config", return_value=result),
            patch("main.netconf_client.save_fixture", return_value=Path("r.xml")) as save,
            patch.object(main.console, "print") as out,
        ):
            self.assertEqual(main.main(["record"]), 0)
        save.assert_called_once_with(result, "reports/recorded.xml")
        self.assertIn("review/sanitise", " ".join(str(c.args[0]) for c in out.call_args_list))


class MenuTests(MainTestCase):
    def test_exit_immediately(self):
        with patch("builtins.input", side_effect=["0"]):
            self.assertEqual(main.main([]), 0)

    def test_menu_runs_one_audit(self):
        with patch("builtins.input", side_effect=["2", DRIFT_XML, "2025-07-01", "0"]):
            self.assertEqual(main.main([]), 0)
        self.assertEqual(self.audit.call_count, 1)

    def test_menu_record_keeps_existing_file_unless_confirmed(self):
        existing = Path(self.tmp.name) / "old.xml"
        existing.write_text("<keep/>", encoding="utf-8")
        with (
            patch("builtins.input", side_effect=["5", str(existing), "n", "0"]),
            patch("main.netconf_client.fetch_running_config") as fetch,
        ):
            self.assertEqual(main.main([]), 0)
        fetch.assert_not_called()
        self.assertEqual(existing.read_text(encoding="utf-8"), "<keep/>")

    def test_menu_survives_error(self):
        with patch("builtins.input", side_effect=["2", "missing.xml", "", "0"]):
            self.assertEqual(main.main([]), 0)
        self.audit.assert_not_called()

    def test_export_before_audit_is_refused(self):
        with patch("builtins.input", side_effect=["4", "0"]):
            self.assertEqual(main.main([]), 0)


if __name__ == "__main__":
    unittest.main()
