"""Tests for webex_notifier. No test touches the network: a fake session stands in."""

import copy
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import requests

import webex_notifier as wn
from config import WebexSettings

FIXTURE = Path(__file__).parent / "fixtures" / "sample_report.json"
TOKEN = "SECRET-TOKEN-123"
ROOM = "room-abc"


def load_report():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


class FakeResponse:
    def __init__(self, status=200, body=None, headers=None):
        self.status_code = status
        self._body = {"id": "msg1"} if body is None else body
        self.headers = headers or {}

    def json(self):
        return self._body


class FakeSession:
    def __init__(self, *responses):
        self.responses = list(responses)
        self.calls = []

    def post(self, url, **kwargs):
        self.calls.append((url, kwargs))
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


class FormatAlertTests(unittest.TestCase):
    def test_includes_device_and_failed_rules(self):
        text = wn.format_alert(load_report())
        self.assertIn("Configuration drift detected", text)
        self.assertIn("cat8kv-ngo", text)
        for rule in ("R02", "R03", "R05", "R14"):
            self.assertIn(rule, text)
        self.assertIn("no ip http server", text)
        self.assertIn("Next steps (L1)", text)
        self.assertIn("escalate to L2", text)

    def test_excludes_passed_findings(self):
        text = wn.format_alert(load_report())
        self.assertNotIn("R01", text)
        self.assertNotIn("SSH version 2 only", text)

    def test_counts_by_severity(self):
        text = wn.format_alert(load_report())
        self.assertIn("3 High", text)
        self.assertIn("1 Low", text)

    def test_values_are_stringified(self):
        report = load_report()
        finding = next(f for f in report["findings"] if f["rule_id"] == "R03")
        finding["check"] = "max"
        finding["actual"] = None
        finding["expected"] = 10
        self.assertIn("expected: `\u2264 10` / actual: `not set`", wn.format_alert(report))

    def test_no_python_text_in_alert(self):
        report = load_report()
        r03 = next(f for f in report["findings"] if f["rule_id"] == "R03")
        r03["actual"] = {"type": "***", "secret": "***"}
        r03["expected"] = {"server": {"server-list": [{"ip-address": "192.0.2.10"}]}}
        r03["check"] = "equals"
        text = wn.format_alert(report)
        self.assertIn("expected: `192.0.2.10` / actual: `set (hidden)`", text)
        for python_text in ("None", "{'", "['", "True", "False"):
            self.assertNotIn(python_text, text)

    def test_plain_values(self):
        self.assertEqual(wn.plain(None), "not set")
        self.assertEqual(wn.plain(True), "true")
        self.assertEqual(wn.plain(["true"]), "true")
        self.assertEqual(wn.plain([["a", "b"], "a", None]), "a, b")
        self.assertEqual(wn.plain({"secret": "***", "type": "9"}), "***, 9")
        self.assertEqual(wn.plain({"type": "***", "secret": "***"}), "set (hidden)")
        self.assertEqual(wn.plain([]), "not set")

    def test_expected_wording_matches_terminal(self):
        cases = [
            ("between", [1, 10], "1\u201310"),
            ("present", None, "set"),
            ("nonempty", None, "any value"),
            ("absent", None, "not set"),
            ("not_in", ["true"], "not: true"),
            ("equals", None, "not set"),
        ]
        for check, expected, words in cases:
            with self.subTest(check=check):
                finding = {"check": check, "expected": expected}
                self.assertEqual(wn.describe_expected(finding), words)

    def test_masked_value_kept(self):
        report = load_report()
        next(f for f in report["findings"] if f["rule_id"] == "R14")["actual"] = "***"
        self.assertIn("`***`", wn.format_alert(report))

    def test_not_in_check_renders_not_list(self):
        report = load_report()
        for f in report["findings"]:
            if f["rule_id"] == "R14":
                f["check"] = "not_in"
        text = wn.format_alert(report)
        self.assertIn("expected: `not: public, private`", text)
        self.assertIn("expected: `false`", text)

    def test_truncates_long_alert(self):
        report = load_report()
        template = next(f for f in report["findings"] if f["status"] == "fail")
        report["findings"] = []
        for i in range(200):
            f = copy.deepcopy(template)
            f["rule_id"] = f"BL:path/{i}"
            f["remediation"] = "x" * 100
            report["findings"].append(f)
        text = wn.format_alert(report)
        self.assertLessEqual(len(text.encode("utf-8")), wn.MAX_MARKDOWN)
        self.assertRegex(text, r"and \d+ more findings")
        self.assertIn("Next steps (L1)", text)


class SendMessageTests(unittest.TestCase):
    def test_posts_expected_request(self):
        session = FakeSession(FakeResponse(200, {"id": "m9"}))
        result = wn.send_message(TOKEN, ROOM, "hi", session=session, sleep=lambda s: None)
        self.assertEqual(result, {"id": "m9"})
        url, kwargs = session.calls[0]
        self.assertEqual(url, wn.MESSAGES_URL)
        self.assertEqual(kwargs["json"], {"roomId": ROOM, "markdown": "hi"})
        self.assertEqual(kwargs["headers"]["Authorization"], f"Bearer {TOKEN}")
        self.assertEqual(kwargs["timeout"], 10)

    def test_429_waits_retry_after_then_succeeds(self):
        slept = []
        session = FakeSession(FakeResponse(429, headers={"Retry-After": "2"}), FakeResponse(200))
        wn.send_message(TOKEN, ROOM, "hi", session=session, sleep=slept.append)
        self.assertEqual(slept, [2])
        self.assertEqual(len(session.calls), 2)

    def test_429_without_header_uses_default(self):
        slept = []
        session = FakeSession(FakeResponse(429), FakeResponse(200))
        wn.send_message(TOKEN, ROOM, "hi", session=session, sleep=slept.append)
        self.assertEqual(slept, [5])

    def test_429_wait_is_capped(self):
        slept = []
        session = FakeSession(FakeResponse(429, headers={"Retry-After": "900"}), FakeResponse(200))
        wn.send_message(TOKEN, ROOM, "hi", session=session, sleep=slept.append)
        self.assertEqual(slept, [60])

    def test_retries_exhausted(self):
        session = FakeSession(*[FakeResponse(429, headers={"Retry-After": "1"})] * 3)
        with self.assertRaises(wn.WebexError):
            wn.send_message(TOKEN, ROOM, "hi", session=session, max_retries=2, sleep=lambda s: None)
        self.assertEqual(len(session.calls), 3)

    def test_5xx_retries_then_succeeds(self):
        slept = []
        session = FakeSession(FakeResponse(503), FakeResponse(200))
        wn.send_message(TOKEN, ROOM, "hi", session=session, sleep=slept.append)
        self.assertEqual(len(slept), 1)

    def test_5xx_exhausted(self):
        session = FakeSession(*[FakeResponse(500)] * 2)
        with self.assertRaises(wn.WebexError):
            wn.send_message(TOKEN, ROOM, "hi", session=session, max_retries=1, sleep=lambda s: None)

    def test_401_message(self):
        with self.assertRaises(wn.WebexError) as ctx:
            wn.send_message(TOKEN, ROOM, "hi", session=FakeSession(FakeResponse(401)))
        self.assertIn("401", str(ctx.exception))
        self.assertIn("WEBEX_BOT_TOKEN", str(ctx.exception))
        self.assertIn("copied in full", str(ctx.exception))
        self.assertNotIn("12 hours", str(ctx.exception))

    def test_403_and_404_hint_room(self):
        for code in (403, 404):
            with self.assertRaises(wn.WebexError) as ctx:
                wn.send_message(TOKEN, ROOM, "hi", session=FakeSession(FakeResponse(code)))
            self.assertIn("member of the room", str(ctx.exception))
            self.assertIn(str(code), str(ctx.exception))

    def test_token_never_in_errors(self):
        cases = [
            FakeResponse(401),
            FakeResponse(403),
            FakeResponse(400),
            requests.ConnectionError(f"failed with Bearer {TOKEN}"),
        ]
        for case in cases:
            with self.assertRaises(wn.WebexError) as ctx:
                wn.send_message(TOKEN, ROOM, "hi", session=FakeSession(case))
            self.assertNotIn(TOKEN, str(ctx.exception))
            self.assertNotIn(TOKEN, repr(ctx.exception))
            self.assertIsNone(ctx.exception.__cause__)

    def test_request_exception_wrapped(self):
        session = FakeSession(requests.Timeout("slow"))
        with self.assertRaises(wn.WebexError):
            wn.send_message(TOKEN, ROOM, "hi", session=session)


class FingerprintTests(unittest.TestCase):
    def test_stable_regardless_of_order(self):
        a = load_report()
        b = load_report()
        b["findings"].reverse()
        self.assertEqual(wn.fingerprint(a), wn.fingerprint(b))

    def test_changes_when_actual_changes(self):
        a = load_report()
        b = load_report()
        for f in b["findings"]:
            if f["rule_id"] == "R03":
                f["actual"] = "something else"
        self.assertNotEqual(wn.fingerprint(a), wn.fingerprint(b))

    def test_ignores_passed_findings(self):
        a = load_report()
        b = load_report()
        for f in b["findings"]:
            if f["status"] == "pass":
                f["actual"] = "changed"
        self.assertEqual(wn.fingerprint(a), wn.fingerprint(b))

    def test_changes_when_device_changes(self):
        a = load_report()
        b = load_report()
        b["device"]["host"] = "other-router.example.net"
        self.assertNotEqual(wn.fingerprint(a), wn.fingerprint(b))

    def test_missing_device_still_works(self):
        report = load_report()
        del report["device"]
        self.assertEqual(len(wn.fingerprint(report)), 64)


class NotifyIfDriftTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = Path(self.tmp.name) / "state.json"
        self.settings = WebexSettings(token=TOKEN, room_id=ROOM)

    def test_disabled(self):
        session = FakeSession()
        result = wn.notify_if_drift(
            load_report(), WebexSettings(None, None), state_path=self.state, session=session
        )
        self.assertEqual((result.sent, result.reason), (False, "disabled"))
        self.assertEqual(session.calls, [])

    def test_same_drift_on_second_device_is_not_a_duplicate(self):
        first = load_report()
        second = load_report()
        second["device"]["host"] = "other-router.example.net"
        wn.notify_if_drift(
            first,
            self.settings,
            state_path=self.state,
            session=FakeSession(FakeResponse(200, {"id": "m1"})),
        )
        result = wn.notify_if_drift(
            second,
            self.settings,
            state_path=self.state,
            session=FakeSession(FakeResponse(200, {"id": "m2"})),
        )
        self.assertEqual((result.sent, result.reason), (True, "sent"))

    def test_compliant_sends_nothing(self):
        report = load_report()
        report["compliant"] = True
        session = FakeSession()
        result = wn.notify_if_drift(report, self.settings, state_path=self.state, session=session)
        self.assertEqual((result.sent, result.reason), (False, "compliant"))
        self.assertEqual(session.calls, [])

    def test_sent_writes_state(self):
        session = FakeSession(FakeResponse(200, {"id": "m1"}))
        result = wn.notify_if_drift(
            load_report(), self.settings, state_path=self.state, session=session
        )
        self.assertEqual((result.sent, result.reason, result.message_id), (True, "sent", "m1"))
        state = json.loads(self.state.read_text(encoding="utf-8"))
        self.assertEqual(state["fingerprint"], wn.fingerprint(load_report()))
        self.assertIn("sent_at", state)

    def test_duplicate_not_resent(self):
        report = load_report()
        wn.notify_if_drift(
            report, self.settings, state_path=self.state, session=FakeSession(FakeResponse())
        )
        session = FakeSession()
        result = wn.notify_if_drift(report, self.settings, state_path=self.state, session=session)
        self.assertEqual((result.sent, result.reason), (False, "duplicate"))
        self.assertEqual(session.calls, [])

    def test_force_bypasses_duplicate(self):
        report = load_report()
        wn.notify_if_drift(
            report, self.settings, state_path=self.state, session=FakeSession(FakeResponse())
        )
        result = wn.notify_if_drift(
            report,
            self.settings,
            state_path=self.state,
            force=True,
            session=FakeSession(FakeResponse()),
        )
        self.assertTrue(result.sent)

    def test_failed_send_leaves_no_state(self):
        with self.assertRaises(wn.WebexError):
            wn.notify_if_drift(
                load_report(),
                self.settings,
                state_path=self.state,
                session=FakeSession(FakeResponse(401)),
            )
        self.assertFalse(self.state.exists())

    def test_compliant_clears_state(self):
        report = load_report()
        wn.notify_if_drift(
            report, self.settings, state_path=self.state, session=FakeSession(FakeResponse())
        )
        ok = dict(report, compliant=True)
        wn.notify_if_drift(ok, self.settings, state_path=self.state, session=FakeSession())
        self.assertFalse(self.state.exists())
        again = wn.notify_if_drift(
            report, self.settings, state_path=self.state, session=FakeSession(FakeResponse())
        )
        self.assertTrue(again.sent)

    def test_corrupt_state_is_ignored(self):
        self.state.write_text("not json", encoding="utf-8")
        result = wn.notify_if_drift(
            load_report(), self.settings, state_path=self.state, session=FakeSession(FakeResponse())
        )
        self.assertTrue(result.sent)


class BuildMessageTests(unittest.TestCase):
    def test_success(self):
        text = wn.format_build_message(
            "SUCCESS", "audit", "12", "abc123", "Jerome", "http://j/12", 8, 0
        )
        self.assertIn("✅ **Build #12 passed**", text)
        self.assertIn("audit", text)
        self.assertIn("abc123", text)
        self.assertIn("Jerome", text)
        self.assertIn("8 passed, 0 failed", text)
        self.assertIn("http://j/12", text)

    def test_failure(self):
        text = wn.format_build_message("FAILURE", "audit", "13", "c", "a", "u", 7, 2)
        self.assertIn("❌", text)
        self.assertIn("failed", text)

    def test_unstable(self):
        text = wn.format_build_message("UNSTABLE", "audit", "14", "c", "a", "u")
        self.assertIn("⚠️", text)
        self.assertIn("unstable", text)
        self.assertNotIn("Tests:", text)


class CliTests(unittest.TestCase):
    ARGS = [
        "build", "--status", "SUCCESS", "--job", "j", "--build", "5",
        "--commit", "abc", "--author", "me", "--url", "http://x",
    ]  # fmt: skip

    def _junit(self, body):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = os.path.join(tmp.name, "r.xml")
        Path(path).write_text(body, encoding="utf-8")
        return path

    def _run(self, argv, settings, send):
        with (
            mock.patch.object(wn, "load_dotenv"),
            mock.patch.object(wn, "load_webex_settings", return_value=settings),
            mock.patch.object(wn, "send_message", send),
        ):
            return wn.main(argv)

    def test_parses_junit_counts(self):
        path = self._junit(
            '<testsuites><testsuite tests="10" failures="1" errors="0" skipped="1"/></testsuites>'
        )
        self.assertEqual(wn._read_junit(path), (8, 1))

    def test_single_testsuite_root(self):
        path = self._junit('<testsuite tests="4" failures="0" errors="1" skipped="0"/>')
        self.assertEqual(wn._read_junit(path), (3, 1))

    def test_build_sends_message_with_counts(self):
        path = self._junit('<testsuite tests="10" failures="1" errors="0" skipped="1"/>')
        send = mock.Mock(return_value={"id": "1"})
        code = self._run(self.ARGS + ["--junit", path], WebexSettings(TOKEN, ROOM), send)
        self.assertEqual(code, 0)
        self.assertEqual(send.call_args.args[:2], (TOKEN, ROOM))
        self.assertIn("8 passed, 1 failed", send.call_args.args[2])

    def test_disabled_returns_zero(self):
        send = mock.Mock()
        code = self._run(self.ARGS, WebexSettings(None, None), send)
        self.assertEqual(code, 0)
        send.assert_not_called()

    def test_webex_error_returns_zero(self):
        send = mock.Mock(side_effect=wn.WebexError("down"))
        code = self._run(self.ARGS, WebexSettings(TOKEN, ROOM), send)
        self.assertEqual(code, 0)

    def test_bad_junit_still_sends(self):
        path = self._junit("not xml")
        send = mock.Mock(return_value={})
        code = self._run(self.ARGS + ["--junit", path], WebexSettings(TOKEN, ROOM), send)
        self.assertEqual(code, 0)
        send.assert_called_once()


if __name__ == "__main__":
    unittest.main()
