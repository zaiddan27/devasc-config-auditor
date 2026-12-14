"""Tests for auditor.py. Offline: they only read the XML fixtures and baseline files."""

import json
import unittest
from pathlib import Path

import auditor
from auditor import MISSING, Baseline, Rule

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "tests" / "fixtures"
COMPLIANT = (FIX / "running_compliant.xml").read_text(encoding="utf-8")
DRIFT = (FIX / "running_drift.xml").read_text(encoding="utf-8")
YANG_PATHS = ROOT / "yang" / "cisco-xe-17181-native-paths.txt"
SAMPLE = json.loads((FIX / "sample_report.json").read_text(encoding="utf-8"))
DEVICE = {"host": "lab", "hostname": "cat8kv-ngo", "native_revision": "2025-07-01"}


def leaf_paths(node, prefix=""):
    """Every leaf path in a baseline dict (list items share the path of their list)."""
    if isinstance(node, list):
        for item in node:
            yield from leaf_paths(item, prefix)
    elif isinstance(node, dict):
        for key, value in node.items():
            yield from leaf_paths(value, f"{prefix}/{key}" if prefix else key)
    else:
        yield prefix


def rule(check, path, expected=None, **kw):
    base = dict(
        id="T1",
        title="t",
        path=path,
        check=check,
        expected=expected,
        severity="High",
        controls=(),
        remediation="fix",
    )
    base.update(kw)
    return Rule(**base)


class XmlTests(unittest.TestCase):
    def test_compliant_fixture(self):
        d = auditor.xml_to_dict(COMPLIANT)
        self.assertEqual(d["hostname"], "cat8kv-ngo")
        self.assertEqual(len(d["username"]), 2)
        self.assertEqual(len(d["line"]["vty"]), 2)

    def test_drift_fixture(self):
        d = auditor.xml_to_dict(DRIFT)
        self.assertNotIn("banner", d)
        self.assertEqual(d["ip"]["http"]["server"], "true")

    def test_presence_leaf_is_true(self):
        d = auditor.xml_to_dict(COMPLIANT)
        self.assertIs(d["service"]["password-encryption"], True)

    def test_repeated_becomes_list(self):
        d = auditor.xml_to_dict("<native><a><x>1</x><x>2</x></a><b><x>1</x></b></native>")
        self.assertEqual(d["a"]["x"], ["1", "2"])
        self.assertEqual(d["b"]["x"], "1")

    def test_namespaces_stripped(self):
        d = auditor.xml_to_dict(COMPLIANT)
        self.assertIn("run-enable", d["cdp"])
        self.assertFalse(any("{" in k for k in d))

    def test_bare_native(self):
        d = auditor.xml_to_dict('<native xmlns="urn:x"><hostname>r1</hostname></native>')
        self.assertEqual(d, {"hostname": "r1"})


class GetPathTests(unittest.TestCase):
    def setUp(self):
        self.d = auditor.xml_to_dict(COMPLIANT)

    def test_normal(self):
        self.assertEqual(auditor.get_path(self.d, "ip/ssh/ssh-version"), "2")

    def test_missing(self):
        self.assertIs(auditor.get_path(self.d, "ip/nope/x"), MISSING)
        self.assertIs(auditor.get_path(self.d, "hostname/deeper"), MISSING)

    def test_through_list(self):
        self.assertEqual(auditor.get_path(self.d, "username/name"), ["l1-support", "netadmin"])
        self.assertEqual(auditor.get_path(self.d, "line/vty/exec-timeout/minutes"), ["10", "10"])


class CheckTests(unittest.TestCase):
    def setUp(self):
        self.d = auditor.xml_to_dict(COMPLIANT)

    def run_rule(self, r, data=None):
        return auditor.evaluate_rule(data if data is not None else self.d, r)

    def test_equals(self):
        self.assertEqual(self.run_rule(rule("equals", "hostname", "cat8kv-ngo")).status, "pass")
        f = self.run_rule(rule("equals", "hostname", "other"))
        self.assertEqual((f.status, f.kind, f.actual), ("fail", "changed", "cat8kv-ngo"))

    def test_present(self):
        self.assertEqual(self.run_rule(rule("present", "aaa/new-model")).status, "pass")
        f = self.run_rule(rule("present", "nothing/here"))
        self.assertEqual((f.status, f.kind, f.actual), ("fail", "missing", None))

    def test_absent(self):
        self.assertEqual(self.run_rule(rule("absent", "enable/password")).status, "pass")
        f = self.run_rule(rule("absent", "hostname"))
        self.assertEqual((f.status, f.kind), ("fail", "unexpected"))

    def test_nonempty(self):
        self.assertEqual(self.run_rule(rule("nonempty", "banner/login/banner")).status, "pass")
        f = self.run_rule(rule("nonempty", "nothing"))
        self.assertEqual((f.status, f.kind), ("fail", "missing"))

    def test_max(self):
        self.assertEqual(
            self.run_rule(rule("max", "line/vty/exec-timeout/minutes", 10)).status, "pass"
        )
        self.assertEqual(
            self.run_rule(rule("max", "line/vty/exec-timeout/minutes", 5)).status, "fail"
        )

    def test_between(self):
        r = rule("between", "line/console/exec-timeout/minutes", [1, 10])
        self.assertEqual(self.run_rule(r).status, "pass")
        r = rule("between", "line/console/exec-timeout/minutes", [6, 10])
        self.assertEqual(self.run_rule(r).status, "fail")

    def test_not_in(self):
        self.assertEqual(self.run_rule(rule("not_in", "cdp/run-enable", ["true"])).status, "pass")
        f = self.run_rule(rule("not_in", "cdp/run-enable", ["false"]))
        self.assertEqual((f.status, f.kind, f.actual), ("fail", "unexpected", ["false"]))

    def test_not_in_ignores_case(self):
        d = {"snmp-server": {"community-config": {"name": ["PUBLIC", "Good"]}}}
        f = self.run_rule(rule("not_in", "snmp-server/community-config/name", ["public"]), d)
        self.assertEqual((f.status, f.actual), ("fail", ["PUBLIC"]))

    def test_nonempty_rejects_empty_element_and_blank_text(self):
        r = rule("nonempty", "banner/login/banner")
        for value in (True, "", "   "):
            d = {"banner": {"login": {"banner": value}}}
            self.assertEqual(self.run_rule(r, d).status, "fail", repr(value))
        d = {"banner": {"login": {"banner": "Keep out"}}}
        self.assertEqual(self.run_rule(r, d).status, "pass")

    def test_cdp_absent_fails_but_explicit_false_passes(self):
        cdp = next(r for r in auditor.load_rules(ROOT / "baseline" / "rules.json") if r.id == "R17")
        self.assertEqual(self.run_rule(cdp, {}).status, "fail")
        self.assertEqual(self.run_rule(cdp).status, "pass")  # compliant XML has run-enable false

    def test_not_in_absent_passes(self):
        self.assertEqual(self.run_rule(rule("not_in", "nothing", ["x"])).status, "pass")

    def test_all_present(self):
        self.assertEqual(
            self.run_rule(rule("all_present", "username", "secret/secret")).status, "pass"
        )
        d = auditor.xml_to_dict(
            "<native><username><name>a</name><secret><secret>x</secret></secret></username>"
            "<username><name>bob</name><password><password>pw</password></password></username></native>"
        )
        f = self.run_rule(rule("all_present", "username", "secret/secret"), d)
        self.assertEqual((f.status, f.kind, f.actual), ("fail", "missing", ["bob"]))

    def test_default_ssh_version_absent_passes(self):
        r = rule("equals", "ip/ssh/ssh-version", "2", default="2")
        f = self.run_rule(r, {"ip": {}})
        self.assertEqual((f.status, f.actual), ("pass", "2"))

    def test_default_http_server_absent_fails(self):
        r = rule("equals", "ip/http/server", "false", default="true")
        f = self.run_rule(r, {"ip": {}})
        self.assertEqual((f.status, f.kind, f.actual), ("fail", "changed", "true"))

    def test_missing_without_default(self):
        f = self.run_rule(rule("equals", "ip/nope", "x"))
        self.assertEqual((f.status, f.kind), ("fail", "missing"))

    def test_exec_timeout_values(self):
        r = rule("between", "line/vty/exec-timeout/minutes", [1, 10], default="10")

        def vty(minutes):
            return {"line": {"vty": {"exec-timeout": {"minutes": minutes}}}}

        self.assertEqual(self.run_rule(r, vty("10")).status, "pass")
        self.assertEqual(self.run_rule(r, vty("0")).status, "fail")
        self.assertEqual(self.run_rule(r, vty("abc")).status, "fail")
        # leaf absent: IOS XE default is 10 minutes, which is allowed
        self.assertEqual(self.run_rule(r, {"line": {}}).status, "pass")


class ModelTests(unittest.TestCase):
    def setUp(self):
        self.bl = auditor.load_baseline(ROOT / "baseline" / "golden-baseline.json")

    def test_match(self):
        self.assertEqual(auditor.check_model("2025-07-01", self.bl).status, "pass")

    def test_mismatch(self):
        f = auditor.check_model("2023-01-01", self.bl)
        self.assertEqual(
            (f.rule_id, f.status, f.actual, f.expected), ("R00", "fail", "2023-01-01", "2025-07-01")
        )

    def test_none(self):
        f = auditor.check_model(None, self.bl)
        self.assertEqual(f.status, "fail")
        self.assertIsNone(f.actual)
        self.assertIn("netconf-yang", f.remediation)
        self.assertIn("RFC 8525 YANG Library", f.controls)


class LoadTests(unittest.TestCase):
    def test_rules_load(self):
        rules = auditor.load_rules(ROOT / "baseline" / "rules.json")
        self.assertEqual([r.id for r in rules], [f"R{n:02d}" for n in range(1, 19)])
        self.assertTrue(next(r for r in rules if r.id == "R14").sensitive)

    def test_baseline_load_strips_prefix(self):
        bl = auditor.load_baseline(ROOT / "baseline" / "golden-baseline.json")
        self.assertEqual(bl.modules, ("Cisco-IOS-XE-native@2025-07-01",))
        self.assertIn("hostname", bl.content)

    def test_rule_paths_and_baseline_paths_are_in_yang_model(self):
        yang = auditor.load_yang_paths(YANG_PATHS)
        rules = auditor.load_rules(ROOT / "baseline" / "rules.json", yang_paths=yang)
        self.assertEqual(auditor.validate_rule_paths(rules, yang), [])
        bl = auditor.load_baseline(ROOT / "baseline" / "golden-baseline.json")
        unknown = [p for p in leaf_paths(bl.content) if p not in yang]
        self.assertEqual(unknown, [])

    def test_typo_in_rule_path_rejected(self):
        yang = auditor.load_yang_paths(YANG_PATHS)
        good = json.loads((ROOT / "baseline" / "rules.json").read_text(encoding="utf-8"))[0]
        good.update(id="R98", path="ip/ssh/ssh-vershun")
        path = ROOT / "tests" / "_typo_rules.json"
        path.write_text(json.dumps([good]), encoding="utf-8")
        try:
            with self.assertRaises(ValueError) as cm:
                auditor.load_rules(path, yang_paths=yang)
            self.assertIn("R98", str(cm.exception))
            self.assertEqual(auditor.load_rules(path)[0].id, "R98")  # no check without a model
        finally:
            path.unlink()
        self.assertEqual(
            auditor.validate_rule_paths(
                auditor.load_rules(ROOT / "baseline" / "rules.json"), {"x"}
            )[0],
            "ip/ssh/ssh-version",
        )

    def test_bad_check_rejected_with_id(self):
        path = ROOT / "tests" / "_bad_rules.json"
        good = json.loads((ROOT / "baseline" / "rules.json").read_text(encoding="utf-8"))[0]
        good.update(id="R99", check="nope")
        path.write_text(json.dumps([good]), encoding="utf-8")
        try:
            with self.assertRaises(ValueError) as cm:
                auditor.load_rules(path)
        finally:
            path.unlink()
        self.assertIn("R99", str(cm.exception))


class AuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bl = auditor.load_baseline(ROOT / "baseline" / "golden-baseline.json")
        cls.rules = auditor.load_rules(ROOT / "baseline" / "rules.json")

    def run_audit(self, xml, device=DEVICE):
        return auditor.audit(xml, self.bl, self.rules, device, "2026-12-11T14:05:00Z")

    def test_compliant(self):
        rep = self.run_audit(COMPLIANT)
        self.assertTrue(rep.compliant)
        self.assertEqual([f.rule_id for f in rep.findings if f.status == "fail"], [])

    def test_drift_matches_sample_report(self):
        rep = self.run_audit(DRIFT).to_dict()
        failed = {f["rule_id"] for f in rep["findings"] if f["status"] == "fail"}
        want = {f["rule_id"] for f in SAMPLE["findings"] if f["status"] == "fail"}
        self.assertEqual(failed, want)
        self.assertIn("BL:ntp/server/server-list", failed)  # NTP server was changed
        self.assertEqual(rep["summary"], SAMPLE["summary"])

    def test_wrong_revision_fails_r00(self):
        rep = self.run_audit(COMPLIANT, dict(DEVICE, native_revision="2020-01-01"))
        self.assertEqual([f.rule_id for f in rep.findings if f.status == "fail"], ["R00"])

    def test_changed_ntp_server(self):
        xml = COMPLIANT.replace("192.0.2.10", "192.0.2.99")
        rep = self.run_audit(xml)
        fails = {(f.rule_id, f.kind) for f in rep.findings if f.status == "fail"}
        self.assertIn(("BL:ntp/server/server-list", "missing"), fails)
        self.assertIn(("BL:ntp/server/server-list", "unexpected"), fails)

    def test_changed_hostname(self):
        rep = self.run_audit(COMPLIANT.replace("cat8kv-ngo", "other"))
        f = next(f for f in rep.findings if f.rule_id == "BL:hostname")
        self.assertEqual(
            (f.kind, f.expected, f.actual, f.severity), ("changed", "cat8kv-ngo", "other", "Medium")
        )

    def test_extra_user_unexpected(self):
        extra = (
            "<username><name>intruder</name><privilege>15</privilege>"
            "<secret><encryption>9</encryption><secret>$9$LEAKME</secret></secret></username>"
        )
        xml = COMPLIANT.replace("<ip>", extra + "<ip>", 1)
        rep = self.run_audit(xml)
        f = next(f for f in rep.findings if f.rule_id == "BL:username")
        self.assertEqual((f.kind, f.actual), ("unexpected", "intruder"))
        self.assertNotIn("LEAKME", json.dumps(rep.to_dict()))

    def test_missing_user(self):
        a = auditor.xml_to_dict(COMPLIANT)
        a["username"] = a["username"][:1]
        f = auditor.diff_baseline(a, self.bl)
        self.assertEqual(
            [(x.rule_id, x.kind, x.expected) for x in f], [("BL:username", "missing", "netadmin")]
        )

    def test_scalar_list_compared_as_sets(self):
        bl = Baseline("b", (), {"a": {"b": ["x", "y"]}})
        out = auditor.diff_baseline({"a": {"b": ["y", "z"]}}, bl)
        self.assertEqual(
            sorted((f.kind, f.expected, f.actual) for f in out),
            [("missing", "x", None), ("unexpected", None, "z")],
        )

    def test_secrets_not_in_report(self):
        text = json.dumps(self.run_audit(DRIFT).to_dict()) + json.dumps(
            self.run_audit(COMPLIANT).to_dict()
        )
        for secret in (
            "FAKEenableHASH",
            "FAKEl1supportHASH",
            "FAKEnetadminHASH",
            "ngo-mon-R3ad",
            "FAKE0822455D0A16",
        ):
            self.assertNotIn(secret, text)

    def test_public_shown_for_drift(self):
        text = json.dumps(self.run_audit(DRIFT).to_dict())
        self.assertIn("public", text)

    def test_sensitive_pass_is_masked(self):
        f = auditor.evaluate_rule(
            {"snmp-server": {"community-config": {"name": "good-one"}}},
            rule("not_in", "snmp-server/community-config/name", ["public"], sensitive=True),
        )
        self.assertEqual((f.status, f.actual), ("pass", "***"))

    def test_to_dict_contract(self):
        d = self.run_audit(DRIFT).to_dict()
        json.dumps(d)
        self.assertEqual(list(d), list(SAMPLE))
        self.assertEqual(list(d["summary"]), list(SAMPLE["summary"]))
        self.assertEqual(list(d["summary"]["by_severity"]), ["High", "Medium", "Low"])
        self.assertEqual(list(d["findings"][0]), list(SAMPLE["findings"][0]))
        self.assertEqual(list(d["findings"][0])[3:5], ["status", "check"])
        checks = {f["rule_id"]: f["check"] for f in d["findings"]}
        self.assertEqual(
            (checks["R00"], checks["R03"], checks["R05"]), ("model", "equals", "nonempty")
        )
        s = d["summary"]
        self.assertEqual(s["total"], len(d["findings"]))
        self.assertEqual(s["passed"] + s["failed"], s["total"])
        self.assertEqual(sum(s["by_severity"].values()), s["failed"])

    def test_baseline_finding_check_key(self):
        rep = self.run_audit(COMPLIANT.replace("cat8kv-ngo", "other"))
        f = next(f for f in rep.to_dict()["findings"] if f["rule_id"] == "BL:hostname")
        self.assertEqual(f["check"], "baseline")

    def test_vty_transport_all_fails_r18(self):
        xml = DRIFT.replace("<input>telnet</input>", "<input>ssh</input><all/>", 1)
        rep = self.run_audit(xml)
        f = next(f for f in rep.findings if f.rule_id == "R18")
        self.assertEqual((f.status, f.kind), ("fail", "unexpected"))
        ok = next(f for f in self.run_audit(COMPLIANT).findings if f.rule_id == "R18")
        self.assertEqual(ok.status, "pass")

    def test_finding_order(self):
        d = self.run_audit(DRIFT).to_dict()
        ids = [f["rule_id"] for f in d["findings"]]
        self.assertEqual(
            ids[:6],
            ["R02", "R03", "R14", "BL:ntp/server/server-list", "BL:ntp/server/server-list", "R05"],
        )
        self.assertEqual(ids[6:], sorted(ids[6:]))


if __name__ == "__main__":
    unittest.main()
