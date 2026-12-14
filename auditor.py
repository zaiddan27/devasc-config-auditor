"""Audit engine: compares the running-config to the golden baseline and the policy rules.

See docs/INTERFACES.md for the contract. Standard library only, and read-only:
it only looks at the XML it is given.
"""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SEVERITIES = ("High", "Medium", "Low")
CHECKS = ("equals", "present", "absent", "nonempty", "max", "between", "not_in", "all_present")

MASK = "***"
# A leaf whose name has one of these words is a credential, so we never print its value.
SECRET_WORDS = ("secret", "password", "community", "key", "md5")
# Keys used to match list items between baseline and running-config, first one found wins.
LIST_KEYS = ("name", "id", "ip-address", "ipv4-host")
BASELINE_CONTROLS = ("NIST SP 800-53 CM-2", "NIST CSF 2.0 PR.PS-01")
NATIVE_MODULE = "Cisco-IOS-XE-native"


class _Missing:
    """Sentinel type for "path not present in the running-config"."""

    _instance: _Missing | None = None

    def __new__(cls) -> _Missing:
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __repr__(self) -> str:
        return "MISSING"

    def __bool__(self) -> bool:
        return False


MISSING: object = _Missing()


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    path: str
    check: str
    expected: Any
    severity: str
    controls: tuple[str, ...]
    remediation: str
    default: Any = None  # what the device uses when the leaf is absent; None = stays MISSING
    sensitive: bool = False  # mask the values in the finding


@dataclass(frozen=True)
class Baseline:
    name: str
    modules: tuple[str, ...]  # e.g. ("Cisco-IOS-XE-native@2025-07-01",)
    content: dict  # the <native> subtree as a dict (no namespace prefixes)


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    severity: str
    status: str  # "pass" | "fail"
    kind: str | None  # "changed" | "missing" | "unexpected" | None when passed
    path: str
    expected: Any
    actual: Any
    controls: tuple[str, ...]
    remediation: str
    check: str = ""  # rule check type, "model" for R00, "baseline" for BL: findings


@dataclass
class AuditReport:
    device: dict
    fetched_at: str
    baseline: str
    findings: list[Finding]

    @property
    def compliant(self) -> bool:
        """True when no finding failed."""
        return not any(f.status == "fail" for f in self.findings)

    def to_dict(self) -> dict:
        """The report dict from docs/INTERFACES.md, JSON-serialisable."""
        rank = {s: i for i, s in enumerate(SEVERITIES)}
        failed = sorted(
            (f for f in self.findings if f.status == "fail"),
            key=lambda f: (rank.get(f.severity, 99), f.rule_id),
        )
        passed = sorted((f for f in self.findings if f.status != "fail"), key=lambda f: f.rule_id)
        by_severity = {s: 0 for s in SEVERITIES}
        for f in failed:
            by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
        return {
            "device": dict(self.device),
            "fetched_at": self.fetched_at,
            "baseline": self.baseline,
            "compliant": self.compliant,
            "summary": {
                "total": len(self.findings),
                "passed": len(passed),
                "failed": len(failed),
                "by_severity": by_severity,
            },
            "findings": [_finding_to_dict(f) for f in failed + passed],
        }


def _finding_to_dict(f: Finding) -> dict:
    return {
        "rule_id": f.rule_id,
        "title": f.title,
        "severity": f.severity,
        "status": f.status,
        "check": f.check,
        "kind": f.kind,
        "path": f.path,
        "expected": f.expected,
        "actual": f.actual,
        "controls": list(f.controls),
        "remediation": f.remediation,
    }


# ---------------------------------------------------------------- XML and paths


def _local(tag: str) -> str:
    """Drop the {namespace} part of an element tag."""
    return tag.rsplit("}", 1)[-1]


def _element_to_value(el: ET.Element) -> Any:
    children = list(el)
    if not children:
        text = (el.text or "").strip()
        return text if text else True
    out: dict = {}
    for child in children:
        name = _local(child.tag)
        value = _element_to_value(child)
        if name in out:
            if not isinstance(out[name], list):
                out[name] = [out[name]]
            out[name].append(value)
        else:
            out[name] = value
    return out


def xml_to_dict(xml: str) -> dict:
    """Turn a <data> reply or a bare <native> into a dict of the children of <native>.

    Namespaces stripped; an element with no children and no text becomes True (presence);
    repeated sibling elements become a list; numbers stay strings.
    """
    root = ET.fromstring(xml)
    native = root if _local(root.tag) == "native" else None
    if native is None:
        native = next((e for e in root.iter() if _local(e.tag) == "native"), None)
    if native is None:
        raise ValueError("no <native> element found in the XML")
    value = _element_to_value(native)
    return value if isinstance(value, dict) else {}


def get_path(data: dict, path: str) -> Any:
    """Look up a slash path relative to <native>, e.g. "ip/ssh/ssh-version".

    Returns MISSING if absent. If a list is met on the way, returns a list with the
    value from each element.
    """
    return _walk(data, [p for p in path.split("/") if p])


def _walk(node: Any, parts: list[str]) -> Any:
    if not parts:
        return node
    if isinstance(node, list):
        found = [r for r in (_walk(item, parts) for item in node) if r is not MISSING]
        return found if found else MISSING
    if not isinstance(node, dict) or parts[0] not in node:
        return MISSING
    return _walk(node[parts[0]], parts[1:])


# ---------------------------------------------------------------- loading


def _strip_prefixes(node: Any) -> Any:
    """Remove "Module:" prefixes from every key (RFC 7951 JSON uses them)."""
    if isinstance(node, dict):
        return {k.split(":", 1)[-1]: _strip_prefixes(v) for k, v in node.items()}
    if isinstance(node, list):
        return [_strip_prefixes(v) for v in node]
    return node


def load_baseline(path: str | Path) -> Baseline:
    """Load an RFC 9195 YANG instance-data JSON file, see baseline/."""
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    try:
        data_set = doc["ietf-yang-instance-data:instance-data-set"]
        content = _strip_prefixes(data_set["content-data"])
        modules = data_set.get("content-schema", {}).get("module", [])
        name = data_set["name"]
    except (KeyError, TypeError) as exc:
        raise ValueError(f"{path} is not an RFC 9195 instance-data file: missing {exc}") from exc
    return Baseline(name=name, modules=tuple(modules), content=content.get("native", content))


def load_yang_paths(path: str | Path) -> set[str]:
    """Read the list of valid paths written by tools/yang_paths.py (# lines are comments)."""
    with open(path, encoding="utf-8") as fh:
        lines = (line.strip() for line in fh)
        return {line for line in lines if line and not line.startswith("#")}


def validate_rule_paths(rules: list[Rule], yang_paths: set[str]) -> list[str]:
    """Return the rule paths that are not in the YANG model (an empty list means all good)."""
    return [r.path for r in rules if r.path not in yang_paths]


def load_rules(path: str | Path, yang_paths: set[str] | None = None) -> list[Rule]:
    """Load baseline/rules.json.

    If yang_paths is given, every rule path must exist in the YANG model, otherwise
    a ValueError names the rule (this catches typos in rules.json).
    """
    with open(path, encoding="utf-8") as fh:
        raw = json.load(fh)
    if not isinstance(raw, list):
        raise ValueError(f"{path} must hold a JSON list of rules")
    rules = []
    for n, item in enumerate(raw, start=1):
        rid = item.get("id", f"#{n}") if isinstance(item, dict) else f"#{n}"
        if not isinstance(item, dict):
            raise ValueError(f"rule {rid}: must be a JSON object")
        missing = [
            k
            for k in ("id", "title", "path", "check", "expected", "severity", "remediation")
            if k not in item
        ]
        if missing:
            raise ValueError(f"rule {rid}: missing field(s) {', '.join(missing)}")
        if item["check"] not in CHECKS:
            raise ValueError(f"rule {rid}: unknown check {item['check']!r}, use one of {CHECKS}")
        if item["severity"] not in SEVERITIES:
            raise ValueError(
                f"rule {rid}: unknown severity {item['severity']!r}, use one of {SEVERITIES}"
            )
        rules.append(
            Rule(
                id=item["id"],
                title=item["title"],
                path=item["path"],
                check=item["check"],
                expected=item["expected"],
                severity=item["severity"],
                controls=tuple(item.get("controls", [])),
                remediation=item["remediation"],
                default=item.get("default"),
                sensitive=bool(item.get("sensitive", False)),
            )
        )
        if yang_paths is not None and validate_rule_paths(rules[-1:], yang_paths):
            raise ValueError(f"rule {rid}: path {item['path']!r} is not in the YANG model")
    return rules


# ---------------------------------------------------------------- masking and helpers


def _is_secret_name(name: str) -> bool:
    name = name.lower()
    return any(word in name for word in SECRET_WORDS)


def _mask(value: Any) -> Any:
    """Replace every string in value with "***". True/False/None stay as they are."""
    if isinstance(value, dict):
        return {k: _mask(v) for k, v in value.items()}
    if isinstance(value, list):
        return _dedupe([_mask(v) for v in value])
    if isinstance(value, str):
        return MASK
    return value


def _scrub(value: Any) -> Any:
    """Mask the values of secret-looking keys inside a dict, wherever they are."""
    if isinstance(value, dict):
        return {k: _mask(v) if _is_secret_name(k) else _scrub(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_scrub(v) for v in value]
    return value


def _flatten(value: Any) -> list:
    if isinstance(value, list):
        return [x for item in value for x in _flatten(item)]
    return [value]


def _dedupe(values: list) -> list:
    out: list = []
    for v in values:
        if not any(v == o and type(v) is type(o) for o in out):
            out.append(v)
    return out


def _tidy(values: list) -> Any:
    """Flattened, de-duplicated, sorted; a single value stays a scalar."""
    uniq = _dedupe(values)
    uniq.sort(key=str)
    return uniq[0] if len(uniq) == 1 else uniq


def _as_list(value: Any) -> list:
    if value is MISSING:
        return []
    return value if isinstance(value, list) else [value]


def _same(a: Any, b: Any) -> bool:
    return a == b or str(a) == str(b)


# ---------------------------------------------------------------- the checks


def check_model(device_revision: str | None, baseline: Baseline) -> Finding:
    """Rule "R00": the device must advertise the YANG module revision the baseline was
    written for.
    """
    prefix = NATIVE_MODULE + "@"
    expected = next((m[len(prefix) :] for m in baseline.modules if m.startswith(prefix)), None)
    ok = device_revision is not None and device_revision == expected
    if ok:
        kind, fix = None, "Re-record the baseline against the device's Cisco-IOS-XE-native revision"
    elif device_revision is None:
        kind = "missing"
        fix = "device does not advertise Cisco-IOS-XE-native; is netconf-yang enabled?"
    else:
        kind = "changed"
        fix = "Re-record the baseline against the device's Cisco-IOS-XE-native revision"
    return Finding(
        rule_id="R00",
        title="Device runs the YANG model revision the baseline was written for",
        severity="Medium",
        status="pass" if ok else "fail",
        kind=kind,
        path="capabilities/Cisco-IOS-XE-native",
        expected=expected,
        actual=device_revision,
        controls=("NIST SP 800-53 CM-2", "RFC 7950 YANG 1.1", "RFC 8525 YANG Library"),
        remediation=fix,
        check="model",
    )


def _baseline_finding(path: list[str], kind: str, expected: Any, actual: Any) -> Finding:
    joined = "/".join(path)
    if _is_secret_name(path[-1] if path else ""):
        expected, actual = _mask(expected), _mask(actual)
    return Finding(
        rule_id=f"BL:{joined}",
        title=f"Baseline: {joined}",
        severity="Medium",
        status="fail",
        kind=kind,
        path=joined,
        expected=_scrub(expected),
        actual=_scrub(actual),
        controls=BASELINE_CONTROLS,
        remediation=f"Change {joined} on the device to match the golden baseline",
        check="baseline",
    )


def _diff(exp: Any, act: Any, path: list[str], out: list[Finding]) -> None:
    if isinstance(exp, dict):
        if act is MISSING:
            out.append(_baseline_finding(path, "missing", exp, None))
        elif not isinstance(act, dict):
            out.append(_baseline_finding(path, "changed", exp, act))
        else:
            for key, value in exp.items():
                _diff(value, act.get(key, MISSING), path + [key], out)
    elif isinstance(exp, list):
        _diff_list(exp, act, path, out)
    elif act is MISSING:
        out.append(_baseline_finding(path, "missing", exp, None))
    elif not _same(exp, act):
        out.append(_baseline_finding(path, "changed", exp, act))


def _list_key(items: list) -> str | None:
    if items and all(isinstance(i, dict) for i in items):
        return next((k for k in LIST_KEYS if all(k in i for i in items)), None)
    return None


def _diff_list(exp: list, act: Any, path: list[str], out: list[Finding]) -> None:
    act_items = _as_list(act)
    key = _list_key(exp)
    if key is not None:
        actual_by_key = {str(a[key]): a for a in act_items if isinstance(a, dict) and key in a}
        wanted = {str(e[key]) for e in exp}
        for item in exp:
            match = actual_by_key.get(str(item[key]))
            if match is None:
                out.append(_baseline_finding(path, "missing", item[key], None))
            else:
                _diff(item, match, path, out)
        for k in actual_by_key:
            if k not in wanted:
                out.append(_baseline_finding(path, "unexpected", None, k))
        return
    # Plain values (or dicts without a key): compare as sets.
    actual_text = {json.dumps(a, sort_keys=True, default=str): a for a in act_items}
    wanted_text = {json.dumps(e, sort_keys=True, default=str): e for e in exp}
    for text, item in wanted_text.items():
        if text not in actual_text and not any(_same(item, a) for a in act_items):
            out.append(_baseline_finding(path, "missing", item, None))
    for text, item in actual_text.items():
        if text not in wanted_text and not any(_same(item, e) for e in exp):
            out.append(_baseline_finding(path, "unexpected", None, item))


def diff_baseline(running: dict, baseline: Baseline) -> list[Finding]:
    """Every leaf in the baseline must match the running config: "missing" or "changed".

    Lists of dicts match on the key "name", "id", "ip-address" or "ipv4-host" (whichever the
    items have), plain lists as sets. Extra items on the device are "unexpected".
    """
    out: list[Finding] = []
    _diff(baseline.content, running, [], out)
    return out


def _numbers(values: list) -> list[int] | None:
    """Convert to int, or None if any value is not a whole number."""
    nums = []
    for v in values:
        if isinstance(v, bool):
            return None
        try:
            nums.append(int(v))
        except (TypeError, ValueError):
            return None
    return nums


def evaluate_rule(running: dict, rule: Rule) -> Finding:
    """Evaluate one policy rule.

    check is one of: "equals", "present", "absent", "nonempty", "max" (int <= expected),
    "between" (int within [low, high]), "not_in" (no value in the expected list,
    ignoring upper/lower case),
    "all_present" (every list item has the sub-path in expected).
    A missing leaf takes rule.default when there is one.
    """
    raw = get_path(running, rule.path)
    missing = raw is MISSING
    values = [] if missing else _flatten(raw)
    if missing and rule.default is not None and rule.check != "absent":
        values, missing = [rule.default], False

    ok, kind, shown = _run_check(rule, raw, values, missing)
    expected = rule.expected
    actual = None if missing else shown
    last = rule.path.rsplit("/", 1)[-1]
    hide = rule.sensitive or _is_secret_name(last)
    if hide and rule.check != "all_present":
        if rule.check == "not_in" and not ok:
            pass  # the forbidden values are the problem, so L1 needs to see them
        else:
            actual = _mask(actual)
        if rule.check == "equals":
            expected = _mask(expected)
    return Finding(
        rule_id=rule.id,
        title=rule.title,
        severity=rule.severity,
        status="pass" if ok else "fail",
        kind=None if ok else kind,
        path=rule.path,
        expected=expected,
        actual=actual,
        controls=rule.controls,
        remediation=rule.remediation,
        check=rule.check,
    )


def _run_check(rule: Rule, raw: Any, values: list, missing: bool) -> tuple[bool, str, Any]:
    """Return (passed, kind-if-failed, the actual value to show)."""
    check, exp = rule.check, rule.expected
    shown = _tidy(values) if values else None
    if check == "absent":
        return missing, "unexpected", (None if missing else _tidy(_flatten(raw)))
    if check == "present":
        return (not missing), "missing", (True if not missing and not values else shown)
    if check == "all_present":
        items = _as_list(raw)
        if missing or not items:
            return False, "missing", None
        lacking = [
            _item_label(i, n) for n, i in enumerate(items, 1) if get_path(i, str(exp)) is MISSING
        ]
        return (not lacking), "missing", (True if not lacking else lacking)
    if missing:
        # not_in is happy with nothing there; every other check needs the leaf.
        return (check == "not_in"), "missing", None
    if check == "nonempty":
        # True means an empty element like <banner/>, which is not real content
        ok = any(isinstance(v, str) and v.strip() for v in values)
        return ok, "changed", shown
    if check == "equals":
        return all(_same(v, exp) for v in values), "changed", shown
    if check == "not_in":
        forbidden = {str(e).casefold() for e in exp}
        bad = [v for v in values if str(v).casefold() in forbidden]
        return (not bad), "unexpected", (shown if not bad else sorted(_dedupe(bad), key=str))
    if check == "max":
        nums = _numbers(values)
        return (nums is not None and all(n <= int(exp) for n in nums)), "changed", shown
    if check == "between":
        nums = _numbers(values)
        low, high = int(exp[0]), int(exp[1])
        return (nums is not None and all(low <= n <= high for n in nums)), "changed", shown
    raise ValueError(f"rule {rule.id}: unknown check {check!r}")


def _item_label(item: Any, position: int) -> str:
    if isinstance(item, dict):
        for key in LIST_KEYS:
            if key in item:
                return str(item[key])
    return f"item {position}"


def audit(
    running_xml: str,
    baseline: Baseline,
    rules: list[Rule],
    device: dict | None = None,
    fetched_at: str | None = None,
) -> AuditReport:
    """Run the model check, the baseline diff and every rule; return the report."""
    device = dict(device or {})
    running = xml_to_dict(running_xml)
    findings = [check_model(device.get("native_revision"), baseline)]
    findings += diff_baseline(running, baseline)
    findings += [evaluate_rule(running, rule) for rule in rules]
    if fetched_at is None:
        fetched_at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return AuditReport(
        device=device, fetched_at=fetched_at, baseline=baseline.name, findings=findings
    )
