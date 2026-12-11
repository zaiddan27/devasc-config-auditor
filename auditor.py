"""Audit engine: compares the running-config to the golden baseline and the policy rules.

Skeleton only. The functions below raise NotImplementedError until the
feature/audit-engine branch lands. See docs/INTERFACES.md for the contract.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

SEVERITIES = ("High", "Medium", "Low")

_TODO = "Francis implements this in feature/audit-engine"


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


@dataclass
class AuditReport:
    device: dict
    fetched_at: str
    baseline: str
    findings: list[Finding]

    @property
    def compliant(self) -> bool:
        """True when no finding failed."""
        raise NotImplementedError(_TODO)

    def to_dict(self) -> dict:
        """The report dict from docs/INTERFACES.md, JSON-serialisable."""
        raise NotImplementedError(_TODO)


def xml_to_dict(xml: str) -> dict:
    """Turn a <data> reply or a bare <native> into a dict of the children of <native>.

    Namespaces stripped; an element with no children and no text becomes True (presence);
    repeated sibling elements become a list; numbers stay strings.
    """
    raise NotImplementedError(_TODO)


def get_path(data: dict, path: str) -> Any:
    """Look up a slash path relative to <native>, e.g. "ip/ssh/ssh-version".

    Returns MISSING if absent. If a list is met on the way, returns a list with the
    value from each element.
    """
    raise NotImplementedError(_TODO)


def load_baseline(path: str | Path) -> Baseline:
    """Load an RFC 9195 YANG instance-data JSON file, see baseline/."""
    raise NotImplementedError(_TODO)


def load_rules(path: str | Path) -> list[Rule]:
    """Load baseline/rules.json."""
    raise NotImplementedError(_TODO)


def check_model(device_revision: str | None, baseline: Baseline) -> Finding:
    """Rule "R00": the device must advertise the YANG module revision the baseline was
    written for.
    """
    raise NotImplementedError(_TODO)


def diff_baseline(running: dict, baseline: Baseline) -> list[Finding]:
    """Every leaf in the baseline must match the running config: "missing" or "changed".

    Lists match on the key "name" (or "id") when the items are dicts, otherwise as sets.
    """
    raise NotImplementedError(_TODO)


def evaluate_rule(running: dict, rule: Rule) -> Finding:
    """Evaluate one policy rule.

    check is one of: "equals", "present", "absent", "nonempty", "max" (int <= expected),
    "not_in" (no value in the expected list), "all_present" (every list item has the sub-path).
    """
    raise NotImplementedError(_TODO)


def audit(
    running_xml: str,
    baseline: Baseline,
    rules: list[Rule],
    device: dict | None = None,
    fetched_at: str | None = None,
) -> AuditReport:
    """Run the model check, the baseline diff and every rule; return the report."""
    raise NotImplementedError(_TODO)
