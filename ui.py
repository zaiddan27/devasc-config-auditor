"""Terminal output (rich) and report export for the config auditor.

Skeleton only. The functions below raise NotImplementedError until the
feature/cli-ui branch lands. See docs/INTERFACES.md for the contract.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

EXPORT_FORMATS = ("json", "csv", "html")

_TODO = "Elijah implements this in feature/cli-ui"


def render_running_config(running: dict, device: dict, console: Any = None) -> None:
    """Device panel plus one table row per audited section with its key settings."""
    raise NotImplementedError(_TODO)


def render_findings(report: dict, console: Any = None) -> None:
    """Summary panel (COMPLIANT green / DRIFT DETECTED red), then a table of findings
    sorted by status then severity. Colours: High red, Medium yellow, Low cyan, pass green.
    """
    raise NotImplementedError(_TODO)


def export_report(report: dict, fmt: str, out_dir: str | Path = "reports") -> Path:
    """Write the report as json, csv or html.

    File name: audit-<hostname or host>-<YYYYmmdd-HHMMSS>.<ext>. HTML is one
    self-contained file with every value escaped.
    """
    raise NotImplementedError(_TODO)
