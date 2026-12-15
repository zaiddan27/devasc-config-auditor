"""Terminal output (rich) and report export for the config auditor.

Three jobs live here:

* ``render_running_config`` shows what we pulled from the device, one row per section.
* ``render_findings`` shows the audit result: a summary panel and a findings table.
* ``export_report`` saves the report as JSON, CSV or a single HTML file.

This module only works with plain dicts (the "report dict" in docs/INTERFACES.md), so it
never imports ``auditor``. Secrets (password hashes, SNMP community names) are never
printed: for those sections we only show counts and permissions.
"""

from __future__ import annotations

import csv
import html
import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

EXPORT_FORMATS = ("json", "csv", "html")

SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2}
SEVERITY_STYLE = {"High": "bold red", "Medium": "yellow", "Low": "cyan"}
CSV_COLUMNS = (
    "rule_id",
    "title",
    "severity",
    "status",
    "kind",
    "path",
    "expected",
    "expected_text",
    "actual",
    "controls",
    "remediation",
)

MAX_CELL = 60  # long values get cut so the table stays readable


# ---------------------------------------------------------------- small helpers


def _get(data: Any, path: str) -> Any:
    """Follow a slash path through nested dicts. Returns None when it is not there.

    If we meet a list on the way, we collect the value from every item (flattened).
    """
    current: list[Any] = [data]
    for part in path.split("/"):
        nxt: list[Any] = []
        for item in current:
            for node in item if isinstance(item, list) else [item]:
                if isinstance(node, dict) and part in node:
                    nxt.append(node[part])
        current = nxt
        if not current:
            return None
    flat: list[Any] = []
    for item in current:
        flat.extend(item if isinstance(item, list) else [item])
    return flat[0] if len(flat) == 1 else flat


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _truncate(text: str, limit: int = MAX_CELL) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _fmt(value: Any, sep: str = ", ", none: str = "-") -> str:
    """Turn any report value (None, bool, list, nested list...) into short plain text."""
    if value is None:
        return none
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, tuple)):
        parts: list[str] = []
        for item in value:
            for text in _fmt(item, sep).split(sep):
                if text not in parts:
                    parts.append(text)
        return sep.join(parts) if parts else "-"
    return str(value)


def _on_off(value: Any, default: str = "on") -> str:
    if value is None:
        return default
    return "off" if str(value).lower() == "false" else "on"


# ---------------------------------------------------------------- running-config


def _summary_for(running: dict, section: str) -> str:
    """One human line for a section. Never includes secrets or hashes."""
    if section == "version":
        return f"IOS XE {running['version']}" if running.get("version") else "not reported"

    if section == "banner":
        return "Banner: set" if _get(running, "banner/login/banner") else "Banner: not set"

    if section == "service":
        enc = "on" if _get(running, "service/password-encryption") else "off"
        return f"Password encryption: {enc}"

    if section == "hostname":
        return _fmt(running.get("hostname"))

    if section == "enable":
        secret = _get(running, "enable/secret/secret")
        kind = _get(running, "enable/secret/type")
        text = f"Enable secret: {'set (type ' + _fmt(kind) + ')' if secret else 'not set'}"
        if _get(running, "enable/password") is not None:
            text += "; enable password present"
        return text

    if section == "username":
        users = _as_list(running.get("username"))
        names = [str(u.get("name")) for u in users if isinstance(u, dict) and u.get("name")]
        return f"Users: {', '.join(names)}" if names else "Users: none"

    if section == "ip":
        ssh = _get(running, "ip/ssh/ssh-version")
        old = _get(running, "ip/ssh/version")
        ssh_text = f"SSH v{_fmt(ssh)}" if ssh else (f"SSH v{_fmt(old)}" if old else "SSH default")
        http = _on_off(_get(running, "ip/http/server"))
        https = _on_off(_get(running, "ip/http/secure-server"))
        return f"{ssh_text}; HTTP server: {http}; HTTPS server: {https}"

    if section == "cdp":
        return f"CDP: {_on_off(_get(running, 'cdp/run-enable'), default='default')}"

    if section == "logging":
        hosts = _as_list(_get(running, "logging/host/ipv4-host-list/ipv4-host"))
        return f"Logging: {_fmt(hosts)}" if hosts else "Logging: no remote host"

    if section == "aaa":
        return f"AAA new-model: {'on' if _get(running, 'aaa/new-model') else 'off'}"

    if section == "snmp-server":
        communities = _as_list(_get(running, "snmp-server/community-config"))
        if not communities:
            return "SNMP: no communities"
        perms = [str(c.get("permission", "ro")).upper() for c in communities if isinstance(c, dict)]
        word = "community" if len(perms) == 1 else "communities"
        return f"SNMP: {len(perms)} {word} ({'/'.join(sorted(set(perms)))})"

    if section == "line":
        transport = _fmt(_get(running, "line/vty/transport/input/input"))
        mins = _fmt(_get(running, "line/vty/exec-timeout/minutes"))
        return f"VTY transport: {transport}; VTY exec-timeout: {mins} min"

    if section == "ntp":
        servers = _as_list(_get(running, "ntp/server/server-list/ip-address"))
        auth = "on" if _get(running, "ntp/authenticate") else "off"
        return f"NTP: {len(servers)} server{'s' if len(servers) != 1 else ''}, auth {auth}"

    return "-"


SECTIONS = (
    "version",
    "banner",
    "service",
    "hostname",
    "enable",
    "username",
    "ip",
    "cdp",
    "logging",
    "aaa",
    "snmp-server",
    "line",
    "ntp",
)


def render_running_config(running: dict, device: dict, console: Any = None) -> None:
    """Device panel plus one table row per audited section with its key settings."""
    console = console or Console()
    hostname = device.get("hostname") or running.get("hostname") or "unknown"
    lines = [
        f"[bold]Hostname:[/bold] {_fmt(hostname)}",
        f"[bold]Host:[/bold] {_fmt(device.get('host'))}",
    ]
    if running.get("version"):
        lines.append(f"[bold]IOS XE version:[/bold] {_fmt(running['version'])}")
    lines.append(
        f"[bold]Cisco-IOS-XE-native revision:[/bold] {_fmt(device.get('native_revision'))}"
    )
    console.print(Panel("\n".join(lines), title="Device", border_style="blue"))

    table = Table(title="Running-config (audited sections)", header_style="bold")
    table.add_column("Section", style="bold")
    table.add_column("Key settings", overflow="fold")
    for section in SECTIONS:
        table.add_row(section, _summary_for(running, section))
    console.print(table)


# ---------------------------------------------------------------- findings


def _sorted_findings(report: dict) -> list[dict]:
    findings = list(report.get("findings", []))
    return sorted(
        findings,
        key=lambda f: (
            0 if f.get("status") == "fail" else 1,
            SEVERITY_ORDER.get(f.get("severity"), 9),
            str(f.get("rule_id")),
        ),
    )


def _summary_text(report: dict) -> str:
    """The headline: COMPLIANT or DRIFT DETECTED with counts."""
    if report.get("compliant"):
        return "COMPLIANT"
    summary = report.get("summary", {})
    sev = summary.get("by_severity", {})
    failed = summary.get("failed", sum(sev.values()) if sev else 0)
    return (
        f"DRIFT DETECTED: {failed} findings "
        f"(High {sev.get('High', 0)}, Medium {sev.get('Medium', 0)}, Low {sev.get('Low', 0)})"
    )


def describe_expected(finding: dict) -> str:
    """Human wording for what a finding expected, based on its "check" (if present)."""
    check = finding.get("check")
    expected = finding.get("expected")
    if check == "not_in":
        return "not: " + _fmt(expected)
    if check == "between" and isinstance(expected, (list, tuple)) and len(expected) == 2:
        return f"{expected[0]}\u2013{expected[1]}"
    if check == "max":
        return f"\u2264 {_fmt(expected)}"
    if check == "present":
        return "set"
    if check == "nonempty":
        return "any value"
    if check == "absent":
        return "not set"
    if check == "all_present":
        return f"every item has {_fmt(expected)}"
    return _fmt(expected, none="not set")


def describe_actual(finding: dict) -> str:
    return _fmt(finding.get("actual"), none="not set")


def render_findings(report: dict, console: Any = None, failed_only: bool = False) -> None:
    """Summary panel (COMPLIANT green / DRIFT DETECTED red), then a table of findings
    sorted by status then severity. Colours: High red, Medium yellow, Low cyan, pass green.
    """
    console = console or Console()
    compliant = bool(report.get("compliant"))
    colour = "green" if compliant else "red"
    device = report.get("device", {})
    body = (
        f"[bold {colour}]{_summary_text(report)}[/bold {colour}]\n"
        f"Device: {_fmt(device.get('hostname') or device.get('host'))} "
        f"({_fmt(device.get('host'))})\n"
        f"Time: {_fmt(report.get('fetched_at'))}\n"
        f"Baseline: {_fmt(report.get('baseline'))}"
    )
    console.print(Panel(body, title="Audit result", border_style=colour))

    table = Table(title="Findings", header_style="bold")
    for name in ("Status", "Severity", "Rule", "Title", "Expected", "Actual", "Fix"):
        table.add_column(name, overflow="fold", no_wrap=name in ("Status", "Severity", "Rule"))
    for f in _sorted_findings(report):
        if failed_only and f.get("status") == "pass":
            continue
        passed = f.get("status") == "pass"
        sev = f.get("severity", "")
        status = "[green]PASS[/green]" if passed else "[bold red]FAIL[/bold red]"
        sev_style = "green" if passed else SEVERITY_STYLE.get(sev, "white")
        table.add_row(
            status,
            f"[{sev_style}]{_fmt(sev)}[/{sev_style}]",
            _fmt(f.get("rule_id")),
            _truncate(_fmt(f.get("title"))),
            _truncate(describe_expected(f)),
            _truncate(describe_actual(f)),
            _truncate(_fmt(f.get("remediation"))),
        )
    console.print(table)


# ---------------------------------------------------------------- export


def _file_stem(report: dict) -> str:
    device = report.get("device", {})
    who = device.get("hostname") or device.get("host") or "device"
    who = re.sub(r"[^A-Za-z0-9._-]+", "_", str(who)).strip("._") or "device"
    # UTC, the same clock as fetched_at in the report and the Webex alert.
    return f"audit-{who}-{datetime.now(UTC).strftime('%Y%m%d-%H%M%S')}"


def _csv_cell(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        return "; ".join(_csv_cell(v) for v in value)
    return str(value)


def _write_csv(report: dict, path: Path) -> None:
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(CSV_COLUMNS)
        for f in report.get("findings", []):
            row = dict(f, expected_text=describe_expected(f))
            writer.writerow([_csv_cell(row.get(col)) for col in CSV_COLUMNS])


_HTML_CSS = """
body{font-family:Segoe UI,Arial,sans-serif;margin:2rem;color:#1a1a1a}
.banner{padding:1rem 1.25rem;border-radius:6px;color:#fff;margin-bottom:1rem}
.ok{background:#1b7f3b}.bad{background:#b3261e}
table{border-collapse:collapse;width:100%}
th,td{border:1px solid #ccc;padding:.4rem .6rem;text-align:left;vertical-align:top}
th{background:#f0f0f0}
.High{color:#b3261e;font-weight:bold}.Medium{color:#9a6700;font-weight:bold}
.Low{color:#0b6b8a;font-weight:bold}.pass{color:#1b7f3b;font-weight:bold}
.fail{color:#b3261e;font-weight:bold}
"""


def _esc(value: Any) -> str:
    return html.escape(_csv_cell(value) if not isinstance(value, str) else value)


def _build_html(report: dict) -> str:
    device = report.get("device", {})
    cls = "ok" if report.get("compliant") else "bad"
    rows = []
    for f in _sorted_findings(report):
        sev = f.get("severity", "")
        sev_cls = "pass" if f.get("status") == "pass" else sev
        cells = [
            f'<td class="{html.escape(str(f.get("status")))}">{_esc(f.get("status"))}</td>',
            f'<td class="{html.escape(str(sev_cls), quote=True)}">{_esc(sev)}</td>',
            f"<td>{_esc(f.get('rule_id'))}</td>",
            f"<td>{_esc(f.get('title'))}</td>",
            f"<td>{_esc(describe_expected(f))}</td>",
            f"<td>{_esc(describe_actual(f))}</td>",
            f"<td>{_esc(f.get('remediation'))}</td>",
        ]
        rows.append("<tr>" + "".join(cells) + "</tr>")
    head = "".join(
        f"<th>{h}</th>"
        for h in ("Status", "Severity", "Rule", "Title", "Expected", "Actual", "Fix")
    )
    return (
        '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">'
        "<title>Config audit report</title>"
        f"<style>{_HTML_CSS}</style></head><body>\n"
        f'<div class="banner {cls}"><h1>{html.escape(_summary_text(report))}</h1>'
        f"<p>Device: {_esc(device.get('hostname') or device.get('host'))} "
        f"({_esc(device.get('host'))})<br>"
        f"Time: {_esc(report.get('fetched_at'))}<br>"
        f"Baseline: {_esc(report.get('baseline'))}</p></div>\n"
        f"<table><thead><tr>{head}</tr></thead>\n<tbody>\n"
        + "\n".join(rows)
        + "\n</tbody></table>\n</body></html>\n"
    )


def export_report(report: dict, fmt: str, out_dir: str | Path = "reports") -> Path:
    """Write the report as json, csv or html.

    File name: audit-<hostname or host>-<YYYYmmdd-HHMMSS>.<ext>. HTML is one
    self-contained file with every value escaped.
    """
    fmt = str(fmt).lower().strip()
    if fmt not in EXPORT_FORMATS:
        raise ValueError(f"Unknown export format '{fmt}'. Use one of: {', '.join(EXPORT_FORMATS)}")
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"{_file_stem(report)}.{fmt}"
    if fmt == "json":
        path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    elif fmt == "csv":
        _write_csv(report, path)
    else:
        path.write_text(_build_html(report), encoding="utf-8")
    return path
