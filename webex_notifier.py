"""Webex alerts for L1 support when the audit finds drift, plus Jenkins build messages.

Uses plain ``requests`` against the Webex REST API (the same way the NetAcad Webex lab
does). It only reads the report dict, so it never imports auditor.py.
See docs/INTERFACES.md for the contract.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
import xml.etree.ElementTree as ET
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import requests

from config import WebexSettings, load_dotenv, load_webex_settings

MESSAGES_URL = "https://webexapis.com/v1/messages"
# Webex allows 7439 bytes per message. We stay under it and count bytes, not characters,
# because the emoji tags are several bytes each.
MAX_MARKDOWN = 7000
TIMEOUT = 10
MAX_RETRY_WAIT = 60
DEFAULT_RETRY_WAIT = 5

_SEVERITY_TAGS = {"High": "\U0001f534 High", "Medium": "\U0001f7e0 Medium", "Low": "\U0001f535 Low"}
_SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2}


class WebexError(Exception):
    """Webex API failure. Never contains the token."""


@dataclass(frozen=True)
class NotifyResult:
    sent: bool
    reason: str  # "sent", "compliant", "duplicate", "disabled"
    message_id: str | None = None


def _size(text: str) -> int:
    return len(text.encode("utf-8"))


def _failed(report: dict) -> list[dict]:
    failed = [f for f in report.get("findings", []) if f.get("status") == "fail"]
    return sorted(
        failed, key=lambda f: (_SEVERITY_ORDER.get(f.get("severity"), 9), str(f.get("rule_id")))
    )


def _leaves(value: Any) -> list:
    """Every plain value inside nested dicts and lists, in order."""
    if isinstance(value, dict):
        return [leaf for item in value.values() for leaf in _leaves(item)]
    if isinstance(value, (list, tuple)):
        return [leaf for item in value for leaf in _leaves(item)]
    return [value]


def plain(value: Any) -> str:
    """A report value as words L1 can read: no None, no Python brackets or quotes.

    None -> "not set", True -> "true", lists and nested dicts -> "a, b",
    a value whose parts are all masked (***) -> "set (hidden)".
    """
    if value is None:
        return "not set"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (dict, list, tuple)):
        parts: list[str] = []
        for leaf in _leaves(value):
            if leaf is None:
                continue
            text = plain(leaf)
            if text not in parts:
                parts.append(text)
        if not parts:
            return "not set"
        if isinstance(value, dict) and all(part == "***" for part in parts):
            return "set (hidden)"
        return ", ".join(parts)
    return str(value)


def describe_expected(finding: dict) -> str:
    """What the rule wanted, in the same words as the terminal table."""
    check = finding.get("check")
    expected = finding.get("expected")
    if check == "not_in":
        return "not: " + plain(expected)
    if check == "between" and isinstance(expected, (list, tuple)) and len(expected) == 2:
        return f"{expected[0]}\u2013{expected[1]}"
    if check == "max":
        return f"\u2264 {plain(expected)}"
    if check == "present":
        return "set"
    if check == "nonempty":
        return "any value"
    if check == "absent":
        return "not set"
    if check == "all_present":
        return f"every item has {plain(expected)}"
    return plain(expected)


def _finding_lines(finding: dict) -> str:
    tag = _SEVERITY_TAGS.get(finding.get("severity"), str(finding.get("severity")))
    lines = [
        f"- {tag} **{finding.get('rule_id')}** {finding.get('title')}",
        f"  - expected: `{describe_expected(finding)}` / actual: `{plain(finding.get('actual'))}`",
    ]
    if finding.get("remediation"):
        lines.append(f"  - fix: `{finding['remediation']}`")
    return "\n".join(lines)


def format_alert(report: dict) -> str:
    """Markdown for L1 support.

    Device, time, failed count by severity, one line per failed finding (severity, rule,
    expected vs actual, remediation), and what to do next (ITIL-style: acknowledge,
    apply the fix or escalate to L2). Long alerts are cut to fit MAX_MARKDOWN.
    """
    device = report.get("device", {})
    name = device.get("hostname") or device.get("host") or "unknown device"
    host = device.get("host")
    by_sev = report.get("summary", {}).get("by_severity", {})
    counts = ", ".join(f"{by_sev.get(s, 0)} {s}" for s in ("High", "Medium", "Low"))
    failed = _failed(report)

    head = [
        f"## ⚠️ Configuration drift detected on {name}",
        f"**Device:** {name}" + (f" ({host})" if host and host != name else ""),
        f"**Checked:** {report.get('fetched_at')}",
        f"**Baseline:** {report.get('baseline')}",
        f"**Failed checks:** {len(failed)} ({counts})",
        "",
    ]
    footer = [
        "",
        "**Next steps (L1)**",
        "1. Acknowledge this alert in this space so L2 knows someone has it.",
        "2. Apply the fix above in a change window, or escalate to L2 network engineering "
        "if you are not sure.",
        "3. Re-run the audit to confirm the device is compliant again.",
    ]
    fixed = "\n".join(head) + "\n" + "\n".join(footer)
    room = MAX_MARKDOWN - _size(fixed) - 80  # 80 bytes spare for the "and N more" line

    body: list[str] = []
    used = 0
    for finding in failed:
        block = _finding_lines(finding)
        cost = _size(block) + 1
        if used + cost > room:
            break
        body.append(block)
        used += cost
    hidden = len(failed) - len(body)
    if hidden:
        body.append(f"… and {hidden} more findings — see the exported report")

    return "\n".join(head) + "\n" + "\n".join(body) + "\n" + "\n".join(footer)


def _retry_wait(response: Any) -> int:
    try:
        wait = int(response.headers.get("Retry-After") or 0)
    except (TypeError, ValueError):
        wait = 0
    return min(wait or DEFAULT_RETRY_WAIT, MAX_RETRY_WAIT)


def send_message(
    token: str,
    room_id: str,
    markdown: str,
    *,
    session: Any = None,
    max_retries: int = 3,
    sleep: Callable[[float], None] = time.sleep,
) -> dict:
    """POST {"roomId", "markdown"} with "Authorization: Bearer <token>", timeout 10 s.

    429: wait Retry-After seconds and retry. 5xx: retry with a short backoff.
    401/403/404: WebexError with a clear hint. The token is never put in an error.
    """
    http = session if session is not None else requests.Session()
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    payload = {"roomId": room_id, "markdown": markdown}

    for attempt in range(max_retries + 1):
        last = attempt == max_retries
        try:
            response = http.post(MESSAGES_URL, headers=headers, json=payload, timeout=TIMEOUT)
        except requests.RequestException as exc:
            # Only the exception class: the message could echo request details.
            raise WebexError(f"could not reach Webex ({type(exc).__name__})") from None

        code = response.status_code
        if code == 429 and not last:
            sleep(_retry_wait(response))
            continue
        if code >= 500 and not last:
            sleep(min(2**attempt, 8))
            continue
        if code == 429:
            raise WebexError("Webex rate limit (429): still limited after retries")
        if code >= 500:
            raise WebexError(f"Webex server error ({code}) after {max_retries} retries")
        if code == 401:
            raise WebexError(
                "token rejected (401) - check WEBEX_BOT_TOKEN (use the bot's token, "
                "and make sure it was copied in full)"
            )
        if code in (403, 404):
            raise WebexError(
                f"Webex returned {code} - the bot must be a member of the room, and "
                "WEBEX_ROOM_ID must be the right room id"
            )
        if code >= 400:
            raise WebexError(f"Webex rejected the message ({code})")
        try:
            return response.json()
        except ValueError:
            raise WebexError("Webex sent a reply we could not read as JSON") from None
    raise WebexError("could not send the message")  # pragma: no cover


def fingerprint(report: dict) -> str:
    """sha256 over the device and the sorted (rule_id, actual) pairs of failed findings.

    The device is part of it, so the same drift on two devices still sends two alerts.
    """
    device = report.get("device") or {}
    who = str(device.get("host") or device.get("hostname") or "")
    pairs = sorted(
        (str(f.get("rule_id")), json.dumps(f.get("actual"), sort_keys=True, default=str))
        for f in report.get("findings", [])
        if f.get("status") == "fail"
    )
    return hashlib.sha256(json.dumps([who, pairs]).encode("utf-8")).hexdigest()


def _read_state(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def notify_if_drift(
    report: dict,
    settings: WebexSettings,
    *,
    state_path: str | Path = ".audit_state.json",
    force: bool = False,
    session: Any = None,
) -> NotifyResult:
    """Send only when the report is not compliant and its fingerprint differs from the last
    alert (stops the same drift from spamming L1). Saves the fingerprint after a send.
    A compliant report clears the saved state so the next drift alerts again.
    """
    if not settings.enabled:
        return NotifyResult(False, "disabled")
    path = Path(state_path)
    if report.get("compliant"):
        path.unlink(missing_ok=True)
        return NotifyResult(False, "compliant")

    current = fingerprint(report)
    if not force and _read_state(path).get("fingerprint") == current:
        return NotifyResult(False, "duplicate")

    reply = send_message(
        settings.token or "", settings.room_id or "", format_alert(report), session=session
    )
    # Written only after a successful send, so a failed send is retried next time.
    state = {"fingerprint": current, "sent_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    path.write_text(json.dumps(state), encoding="utf-8")
    return NotifyResult(True, "sent", reply.get("id"))


def format_build_message(
    status: str,
    job: str,
    build_number: str,
    commit: str,
    author: str,
    url: str,
    passed: int | None = None,
    failed: int | None = None,
) -> str:
    """Markdown for a Jenkins build result."""
    state = str(status).upper()
    icon, word = {
        "SUCCESS": ("✅", "passed"),
        "FAILURE": ("❌", "failed"),
        "UNSTABLE": ("⚠️", "unstable"),
    }.get(state, ("❓", state.lower() or "finished"))
    lines = [
        f"{icon} **Build #{build_number} {word}**",
        f"- Job: {job}",
        f"- Commit: `{commit}` by {author}",
    ]
    if passed is not None or failed is not None:
        lines.append(
            f"- Tests: {passed if passed is not None else '?'} passed, "
            f"{failed if failed is not None else '?'} failed"
        )
    lines.append(f"- [Open the build]({url})")
    return "\n".join(lines)


def _read_junit(path: str | Path) -> tuple[int, int]:
    """Return (passed, failed) from a pytest --junitxml file."""
    root = ET.parse(path).getroot()
    suites = [root] if root.tag == "testsuite" else list(root.iter("testsuite"))
    total = failures = errors = skipped = 0
    for suite in suites:
        total += int(suite.get("tests", 0))
        failures += int(suite.get("failures", 0))
        errors += int(suite.get("errors", 0))
        skipped += int(suite.get("skipped", 0))
    return max(total - failures - errors - skipped, 0), failures + errors


def main(argv: Sequence[str] | None = None) -> int:
    """CLI for Jenkins.

    python webex_notifier.py build --status SUCCESS --job ... --build ... \\
                             --commit ... --author ... --url ... [--junit report.xml]
    Reads WEBEX_BOT_TOKEN / WEBEX_ROOM_ID from the environment; exits 0 even if Webex is
    down (a chat outage must not fail the build), printing a warning instead.
    """
    parser = argparse.ArgumentParser(prog="webex_notifier.py", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    build = sub.add_parser("build", help="post a Jenkins build result")
    build.add_argument("--status", required=True)
    build.add_argument("--job", required=True)
    build.add_argument("--build", required=True)
    build.add_argument("--commit", required=True)
    build.add_argument("--author", required=True)
    build.add_argument("--url", required=True)
    build.add_argument("--junit", help="pytest --junitxml file to count tests from")
    args = parser.parse_args(argv)

    load_dotenv()
    settings = load_webex_settings()
    if not settings.enabled:
        print("Webex is not configured (WEBEX_BOT_TOKEN / WEBEX_ROOM_ID); skipping the message.")
        return 0

    passed = failed = None
    if args.junit:
        try:
            passed, failed = _read_junit(args.junit)
        except (OSError, ET.ParseError, ValueError) as exc:
            print(f"warning: could not read {args.junit}: {type(exc).__name__}", file=sys.stderr)

    text = format_build_message(
        args.status, args.job, args.build, args.commit, args.author, args.url, passed, failed
    )
    try:
        send_message(settings.token or "", settings.room_id or "", text)
    except WebexError as exc:
        print(f"warning: Webex message not sent: {exc}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
