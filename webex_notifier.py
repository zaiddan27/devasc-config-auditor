"""Webex alerts for L1 support when the audit finds drift, plus Jenkins build messages.

Skeleton only. The functions below raise NotImplementedError until the
feature/webex-notifier branch lands. See docs/INTERFACES.md for the contract.
"""

from __future__ import annotations

import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from config import WebexSettings

MESSAGES_URL = "https://webexapis.com/v1/messages"
MAX_MARKDOWN = 7000  # we truncate long alerts and add "... and N more"

_TODO = "John Patrick implements this in feature/webex-notifier"


class WebexError(Exception):
    """Webex API failure. Never contains the token."""


@dataclass(frozen=True)
class NotifyResult:
    sent: bool
    reason: str  # "sent", "compliant", "duplicate", "disabled"
    message_id: str | None = None


def format_alert(report: dict) -> str:
    """Markdown for L1 support.

    Device, time, failed count by severity, one line per failed finding (severity, rule,
    expected vs actual, remediation), and what to do next (ITIL-style: acknowledge,
    apply the fix or escalate to L2).
    """
    raise NotImplementedError(_TODO)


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

    429: wait Retry-After seconds and retry. 401/403/404: WebexError with a clear hint.
    """
    raise NotImplementedError(_TODO)


def fingerprint(report: dict) -> str:
    """sha256 over the sorted (rule_id, actual) pairs of failed findings."""
    raise NotImplementedError(_TODO)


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
    """
    raise NotImplementedError(_TODO)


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
    raise NotImplementedError(_TODO)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI for Jenkins.

    python webex_notifier.py build --status SUCCESS --job ... --build ... \\
                             --commit ... --author ... --url ... [--junit report.xml]
    Reads WEBEX_BOT_TOKEN / WEBEX_ROOM_ID from the environment; exits 0 even if Webex is
    down (a chat outage must not fail the build), printing a warning instead.
    """
    raise NotImplementedError(_TODO)


if __name__ == "__main__":
    sys.exit(main())
