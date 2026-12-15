"""Entry point for the config auditor.

Run it with no arguments for a small menu, or use a command:

    python main.py show   [--offline FILE]
    python main.py audit  [--offline FILE] [--revision REV] [--baseline FILE] [--rules FILE]
                          [--notify] [--force-notify] [--failed-only]
                          [--export json,csv,html] [--out-dir DIR]
    python main.py record [--out FILE] [--force]

Exit codes: 0 compliant, 1 drift found, 2 error (bad config, NETCONF failure, bad file).
The audit only reads the device. It never changes anything.
"""

from __future__ import annotations

import argparse
import sys
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from pathlib import Path

from rich.console import Console

import auditor
import config
import netconf_client
import ui
import webex_notifier

EXIT_OK, EXIT_DRIFT, EXIT_ERROR = 0, 1, 2

DEFAULT_BASELINE = "baseline/golden-baseline.json"
DEFAULT_RULES = "baseline/rules.json"

try:  # ncclient is a runtime dependency, but keep the tests runnable without it
    from ncclient.operations.errors import OperationError as _NcError
    from ncclient.transport.errors import TransportError as _NcTransportError

    _NC_ERRORS: tuple[type[Exception], ...] = (_NcError, _NcTransportError)
except ImportError:  # pragma: no cover
    _NC_ERRORS = ()

DEFAULT_RECORD = "reports/recorded.xml"
SECRETS_NOTE = "Contains device secrets - review/sanitise before committing."

# Everything that should end as a friendly red line instead of a traceback.
HANDLED_ERRORS = (
    config.ConfigError,
    netconf_client.NetconfError,
    webex_notifier.WebexError,
    FileNotFoundError,
    ValueError,
    OSError,
    *_NC_ERRORS,
)

console = Console()


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _hostname_from_xml(xml: str) -> str | None:
    """Look for <hostname> anywhere in the reply (namespaces ignored)."""
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return None
    for el in root.iter():
        if el.tag.rsplit("}", 1)[-1] == "hostname" and el.text and el.text.strip():
            return el.text.strip()
    return None


def get_config(offline: str | None, revision: str | None = None) -> tuple[str, dict, str]:
    """Return (xml, device dict, fetched_at) from a saved file or the live device."""
    if offline:
        path = Path(offline)
        xml = path.read_text(encoding="utf-8")
        device = {
            "host": f"offline:{path.name}",
            "hostname": _hostname_from_xml(xml),
            "native_revision": revision,
        }
        return xml, device, _now()
    settings = config.load_device_settings()
    result = netconf_client.fetch_running_config(settings)
    device = {
        "host": result.device.host,
        "hostname": result.device.hostname,
        "native_revision": result.device.native_revision,
    }
    return result.xml, device, result.fetched_at


def cmd_show(args: argparse.Namespace) -> int:
    xml, device, _ = get_config(args.offline, getattr(args, "revision", None))
    ui.render_running_config(auditor.xml_to_dict(xml), device)
    return EXIT_OK


def run_audit(args: argparse.Namespace) -> tuple[int, dict]:
    """Fetch, audit, print, export and (optionally) notify. Returns (exit code, report)."""
    xml, device, fetched_at = get_config(args.offline, args.revision)
    baseline = auditor.load_baseline(args.baseline or DEFAULT_BASELINE)
    rules = auditor.load_rules(args.rules or DEFAULT_RULES)
    report = auditor.audit(xml, baseline, rules, device=device, fetched_at=fetched_at).to_dict()
    ui.render_findings(report, failed_only=args.failed_only)
    for fmt in _split_formats(args.export):
        path = ui.export_report(report, fmt, args.out_dir)
        console.print(f"Saved {fmt.upper()} report: {path}")
    if args.notify:
        try:
            result = webex_notifier.notify_if_drift(
                report, config.load_webex_settings(), force=args.force_notify
            )
            console.print(f"Webex: {'sent' if result.sent else 'not sent'} ({result.reason})")
        except Exception as exc:  # a chat problem must never change the audit result
            console.print(f"[yellow]Webex alert not sent: {exc}[/yellow]")
    return (EXIT_OK if report.get("compliant") else EXIT_DRIFT), report


def cmd_audit(args: argparse.Namespace) -> int:
    return run_audit(args)[0]


def cmd_record(args: argparse.Namespace) -> int:
    # A recording is a real device reply, so never replace one by accident.
    # Checked before connecting, so a refused run does not touch the device.
    if Path(args.out).exists() and not getattr(args, "force", False):
        raise FileExistsError(
            f"{args.out} already exists. Use --force to overwrite it, or choose another --out."
        )
    settings = config.load_device_settings()
    result = netconf_client.fetch_running_config(settings)
    path = netconf_client.save_fixture(result, args.out)
    console.print(f"Saved device reply to {path}")
    console.print(f"[yellow]{SECRETS_NOTE}[/yellow]")
    return EXIT_OK


def _split_formats(value: str | None) -> list[str]:
    return [p.strip() for p in (value or "").split(",") if p.strip()]


# ---------------------------------------------------------------- menu


def _namespace(**overrides) -> argparse.Namespace:
    values = {
        "offline": None,
        "revision": None,
        "baseline": None,
        "rules": None,
        "notify": False,
        "force_notify": False,
        "export": None,
        "failed_only": False,
        "out_dir": "reports",
        "out": None,
        "force": False,
    }
    values.update(overrides)
    return argparse.Namespace(**values)


def interactive_menu() -> int:
    """Simple numbered menu. Errors are shown but do not close the menu."""
    last_report: dict | None = None
    while True:
        console.print(
            "\n[bold]Config auditor[/bold]\n"
            " 1) Show running-config\n 2) Run audit\n 3) Run audit + alert Webex\n"
            " 4) Export last report\n 5) Record a fixture\n 0) Exit"
        )
        choice = input("Choose: ").strip()
        try:
            if choice == "0":
                return EXIT_OK
            if choice == "1":
                offline = input("Offline XML file (blank = live device): ").strip() or None
                cmd_show(_namespace(offline=offline))
            elif choice in ("2", "3"):
                offline = input("Offline XML file (blank = live device): ").strip() or None
                revision = (
                    input("Model revision for offline (blank = none): ").strip()
                    if (offline)
                    else ""
                )
                _, last_report = run_audit(
                    _namespace(offline=offline, revision=revision or None, notify=choice == "3")
                )
            elif choice == "4":
                if last_report is None:
                    console.print("[yellow]Run an audit first (option 2).[/yellow]")
                    continue
                fmt = input("Format (json, csv, html): ").strip()
                console.print(f"Saved: {ui.export_report(last_report, fmt)}")
            elif choice == "5":
                out = input(f"Save to file [{DEFAULT_RECORD}]: ").strip() or DEFAULT_RECORD
                force = False
                if Path(out).exists():
                    answer = input(f"{out} already exists. Overwrite it? [y/N]: ").strip()
                    if answer.lower() not in ("y", "yes"):
                        console.print("Not recorded. The existing file was kept.")
                        continue
                    force = True
                cmd_record(_namespace(out=out, force=force))
            else:
                console.print("[yellow]Please pick 0-5.[/yellow]")
        except HANDLED_ERRORS as exc:
            console.print(f"[red]Error: {exc}[/red]")
        except Exception as exc:
            console.print(f"[red]Unexpected error: {type(exc).__name__}: {exc}[/red]")


# ---------------------------------------------------------------- argparse


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="main.py",
        description="Audit an IOS XE running-config over NETCONF against a golden baseline. "
        "With no command, an interactive menu opens. Exit codes: 0 compliant, 1 drift, 2 error.",
    )
    sub = parser.add_subparsers(dest="command")

    show = sub.add_parser("show", help="print the audited running-config sections")
    show.add_argument("--offline", metavar="FILE", help="read a saved XML reply, no device")

    audit = sub.add_parser("audit", help="compare the running-config with the baseline")
    audit.add_argument("--offline", metavar="FILE", help="read a saved XML reply, no device")
    audit.add_argument(
        "--revision",
        metavar="REV",
        help="Cisco-IOS-XE-native revision to assume for --offline, e.g. 2025-07-01 "
        "(without it rule R00 fails, because an XML file carries no hello capabilities)",
    )
    audit.add_argument("--baseline", metavar="FILE", help=f"default {DEFAULT_BASELINE}")
    audit.add_argument("--rules", metavar="FILE", help=f"default {DEFAULT_RULES}")
    audit.add_argument("--notify", action="store_true", help="alert Webex when drift is found")
    audit.add_argument(
        "--force-notify", action="store_true", help="with --notify, send even if already alerted"
    )
    audit.add_argument("--failed-only", action="store_true", help="show only failed findings")
    audit.add_argument("--export", metavar="FMTS", help="comma list of json,csv,html")
    audit.add_argument("--out-dir", default="reports", metavar="DIR", help="export folder")

    record = sub.add_parser("record", help="save the live device reply as an XML fixture")
    record.add_argument(
        "--out",
        default=DEFAULT_RECORD,
        metavar="FILE",
        help=f"where to save the reply (default {DEFAULT_RECORD}; it contains device secrets)",
    )
    record.add_argument("--force", action="store_true", help="overwrite FILE if it already exists")
    return parser


def main(argv: list[str] | None = None) -> int:
    config.load_dotenv()
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:  # argparse exits itself; turn it into a return code
        return EXIT_OK if exc.code in (0, None) else EXIT_ERROR
    handlers = {"show": cmd_show, "audit": cmd_audit, "record": cmd_record}
    try:
        if args.command is None:
            return interactive_menu()
        return handlers[args.command](args)
    except HANDLED_ERRORS as exc:
        console.print(f"[red]Error: {exc}[/red]")
        return EXIT_ERROR
    except Exception as exc:  # anything else (bad XML, bug) is still an error, never "drift"
        console.print(f"[red]Unexpected error: {type(exc).__name__}: {exc}[/red]")
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
