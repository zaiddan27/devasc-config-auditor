"""Read-only NETCONF client: pulls the Cisco-IOS-XE-native running-config from the device.

Skeleton only. The functions below raise NotImplementedError until the
feature/netconf-client branch lands. See docs/INTERFACES.md for the contract.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from config import DeviceSettings

NATIVE_NS = "http://cisco.com/ns/yang/Cisco-IOS-XE-native"
NATIVE_MODULE = "Cisco-IOS-XE-native"

# Top-level <native> children we pull with the subtree filter. Checked against the
# Cisco-IOS-XE-native YANG model (IOS XE 17.18.1, revision 2025-07-01); see the
# "Audited paths" table in docs/INTERFACES.md. Augmenting modules (http, aaa, ntp,
# snmp, cdp) come back automatically inside these containers.
AUDIT_SECTIONS: tuple[str, ...] = (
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

_TODO = "Jerome implements this in feature/netconf-client"


class NetconfError(Exception):
    """Friendly NETCONF failure message. Never contains the password."""


@dataclass(frozen=True)
class DeviceInfo:
    host: str
    hostname: str | None  # from <native><hostname> in the reply
    native_revision: str | None  # e.g. "2025-07-01", from the hello capabilities
    capabilities: tuple[str, ...]


@dataclass(frozen=True)
class FetchResult:
    xml: str  # the <data> reply as an XML string
    device: DeviceInfo
    fetched_at: str  # ISO 8601 UTC, e.g. "2026-12-11T14:05:00Z"


def native_filter(sections: Iterable[str] = AUDIT_SECTIONS) -> str:
    """Subtree filter: <native xmlns=NATIVE_NS><hostname/><ip/>...</native>."""
    raise NotImplementedError(_TODO)


def parse_module_revision(capabilities: Iterable[str], module: str = NATIVE_MODULE) -> str | None:
    """Read "...?module=Cisco-IOS-XE-native&revision=2025-07-01..." and return the revision."""
    raise NotImplementedError(_TODO)


def fetch_running_config(
    settings: DeviceSettings,
    sections: Iterable[str] = AUDIT_SECTIONS,
    manager_factory: Callable[..., Any] | None = None,
) -> FetchResult:
    """Pull the running-config sections over NETCONF.

    manager_factory defaults to ncclient.manager.connect; tests inject a fake.
    Uses get_config(source="running", filter=("subtree", native_filter(sections))).
    Wraps auth failure, SSH/connection errors, timeouts and RPC errors in NetconfError.
    """
    raise NotImplementedError(_TODO)


def save_fixture(result: FetchResult, path: str | Path) -> Path:
    """Write result.xml so we can record real device replies for the offline tests."""
    raise NotImplementedError(_TODO)
