"""Read-only NETCONF client: pulls the Cisco-IOS-XE-native running-config from the device.

In plain words: this module logs in to the router over NETCONF (SSH, port 830),
asks for the running-config with a <get-config> RPC, and hands the XML back.
If the hello does not list the Cisco-IOS-XE-native revision, it also reads it from the
device's YANG library with a <get>. It only ever READS. It never calls edit_config,
copy_config, delete_config, commit or lock, so the audit cannot change the device.
See docs/INTERFACES.md for the contract.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ncclient import NCClientError, manager
from ncclient.operations.errors import TimeoutExpiredError
from ncclient.operations.rpc import RPCError
from ncclient.transport.errors import (
    AuthenticationError,
    SessionCloseError,
    SSHError,
    SSHUnknownHostError,
)

from config import DeviceSettings

NATIVE_NS = "http://cisco.com/ns/yang/Cisco-IOS-XE-native"
NATIVE_MODULE = "Cisco-IOS-XE-native"
YANG_LIBRARY_NS = "urn:ietf:params:xml:ns:yang:ietf-yang-library"
YANG_LIBRARY_CAP = "urn:ietf:params:netconf:capability:yang-library:"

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
    children = "".join(f"<{name}/>" for name in sections)
    return f'<native xmlns="{NATIVE_NS}">{children}</native>'


def parse_module_revision(capabilities: Iterable[str], module: str = NATIVE_MODULE) -> str | None:
    """Read "...?module=Cisco-IOS-XE-native&revision=2025-07-01..." and return the revision."""
    for cap in capabilities:
        _, _, query = cap.partition("?")
        parts = query.split("&")
        if f"module={module}" not in parts:
            continue
        for part in parts:
            if part.startswith("revision="):
                return part[len("revision=") :] or None
    return None


def yang_library_filters(module: str = NATIVE_MODULE) -> tuple[str, str]:
    """Subtree filters for one module's revision in the YANG library.

    YANG 1.1 modules such as Cisco-IOS-XE-native are not listed in the hello
    (RFC 7950, section 5.6.4); the device lists them in its YANG library instead.
    First the RFC 8525 tree (yang-library), then the older RFC 7895 tree (modules-state).
    """
    wanted = f"<module><name>{module}</name><revision/></module>"
    return (
        f'<yang-library xmlns="{YANG_LIBRARY_NS}"><module-set>{wanted}</module-set></yang-library>',
        f'<modules-state xmlns="{YANG_LIBRARY_NS}">{wanted}</modules-state>',
    )


def parse_library_revision(xml: str, module: str = NATIVE_MODULE) -> str | None:
    """Return the module's revision from a YANG library reply, or None."""
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return None
    for node in root.iter(f"{{{YANG_LIBRARY_NS}}}module"):
        name = node.findtext(f"{{{YANG_LIBRARY_NS}}}name")
        revision = node.findtext(f"{{{YANG_LIBRARY_NS}}}revision")
        if name == module and revision and revision.strip():
            return revision.strip()
    return None


def _revision_from_yang_library(m: Any, capabilities: Iterable[str]) -> str | None:
    """Ask the YANG library for the native revision (read-only <get>).

    Only a nice-to-have for rule R00, so it never fails the audit: any error gives None.
    """
    if not any(cap.startswith(YANG_LIBRARY_CAP) for cap in capabilities):
        return None
    for subtree in yang_library_filters():
        try:
            reply = m.get(filter=("subtree", subtree))
            revision = parse_library_revision(getattr(reply, "data_xml", None) or reply.xml)
        except Exception:  # noqa: BLE001 - the running-config is already read; R00 just fails
            continue
        if revision:
            return revision
    return None


def _hostname_from_xml(xml: str) -> str | None:
    """Return <native><hostname> text from the reply, or None if it is not there."""
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return None
    node = root.find(f".//{{{NATIVE_NS}}}native/{{{NATIVE_NS}}}hostname")
    if node is None or not node.text:
        return None
    return node.text.strip() or None


def fetch_running_config(
    settings: DeviceSettings,
    sections: Iterable[str] = AUDIT_SECTIONS,
    manager_factory: Callable[..., Any] | None = None,
) -> FetchResult:
    """Pull the running-config sections over NETCONF.

    manager_factory defaults to ncclient.manager.connect; tests inject a fake.
    Uses get_config(source="running", filter=("subtree", native_filter(sections))).
    The native revision comes from the hello, or else from the YANG library (read-only <get>).
    Wraps auth failure, SSH/connection errors, timeouts and RPC errors in NetconfError.
    """
    connect = manager_factory or manager.connect
    where = f"{settings.host}:{settings.port}"
    try:
        with connect(
            host=settings.host,
            port=settings.port,
            username=settings.username,
            password=settings.password,
            hostkey_verify=settings.hostkey_verify,
            timeout=settings.timeout,
            allow_agent=False,
            look_for_keys=False,
            device_params={"name": "iosxe"},
        ) as m:
            capabilities = tuple(str(c) for c in m.server_capabilities)
            reply = m.get_config(source="running", filter=("subtree", native_filter(sections)))
            xml = getattr(reply, "data_xml", None) or reply.xml
            revision = parse_module_revision(capabilities) or _revision_from_yang_library(
                m, capabilities
            )
    except AuthenticationError as err:
        raise NetconfError("login rejected - check NETCONF_USERNAME/PASSWORD") from err
    except TimeoutExpiredError as err:
        raise NetconfError(
            f"timed out talking to {where} after {settings.timeout}s - try a bigger NETCONF_TIMEOUT"
        ) from err
    except RPCError as err:
        raise NetconfError(f"device rejected the get-config request: {err.message}") from err
    except SSHUnknownHostError as err:
        raise NetconfError(
            "host key not trusted - set NETCONF_HOSTKEY_VERIFY=false for the lab sandbox "
            "or add the key to known_hosts"
        ) from err
    except SessionCloseError as err:
        raise NetconfError(f"{where} closed the NETCONF session unexpectedly") from err
    except (SSHError, OSError) as err:
        raise NetconfError(
            f"cannot reach {where} - is netconf-yang enabled and port 830 open?"
        ) from err
    except NCClientError as err:
        raise NetconfError(f"NETCONF problem talking to {where}: {type(err).__name__}") from err

    device = DeviceInfo(
        host=settings.host,
        hostname=_hostname_from_xml(xml),
        native_revision=revision,
        capabilities=capabilities,
    )
    fetched_at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return FetchResult(xml=xml, device=device, fetched_at=fetched_at)


def save_fixture(result: FetchResult, path: str | Path) -> Path:
    """Write result.xml so we can record real device replies for the offline tests."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(result.xml, encoding="utf-8")
    return target


if __name__ == "__main__":
    # Quick manual check for the demo: python netconf_client.py
    from config import load_device_settings, load_dotenv

    load_dotenv()
    fetched = fetch_running_config(load_device_settings())
    print(f"hostname: {fetched.device.hostname}")
    print(f"native revision: {fetched.device.native_revision}")
    print(f"xml size: {len(fetched.xml)} characters")
