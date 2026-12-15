"""Offline tests for netconf_client: a fake ncclient manager is injected, no network."""

from __future__ import annotations

import re
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ncclient import NCClientError  # noqa: E402
from ncclient.operations.errors import TimeoutExpiredError  # noqa: E402
from ncclient.operations.rpc import RPCError  # noqa: E402
from ncclient.transport.errors import (  # noqa: E402
    AuthenticationError,
    SessionCloseError,
    SSHError,
    SSHUnknownHostError,
)  # noqa: E402

import netconf_client  # noqa: E402
from config import DeviceSettings  # noqa: E402
from netconf_client import (  # noqa: E402
    AUDIT_SECTIONS,
    NATIVE_NS,
    FetchResult,
    NetconfError,
    fetch_running_config,
    native_filter,
    parse_library_revision,
    parse_module_revision,
    save_fixture,
    yang_library_filters,
)

FIXTURES = ROOT / "tests" / "fixtures"
RUNNING_XML = (FIXTURES / "running_compliant.xml").read_text(encoding="utf-8")
CAPABILITIES = [
    line.strip()
    for line in (FIXTURES / "hello_capabilities.txt").read_text(encoding="utf-8").splitlines()
    if line.strip()
]
PASSWORD = "S3cret-Pa55word!"
WRITE_OPS = ("edit_config", "copy_config", "delete_config", "commit", "lock")


class FakeReply:
    def __init__(self, xml: str, use_data_xml: bool = True) -> None:
        self.xml = xml
        if use_data_xml:
            self.data_xml = xml


class FakeManager:
    """Stands in for ncclient's manager: records calls, can fail on demand."""

    def __init__(
        self,
        error: Exception | None = None,
        reply: FakeReply | None = None,
        capabilities: list[str] | None = None,
        library_replies: list | None = None,
    ) -> None:
        self.error = error
        self.reply = reply or FakeReply(RUNNING_XML)
        self.server_capabilities = list(CAPABILITIES if capabilities is None else capabilities)
        # One entry per <get>: a FakeReply, or an exception to raise.
        self.library_replies = list(library_replies or [])
        self.get_calls: list[dict] = []
        self.get_config_calls: list[dict] = []
        self.write_calls: list[str] = []
        self.connect_kwargs: dict | None = None
        self.exited = False

    def __call__(self, **kwargs):
        self.connect_kwargs = kwargs
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        self.exited = True
        return False

    def get_config(self, source=None, filter=None):  # noqa: A002 - ncclient's own name
        self.get_config_calls.append({"source": source, "filter": filter})
        if self.error is not None:
            raise self.error
        return self.reply

    def get(self, filter=None):  # noqa: A002 - ncclient's own name
        self.get_calls.append({"filter": filter})
        answer = self.library_replies.pop(0) if self.library_replies else FakeReply("<data/>")
        if isinstance(answer, Exception):
            raise answer
        return answer

    def _forbidden(self, name):
        self.write_calls.append(name)
        raise AssertionError(f"write operation {name} must never be called")

    def edit_config(self, *a, **k):
        self._forbidden("edit_config")

    def copy_config(self, *a, **k):
        self._forbidden("copy_config")

    def delete_config(self, *a, **k):
        self._forbidden("delete_config")

    def commit(self, *a, **k):
        self._forbidden("commit")

    def lock(self, *a, **k):
        self._forbidden("lock")


def make_settings(**overrides) -> DeviceSettings:
    values = {
        "host": "192.0.2.10",
        "username": "admin",
        "password": PASSWORD,
        "port": 830,
        "hostkey_verify": False,
        "timeout": 30,
    }
    values.update(overrides)
    return DeviceSettings(**values)


class NativeFilterTests(unittest.TestCase):
    def test_filter_is_well_formed_with_native_namespace(self):
        root = ET.fromstring(native_filter())
        self.assertEqual(root.tag, f"{{{NATIVE_NS}}}native")

    def test_each_section_is_an_empty_element(self):
        root = ET.fromstring(native_filter())
        children = {child.tag: child for child in root}
        for section in AUDIT_SECTIONS:
            node = children[f"{{{NATIVE_NS}}}{section}"]
            self.assertEqual(len(node), 0)
            self.assertFalse((node.text or "").strip())

    def test_custom_sections(self):
        root = ET.fromstring(native_filter(["hostname", "ip"]))
        self.assertEqual([c.tag.split("}")[1] for c in root], ["hostname", "ip"])


class ParseRevisionTests(unittest.TestCase):
    def test_found_in_fixture_capabilities(self):
        self.assertEqual(parse_module_revision(CAPABILITIES), "2025-07-01")

    def test_not_found(self):
        self.assertIsNone(parse_module_revision(["urn:ietf:params:netconf:base:1.0"]))

    def test_other_module_ignored(self):
        caps = [
            "http://cisco.com/ns/yang/Cisco-IOS-XE-ntp?module=Cisco-IOS-XE-ntp&revision=2020-01-01"
        ]
        self.assertIsNone(parse_module_revision(caps))
        self.assertEqual(parse_module_revision(caps, module="Cisco-IOS-XE-ntp"), "2020-01-01")


class FetchTests(unittest.TestCase):
    def fetch(self, **kwargs) -> tuple[FetchResult, FakeManager]:
        fake = FakeManager(**kwargs)
        return fetch_running_config(make_settings(), manager_factory=fake), fake

    def test_returns_xml_and_hostname(self):
        result, _ = self.fetch()
        self.assertEqual(result.xml, RUNNING_XML)
        self.assertEqual(result.device.hostname, "cat8kv-ngo")
        self.assertEqual(result.device.host, "192.0.2.10")

    def test_revision_and_capabilities_from_hello(self):
        result, _ = self.fetch()
        self.assertEqual(result.device.native_revision, "2025-07-01")
        self.assertEqual(result.device.capabilities, tuple(CAPABILITIES))

    def test_fetched_at_format(self):
        result, _ = self.fetch()
        self.assertRegex(result.fetched_at, r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

    def test_falls_back_to_reply_xml(self):
        result, _ = self.fetch(reply=FakeReply(RUNNING_XML, use_data_xml=False))
        self.assertEqual(result.device.hostname, "cat8kv-ngo")

    def test_get_config_uses_running_and_subtree_filter(self):
        _, fake = self.fetch()
        self.assertEqual(len(fake.get_config_calls), 1)
        call = fake.get_config_calls[0]
        self.assertEqual(call["source"], "running")
        kind, body = call["filter"]
        self.assertEqual(kind, "subtree")
        self.assertEqual(body, native_filter(AUDIT_SECTIONS))

    def test_connect_kwargs(self):
        _, fake = self.fetch()
        kw = fake.connect_kwargs
        self.assertEqual(kw["host"], "192.0.2.10")
        self.assertEqual(kw["port"], 830)
        self.assertIs(kw["hostkey_verify"], False)
        self.assertEqual(kw["timeout"], 30)
        self.assertIs(kw["allow_agent"], False)
        self.assertIs(kw["look_for_keys"], False)
        self.assertEqual(kw["device_params"], {"name": "iosxe"})

    def test_never_calls_write_operations(self):
        _, fake = self.fetch()
        self.assertEqual(fake.write_calls, [])
        for name in WRITE_OPS:
            with self.assertRaises(AssertionError):
                getattr(fake, name)()

    def test_session_closed_after_success(self):
        _, fake = self.fetch()
        self.assertTrue(fake.exited)

    def test_unparseable_reply_gives_no_hostname(self):
        result, _ = self.fetch(reply=FakeReply("not xml"))
        self.assertIsNone(result.device.hostname)


# IOS XE 17.15 (DevNet Cat8000V sandbox, 15 Dec 2026): the hello has no Cisco-IOS-XE-native
# entry, only the YANG library capability. These replies were recorded from that device.
HELLO_WITHOUT_NATIVE = [
    "urn:ietf:params:netconf:base:1.0",
    "urn:ietf:params:netconf:base:1.1",
    "urn:ietf:params:netconf:capability:yang-library:1.1?revision=2019-01-04&content-id=1",
]
LIBRARY_8525 = (FIXTURES / "yang_library_rfc8525.xml").read_text(encoding="utf-8")
LIBRARY_7895 = (FIXTURES / "yang_library_rfc7895.xml").read_text(encoding="utf-8")
UNKNOWN_ELEMENT_ERROR = (
    '<rpc-error xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">'
    "<error-type>application</error-type><error-tag>unknown-element</error-tag>"
    "<error-severity>error</error-severity></rpc-error>"
)


class YangLibraryTests(unittest.TestCase):
    def fetch(self, **kwargs) -> tuple[FetchResult, FakeManager]:
        fake = FakeManager(**kwargs)
        return fetch_running_config(make_settings(), manager_factory=fake), fake

    def test_hello_revision_wins_and_library_is_not_asked(self):
        result, fake = self.fetch()
        self.assertEqual(result.device.native_revision, "2025-07-01")
        self.assertEqual(fake.get_calls, [])

    def test_revision_from_rfc8525_library(self):
        result, fake = self.fetch(
            capabilities=HELLO_WITHOUT_NATIVE, library_replies=[FakeReply(LIBRARY_8525)]
        )
        self.assertEqual(result.device.native_revision, "2024-08-01")
        kind, body = fake.get_calls[0]["filter"]
        self.assertEqual(kind, "subtree")
        self.assertEqual(body, yang_library_filters()[0])

    def test_falls_back_to_rfc7895_modules_state(self):
        result, fake = self.fetch(
            capabilities=HELLO_WITHOUT_NATIVE,
            library_replies=[FakeReply("<data/>"), FakeReply(LIBRARY_7895)],
        )
        self.assertEqual(result.device.native_revision, "2024-08-01")
        self.assertEqual(len(fake.get_calls), 2)

    def test_library_errors_never_fail_the_audit(self):
        result, fake = self.fetch(
            capabilities=HELLO_WITHOUT_NATIVE,
            library_replies=[RPCError(ET.fromstring(UNKNOWN_ELEMENT_ERROR)), OSError("reset")],
        )
        self.assertIsNone(result.device.native_revision)
        self.assertEqual(result.device.hostname, "cat8kv-ngo")
        self.assertEqual(fake.write_calls, [])

    def test_no_library_capability_means_no_get(self):
        result, fake = self.fetch(capabilities=["urn:ietf:params:netconf:base:1.1"])
        self.assertIsNone(result.device.native_revision)
        self.assertEqual(fake.get_calls, [])

    def test_parse_library_revision_ignores_other_modules(self):
        other = LIBRARY_8525.replace("Cisco-IOS-XE-native", "Cisco-IOS-XE-other")
        self.assertIsNone(parse_library_revision(other))
        self.assertIsNone(parse_library_revision("not xml"))

    def test_filters_are_well_formed_single_roots(self):
        for body in yang_library_filters():
            root = ET.fromstring(body)
            self.assertTrue(root.tag.startswith("{urn:ietf:params:xml:ns:yang:ietf-yang-library}"))


class ErrorTests(unittest.TestCase):
    def check(self, error: Exception, expected: str) -> None:
        fake = FakeManager(error=error)
        with self.assertRaises(NetconfError) as ctx:
            fetch_running_config(make_settings(), manager_factory=fake)
        message = str(ctx.exception)
        self.assertIn(expected, message)
        self.assertNotIn(PASSWORD, message)
        self.assertTrue(fake.exited, "session must be closed after an error")
        self.assertEqual(fake.write_calls, [])

    def test_auth_error(self):
        self.check(AuthenticationError(f"bad login {PASSWORD}"), "login rejected")

    def test_unknown_host_key_has_own_message(self):
        fake = FakeManager(error=SSHUnknownHostError("h", "fp"))
        with self.assertRaises(NetconfError) as ctx:
            fetch_running_config(make_settings(), manager_factory=fake)
        self.assertIn("host key not trusted", str(ctx.exception))
        self.assertNotIn("netconf-yang", str(ctx.exception))
        self.assertTrue(fake.exited)

    def test_session_close_error(self):
        self.check(SessionCloseError(b"", b""), "closed the NETCONF session")

    def test_generic_ncclient_error(self):
        self.check(NCClientError("weird"), "NETCONF problem")

    def test_ssh_error(self):
        self.check(SSHError("no route"), "cannot reach 192.0.2.10:830")

    def test_socket_error(self):
        self.check(TimeoutError("timed out"), "cannot reach")

    def test_os_error(self):
        self.check(OSError("network unreachable"), "netconf-yang")

    def test_timeout_error(self):
        self.check(TimeoutExpiredError("slow"), "timed out")

    def test_rpc_error_includes_message(self):
        raw = ET.fromstring(
            '<rpc-error xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">'
            "<error-type>protocol</error-type><error-tag>operation-failed</error-tag>"
            "<error-severity>error</error-severity>"
            "<error-message>filter is wrong</error-message></rpc-error>"
        )
        self.check(RPCError(raw), "filter is wrong")

    def test_connect_failure_maps_too(self):
        def failing_factory(**kwargs):
            raise AuthenticationError("nope")

        with self.assertRaises(NetconfError) as ctx:
            fetch_running_config(make_settings(), manager_factory=failing_factory)
        self.assertNotIn(PASSWORD, str(ctx.exception))

    def test_error_chain_is_kept(self):
        fake = FakeManager(error=SSHError("boom"))
        with self.assertRaises(NetconfError) as ctx:
            fetch_running_config(make_settings(), manager_factory=fake)
        self.assertIsInstance(ctx.exception.__cause__, SSHError)


class SaveFixtureTests(unittest.TestCase):
    def test_writes_file_and_returns_path(self):
        result, _ = FetchResult(xml=RUNNING_XML, device=None, fetched_at="x"), None  # type: ignore[arg-type]
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "sub" / "reply.xml"
            returned = save_fixture(result, target)
            self.assertEqual(returned, target)
            self.assertEqual(target.read_text(encoding="utf-8"), RUNNING_XML)

    def test_module_has_no_import_time_network(self):
        self.assertTrue(re.fullmatch(r"[\w.-]+", netconf_client.NATIVE_MODULE))


if __name__ == "__main__":
    unittest.main()
