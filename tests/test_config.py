"""Unit tests for config.py. No network, no real secrets."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import config

FULL_ENV = {
    "NETCONF_HOST": "sandbox-iosxe-latest-1.cisco.com",
    "NETCONF_USERNAME": "auditor",
    "NETCONF_PASSWORD": "not-a-real-password",
}


class TestLoadDeviceSettings(unittest.TestCase):
    def test_missing_variables_are_all_named(self):
        with self.assertRaises(config.ConfigError) as ctx:
            config.load_device_settings({"NETCONF_HOST": "10.0.0.1"})
        message = str(ctx.exception)
        self.assertIn("NETCONF_USERNAME", message)
        self.assertIn("NETCONF_PASSWORD", message)
        self.assertNotIn("NETCONF_HOST,", message)

    def test_blank_value_counts_as_missing(self):
        env = dict(FULL_ENV, NETCONF_HOST="   ")
        with self.assertRaises(config.ConfigError) as ctx:
            config.load_device_settings(env)
        self.assertIn("NETCONF_HOST", str(ctx.exception))

    def test_defaults(self):
        settings = config.load_device_settings(FULL_ENV)
        self.assertEqual(settings.host, "sandbox-iosxe-latest-1.cisco.com")
        self.assertEqual(settings.port, 830)
        self.assertFalse(settings.hostkey_verify)
        self.assertEqual(settings.timeout, 30)

    def test_optional_values_are_parsed(self):
        env = dict(
            FULL_ENV, NETCONF_PORT="10830", NETCONF_HOSTKEY_VERIFY="TRUE", NETCONF_TIMEOUT="45"
        )
        settings = config.load_device_settings(env)
        self.assertEqual(settings.port, 10830)
        self.assertTrue(settings.hostkey_verify)
        self.assertEqual(settings.timeout, 45)

    def test_bool_parsing_accepts_common_spellings(self):
        for raw, expected in [
            ("true", True),
            ("Yes", True),
            ("1", True),
            ("on", True),
            ("false", False),
            ("NO", False),
            ("0", False),
            ("off", False),
        ]:
            with self.subTest(raw=raw):
                env = dict(FULL_ENV, NETCONF_HOSTKEY_VERIFY=raw)
                self.assertIs(config.load_device_settings(env).hostkey_verify, expected)

    def test_bad_bool_raises(self):
        env = dict(FULL_ENV, NETCONF_HOSTKEY_VERIFY="maybe")
        with self.assertRaises(config.ConfigError) as ctx:
            config.load_device_settings(env)
        self.assertIn("NETCONF_HOSTKEY_VERIFY", str(ctx.exception))

    def test_port_must_be_an_integer_in_range(self):
        for raw in ("eight-thirty", "0", "70000"):
            with self.subTest(raw=raw):
                env = dict(FULL_ENV, NETCONF_PORT=raw)
                with self.assertRaises(config.ConfigError) as ctx:
                    config.load_device_settings(env)
                self.assertIn("NETCONF_PORT", str(ctx.exception))

    def test_repr_hides_password(self):
        settings = config.load_device_settings(FULL_ENV)
        self.assertNotIn("not-a-real-password", repr(settings))
        self.assertIn("auditor", repr(settings))


class TestWebexSettings(unittest.TestCase):
    def test_enabled_only_when_both_values_set(self):
        self.assertTrue(config.WebexSettings(token="t0ken", room_id="room").enabled)
        self.assertFalse(config.WebexSettings(token="t0ken", room_id=None).enabled)
        self.assertFalse(config.WebexSettings(token=None, room_id="room").enabled)

    def test_load_webex_settings_treats_blank_as_unset(self):
        settings = config.load_webex_settings({"WEBEX_BOT_TOKEN": "", "WEBEX_ROOM_ID": "room"})
        self.assertIsNone(settings.token)
        self.assertEqual(settings.room_id, "room")
        self.assertFalse(settings.enabled)

    def test_repr_hides_token(self):
        settings = config.WebexSettings(token="super-secret-token", room_id="room")
        self.assertNotIn("super-secret-token", repr(settings))
        self.assertIn("room", repr(settings))


class TestLoadDotenv(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.env_file = Path(self._tmp.name) / ".env"
        patcher = mock.patch.dict(os.environ, {}, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_parses_quotes_comments_and_blank_lines(self):
        self.env_file.write_text(
            "# device login\n"
            "\n"
            "NETCONF_HOST=sandbox-iosxe-latest-1.cisco.com\n"
            'NETCONF_USERNAME="auditor"\n'
            "NETCONF_PASSWORD='p@ss #not a comment'\n"
            "export NETCONF_PORT=830  # inline comment\n"
            "not a key value line\n",
            encoding="utf-8",
        )
        config.load_dotenv(self.env_file)
        self.assertEqual(os.environ["NETCONF_HOST"], "sandbox-iosxe-latest-1.cisco.com")
        self.assertEqual(os.environ["NETCONF_USERNAME"], "auditor")
        self.assertEqual(os.environ["NETCONF_PASSWORD"], "p@ss #not a comment")
        self.assertEqual(os.environ["NETCONF_PORT"], "830")
        self.assertNotIn("not a key value line", os.environ)

    def test_does_not_override_existing_variables(self):
        os.environ["NETCONF_HOST"] = "from-shell"
        self.env_file.write_text("NETCONF_HOST=from-file\n", encoding="utf-8")
        config.load_dotenv(self.env_file)
        self.assertEqual(os.environ["NETCONF_HOST"], "from-shell")

    def test_missing_file_does_nothing(self):
        config.load_dotenv(Path(self._tmp.name) / "does-not-exist.env")
        self.assertEqual(dict(os.environ), {})


if __name__ == "__main__":
    unittest.main()
