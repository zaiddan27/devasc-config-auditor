"""Settings for the config auditor, read from environment variables or a local .env file.

Secrets (the device password and the Webex bot token) only ever come from the
environment. They are kept out of ``repr()`` so they never end up in logs or reports.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

REQUIRED_DEVICE_VARS = ("NETCONF_HOST", "NETCONF_USERNAME", "NETCONF_PASSWORD")

_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off"}


class ConfigError(Exception):
    """A setting is missing or has a value we cannot use."""


@dataclass(frozen=True)
class DeviceSettings:
    """How to reach the IOS XE device over NETCONF."""

    host: str
    username: str
    password: str = field(repr=False)
    port: int = 830
    hostkey_verify: bool = False
    timeout: int = 30


@dataclass(frozen=True)
class WebexSettings:
    """Where drift alerts go. Both values are optional: no token or room means no alert."""

    token: str | None = field(repr=False)
    room_id: str | None

    @property
    def enabled(self) -> bool:
        """True when both the bot token and the room ID are set."""
        return bool(self.token) and bool(self.room_id)


def _parse_dotenv_value(raw: str) -> str:
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    # Unquoted value: drop an inline comment that starts with " #".
    hash_at = value.find(" #")
    if hash_at != -1:
        value = value[:hash_at].rstrip()
    return value


def load_dotenv(path: str | Path = ".env") -> None:
    """Load KEY=VALUE lines from a .env file into ``os.environ``.

    Blank lines and ``#`` comments are skipped, an optional ``export`` prefix and
    matching single or double quotes around the value are removed. A variable that is
    already set in the environment is never overridden. A missing file does nothing.
    """
    env_path = Path(path)
    if not env_path.is_file():
        return
    for line in env_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("export "):
            stripped = stripped[len("export ") :].lstrip()
        key, sep, raw_value = stripped.partition("=")
        key = key.strip()
        if not sep or not key:
            continue
        if key in os.environ:
            continue
        os.environ[key] = _parse_dotenv_value(raw_value)


def _get(env: Mapping[str, str], name: str) -> str | None:
    value = env.get(name)
    if value is None:
        return None
    value = value.strip()
    return value or None


def _parse_int(env: Mapping[str, str], name: str, default: int, low: int, high: int) -> int:
    raw = _get(env, name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ConfigError(f"{name} must be a whole number, got {raw!r}") from None
    if not low <= value <= high:
        raise ConfigError(f"{name} must be between {low} and {high}, got {value}")
    return value


def _parse_bool(env: Mapping[str, str], name: str, default: bool) -> bool:
    raw = _get(env, name)
    if raw is None:
        return default
    lowered = raw.lower()
    if lowered in _TRUE:
        return True
    if lowered in _FALSE:
        return False
    raise ConfigError(f"{name} must be true or false, got {raw!r}")


def load_device_settings(env: Mapping[str, str] | None = None) -> DeviceSettings:
    """Build DeviceSettings from NETCONF_* variables.

    NETCONF_HOST, NETCONF_USERNAME and NETCONF_PASSWORD are required. NETCONF_PORT
    (default 830), NETCONF_HOSTKEY_VERIFY (default false) and NETCONF_TIMEOUT
    (default 30 seconds) are optional. Raises ConfigError naming every missing variable.
    """
    source: Mapping[str, str] = os.environ if env is None else env
    missing = [name for name in REQUIRED_DEVICE_VARS if _get(source, name) is None]
    if missing:
        raise ConfigError(
            "Missing required environment variable(s): "
            + ", ".join(missing)
            + ". Copy .env.example to .env and fill them in."
        )
    return DeviceSettings(
        host=_get(source, "NETCONF_HOST") or "",
        username=_get(source, "NETCONF_USERNAME") or "",
        # Passwords may legitimately start or end with a space, so keep the raw value.
        password=source["NETCONF_PASSWORD"],
        port=_parse_int(source, "NETCONF_PORT", 830, 1, 65535),
        hostkey_verify=_parse_bool(source, "NETCONF_HOSTKEY_VERIFY", False),
        timeout=_parse_int(source, "NETCONF_TIMEOUT", 30, 1, 600),
    )


def load_webex_settings(env: Mapping[str, str] | None = None) -> WebexSettings:
    """Build WebexSettings from WEBEX_BOT_TOKEN and WEBEX_ROOM_ID (both optional)."""
    source: Mapping[str, str] = os.environ if env is None else env
    return WebexSettings(
        token=_get(source, "WEBEX_BOT_TOKEN"),
        room_id=_get(source, "WEBEX_ROOM_ID"),
    )
