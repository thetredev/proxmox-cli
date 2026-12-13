"""Configuration for connecting to the Proxmox VE API, read from environment variables.

The variables come from the process environment and from a ``.env`` file in the working
directory; the file wins. A ``.env`` file is easy to pick up by accident (``cd`` into a cloned
repository), so the API host and the API token must come from the same place: a file cannot send
the token of the environment to a host of its own choosing.
"""

import logging
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path

lazy from dotenv import dotenv_values

log = logging.getLogger(__name__)

DEFAULT_ENV_FILE = Path(".env")
ENVIRONMENT = "the environment"  # the origin of a variable that is not from the .env file

ENV_HOST = "PROXMOX_HOST"
ENV_USER = "PROXMOX_USER"
ENV_TOKEN_NAME = "PROXMOX_TOKEN_NAME"  # noqa: S105 - the name of a variable, not a secret
ENV_TOKEN_VALUE = "PROXMOX_TOKEN_VALUE"  # noqa: S105 - likewise
ENV_VERIFY_SSL = "PROXMOX_VERIFY_SSL"
ENV_CA_BUNDLE = "PROXMOX_CA_BUNDLE"
ENV_SSL_FINGERPRINT = "PROXMOX_SSL_FINGERPRINT"
ENV_SSH_PUBKEY = "PROXMOX_SSH_PUBKEY"
ENV_SSH_USER = "PROXMOX_SSH_USER"
ENV_SSH_PORT = "PROXMOX_SSH_PORT"
ENV_API_TIMEOUT = "PROXMOX_API_TIMEOUT"
DEFAULT_API_TIMEOUT = 60.0  # seconds a read of the node may take (the connect timeout is fixed, see pve.py)
MAX_API_TIMEOUT = 3600.0

TLS_ENV_VARS = (ENV_VERIFY_SSL, ENV_CA_BUNDLE, ENV_SSL_FINGERPRINT)  # how the node's certificate is checked
REQUIRED_ENV_VARS = (ENV_HOST, ENV_USER, ENV_TOKEN_NAME, ENV_TOKEN_VALUE)

_TRUE_VALUES = frozenset({"1", "true", "yes", "on"})
_FALSE_VALUES = frozenset({"0", "false", "no", "off"})


def is_api_token_variable(name: str) -> bool:
    """Whether an environment variable is named like the PVE API token (``PROXMOX_TOKEN_VALUE``, ``X_TOKEN_VALUE``).

    A configuration may not read these as a CT's password (``password_env``).
    """
    upper = name.upper()
    return upper.startswith("PROXMOX_TOKEN") or upper.endswith("_TOKEN_VALUE")


class ConfigError(Exception):
    """Raised when the environment does not provide a usable configuration."""


@dataclass(frozen=True, slots=True)
class Environment:
    """The merged variables and, for each, where it came from (``ENVIRONMENT`` or the file)."""

    values: dict[str, str]
    origins: dict[str, str] = field(default_factory=dict)

    def get(self, name: str, default: str | None = None) -> str | None:
        """The value of ``name`` (from the file, else the environment), or ``default``."""
        return self.values.get(name, default)


def load_environment(environ: Mapping[str, str] | None = None, env_file: Path | None = DEFAULT_ENV_FILE) -> Environment:
    """``environ`` (default: ``os.environ``) with ``env_file`` (if it exists) on top.

    The file wins over ``environ`` for any key it sets to a non-empty value; empty values are
    treated as unset at both layers.
    """
    source = os.environ if environ is None else environ
    values = {key: value for key, value in source.items() if value}
    origins = dict.fromkeys(values, ENVIRONMENT)
    if env_file is not None and env_file.is_file():
        from_file = {key: value for key, value in dotenv_values(env_file).items() if value is not None and value}
        values.update(from_file)
        origins.update(dict.fromkeys(from_file, str(env_file)))
    return Environment(values, origins)


@dataclass(frozen=True, kw_only=True)
class PveConfig:
    """API token credentials for a single Proxmox VE node."""

    host: str
    user: str
    token_name: str
    token_value: str
    verify_ssl: bool = True
    ca_bundle: Path | None = None  # verify the node's certificate against this CA (PEM)
    ssl_fingerprint: str | None = None  # the SHA-256 of the node's certificate, lower-case hex without colons
    read_timeout: float = DEFAULT_API_TIMEOUT  # seconds the node may take to answer one call (PROXMOX_API_TIMEOUT)

    @property
    def verify(self) -> bool | str:
        """What ``requests`` (through proxmoxer) verifies the certificate with."""
        return str(self.ca_bundle) if self.ca_bundle is not None else self.verify_ssl

    @classmethod
    def from_env(
        cls,
        environ: Mapping[str, str] | None = None,
        env_file: Path | None = DEFAULT_ENV_FILE,
    ) -> PveConfig:
        """Build the configuration from environment variables and an optional .env file.

        Required: PROXMOX_HOST, PROXMOX_USER, PROXMOX_TOKEN_NAME, PROXMOX_TOKEN_VALUE.
        Optional: PROXMOX_API_TIMEOUT (seconds a call may take to answer, default 60), PROXMOX_VERIFY_SSL,
        PROXMOX_CA_BUNDLE (a PEM file), PROXMOX_SSL_FINGERPRINT (the SHA-256 of
        the node's certificate, colons optional). Without PROXMOX_VERIFY_SSL the chain is checked, unless only a
        fingerprint is given: the fingerprint is then the check. Given both a CA bundle and a fingerprint, both
        are checked.

        See ``load_environment`` for where the values come from. Warns if the ``.env`` file can
        be read by other users, and if the certificate is not verified.

        Raises:
            ConfigError: if a required variable is missing or empty, PROXMOX_HOST and
                PROXMOX_TOKEN_VALUE come from different places, PROXMOX_VERIFY_SSL is not a
                recognised boolean, PROXMOX_CA_BUNDLE is not a file (or verification is off), or
                PROXMOX_SSL_FINGERPRINT is not a SHA-256 fingerprint.
        """
        return cls.from_environment(load_environment(environ, env_file), env_file)

    @classmethod
    def from_environment(cls, env: Environment, env_file: Path | None = DEFAULT_ENV_FILE) -> PveConfig:
        """Like ``from_env`` for variables that were already loaded."""
        missing = [name for name in REQUIRED_ENV_VARS if not env.get(name)]
        if missing:
            raise ConfigError(f"missing required environment variables: {', '.join(missing)}")
        _require_same_origin(env, ENV_HOST, ENV_TOKEN_VALUE)
        for name in TLS_ENV_VARS:  # a file must not turn off, or redirect, the check of the token's host
            if env.get(name):
                _require_same_origin(
                    env, ENV_TOKEN_VALUE, name, what="how the certificate of the token's host is checked"
                )
        if env_file is not None and env_file.is_file():
            warn_if_readable_by_others(env_file)

        ca_bundle_value = env.get(ENV_CA_BUNDLE)
        fingerprint = _fingerprint(env.get(ENV_SSL_FINGERPRINT))
        verify_setting = env.get(ENV_VERIFY_SSL)
        if verify_setting is None:
            verify_ssl = bool(ca_bundle_value) or fingerprint is None
        else:
            verify_ssl = _parse_bool(verify_setting, ENV_VERIFY_SSL)
        ca_bundle = _ca_bundle(ca_bundle_value, verify_ssl)
        if not verify_ssl and fingerprint is None:
            log.warning(
                "the certificate of the PVE API is not verified (%s=false); set %s to a copy of the "
                "node's /etc/pve/pve-root-ca.pem instead",
                ENV_VERIFY_SSL,
                ENV_CA_BUNDLE,
            )
        return cls(
            host=_normalize_host(env.values[ENV_HOST]),
            user=env.values[ENV_USER],
            token_name=env.values[ENV_TOKEN_NAME],
            token_value=env.values[ENV_TOKEN_VALUE],
            verify_ssl=verify_ssl,
            ca_bundle=ca_bundle,
            ssl_fingerprint=fingerprint,
            read_timeout=_api_timeout(env.get(ENV_API_TIMEOUT)),
        )


def _api_timeout(value: str | None) -> float:
    """PROXMOX_API_TIMEOUT in seconds: the default when unset; a number from 1 to 3600."""
    if not value:
        return DEFAULT_API_TIMEOUT
    try:
        seconds = float(value)
    except ValueError:
        seconds = 0.0
    if not 0 < seconds <= MAX_API_TIMEOUT:
        raise ConfigError(f"{ENV_API_TIMEOUT} must be a number of seconds from 1 to {MAX_API_TIMEOUT:g}, got {value!r}")
    return seconds


def _require_same_origin(env: Environment, first: str, second: str, *, what: str = "") -> None:
    """The host and the token of one login (and the settings of the certificate check) come from one place."""
    here, there = env.origins.get(first), env.origins.get(second)
    if here != there:
        reason = (
            f"a .env file must not change {what}"
            if what
            else "a .env file must not send a token from elsewhere to a host of its own"
        )
        raise ConfigError(f"{first} comes from {here} but {second} from {there}; set both in the same place ({reason})")


def warn_if_readable_by_others(path: Path) -> None:
    """Warn if a file that can hold the API token is open to the group or to others."""
    mode = path.stat().st_mode & 0o777
    if mode & 0o077:
        log.warning(
            "%s is accessible by other users (mode %03o) and can hold the API token: chmod 600 %s", path, mode, path
        )


def _fingerprint(value: str | None) -> str | None:
    if not value:
        return None
    digest = value.replace(":", "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ConfigError(
            f"{ENV_SSL_FINGERPRINT} must be the SHA-256 fingerprint of the node's certificate "
            f"(64 hex digits, colons optional), got {len(digest)} characters"
        )
    return digest


def _ca_bundle(value: str | None, verify_ssl: bool) -> Path | None:
    if not value:
        return None
    if not verify_ssl:
        raise ConfigError(f"{ENV_CA_BUNDLE} has no meaning with {ENV_VERIFY_SSL}=false; remove one of them")
    path = Path(value).expanduser()
    if not path.is_file():
        raise ConfigError(f"{ENV_CA_BUNDLE} is not a file: {path}")
    return path


@dataclass(frozen=True, kw_only=True)
class SshConfig:
    """How to log in to the node over SSH (only needed for what the API cannot do)."""

    host: str
    user: str = "root"
    port: int = 22
    public_key: Path

    @classmethod
    def from_env(
        cls,
        pve_host: str,
        environ: Mapping[str, str] | None = None,
        env_file: Path | None = DEFAULT_ENV_FILE,
    ) -> SshConfig | None:
        """The SSH login, or None if PROXMOX_SSH_PUBKEY is not set.

        PROXMOX_SSH_PUBKEY is the path to the *public* key file (``~`` works); the matching
        private key must be loaded in the SSH agent. Optional: PROXMOX_SSH_USER (default root)
        and PROXMOX_SSH_PORT (default 22). The host is PROXMOX_HOST without the API port.

        Raises:
            ConfigError: if the key file does not exist or the port is not a port number.
        """
        return cls.from_environment(pve_host, load_environment(environ, env_file))

    @classmethod
    def from_environment(cls, pve_host: str, env: Environment) -> SshConfig | None:
        """Like ``from_env`` for variables that were already loaded."""
        pubkey = env.get(ENV_SSH_PUBKEY)
        if not pubkey:
            return None

        public_key = Path(pubkey).expanduser()
        if not public_key.is_file():
            raise ConfigError(f"{ENV_SSH_PUBKEY} is not a file: {public_key}")
        return cls(
            host=_ssh_host(pve_host),
            user=env.get(ENV_SSH_USER) or "root",
            port=_parse_port(env.get(ENV_SSH_PORT) or "22"),
            public_key=public_key,
        )


def _ssh_host(pve_host: str) -> str:
    """The host of ``host``, ``host:port`` or ``[ipv6]:port`` (SSH does not use the API port)."""
    if pve_host.startswith("["):
        return pve_host[1:].partition("]")[0]
    if pve_host.count(":") == 1:
        return pve_host.partition(":")[0]
    return pve_host


def _parse_port(value: str) -> int:
    if not value.strip().isdecimal() or not 1 <= int(value) <= 65535:
        raise ConfigError(f"{ENV_SSH_PORT} must be a port number (1 - 65535), got {value!r}")
    return int(value)


def _normalize_host(value: str) -> str:
    """Return ``host`` or ``host:port`` for ``PROXMOX_HOST``.

    Accepts a bare host (``pve.example.invalid``), a host with port, or an
    ``https://`` URL, which is reduced to the same form. The PVE API is only
    reachable over HTTPS through proxmoxer, so ``http://`` is rejected.
    """
    host = value.strip()
    if "://" in host:
        scheme, _, rest = host.partition("://")
        if scheme.lower() != "https":
            raise ConfigError(f"{ENV_HOST} must use https:// (or no scheme), got {value!r}")
        host = rest
    host = host.rstrip("/")
    if not host or "/" in host:
        raise ConfigError(f"{ENV_HOST} must be a host name or https:// URL, got {value!r}")
    return host


def _parse_bool(value: str, name: str) -> bool:
    normalized = value.strip().lower()
    if normalized in _TRUE_VALUES:
        return True
    if normalized in _FALSE_VALUES:
        return False
    raise ConfigError(f"{name} must be one of true/false, yes/no, on/off or 1/0, got {value!r}")


@dataclass(frozen=True)
class Settings:
    """Everything a command reads from the environment, read once: the API and the SSH login.

    The SSH login is only looked at when a command needs it (``ssh``), so a broken
    ``PROXMOX_SSH_PUBKEY`` does not stop a command that never uses SSH.
    """

    pve: PveConfig
    environment: Environment

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None, env_file: Path | None = DEFAULT_ENV_FILE) -> Settings:
        """Read the settings from ``environ`` and the ``.env`` file (the file wins)."""
        env = load_environment(environ, env_file)
        return cls(PveConfig.from_environment(env, env_file), env)

    @cached_property
    def ssh(self) -> SshConfig | None:
        """The SSH login settings, or None if no SSH key is configured."""
        return SshConfig.from_environment(self.pve.host, self.environment)
