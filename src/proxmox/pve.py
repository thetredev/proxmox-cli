"""The Proxmox VE API client (proxmoxer), and the shape of it that the rest of the code uses.

Code takes an ``Api``: anything that is called with a path and returns a ``Resource`` with
``get``/``post``/``put``/``delete``. That is what proxmoxer's ``ProxmoxAPI`` does, and what the
fakes of the test suite do. ``create_client`` wraps the real client so that every call is logged
at debug level (``-v``), with secrets hidden.
"""

import logging
import time
from collections.abc import Callable, Mapping
from typing import Any, Protocol

lazy import requests
lazy from proxmoxer import ProxmoxAPI, ResourceException
lazy from requests.adapters import DEFAULT_POOLSIZE, HTTPAdapter

from proxmox.config import ConfigError, PveConfig
from proxmox.report import redact
from proxmox.usage import Usage
from proxmox.usage import current as current_usage

log = logging.getLogger(__name__)

CONNECT_TIMEOUT = 10.0  # seconds to connect to the node; the read timeout is the configured one (PROXMOX_API_TIMEOUT)
GET_ATTEMPTS = 3  # a read that fails for a moment (no answer, a server error) is tried this many times in all
GET_PAUSE = 1.0  # seconds before the second try of a read; the pause doubles for each further try


class UnknownOutcome(Exception):
    """A change was sent to the node, but no answer came: it may or may not have taken effect."""


class Resource(Protocol):
    """One API path: ``api("nodes/pve/lxc/100/config")``."""

    def get(self, **params: Any) -> Any:
        """GET the resource."""
        ...

    def post(self, **params: Any) -> Any:
        """POST to the resource."""
        ...

    def put(self, **params: Any) -> Any:
        """PUT to the resource."""
        ...

    def delete(self, **params: Any) -> Any:
        """DELETE the resource."""
        ...


class Api(Protocol):
    """The API client: called with a path relative to ``/api2/json``."""

    def __call__(self, path: str) -> Resource:
        """The resource at ``path``."""
        ...


class LoggedApi:
    """An API client whose calls are logged (method, path, parameters without secrets, time).

    Reads that fail for a moment are tried again (``GET_ATTEMPTS``, ``sleep`` between the tries); a change that
    got no answer raises ``UnknownOutcome``, which is never repeated here.
    """

    def __init__(self, client: Any, *, sleep: Callable[[float], None] = time.sleep) -> None:
        """Wrap the proxmoxer ``client``; ``sleep`` is the pause between the tries of a read."""
        self._client = client
        self._sleep = sleep
        self._usage = current_usage()  # the command's usage, if it collects one (proxmox.usage)

    def __call__(self, path: str) -> LoggedResource:
        """The resource at ``path``, with its calls logged."""
        return LoggedResource(self._client(path), path, sleep=self._sleep, usage=self._usage)

    def __getattr__(self, name: str) -> Any:  # client.version, ... as proxmoxer has them
        """Anything else is the wrapped client's."""
        return getattr(self._client, name)


class LoggedResource:
    """A resource whose calls are written to the debug log."""

    def __init__(
        self, resource: Any, path: str, *, sleep: Callable[[float], None] = time.sleep, usage: Usage | None = None
    ) -> None:
        """Wrap ``resource``, which lives at ``path``; ``usage`` counts the calls (None: not counted)."""
        self._resource = resource
        self._path = path
        self._sleep = sleep
        self._usage = usage

    def get(self, **params: Any) -> Any:
        """GET, logged; tried again while it fails transiently (see ``is_transient``)."""
        pause, attempt = GET_PAUSE, 1
        while True:
            try:
                return self._call("GET", self._resource.get, params)
            except Exception as exc:
                if attempt >= GET_ATTEMPTS or not is_transient(exc):
                    raise
                log.info("reading %s failed (try %d of %d): %s", self._path, attempt, GET_ATTEMPTS, exc)
                self._sleep(pause)
                pause, attempt = pause * 2, attempt + 1

    def post(self, **params: Any) -> Any:
        """POST, logged."""
        return self._change("POST", self._resource.post, params)

    def put(self, **params: Any) -> Any:
        """PUT, logged."""
        return self._change("PUT", self._resource.put, params)

    def delete(self, **params: Any) -> Any:
        """DELETE, logged."""
        return self._change("DELETE", self._resource.delete, params)

    def _change(self, method: str, call: Callable[..., Any], params: Mapping[str, Any]) -> Any:
        try:
            return self._call(method, call, params)
        except Exception as exc:
            if not _no_answer(exc):
                raise
            raise UnknownOutcome(
                f"{method} {self._path} got no answer ({type(exc).__name__}): it may or may not have taken effect; "
                "check the state of the guest before repeating the command"
            ) from exc

    def _call(self, method: str, call: Callable[..., Any], params: Mapping[str, Any]) -> Any:
        started = time.monotonic()
        try:
            result = call(**params)
        except Exception as exc:
            shown = redact(dict(params))
            log.debug("api %s %s %s failed after %.2f s: %s", method, self._path, shown, _since(started), exc)
            raise
        else:
            log.debug("api %s %s %s (%.2f s)", method, self._path, redact(dict(params)), _since(started))
            return result
        finally:
            if self._usage is not None:
                self._usage.request(_since(started), write=method != "GET")


def is_transient(exc: Exception) -> bool:
    """Whether a failed call may work if it is tried again: no answer, or a server error (not a refusal)."""
    if isinstance(exc, ResourceException):
        return exc.status_code >= 500
    return _no_answer(exc)


def _no_answer(exc: Exception) -> bool:
    """A transport failure (no connection, a timeout, a broken connection), not an answer from the node."""
    return isinstance(exc, requests.RequestException)


def _since(started: float) -> float:
    return time.monotonic() - started


def create_client(config: PveConfig) -> LoggedApi:
    """Create an API client authenticated with the configured API token."""
    api = ProxmoxAPI(
        config.host,
        user=config.user,
        token_name=config.token_name,
        token_value=config.token_value,
        verify_ssl=config.verify,  # a bool, or the path of a CA bundle (passed on to requests)
        timeout=(CONNECT_TIMEOUT, config.read_timeout),  # requests takes (connect, read); proxmoxer's default is 5
    )
    if config.ssl_fingerprint is not None:
        _pin_fingerprint(api, config.ssl_fingerprint)
    return LoggedApi(api)


def _pin_fingerprint(api: Any, fingerprint: str) -> None:
    """Also check the certificate of every connection against the fingerprint (urllib3's ``assert_fingerprint``)."""
    adapter = HTTPAdapter()
    adapter.init_poolmanager(DEFAULT_POOLSIZE, DEFAULT_POOLSIZE, assert_fingerprint=fingerprint)
    # proxmoxer keeps its requests session in its (private) store. If a new version keeps it elsewhere, the pin
    # would silently be lost, so the result is looked at: no pin, no connection.
    try:
        session = api._store["session"]
        session.mount("https://", adapter)
        pinned = session.get_adapter("https://pinned.invalid").poolmanager.connection_pool_kw.get("assert_fingerprint")
    except (AttributeError, KeyError, TypeError) as exc:
        raise ConfigError(
            "cannot pin the certificate (PROXMOX_SSL_FINGERPRINT): "
            f"this version of proxmoxer is not supported ({exc!r})"
        ) from exc
    if pinned != fingerprint:
        raise ConfigError("cannot pin the certificate (PROXMOX_SSL_FINGERPRINT): the pin did not take effect")


def get_version(client: Any) -> str:
    """Return the running Proxmox VE version, e.g. ``"8.2.4"``."""
    response = client.version.get()
    return str(response["version"])
