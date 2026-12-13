import pytest
import requests
from proxmoxer import ResourceException

from fake_pve import FakeApi
from proxmox import pve, usage
from proxmox.config import ConfigError, PveConfig
from proxmox.pve import LoggedApi, UnknownOutcome, create_client, get_version, is_transient


def make_config(verify_ssl: bool = True) -> PveConfig:
    return PveConfig(
        host="pve.example.invalid",
        user="root@pam",
        token_name="proxmox-cli",
        token_value="secret",
        verify_ssl=verify_ssl,
    )


def test_create_client_passes_token_credentials(fake_proxmox_api):
    client = create_client(make_config(verify_ssl=False))

    real = fake_proxmox_api.instances[0]
    assert isinstance(client, LoggedApi) and client._client is real
    assert client.host == "pve.example.invalid"  # attributes of the real client are passed through
    assert real.kwargs == {
        "user": "root@pam",
        "token_name": "proxmox-cli",
        "token_value": "secret",
        "verify_ssl": False,
        "timeout": (pve.CONNECT_TIMEOUT, 60.0),  # (connect, read): requests' own timeout is what proxmoxer passes on
    }


def test_create_client_verifies_with_the_ca_bundle(fake_proxmox_api, tmp_path):
    config = PveConfig(host="h", user="u", token_name="t", token_value="v", ca_bundle=tmp_path / "ca.pem")

    create_client(config)

    assert fake_proxmox_api.instances[0].kwargs["verify_ssl"] == str(tmp_path / "ca.pem")


def test_create_client_pins_the_fingerprint_on_every_connection(fake_proxmox_api):
    fingerprint = "ab" * 32
    config = PveConfig(host="h", user="u", token_name="t", token_value="v", ssl_fingerprint=fingerprint)

    create_client(config)

    session = fake_proxmox_api.instances[0]._store["session"]
    assert session.get_adapter("https://h:8006").poolmanager.connection_pool_kw["assert_fingerprint"] == fingerprint


def test_create_client_without_a_fingerprint_pins_nothing(fake_proxmox_api):
    create_client(make_config())

    session = fake_proxmox_api.instances[0]._store["session"]
    assert "assert_fingerprint" not in session.get_adapter("https://pve.example.invalid").poolmanager.connection_pool_kw


def test_every_api_call_is_logged_without_secrets(caplog):
    caplog.set_level("DEBUG", logger="proxmox")
    api = LoggedApi(FakeApi({"nodes": [{"node": "pve"}], "POST nodes/pve/lxc": "UPID:x"}))

    assert api("nodes").get() == [{"node": "pve"}]
    assert api("nodes/pve/lxc").post(vmid=100, password="hunter22") == "UPID:x"
    api("nodes/pve/lxc/100/config").put(cores=1)
    api("nodes/pve/lxc/100").delete()
    with pytest.raises(ResourceException, match=r"404 Not Found: no such path: missing"):
        api("missing").get()

    assert "api GET nodes {}" in caplog.text
    assert "api POST nodes/pve/lxc {'vmid': 100, 'password': '(sensitive)'}" in caplog.text
    assert "api PUT nodes/pve/lxc/100/config {'cores': 1}" in caplog.text
    assert "api DELETE nodes/pve/lxc/100 {}" in caplog.text
    assert "api GET missing {} failed after" in caplog.text
    assert "hunter22" not in caplog.text


def test_get_version_returns_version_string(fake_proxmox_api):
    client = create_client(make_config())

    assert get_version(client) == "8.2.4"


def test_get_version_propagates_api_errors(fake_proxmox_api):
    fake_proxmox_api.error = ResourceException(403, "Forbidden", "invalid token")
    client = create_client(make_config())

    with pytest.raises(ResourceException, match="Forbidden"):
        get_version(client)


def test_tests_cannot_create_a_real_api_client():
    from proxmox.config import PveConfig

    config = PveConfig(host="h", user="u", token_name="t", token_value="v")

    with pytest.raises(AssertionError, match="real Proxmox API client"):
        create_client(config)


def test_a_pin_that_does_not_take_effect_is_an_error_and_not_a_silent_loss(fake_proxmox_api, monkeypatch):
    class Sessionless(fake_proxmox_api):
        def __init__(self, host, **kwargs):
            super().__init__(host, **kwargs)
            self._store = {}  # a proxmoxer that keeps its session somewhere else

    monkeypatch.setattr(pve, "ProxmoxAPI", Sessionless)
    config = PveConfig(host="h", user="u", token_name="t", token_value="v", ssl_fingerprint="ab" * 32)

    with pytest.raises(ConfigError, match=r"cannot pin the certificate .*not supported"):
        pve.create_client(config)


def test_a_session_that_ignores_the_pin_is_an_error(fake_proxmox_api, monkeypatch):
    class Ignoring(fake_proxmox_api):
        def __init__(self, host, **kwargs):
            super().__init__(host, **kwargs)
            session = self._store["session"]
            session.mount = lambda *_: None  # the adapter is never installed

    monkeypatch.setattr(pve, "ProxmoxAPI", Ignoring)
    config = PveConfig(host="h", user="u", token_name="t", token_value="v", ssl_fingerprint="ab" * 32)

    with pytest.raises(ConfigError, match="the pin did not take effect"):
        pve.create_client(config)


# --- timeouts and retries -------------------------------------------------------------


def answers(*failures, then="answer"):
    """A response that raises each of ``failures`` in turn, then gives ``then``."""
    queue = list(failures)

    def respond(**_params):
        if queue:
            raise queue.pop(0)
        return then

    return respond


def test_a_read_that_fails_for_a_moment_is_tried_again_with_a_growing_pause():
    pauses = []
    api = LoggedApi(
        FakeApi({"nodes": answers(requests.ReadTimeout("slow"), requests.ConnectionError("gone"))}), sleep=pauses.append
    )

    assert api("nodes").get() == "answer"
    assert pauses == [pve.GET_PAUSE, 2 * pve.GET_PAUSE]


def test_a_read_gives_up_after_its_tries_and_raises_the_last_error():
    pauses = []
    failures = [requests.ReadTimeout(str(number)) for number in range(pve.GET_ATTEMPTS)]
    api = LoggedApi(FakeApi({"nodes": answers(*failures)}), sleep=pauses.append)

    with pytest.raises(requests.ReadTimeout, match=str(pve.GET_ATTEMPTS - 1)):
        api("nodes").get()
    assert len(pauses) == pve.GET_ATTEMPTS - 1


@pytest.mark.parametrize(
    "error", [ResourceException(503, "Service Unavailable", "busy"), requests.ConnectionError("x")]
)
def test_is_transient_for_no_answer_and_server_errors(error):
    assert is_transient(error)


@pytest.mark.parametrize(
    "error", [ResourceException(404, "Not Found", "no"), ResourceException(400, "Bad", "no"), ValueError("x")]
)
def test_a_refusal_or_a_bug_is_not_transient(error):
    assert not is_transient(error)


def test_a_refused_read_is_not_tried_again():
    pauses = []
    api = LoggedApi(
        FakeApi({"nodes/pve/lxc/100/config": ResourceException(404, "Not Found", "no CT")}), sleep=pauses.append
    )

    with pytest.raises(ResourceException, match=r"404 Not Found: no CT"):
        api("nodes/pve/lxc/100/config").get()
    assert pauses == []


@pytest.mark.parametrize("method", ["post", "put", "delete"])
def test_a_change_without_an_answer_says_it_may_have_taken_effect_and_is_not_repeated(method):
    calls = []

    def respond(**_params):
        calls.append(1)
        raise requests.ReadTimeout("no answer")

    api = LoggedApi(
        FakeApi({f"{method.upper()} nodes/pve/lxc/100": respond}), sleep=lambda seconds: pytest.fail("no pause")
    )

    with pytest.raises(UnknownOutcome, match="may or may not have taken effect"):
        getattr(api("nodes/pve/lxc/100"), method)(vmid=100)
    assert calls == [1]


def test_a_change_the_node_refuses_keeps_its_error():
    api = LoggedApi(FakeApi({"POST nodes/pve/lxc/100/status/start": ResourceException(500, "E", "locked")}))

    with pytest.raises(ResourceException, match="locked"):
        api("nodes/pve/lxc/100/status/start").post()


def test_a_change_that_is_answered_returns_the_answer():
    api = LoggedApi(FakeApi({"POST nodes/pve/lxc": "UPID:x"}))

    assert api("nodes/pve/lxc").post(vmid=100) == "UPID:x"


def test_calls_are_counted_in_the_usage_of_the_command_that_made_the_client():
    with usage.collecting() as collected:
        api = LoggedApi(FakeApi({"nodes": [{"node": "pve"}], "POST nodes/pve/lxc": "UPID:x"}))
    api("nodes").get()
    api("nodes/pve/lxc").post(vmid=100)
    with pytest.raises(ResourceException):
        api("missing").get()  # a call that fails is a request too

    assert (collected.requests, collected.writes) == (3, 1)
    assert collected.api_seconds >= 0.0


def test_a_client_made_outside_a_command_counts_nothing():
    api = LoggedApi(FakeApi({"nodes": []}))
    assert api("nodes").get() == []
