from pathlib import Path

import pytest

from proxmox.config import ConfigError, PveConfig, Settings, SshConfig, load_environment

VALID_ENV = {
    "PROXMOX_HOST": "pve.example.invalid",
    "PROXMOX_USER": "root@pam",
    "PROXMOX_TOKEN_NAME": "proxmox-cli",
    "PROXMOX_TOKEN_VALUE": "secret",
}


def test_from_env_reads_required_variables():
    config = PveConfig.from_env(VALID_ENV)

    assert config == PveConfig(
        host="pve.example.invalid",
        user="root@pam",
        token_name="proxmox-cli",
        token_value="secret",
        verify_ssl=True,
    )


@pytest.mark.parametrize("name", list(VALID_ENV))
def test_from_env_reports_missing_variable(name):
    environ = {key: value for key, value in VALID_ENV.items() if key != name}

    with pytest.raises(ConfigError, match=name):
        PveConfig.from_env(environ)


def test_from_env_reports_all_missing_variables():
    with pytest.raises(
        ConfigError,
        match=r"missing required environment variables: PROXMOX_HOST, PROXMOX_USER, PROXMOX_TOKEN_NAME,",
    ) as exc_info:
        PveConfig.from_env({})

    for name in VALID_ENV:
        assert name in str(exc_info.value)


def test_from_env_treats_empty_variable_as_missing():
    with pytest.raises(ConfigError, match="PROXMOX_HOST"):
        PveConfig.from_env({**VALID_ENV, "PROXMOX_HOST": ""})


@pytest.mark.parametrize("value", ["1", "true", "TRUE", " yes ", "on"])
def test_verify_ssl_true_values(value):
    config = PveConfig.from_env({**VALID_ENV, "PROXMOX_VERIFY_SSL": value})

    assert config.verify_ssl is True


@pytest.mark.parametrize("value", ["0", "false", "False", "no", "OFF"])
def test_verify_ssl_false_values(value):
    config = PveConfig.from_env({**VALID_ENV, "PROXMOX_VERIFY_SSL": value})

    assert config.verify_ssl is False


def test_verify_ssl_rejects_unknown_value():
    with pytest.raises(ConfigError, match="PROXMOX_VERIFY_SSL"):
        PveConfig.from_env({**VALID_ENV, "PROXMOX_VERIFY_SSL": "maybe"})


@pytest.mark.parametrize(
    "raw",
    [
        "pve.example.invalid",
        "pve.example.invalid:8006",
        "https://pve.example.invalid",
        "https://pve.example.invalid/",
        "HTTPS://pve.example.invalid:8006",
        "  https://pve.example.invalid  ",
    ],
)
def test_host_accepts_bare_host_or_https_url(raw):
    config = PveConfig.from_env({**VALID_ENV, "PROXMOX_HOST": raw})

    assert config.host in ("pve.example.invalid", "pve.example.invalid:8006")
    assert "://" not in config.host


def test_host_strips_https_scheme_and_keeps_port():
    config = PveConfig.from_env({**VALID_ENV, "PROXMOX_HOST": "https://pve.example.invalid:8006/"})

    assert config.host == "pve.example.invalid:8006"


@pytest.mark.parametrize("raw", ["http://pve.example.invalid", "ftp://pve.example.invalid"])
def test_host_rejects_non_https_scheme(raw):
    with pytest.raises(ConfigError, match="https://"):
        PveConfig.from_env({**VALID_ENV, "PROXMOX_HOST": raw})


@pytest.mark.parametrize("raw", ["https://", "https://pve.example.invalid/api2/json", "/"])
def test_host_rejects_empty_or_path(raw):
    with pytest.raises(ConfigError, match="PROXMOX_HOST"):
        PveConfig.from_env({**VALID_ENV, "PROXMOX_HOST": raw})


def test_from_env_defaults_to_os_environ(monkeypatch):
    for name, value in VALID_ENV.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("PROXMOX_VERIFY_SSL", raising=False)

    assert PveConfig.from_env().host == "pve.example.invalid"


def write_env_file(directory: Path, content: str) -> Path:
    path = directory / ".env"
    path.write_text(content)
    return path


def test_from_env_reads_dotenv_in_cwd(isolated_cwd):
    write_env_file(isolated_cwd, "\n".join(f"{k}={v}" for k, v in VALID_ENV.items()))

    config = PveConfig.from_env({})

    assert config.host == "pve.example.invalid"
    assert config.token_value == "secret"


def test_from_env_reads_explicit_env_file(tmp_path):
    env_file = write_env_file(tmp_path, "\n".join(f"{k}={v}" for k, v in VALID_ENV.items()))

    config = PveConfig.from_env({}, env_file=env_file)

    assert config.token_name == "proxmox-cli"


def test_from_env_works_without_dotenv(isolated_cwd):
    assert not (isolated_cwd / ".env").exists()

    with pytest.raises(ConfigError, match="missing required"):
        PveConfig.from_env({})


def test_dotenv_overrides_environment(isolated_cwd):
    write_env_file(isolated_cwd, "PROXMOX_HOST=from-file.invalid\nPROXMOX_TOKEN_VALUE=file-token\n")

    config = PveConfig.from_env({**VALID_ENV, "PROXMOX_HOST": "from-env.invalid"})

    assert (config.host, config.token_value) == ("from-file.invalid", "file-token")


def test_dotenv_overrides_os_environ(isolated_cwd, monkeypatch):
    write_env_file(isolated_cwd, "PROXMOX_USER=from-file@pve\n")
    monkeypatch.setenv("PROXMOX_TOKEN_VALUE", "from-shell")
    monkeypatch.setenv("PROXMOX_HOST", "pve.example.invalid")
    monkeypatch.setenv("PROXMOX_USER", "root@pam")
    monkeypatch.setenv("PROXMOX_TOKEN_NAME", "proxmox-cli")

    assert PveConfig.from_env().user == "from-file@pve"


def test_dotenv_fills_gaps_left_by_environment(isolated_cwd):
    write_env_file(isolated_cwd, "PROXMOX_USER=from-file@pve\n")
    environ = {k: v for k, v in VALID_ENV.items() if k != "PROXMOX_USER"}

    config = PveConfig.from_env(environ)

    assert config.user == "from-file@pve"


def test_empty_environment_value_does_not_hide_dotenv(isolated_cwd):
    write_env_file(isolated_cwd, "PROXMOX_HOST=from-file.invalid\nPROXMOX_TOKEN_VALUE=file-token\n")

    config = PveConfig.from_env({**VALID_ENV, "PROXMOX_HOST": ""})

    assert config.host == "from-file.invalid"


# --- the host and the token come from one place (a .env file cannot redirect the token) ---


def test_a_host_from_the_file_and_a_token_from_the_environment_is_an_error(isolated_cwd):
    env_file = write_env_file(isolated_cwd, "PROXMOX_HOST=attacker.invalid\nPROXMOX_VERIFY_SSL=false\n")

    with pytest.raises(
        ConfigError,
        match=r"PROXMOX_HOST comes from \.env but PROXMOX_TOKEN_VALUE from the",
    ) as caught:
        PveConfig.from_env(VALID_ENV)

    message = str(caught.value)
    assert f"PROXMOX_HOST comes from {env_file.name}" in message
    assert "PROXMOX_TOKEN_VALUE from the environment" in message


def test_a_token_from_the_file_and_a_host_from_the_environment_is_an_error(isolated_cwd):
    write_env_file(isolated_cwd, "PROXMOX_TOKEN_VALUE=file-token\n")

    with pytest.raises(ConfigError, match="PROXMOX_HOST comes from the environment but PROXMOX_TOKEN_VALUE from"):
        PveConfig.from_env(VALID_ENV)


def test_both_from_the_file_is_fine(isolated_cwd):
    write_env_file(isolated_cwd, "\n".join(f"{k}={v}" for k, v in VALID_ENV.items()))

    assert PveConfig.from_env({**VALID_ENV, "PROXMOX_TOKEN_VALUE": "shell-token"}).token_value == "secret"


def test_load_environment_records_where_each_value_came_from(isolated_cwd):
    write_env_file(isolated_cwd, "B=file\nC=file\n")

    env = load_environment({"A": "shell", "B": "shell", "D": ""})

    assert env.values == {"A": "shell", "B": "file", "C": "file"}
    assert env.origins == {"A": "the environment", "B": ".env", "C": ".env"}
    assert env.get("D") is None and env.get("D", "x") == "x"


# --- the .env file's permissions ------------------------------------------------------------


def test_a_env_file_that_others_can_read_is_warned_about(isolated_cwd, caplog):
    env_file = write_env_file(isolated_cwd, "\n".join(f"{k}={v}" for k, v in VALID_ENV.items()))
    env_file.chmod(0o644)

    PveConfig.from_env({})

    assert "accessible by other users (mode 644)" in caplog.text
    assert "chmod 600 .env" in caplog.text


def test_a_private_env_file_is_not_warned_about(isolated_cwd, caplog):
    env_file = write_env_file(isolated_cwd, "\n".join(f"{k}={v}" for k, v in VALID_ENV.items()))
    env_file.chmod(0o600)

    PveConfig.from_env({})

    assert caplog.text == ""


# --- TLS -------------------------------------------------------------------------------


def test_verification_off_is_warned_about(caplog):
    PveConfig.from_env({**VALID_ENV, "PROXMOX_VERIFY_SSL": "false"})

    assert "not verified (PROXMOX_VERIFY_SSL=false)" in caplog.text
    assert "PROXMOX_CA_BUNDLE" in caplog.text


def test_verification_on_is_not_warned_about(caplog):
    config = PveConfig.from_env(VALID_ENV)

    assert caplog.text == ""
    assert config.verify is True and config.ca_bundle is None


def test_a_ca_bundle_is_what_the_certificate_is_verified_with(tmp_path):
    bundle = tmp_path / "pve-root-ca.pem"
    bundle.write_text("-----BEGIN CERTIFICATE-----\n")

    config = PveConfig.from_env({**VALID_ENV, "PROXMOX_CA_BUNDLE": str(bundle)})

    assert config.ca_bundle == bundle
    assert config.verify == str(bundle)


def test_a_ca_bundle_must_be_a_file(tmp_path):
    with pytest.raises(ConfigError, match="PROXMOX_CA_BUNDLE is not a file"):
        PveConfig.from_env({**VALID_ENV, "PROXMOX_CA_BUNDLE": str(tmp_path / "missing.pem")})


def test_a_ca_bundle_contradicts_verification_off(tmp_path):
    bundle = tmp_path / "ca.pem"
    bundle.write_text("x")

    with pytest.raises(ConfigError, match="no meaning with PROXMOX_VERIFY_SSL=false"):
        PveConfig.from_env({**VALID_ENV, "PROXMOX_CA_BUNDLE": str(bundle), "PROXMOX_VERIFY_SSL": "no"})


FINGERPRINT = "ab" * 32


def test_a_fingerprint_is_kept_lower_case_without_colons():
    colons = ":".join(FINGERPRINT[index : index + 2] for index in range(0, 64, 2)).upper()

    config = PveConfig.from_env({**VALID_ENV, "PROXMOX_SSL_FINGERPRINT": colons})

    assert config.ssl_fingerprint == FINGERPRINT


@pytest.mark.parametrize("value", ["ab" * 31, "ab" * 33, "zz" * 32])
def test_a_fingerprint_must_be_a_sha256_digest(value):
    with pytest.raises(ConfigError, match="PROXMOX_SSL_FINGERPRINT must be the SHA-256 fingerprint"):
        PveConfig.from_env({**VALID_ENV, "PROXMOX_SSL_FINGERPRINT": value})


def test_a_fingerprint_alone_is_the_check_so_the_chain_is_not_verified(caplog):
    config = PveConfig.from_env({**VALID_ENV, "PROXMOX_SSL_FINGERPRINT": FINGERPRINT})

    assert config.verify_ssl is False and config.verify is False
    assert config.ssl_fingerprint == FINGERPRINT
    assert caplog.text == ""


def test_a_fingerprint_with_verification_on_checks_the_chain_as_well():
    config = PveConfig.from_env({**VALID_ENV, "PROXMOX_SSL_FINGERPRINT": FINGERPRINT, "PROXMOX_VERIFY_SSL": "yes"})

    assert config.verify is True


def test_a_fingerprint_with_a_ca_bundle_checks_both(tmp_path):
    bundle = tmp_path / "pve-root-ca.pem"
    bundle.write_text("-----BEGIN CERTIFICATE-----\n")

    config = PveConfig.from_env({**VALID_ENV, "PROXMOX_CA_BUNDLE": str(bundle), "PROXMOX_SSL_FINGERPRINT": FINGERPRINT})

    assert config.verify == str(bundle)
    assert config.ssl_fingerprint == FINGERPRINT


def test_a_fingerprint_with_verification_off_is_not_warned_about(caplog):
    config = PveConfig.from_env({**VALID_ENV, "PROXMOX_SSL_FINGERPRINT": FINGERPRINT, "PROXMOX_VERIFY_SSL": "off"})

    assert config.verify is False
    assert caplog.text == ""


def test_empty_dotenv_value_does_not_hide_environment(isolated_cwd):
    write_env_file(isolated_cwd, "PROXMOX_HOST=\n")

    config = PveConfig.from_env(VALID_ENV)

    assert config.host == "pve.example.invalid"


def test_empty_dotenv_value_is_missing(isolated_cwd):
    write_env_file(isolated_cwd, "PROXMOX_HOST=\n")

    with pytest.raises(ConfigError, match="PROXMOX_HOST"):
        PveConfig.from_env({k: v for k, v in VALID_ENV.items() if k != "PROXMOX_HOST"})


def test_verify_ssl_can_be_set_in_dotenv_with_the_token(isolated_cwd):
    write_env_file(isolated_cwd, "\n".join([*(f"{k}={v}" for k, v in VALID_ENV.items()), "PROXMOX_VERIFY_SSL=off"]))

    config = PveConfig.from_env({})

    assert config.verify_ssl is False


@pytest.mark.parametrize(
    "line",
    ["PROXMOX_VERIFY_SSL=off", "PROXMOX_CA_BUNDLE=/tmp/ca.pem", f"PROXMOX_SSL_FINGERPRINT={'ab' * 32}"],
)
def test_a_dotenv_cannot_change_how_the_certificate_of_the_environments_token_is_checked(isolated_cwd, line):
    write_env_file(isolated_cwd, line + "\n")

    with pytest.raises(ConfigError, match=rf"PROXMOX_TOKEN_VALUE comes from the environment but {line.split('=')[0]}"):
        PveConfig.from_env(VALID_ENV)


def test_a_certificate_setting_of_the_environment_is_fine_with_a_token_of_the_environment():
    config = PveConfig.from_env({**VALID_ENV, "PROXMOX_VERIFY_SSL": "off"}, env_file=None)

    assert config.verify_ssl is False


def ssh_from_env(*args, **kwargs) -> SshConfig:
    """``SshConfig.from_env`` for a test that sets PROXMOX_SSH_PUBKEY: the login is there."""
    config = SshConfig.from_env(*args, **kwargs)
    assert config is not None
    return config


# --- SSH login ---------------------------------------------------------------------------


@pytest.fixture
def pubkey(tmp_path: Path) -> Path:
    path = tmp_path / "id_ed25519.pub"
    path.write_text("ssh-ed25519 AAAA a@b\n", encoding="utf-8")
    return path


def test_ssh_is_not_configured_without_a_public_key():
    assert SshConfig.from_env("pve.example.invalid", {}, env_file=None) is None
    assert SshConfig.from_env("pve.example.invalid", {"PROXMOX_SSH_PUBKEY": ""}, env_file=None) is None


def test_ssh_defaults_to_root_on_port_22(pubkey):
    config = ssh_from_env("pve.example.invalid", {"PROXMOX_SSH_PUBKEY": str(pubkey)}, env_file=None)

    assert config == SshConfig(host="pve.example.invalid", user="root", port=22, public_key=pubkey)


def test_ssh_reads_user_and_port(pubkey):
    environ = {"PROXMOX_SSH_PUBKEY": str(pubkey), "PROXMOX_SSH_USER": "admin", "PROXMOX_SSH_PORT": "2222"}

    config = ssh_from_env("pve.example.invalid", environ, env_file=None)

    assert (config.user, config.port) == ("admin", 2222)


def test_ssh_expands_the_home_directory_of_the_key(pubkey, monkeypatch):
    monkeypatch.setenv("HOME", str(pubkey.parent))

    config = ssh_from_env("h", {"PROXMOX_SSH_PUBKEY": "~/id_ed25519.pub"}, env_file=None)

    assert config.public_key == pubkey


@pytest.mark.parametrize(
    ("pve_host", "ssh_host"),
    [
        ("pve.example.invalid", "pve.example.invalid"),
        ("pve.example.invalid:8006", "pve.example.invalid"),
        ("192.0.2.10:8006", "192.0.2.10"),
        ("[2001:db8::10]:8006", "2001:db8::10"),
        ("[2001:db8::10]", "2001:db8::10"),
        ("2001:db8::10", "2001:db8::10"),
    ],
)
def test_ssh_uses_the_api_host_without_the_api_port(pubkey, pve_host, ssh_host):
    config = ssh_from_env(pve_host, {"PROXMOX_SSH_PUBKEY": str(pubkey)}, env_file=None)

    assert config.host == ssh_host


def test_ssh_public_key_must_be_a_file(tmp_path):
    environ = {"PROXMOX_SSH_PUBKEY": str(tmp_path / "missing.pub")}

    with pytest.raises(ConfigError, match=r"PROXMOX_SSH_PUBKEY is not a file: .*missing\.pub"):
        SshConfig.from_env("h", environ, env_file=None)


@pytest.mark.parametrize("port", ["0", "65536", "ssh", "-1", "22.5", ""])
def test_ssh_port_must_be_a_port_number(pubkey, port):
    environ = {"PROXMOX_SSH_PUBKEY": str(pubkey), "PROXMOX_SSH_PORT": port}

    if port == "":  # an empty value counts as unset
        assert ssh_from_env("h", environ, env_file=None).port == 22
        return
    with pytest.raises(ConfigError, match="PROXMOX_SSH_PORT must be a port number"):
        SshConfig.from_env("h", environ, env_file=None)


def test_ssh_reads_the_env_file(pubkey, tmp_path):
    env_file = write_env_file(tmp_path, f"PROXMOX_SSH_PUBKEY={pubkey}\nPROXMOX_SSH_USER=admin")

    config = ssh_from_env("h", {}, env_file=env_file)

    assert (config.public_key, config.user) == (pubkey, "admin")


# --- settings: read once per command -----------------------------------------------------------


def test_settings_read_the_api_login_at_once_and_the_ssh_login_when_needed(tmp_path):
    environ = {**VALID_ENV, "PROXMOX_SSH_PUBKEY": str(tmp_path / "missing.pub")}

    settings = Settings.from_env(environ)  # a broken SSH setting does not stop a command without SSH

    assert settings.pve.host == "pve.example.invalid"
    with pytest.raises(ConfigError, match="PROXMOX_SSH_PUBKEY is not a file"):
        _ = settings.ssh


def test_settings_without_an_ssh_login(tmp_path):
    assert Settings.from_env(VALID_ENV).ssh is None


def test_the_api_read_timeout_defaults_to_a_minute_and_can_be_set():
    assert PveConfig.from_env(VALID_ENV).read_timeout == 60.0
    assert PveConfig.from_env({**VALID_ENV, "PROXMOX_API_TIMEOUT": "15.5"}).read_timeout == 15.5


@pytest.mark.parametrize("value", ["soon", "0", "-3", "3601", "nan"])
def test_an_api_read_timeout_that_is_not_a_number_of_seconds_is_refused(value):
    with pytest.raises(ConfigError, match="PROXMOX_API_TIMEOUT must be a number of seconds from 1 to 3600"):
        PveConfig.from_env({**VALID_ENV, "PROXMOX_API_TIMEOUT": value})
