import ast
from pathlib import Path

import pytest

from proxmox import cli
from proxmox.cli.parser import parse_arguments
from proxmox.config import ConfigError
from proxmox.ct import load_ct_config
from proxmox.scaffold import pyinfra_requirement, scaffold_ct, scaffold_vm
from proxmox.vm import load_vm_config


def test_the_new_definition_passes_validation(tmp_path):
    created = scaffold_ct("web-01", tmp_path)
    config = load_ct_config(tmp_path / "web-01.hcl")
    assert config["hostname"] == "web-01"
    assert [item.path for item in created] == [tmp_path / "web-01.hcl", tmp_path / "infra" / "deploy.py"]
    assert not any(item.kept for item in created)


def test_the_deploy_is_valid_python_and_names_the_command(tmp_path):
    scaffold_ct("web-01", tmp_path)
    text = (tmp_path / "infra" / "deploy.py").read_text(encoding="utf-8")
    ast.parse(text)
    assert "proxmox ct configure web-01.hcl --infra infra" in text
    assert "files.put(" in text


def test_the_hints_in_the_definition_name_the_files(tmp_path):
    scaffold_ct("a", tmp_path)
    text = (tmp_path / "a.hcl").read_text(encoding="utf-8")
    assert "CHANGE" in text and "proxmox ct validate a.hcl" in text and "infra/deploy.py" in text


def test_an_existing_definition_is_never_overwritten(tmp_path):
    (tmp_path / "web.hcl").write_text("mine", encoding="utf-8")
    with pytest.raises(ConfigError, match="already exists"):
        scaffold_ct("web", tmp_path)
    assert (tmp_path / "web.hcl").read_text(encoding="utf-8") == "mine"
    assert not (tmp_path / "infra").exists()


def test_an_existing_deploy_is_kept(tmp_path):
    (tmp_path / "infra").mkdir()
    (tmp_path / "infra" / "deploy.py").write_text("# mine\n", encoding="utf-8")
    created = scaffold_ct("web", tmp_path)
    assert created[1].kept
    assert (tmp_path / "infra" / "deploy.py").read_text(encoding="utf-8") == "# mine\n"


def test_two_cts_share_the_infra_directory(tmp_path):
    scaffold_ct("a", tmp_path)
    assert [item.kept for item in scaffold_ct("b", tmp_path)] == [False, True]


@pytest.mark.parametrize("name", ["", "-x", "a b", "a_b", "x" * 300])
def test_an_invalid_name_creates_nothing(tmp_path, name):
    with pytest.raises(ConfigError, match="hostname"):
        scaffold_ct(name, tmp_path)
    assert list(tmp_path.iterdir()) == []


# --- the command -------------------------------------------------------------------------------


def test_the_arguments():
    args = parse_arguments(["ct", "init", "--name", "web"])
    assert (args.run, args.name, args.kind, args.dir) == ("init", "web", "lxc", Path("."))
    args = parse_arguments(["ct", "init", "out", "-n", "web"])
    assert (args.dir, args.name) == (Path("out"), "web")


def test_the_name_is_required():
    with pytest.raises(SystemExit) as raised:
        parse_arguments(["ct", "init"])
    assert raised.value.code == 2  # argparse: --name is required


def test_init_creates_the_files_in_a_new_directory(tmp_path, capsys):
    target = tmp_path / "new" / "dir"
    assert cli.main(["ct", "init", "-n", "web", str(target)]) == 0
    assert (target / "web.hcl").is_file() and (target / "infra" / "deploy.py").is_file()
    err = capsys.readouterr().err
    assert f"Created {target / 'web.hcl'}" in err and "Next:" in err
    assert cli.main(["ct", "validate", str(target / "web.hcl")]) == 0


def test_init_defaults_to_the_current_directory(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert cli.main(["ct", "init", "--name", "web"]) == 0
    assert (tmp_path / "web.hcl").is_file()
    assert cli.main(["ct", "init", "--name", "web"]) == 1  # now it exists
    assert "already exists" in capsys.readouterr().err


def test_init_reports_a_kept_deploy(tmp_path, capsys):
    assert cli.main(["ct", "init", "-n", "a", str(tmp_path)]) == 0
    assert cli.main(["ct", "init", "-n", "b", str(tmp_path)]) == 0
    assert "Kept (exists)" in capsys.readouterr().err


def test_ct_init_has_no_type_option(tmp_path):
    with pytest.raises(SystemExit):
        cli.main(["ct", "init", "-n", "web", "--type", "vm", str(tmp_path)])
    assert list(tmp_path.iterdir()) == []


def test_a_new_vm_definition_passes_validation(tmp_path, capsys):
    assert cli.main(["vm", "init", "-n", "web-01", str(tmp_path / "out")]) == 0

    err = capsys.readouterr().err
    assert "Created" in err and "proxmox vm validate" in err
    assert sorted(item.name for item in (tmp_path / "out").iterdir()) == ["web-01.hcl"]  # no infra/deploy.py yet
    assert cli.main(["vm", "validate", str(tmp_path / "out" / "web-01.hcl")]) == 0
    assert load_vm_config(tmp_path / "out" / "web-01.hcl")["name"] == "web-01"


def test_a_vm_definition_is_never_overwritten_and_needs_a_valid_name(tmp_path):
    scaffold_vm("web", tmp_path)

    with pytest.raises(ConfigError, match="already exists"):
        scaffold_vm("web", tmp_path)
    with pytest.raises(ConfigError, match="name"):
        scaffold_vm("-bad-", tmp_path)


def clauses(specifier):
    """The clauses of a version specifier, spacing and order aside (``>=1,<2`` and ``<2, >=1`` are equal)."""
    return sorted(part.strip() for part in specifier.split(","))


def test_the_deploy_names_the_pyinfra_version_of_pyproject(tmp_path):
    import tomllib

    pyproject = tomllib.loads(Path(__file__).parents[1].joinpath("pyproject.toml").read_text(encoding="utf-8"))
    (requirement,) = [item for item in pyproject["project"]["dependencies"] if item.startswith("pyinfra")]
    wanted = requirement.removeprefix("pyinfra")
    assert clauses(pyinfra_requirement()) == clauses(wanted)
    scaffold_ct("web", tmp_path)
    assert f"Requires pyinfra {pyinfra_requirement()} to be installed" in (tmp_path / "infra" / "deploy.py").read_text(
        encoding="utf-8"
    )


def test_a_missing_pyinfra_requirement_is_an_error(monkeypatch):
    monkeypatch.setattr("proxmox.scaffold.requires", lambda name: ["requests>=2", "pyinfra-extra>=1"])
    with pytest.raises(ConfigError, match="pyinfra requirement"):
        pyinfra_requirement()


# --- files are created exclusively, and a failure leaves nothing behind ------------------


def test_a_dangling_symlink_where_the_file_goes_is_an_error_and_nothing_is_written_through_it(tmp_path):
    target = tmp_path / "elsewhere.hcl"
    (tmp_path / "web.hcl").symlink_to(target)

    with pytest.raises(ConfigError, match="already exists"):
        scaffold_ct("web", tmp_path)

    assert not target.exists()


def test_a_scaffold_into_a_missing_directory_is_a_config_error(tmp_path):
    with pytest.raises(ConfigError, match=r"cannot write .*web.hcl: No such file or directory"):
        scaffold_vm("web", tmp_path / "missing")


def test_a_deploy_file_that_cannot_be_made_takes_the_config_back(tmp_path):
    (tmp_path / "infra").write_text("a file, not a directory\n", encoding="utf-8")

    with pytest.raises(ConfigError, match="cannot create"):
        scaffold_ct("web", tmp_path)

    assert not (tmp_path / "web.hcl").exists()  # a retry does not say "already exists"


def test_a_file_that_is_not_made_is_not_taken_back(tmp_path):
    (tmp_path / "web.hcl").write_text("mine\n", encoding="utf-8")

    with pytest.raises(ConfigError, match="already exists"):
        scaffold_ct("web", tmp_path)

    assert (tmp_path / "web.hcl").read_text(encoding="utf-8") == "mine\n"


def test_an_existing_deploy_file_is_kept_and_reported(tmp_path):
    (tmp_path / "infra").mkdir()
    (tmp_path / "infra" / "deploy.py").write_text("mine\n", encoding="utf-8")

    created = scaffold_ct("web", tmp_path)

    assert created[1].kept
    assert (tmp_path / "infra" / "deploy.py").read_text(encoding="utf-8") == "mine\n"


def test_create_file_refuses_what_is_there_and_reports_a_write_that_fails(tmp_path):
    from proxmox.scaffold import create_file

    assert create_file(tmp_path / "a.txt", "one\n") is True
    assert create_file(tmp_path / "a.txt", "two\n") is False
    assert (tmp_path / "a.txt").read_text(encoding="utf-8") == "one\n"
    with pytest.raises(ConfigError, match="cannot write"):
        create_file(tmp_path / "missing" / "b.txt", "x")
