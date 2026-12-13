import subprocess
from pathlib import Path

import pytest

from proxmox import cli, manual
from proxmox.cli import commands
from proxmox.config import ConfigError
from proxmox.manual import explicit_targets, install_page, install_pages, man_search_path, user_man_directory


@pytest.fixture
def page(tmp_path: Path) -> Path:
    path = tmp_path / "source" / "proxmox.1"
    path.parent.mkdir()
    path.write_text(".TH PROXMOX 1\n", encoding="utf-8")
    return path


def test_user_man_directory_follows_xdg(tmp_path):
    assert user_man_directory({}, tmp_path) == tmp_path / ".local" / "share" / "man"
    assert user_man_directory({"XDG_DATA_HOME": "/x"}, tmp_path) == Path("/x/man")


def test_a_relative_xdg_data_home_is_ignored(tmp_path):
    # U5: the XDG Base Directory specification ignores a relative value; the pages must not land below the cwd
    assert user_man_directory({"XDG_DATA_HOME": "relative/data"}, tmp_path) == tmp_path / ".local" / "share" / "man"


def test_a_symbolic_link_to_a_searched_directory_is_the_same_directory(page, tmp_path):
    # U5: `manpath` may print a link to the directory; the install must not refuse because the paths differ
    home = tmp_path / "home"
    wanted = home / ".local/share/man"
    (wanted / "man1").mkdir(parents=True)
    link = tmp_path / "man-link"
    link.symlink_to(wanted, target_is_directory=True)

    target = install_page(page, search_path=lambda: [link], environ={}, home=home, is_root=False)

    assert target == wanted / "man1" / "proxmox.1"
    assert target.is_file()


def test_a_user_installs_into_a_directory_man_already_searches(page, tmp_path):
    home = tmp_path / "home"
    wanted = home / ".local/share/man"
    target = install_page(
        page, search_path=lambda: [Path("/usr/share/man"), wanted], environ={}, home=home, is_root=False
    )
    assert target == wanted / "man1" / "proxmox.1"
    assert target.read_text(encoding="utf-8") == ".TH PROXMOX 1\n"
    assert target.stat().st_mode & 0o777 == 0o644


def test_a_user_directory_is_made_if_man_then_searches_it(page, tmp_path):
    home = tmp_path / "home"
    wanted = home / ".local/share/man"

    def search():  # man lists a directory only once it exists
        return [wanted] if (wanted / "man1").is_dir() else [Path("/usr/share/man")]

    target = install_page(page, search_path=search, environ={}, home=home, is_root=False)
    assert target.is_file()


def test_a_user_without_a_man_directory_is_told_to_run_as_root(page, tmp_path):
    home = tmp_path / "home"
    with pytest.raises(ConfigError, match="as root"):
        install_page(page, search_path=lambda: [Path("/usr/share/man")], environ={}, home=home, is_root=False)
    assert not (home / ".local/share/man/man1").exists()  # what was made for the test is removed again


def test_an_existing_man1_directory_is_kept_when_the_install_fails(page, tmp_path):
    home = tmp_path / "home"
    (home / ".local/share/man/man1").mkdir(parents=True)
    with pytest.raises(ConfigError, match=r"`man` does not search"):
        install_page(page, search_path=lambda: [], environ={}, home=home, is_root=False)
    assert (home / ".local/share/man/man1").is_dir()


def test_root_installs_below_usr_local(page, tmp_path, monkeypatch):
    monkeypatch.setattr(manual, "SYSTEM_MAN_DIRECTORY", tmp_path / "usr/local/share/man")
    target = install_page(page, search_path=lambda: [Path("/usr/share/man")], is_root=True)
    assert target == tmp_path / "usr/local/share/man/man1/proxmox.1"


def test_root_uses_the_local_directory_man_lists(page, tmp_path, monkeypatch):
    local = tmp_path / "usr/local/share/man"
    monkeypatch.setattr(manual, "SYSTEM_MAN_DIRECTORY", local)
    target = install_page(page, search_path=lambda: [local / "sub"], is_root=True)
    assert target == local / "sub/man1/proxmox.1"


def test_man_search_path_reads_manpath(monkeypatch):
    monkeypatch.setattr(manual.shutil, "which", lambda name: "/usr/bin/manpath")
    monkeypatch.setattr(
        manual.subprocess, "run", lambda command, **kwargs: subprocess.CompletedProcess(command, 0, "/a:/b/c\n", "")
    )
    assert man_search_path() == [Path("/a"), Path("/b/c")]


def test_man_search_path_that_does_not_answer_is_an_error(monkeypatch):
    # U5: `manpath` runs with a timeout, and a failing one is an error, not an empty search path
    monkeypatch.setattr(manual.shutil, "which", lambda name: "/usr/bin/manpath")

    def hang(command, **kwargs):
        assert kwargs["timeout"] == manual.MANPATH_TIMEOUT
        raise subprocess.TimeoutExpired(command, kwargs["timeout"])

    monkeypatch.setattr(manual.subprocess, "run", hang)
    with pytest.raises(ConfigError, match="did not answer within 10 s"):
        man_search_path()


def test_man_search_path_that_fails_is_an_error(monkeypatch):
    monkeypatch.setattr(manual.shutil, "which", lambda name: "/usr/bin/manpath")
    monkeypatch.setattr(
        manual.subprocess, "run", lambda command, **kwargs: subprocess.CompletedProcess(command, 3, "", "boom")
    )
    with pytest.raises(ConfigError, match="exit status 3"):
        man_search_path()


def test_man_search_path_without_manpath(monkeypatch):
    monkeypatch.setattr(manual.shutil, "which", lambda name: None)
    with pytest.raises(ConfigError, match="manpath"):
        man_search_path()


@pytest.mark.parametrize("name", ["man", "doc"])
def test_the_command_installs_every_page(name, monkeypatch, capsys, tmp_path):
    seen = []
    monkeypatch.setattr(
        commands,
        "install_pages",
        lambda sources, path: seen.append((path, [s.name for s in sources])) or [tmp_path / "proxmox.ct.1"],
    )
    assert cli.main([name, "install"]) == 0
    assert seen == [(None, ["proxmox.1", "proxmox.ct.1", "proxmox.vm.1"])]
    err = capsys.readouterr().err
    assert "Installed the manual page as" in err and "`man proxmox.ct` shows it" in err


@pytest.mark.parametrize("arguments", [["man", "ct", "install"], ["man", "cli", "install"]])
def test_there_is_no_install_for_a_single_page(arguments):
    with pytest.raises(SystemExit) as raised:
        cli.main(arguments)
    assert raised.value.code == 2  # argparse: no such command


def test_the_command_installs_to_a_path(monkeypatch, capsys, tmp_path):
    seen = []
    monkeypatch.setattr(commands, "install_pages", lambda sources, path: seen.append(path) or [tmp_path / "proxmox.1"])
    assert cli.main(["man", "install", "--path", "somewhere"]) == 0
    assert seen == [Path("somewhere")]
    assert "shows it" not in capsys.readouterr().err


def test_the_command_reports_the_root_hint(monkeypatch, capsys):
    def refuse(sources, path):
        raise ConfigError("run `proxmox man install` as root")

    monkeypatch.setattr(commands, "install_pages", refuse)
    assert cli.main(["man", "install"]) == 1
    assert "as root" in capsys.readouterr().err


def test_the_command_line_page_lists_the_install_commands():
    from proxmox.manpage import build_manpage

    page = build_manpage()
    assert '.SS "proxmox man install"' in page


def test_a_page_is_installed_under_its_own_file_name(page, tmp_path):
    ct_page = page.with_name("proxmox.ct.1")
    ct_page.write_text(".TH PROXMOX.CT 1\n", encoding="utf-8")
    wanted = tmp_path / "data" / "man"
    (wanted / "man1").mkdir(parents=True)

    target = install_page(
        ct_page,
        search_path=lambda: [wanted],
        environ={"XDG_DATA_HOME": str(tmp_path / "data")},
        home=tmp_path,
        is_root=False,
    )

    assert target == wanted / "man1" / "proxmox.ct.1"


@pytest.fixture
def pages(tmp_path: Path) -> list[Path]:
    source = tmp_path / "source"
    source.mkdir()
    paths = [source / name for name in ("proxmox.1", "proxmox.ct.1", "proxmox.vm.1")]
    for path in paths:
        path.write_text(path.name, encoding="utf-8")
    return paths


def test_a_directory_gets_the_pages_under_their_names(pages, tmp_path, caplog):
    target = tmp_path / "new" / "man1"
    assert explicit_targets(target, pages) == [target / page.name for page in pages]
    installed = install_pages(pages, target)
    assert [path.read_text(encoding="utf-8") for path in installed] == [page.name for page in pages]
    assert installed[0].stat().st_mode & 0o777 == 0o644
    assert not caplog.records


def test_a_page_name_names_the_first_page_and_the_others_follow(pages, tmp_path, caplog):
    installed = install_pages(pages, tmp_path / "out" / "proxmox.1")
    assert [path.name for path in installed] == ["proxmox.1", "proxmox.ct.1", "proxmox.vm.1"]
    assert not caplog.records


def test_another_section_is_used_with_a_warning(pages, tmp_path, caplog):
    installed = install_pages(pages, tmp_path / "test" / "proxmox.3")
    assert [path.name for path in installed] == ["proxmox.3", "proxmox.ct.3", "proxmox.vm.3"]
    assert [record.levelname for record in caplog.records] == ["WARNING"]
    assert "section '3'" in caplog.text


def test_another_name_is_used_with_a_warning(pages, tmp_path, caplog):
    installed = install_pages(pages, tmp_path / "test" / "proxmox-test.1")
    assert [path.name for path in installed] == ["proxmox-test.1", "proxmox-test.ct.1", "proxmox-test.vm.1"]
    assert "page name 'proxmox-test'" in caplog.text and "section" not in caplog.text


def test_another_name_and_section_warn_twice(pages, tmp_path, caplog):
    install_pages(pages, tmp_path / "x.2")
    assert len(caplog.records) == 2


def test_an_existing_directory_that_looks_like_a_page_is_a_directory(pages, tmp_path):
    directory = tmp_path / "proxmox.1"
    directory.mkdir()
    assert explicit_targets(directory, pages)[0] == directory / "proxmox.1"


def test_install_pages_without_a_path_uses_the_search_path(pages, tmp_path):
    wanted = tmp_path / "home" / ".local/share/man"
    installed = install_pages(pages, search_path=lambda: [wanted], environ={}, home=tmp_path / "home", is_root=False)
    assert [path.parent for path in installed] == [wanted / "man1"] * 3
