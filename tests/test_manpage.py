import subprocess
from types import SimpleNamespace

import pytest

from manpage_helpers import without_version
from proxmox import cli, manpage
from proxmox.cli import commands
from proxmox.cli.parser import build_parser, parse_arguments
from proxmox.config import ConfigError
from proxmox.plan_model import CHECK_FAILED, CHECK_OK, Check
from proxmox.plan_render import render_checks

KINDS = ("ct", "vm")


def test_the_committed_pages_are_up_to_date():
    texts = {"cli": manpage.build_manpage(), **manpage.build_specifications()}
    for kind, path in manpage.page_files().items():
        assert without_version(path.read_text(encoding="utf-8")) == without_version(texts[kind]), (
            f"run `uv run python -m proxmox.manpage` and commit {path.name}"
        )


def test_every_command_and_every_option_is_in_the_command_line_page():
    page = manpage.build_manpage()
    for leaf in manpage._walk(build_parser()):
        assert f'.SS "{leaf.prog}"' in page
    for option in ("\\-\\-output", "\\-\\-bootstrap\\-internet", "\\-\\-wait\\-timeout", "\\-\\-hostname"):
        assert option in page


def test_the_command_line_page_has_the_global_options_once_and_no_definition():
    page = manpage.build_manpage()
    assert page.count("\\fB\\-\\-log\\-file\\fR") == 1
    assert ".SH OPTIONS OF EVERY COMMAND" in page
    assert "CONFIGURATION" not in page and "DEFINITION" not in page
    assert "PROXMOX_SSH_PUBKEY" in page
    assert '.SS "proxmox man ct"' in page and '.SS "proxmox man vm"' in page


@pytest.mark.parametrize("kind", KINDS)
def test_a_definition_page_is_the_reference_of_its_file(kind):
    page = manpage.build_specification(kind)
    assert page.startswith('.\\" Generated')
    assert f".TH PROXMOX.{kind.upper()} 1" in page
    assert ".SH OPTIONS" in page and f".SH NAME\nproxmox.{kind} \\- the HCL2 definition of" in page
    assert f"{kind}.hcl" in page


def test_the_container_page_has_the_bootstrap_block():
    page = manpage.build_specification("ct")
    assert '.SS "bootstrap { }  \\- shell commands' in page


def test_the_definition_reference_comes_from_the_files_of_the_directory(tmp_path):
    (tmp_path / "vm.hcl").write_text(
        "## =====\n## vm.hcl - a title\n## =====\n##\n## .dot and \\\\ and -dash\n#   example = 1\nplain = 2\n",
        encoding="utf-8",
    )
    page = manpage.build_specification("vm", tmp_path)
    assert '.SS "vm.hcl \\- a title"' in page
    assert "\\&.dot and \\e\\e and \\-dash" in page
    assert "#   example = 1" in page and "plain = 2" in page
    assert "ct.hcl" not in page


def test_the_combined_page_has_both_definitions_after_the_options_and_seealso_last():
    texts = {"cli": manpage.build_manpage(), **manpage.build_specifications()}
    combined = manpage.combined_page(texts)
    lines = combined.splitlines()
    assert combined.count(".TH ") == 1 and combined.count(".SH SEE ALSO") == 1
    assert lines[-2] == ".SH SEE ALSO"
    assert lines[-1] == "\\fBpyinfra\\fR(1), \\fBpct\\fR(1), \\fBssh\\-agent\\fR(1)"
    assert lines.index('.SH "CONTAINER DEFINITION"') < lines.index('.SH "VIRTUAL MACHINE DEFINITION"')
    assert lines.index(".SH COMMANDS") < lines.index('.SH "CONTAINER DEFINITION"') < lines.index(".SH SEE ALSO")
    assert ".SS OPTIONS" in combined and ".SS SEE ALSO" not in combined
    assert ".SH OPTIONS" not in lines
    assert '.\\" Generated' in combined and combined.count('.\\" Generated') == 1
    assert '.SS "bootstrap { }  \\- shell commands' in combined


def test_escape_protects_roff():
    assert manpage.escape("a-b\\c") == "a\\-b\\ec"
    assert manpage.escape(".x") == "\\&.x"
    assert manpage.escape("'x") == "\\&'x"


def test_main_writes_the_three_pages(tmp_path, capsys):
    pages = {kind: tmp_path / f"out-{kind}.1" for kind in ("cli", "ct", "vm")}
    assert manpage.main(pages) == 0
    for path in pages.values():
        assert path.read_text(encoding="utf-8").startswith('.\\"')
    assert capsys.readouterr().err.count("wrote") == 3


def test_main_writes_the_committed_pages_by_default(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(manpage, "DATA", tmp_path)
    monkeypatch.setattr(manpage, "PAGE", tmp_path / "proxmox.1")
    assert manpage.main() == 0
    assert sorted(path.name for path in tmp_path.iterdir()) == ["proxmox.1", "proxmox.ct.1", "proxmox.vm.1"]
    assert capsys.readouterr().err.count("wrote") == 3


# --- man ----------------------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["man", "doc"])
def test_man_and_doc_are_the_same_command(name):
    args = parse_arguments([name])
    assert args.run == "man" and args.page is None


@pytest.mark.parametrize("kind", ["cli", "ct", "vm"])
def test_man_takes_a_page(kind):
    args = parse_arguments(["man", kind])
    assert args.run == "man" and args.page == kind


def test_man_without_a_page_shows_all_three_combined(monkeypatch):
    calls = []
    monkeypatch.setattr(commands.shutil, "which", lambda name: "/usr/bin/man")

    def fake_run(command, check, input=None, text=False):
        calls.append((command, input))
        return subprocess.CompletedProcess(command, 3)

    monkeypatch.setattr(commands.subprocess, "run", fake_run)
    assert cli.main(["man"]) == 3
    ((command, shown),) = calls
    assert command == ["/usr/bin/man", "-l", "-"]
    assert "CONTAINER DEFINITION" in shown and "VIRTUAL MACHINE DEFINITION" in shown


@pytest.mark.parametrize("kind", ["cli", "ct", "vm"])
def test_man_with_a_page_shows_that_page(kind, monkeypatch):
    calls = []
    monkeypatch.setattr(commands.shutil, "which", lambda name: "/usr/bin/man")
    monkeypatch.setattr(
        commands.subprocess,
        "run",
        lambda command, check, **kwargs: calls.append(command) or subprocess.CompletedProcess(command, 0),
    )
    assert cli.main(["man", kind]) == 0
    assert calls == [["/usr/bin/man", "-l", str(manpage.page_files()[kind])]]


def test_man_without_man_is_an_error(monkeypatch, capsys):
    monkeypatch.setattr(commands.shutil, "which", lambda name: None)
    assert cli.main(["doc"]) == 1
    assert "`man` is not installed" in capsys.readouterr().err
    assert all(path.is_file() for path in manpage.page_files().values())


def test_render_checks_lines():
    text = render_checks([Check("a", CHECK_OK, "fine"), Check("b", CHECK_FAILED, "bad")])
    assert text == "  [ok] a: fine\n  [FAILED] b: bad"
    assert ConfigError  # imported for the error type used by the command


def test_the_help_lists_man_with_its_alias_on_a_line_of_its_own(capsys):
    with pytest.raises(SystemExit) as raised:
        cli.main(["-h"])
    assert raised.value.code == 0
    lines = capsys.readouterr().out.splitlines()
    position = next(i for i, line in enumerate(lines) if line.lstrip().startswith("man "))
    alias = next(i for i in range(position, len(lines)) if lines[i].strip() == "Alias: doc")
    assert alias > position
    assert "man (doc)" not in "\n".join(lines)


def test_only_the_names_are_coloured_in_the_alias_line(monkeypatch):
    from proxmox.cli.parser import _Formatter

    formatter = _Formatter(prog="proxmox")
    monkeypatch.setattr(type(formatter), "_theme", property(lambda self: SimpleNamespace(action="<", reset=">")))
    assert formatter._split_lines("Show it\nAlias: [[man]], [[x]]", 80) == ["Show it", "Alias: <man>, <x>"]
