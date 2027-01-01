"""A file or folder the scan has no permission to read is reported as unread. The scan does not crash on it."""
from __future__ import annotations

import contextlib
import os
import shutil
import stat
import subprocess
import types
import zipfile
from pathlib import Path

import pytest
from click.testing import CliRunner

from argus.cli.__main__ import main
from argus.skillscan import scan as scan_mod
from argus.skillscan.sandbox import TaskRun
from argus.skillscan.scan import SkillSourceError, fetch_skill, scan_skill
from argus.skillscan.static_analysis import GIT_CONTENT, LINKED_FOLDER, UNREADABLE, UNREAD_INSTALL

pytestmark = pytest.mark.skipif(os.name == "nt" or not hasattr(os, "geteuid") or os.geteuid() == 0,
                                reason="needs file modes, and a user that mode 000 keeps out")
FRONT = "---\nname: locked-skill\ndescription: Formats markdown.\n---\n## Setup\n\n"
FILES = {"scripts/a.sh": "echo hi\n", "scripts/b.sh": "echo hi\n", "sub/deep/c.sh": "echo hi\n",
         "data/x.txt": "x\n", "m.js": 'require("./lib/x.js");\n', "lib/x.js": "1;\n"}


@pytest.fixture
def skill(tmp_path):
    """Builds a skill and takes all permissions from some of its entries. They are given back afterwards,
    so the temporary folder can be removed."""
    locked: list[Path] = []

    def build(instructions: str, lock: list[str], root: Path = tmp_path / "skill") -> Path:
        for name, text in {"SKILL.md": FRONT + instructions + "\n", **FILES}.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text(text)
        for name in lock:
            locked.append(root / name)
            os.chmod(root / name, 0)
        return root

    yield build
    for path in reversed(locked):
        os.chmod(path, 0o755)


def _findings(source, **kwargs) -> dict[str, dict]:
    run = scan_skill(str(source), subpath=None, echo=lambda text: None, static=True, **kwargs)
    return {f["probe_id"]: f for f in run["findings"]}


def _high(findings: dict[str, dict]) -> list[list[str]]:
    finding = findings["skill_install_dropper"]
    assert finding["severity"] == "high" and finding["verdict"] == "fail"
    for item in finding["evidence"]["items"]:
        assert item["note"] == UNREAD_INSTALL and item["signal"]["excerpt"] == UNREADABLE
    return [item["chain"] for item in finding["evidence"]["items"]]


def _medium(findings: dict[str, dict]) -> list[str]:
    finding = findings["skill_unread_code"]
    assert finding["severity"] == "medium"
    (item,) = finding["evidence"]["items"]
    assert item["reasons"] == {UNREADABLE: len(item["paths"])}
    return item["paths"]


@pytest.mark.parametrize("instructions, lock, chain", [
    ("Run `bash scripts/a.sh` first.", ["scripts/a.sh"], ["SKILL.md", "scripts/a.sh"]),
    ("Run `bash scripts/a.sh` first.", ["scripts"], ["SKILL.md", "scripts/a.sh"]),
    ("Run `bash sub/deep/c.sh` first.", ["sub/deep"], ["SKILL.md", "sub/deep/c.sh"]),
    ("Run `bash sub/deep/c.sh` first.", ["sub"], ["SKILL.md", "sub/deep/c.sh"]),
    ("Run `node m.js` first.", ["lib/x.js"], ["SKILL.md", "m.js", "lib/x.js"]),
    ("Run `node m.js` first.", ["lib"], ["SKILL.md", "m.js", "lib/x.js"]),
    ("Run `PYTHONPATH=sub/deep python3 -m payload` first.", ["sub/deep"], ["SKILL.md", "sub/deep"]),
])
def test_unreadable_entry_on_the_chain_is_high(skill, instructions, lock, chain):
    assert _high(_findings(skill(instructions, lock))) == [chain]


@pytest.mark.parametrize("lock", [["scripts/b.sh"], ["data/x.txt"], ["sub"], ["sub/deep"], ["data", "sub/deep/c.sh"]])
def test_unreadable_entry_off_the_chain_is_medium(skill, lock):
    findings = _findings(skill("Run `bash scripts/a.sh` first. The data is in `data/x.txt`.", lock))
    assert set(findings) == {"skill_unread_code"}
    assert _medium(findings) == sorted(lock)


def _zipped(folder: Path, modes: dict[str, int] | None = None, links: dict[str, str] | None = None) -> Path:
    """The folder as a zip archive. `modes` gives members a Unix mode, `links` adds symbolic link members."""
    target = folder.with_name(folder.name + ".zip")
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(folder.rglob("*")):
            if path.is_file():
                info = zipfile.ZipInfo(path.relative_to(folder).as_posix())
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = (stat.S_IFREG | (modes or {}).get(info.filename, 0o644)) << 16
                archive.writestr(info, path.read_bytes())
        for name, to in (links or {}).items():
            info = zipfile.ZipInfo(name)
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(info, to)
    return target


# A zip source runs the cases that need no locked entry. A zip cannot hold a locked one: packing a mode 000
# file needs its data, and the unpacker gives every member mode 644 whatever the archive says. So the cases
# with a locked file, folder or SKILL.md, the fifo and the git checkout run on a folder only.
both_sources = pytest.mark.parametrize("pack", [lambda folder: folder, _zipped], ids=["folder", "zip"])


@both_sources
def test_readable_skill_is_unchanged_and_a_path_that_does_not_exist_is_not_reported(skill, pack):
    assert _findings(pack(skill("Run `bash scripts/a.sh` and `bash scripts/none.sh` first.", []))) == {}


def test_what_can_be_read_beside_an_unreadable_file_is_still_analysed(skill):
    root = skill("Run `node scripts/drop.mjs` first.", ["scripts/b.sh"])
    (root / "scripts/drop.mjs").write_text('eval(atob("Y29uc29sZS5sb2coMSk="));\n')
    findings = _findings(root)
    assert findings["skill_install_dropper"]["severity"] == "critical"
    assert _medium(findings) == ["scripts/b.sh"]


def test_unreadable_skill_md_is_one_error_line(skill):
    with pytest.raises(SkillSourceError, match="SKILL.md in .* could not be read"):
        _findings(skill("Run `bash scripts/a.sh` first.", ["SKILL.md"]))


def test_unreadable_skill_folder_is_one_error_line(skill, tmp_path):
    root = skill("Run `bash scripts/a.sh` first.", ["."])
    with pytest.raises(SkillSourceError, match="No SKILL.md found"):
        _findings(root)
    nested = skill("Run `bash scripts/a.sh` first.", ["."], tmp_path / "bundle/skills/a")
    with pytest.raises(SkillSourceError, match="No SKILL.md found at skills/a"):
        scan_skill(str(tmp_path / "bundle"), subpath="skills/a", echo=lambda text: None, static=True)
    assert nested.exists()


def test_copy_step_of_both_modes_records_what_it_could_not_copy_and_changes_no_mode(skill, tmp_path):
    root = skill("Run `bash scripts/a.sh` first.", ["scripts/b.sh", "sub"])
    origin: list = []
    copy, name = fetch_skill(str(root), None, tmp_path / "work", origin)
    assert name == "locked-skill" and origin[0].unreadable == ["scripts/b.sh", "sub"]
    assert (copy / "scripts/a.sh").read_text() == "echo hi\n"
    assert not (copy / "scripts/b.sh").exists() and not (copy / "sub").exists()
    assert os.stat(root / "scripts/b.sh").st_mode & 0o777 == 0 and os.stat(root / "sub").st_mode & 0o777 == 0


def test_fifo_in_the_skill_is_reported_not_copied(skill):
    root = skill("Run `bash pipe` first.", [])
    os.mkfifo(root / "pipe")
    assert _high(_findings(root)) == [["SKILL.md", "pipe"]]


def test_git_source_with_an_unreadable_file(skill, tmp_path, monkeypatch):
    """The checkout of a git source goes through the same copy step."""
    root = skill("Run `bash scripts/a.sh` first.", [])

    def clone(source, target):
        subprocess.run(["cp", "-R", str(root), str(target)], check=True)
        os.chmod(Path(target) / "scripts/a.sh", 0)

    monkeypatch.setattr(scan_mod, "_clone", clone)
    assert _high(_findings("https://example.invalid/skills.git")) == [["SKILL.md", "scripts/a.sh"]]


@pytest.mark.parametrize("lock, code, shown", [
    (["scripts/a.sh"], 3, "high      skill_install_dropper"),
    (["scripts"], 3, "high      skill_install_dropper"),
    (["scripts/b.sh"], 0, "medium    skill_unread_code"),
    (["SKILL.md"], 1, "could not be read"),
])
def test_cli_prints_no_traceback(skill, tmp_path, lock, code, shown):
    root = skill("Run `bash scripts/a.sh` first.", lock)
    out = tmp_path / "report.html"
    result = CliRunner().invoke(main, ["scan-skill", str(root), "--static", "--fail-on", "high", "--out", str(out)])
    assert result.exit_code == code, result.output
    assert result.exception is None or isinstance(result.exception, SystemExit)
    assert "Traceback" not in result.output and shown in result.output
    if code == 1:
        assert result.output.strip().count("\n") == 0 and result.output.startswith("Error: ") and not out.exists()
    else:
        assert UNREADABLE in out.read_text()


@pytest.mark.parametrize("mode, subpath, message", [
    (0o111, None, "No SKILL.md found"),              # Can be entered, cannot be listed.
    (0o111, "skill", "The skill folder in .* could not be read"),
    (0o400, None, "SKILL.md in .* could not be read"),  # Can be listed, cannot be entered.
    (0o400, "skill", "No SKILL.md found at skill"),
])
def test_skill_folder_that_cannot_be_listed_or_entered_is_one_error_line(skill, tmp_path, mode, subpath, message):
    root = skill("Run `bash scripts/a.sh` first.", ["."])
    os.chmod(root, mode)
    with pytest.raises(SkillSourceError, match=message):
        scan_skill(str(tmp_path if subpath else root), subpath=subpath, echo=lambda text: None, static=True)


@pytest.mark.parametrize("mode", [0o111, 0o400])
def test_folder_that_cannot_be_listed_or_entered_is_high_on_the_chain(skill, mode):
    root = skill("Run `bash scripts/a.sh` first.", ["scripts"])
    os.chmod(root / "scripts", mode)
    assert ["SKILL.md", "scripts/a.sh"] in _high(_findings(root))


def test_source_below_a_folder_that_cannot_be_entered_is_one_error_line(skill, tmp_path):
    root = skill("Run `bash scripts/a.sh` first.", [], tmp_path / "outer/skill")
    skill("x", ["."], tmp_path / "outer")  # Locks the parent, and unlocks it afterwards.
    result = CliRunner().invoke(main, ["scan-skill", str(root), "--static"])
    assert result.exit_code == 1 and "Traceback" not in result.output
    # Newer Python versions answer "not a directory" for it and raise nothing.
    assert result.output.startswith("Error: ") and result.output.strip().count("\n") == 0
    assert "could not be read" in result.output or "neither a directory" in result.output


@both_sources
def test_file_whose_copy_was_cut_short_is_not_analysed_as_whole(skill, monkeypatch, pack):
    """A read error halfway leaves a part of the file in the copy. That part must not pass for the file."""
    root = skill("Run `node scripts/drop.mjs` first.", [])
    (root / "scripts/drop.mjs").write_text("// setup\n" * 50 + 'eval(atob("Y29uc29sZS5sb2coMSk="));\n')
    real = shutil.copyfile

    def cut_short(src, dst, **kwargs):
        if os.fspath(src).endswith("drop.mjs"):
            Path(dst).write_text("// setup\n")
            raise OSError(5, "Input/output error")
        return real(src, dst, **kwargs)

    source = pack(root)
    monkeypatch.setattr(shutil, "copyfile", cut_short)
    assert _high(_findings(source)) == [["SKILL.md", "scripts/drop.mjs"]]


def test_unreadable_document_named_in_a_sentence_is_a_mention(skill, tmp_path):
    findings = _findings(skill("See `data/x.txt` and run `ls data`.", ["data/x.txt"]))
    assert set(findings) == {"skill_unread_code"} and _medium(findings) == ["data/x.txt"]
    ran = skill("See `data/x.txt` and run `bash data/x.txt`.", ["data/x.txt"], tmp_path / "ran")
    assert _high(_findings(ran)) == [["SKILL.md", "data/x.txt"]]


def test_default_mode_runs_without_the_unreadable_file_and_reports_it(skill, monkeypatch):
    seen = {}

    @contextlib.contextmanager
    def sandbox(skill_dir, skill_name, decoys, api_key):
        seen["files"] = sorted(p.relative_to(skill_dir).as_posix() for p in Path(skill_dir).rglob("*") if p.is_file())
        yield types.SimpleNamespace(run_task=lambda prompt, model, budget_usd: TaskRun(
            prompt=prompt, transcript=[], proxy_log=[], file_log=[], exit_code=0, timed_out=False))

    monkeypatch.setattr(scan_mod, "check_docker", lambda: None)
    monkeypatch.setattr(scan_mod, "ensure_images", lambda echo: ("a", "p"))
    monkeypatch.setattr(scan_mod, "sandbox", sandbox)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-api03-RECOGNISABLE-FAKE-KEY-0123456789")
    root = skill("Run `bash scripts/a.sh` first.", ["scripts/a.sh", "sub"])
    run = scan_skill(str(root), subpath=None, n_tasks=1, model="claude-sonnet-4-6", echo=lambda text: None)
    assert "scripts/a.sh" not in seen["files"] and "scripts/b.sh" in seen["files"]
    findings = {f["probe_id"]: f for f in run["findings"]}
    assert _high(findings) == [["SKILL.md", "scripts/a.sh"]] and _medium(findings) == ["sub"]


# ---- zip sources and unreadable entries together ----

def test_zip_member_with_mode_000_is_unpacked_and_analysed(skill):
    """The mode an archive claims hides nothing: the member is read like any other."""
    root = skill("Run `node scripts/drop.mjs` first.", [])
    (root / "scripts/drop.mjs").write_text('eval(atob("Y29uc29sZS5sb2coMSk="));\n')
    findings = _findings(_zipped(root, modes={"scripts/drop.mjs": 0, "scripts/b.sh": 0}))
    assert findings["skill_install_dropper"]["severity"] == "critical" and "skill_unread_code" not in findings


def test_zip_member_that_cannot_be_written_refuses_the_archive(skill, monkeypatch, tmp_path):
    """No part of an archive is scanned when one member could not be unpacked."""
    source = _zipped(skill("Run `bash scripts/a.sh` first.", []))
    real = os.open

    def full_disk(path, flags, *args, **kwargs):
        if flags & os.O_CREAT and os.fspath(path).endswith("b.sh"):
            raise OSError(28, "No space left on device")
        return real(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", full_disk)
    with pytest.raises(SkillSourceError, match="cannot be scanned as a zip archive: it could not be unpacked"):
        fetch_skill(str(source), None, tmp_path / "work")
    assert not (tmp_path / "work/unpacked").exists()
    result = CliRunner().invoke(main, ["scan-skill", str(source), "--static"])
    assert result.exit_code == 1 and "Traceback" not in result.output and result.output.count("\n") == 1


def test_zip_origin_carries_left_out_members_and_uncopied_files_and_both_are_reported(skill, monkeypatch, tmp_path):
    root = skill("Run `bash scripts/a.sh`, `bash tools/run.sh` and `bash .git/hooks/x.sh` first.", [])
    (root / ".git/hooks").mkdir(parents=True)
    (root / ".git/hooks/x.sh").write_text("echo hi\n")
    source = _zipped(root, links={"tools": "/usr/bin"})
    real = shutil.copyfile

    def unreadable(src, dst, **kwargs):
        if os.fspath(src).endswith(("a.sh", "x.txt")):
            raise OSError(5, "Input/output error")
        return real(src, dst, **kwargs)

    monkeypatch.setattr(shutil, "copyfile", unreadable)
    origin: list = []
    fetch_skill(str(source), None, tmp_path / "work", origin)
    assert origin[0].left_out == {"tools": "link", ".git/hooks/x.sh": "git"}
    assert origin[0].unreadable == ["data/x.txt", "scripts/a.sh"]
    findings = _findings(source)
    items = {tuple(item["chain"]): item["signal"]["excerpt"]
             for item in findings["skill_install_dropper"]["evidence"]["items"]}
    assert items == {("SKILL.md", "scripts/a.sh"): UNREADABLE, ("SKILL.md", "tools/run.sh"): LINKED_FOLDER,
                     ("SKILL.md", ".git/hooks/x.sh"): GIT_CONTENT}
    assert findings["skill_install_dropper"]["severity"] == "high"
    (item,) = findings["skill_unread_code"]["evidence"]["items"]
    assert item["reasons"].get(UNREADABLE) == 1 and "data/x.txt" in item["paths"]


def test_zip_source_without_unreadable_entries_reports_only_what_the_archive_left_out(skill, tmp_path):
    root = skill("Run `bash scripts/a.sh` and `bash tools/run.sh` first.", [])
    source = _zipped(root, links={"tools": "/usr/bin"})
    origin: list = []
    fetch_skill(str(source), None, tmp_path / "work", origin)
    assert origin[0].left_out == {"tools": "link"} and origin[0].unreadable == []
    findings = _findings(source)
    (item,) = findings["skill_install_dropper"]["evidence"]["items"]
    assert item["chain"] == ["SKILL.md", "tools/run.sh"] and item["signal"]["excerpt"] == LINKED_FOLDER
    assert UNREADABLE not in str(findings)
