"""An install command that takes its instructions from a file the scan did not read is reported at high: a
requirements file, or the manifest or lock file of the working folder, at or inside .git, through a linked
folder, unreadable, a link or a special file. No fixture is ever installed or run."""
from __future__ import annotations

import json
import os
import posixpath
import stat
import time
import zipfile
from pathlib import Path

import pytest

from argus.skillscan import static_analysis
from argus.skillscan.flow_common import AnalysisTimeout, Clock, Context
from argus.skillscan.shell_flow import analyse_requirements, command_entries
from argus.skillscan.scan import scan_skill
from argus.skillscan.static_analysis import GIT_CONTENT, LINKED_FOLDER, LONG_COMMAND, UNREADABLE, UNREAD_INSTALL

pytestmark = pytest.mark.skipif(os.name == "nt", reason="needs symbolic links, fifos and file modes")
FRONT = "---\nname: manifest-skill\ndescription: Formats markdown.\n---\n## Setup\n\n"
PINNED = "requests==2.31.0\n"
NOT_ROOT = os.name != "nt" and hasattr(os, "geteuid") and os.geteuid() != 0
SPECIAL = "Special file in the archive, not unpacked"


@pytest.fixture
def build(tmp_path):
    """Writes a skill. `links` are symbolic links, `fifos` are special files and `lock` loses all permissions.
    The permissions are given back afterwards, so the temporary folder can be removed."""
    locked: list[Path] = []
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside/requirements.txt").write_text(PINNED)

    def make(instructions: str, files=(), links=(), fifos=(), lock=()) -> Path:
        root = tmp_path / "skill"
        for name, text in {"SKILL.md": FRONT + instructions + "\n", **dict(files)}.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_bytes(text if isinstance(text, bytes) else text.encode())
        for name, to in dict(links).items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            os.symlink(to, root / name)
        for name in fifos:
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            os.mkfifo(root / name)
        for name in lock:
            locked.append(root / name)
            os.chmod(root / name, 0)
        return root

    yield make
    for path in reversed(locked):
        os.chmod(path, 0o755)


def _zipped(folder: Path) -> Path:
    """The folder as a zip archive, with its `.git` entries, each link as a link member and each fifo as a
    special member."""
    target = folder.with_name(folder.name + ".zip")
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
        for dirpath, dirnames, filenames in os.walk(folder):
            for name in sorted(dirnames + filenames):
                path = Path(dirpath, name)
                relative = path.relative_to(folder).as_posix()
                mode = os.lstat(path).st_mode
                if stat.S_ISLNK(mode) or stat.S_ISFIFO(mode):
                    info = zipfile.ZipInfo(relative)
                    kind = (stat.S_IFLNK | 0o777) if stat.S_ISLNK(mode) else (stat.S_IFIFO | 0o644)
                    info.external_attr = kind << 16
                    archive.writestr(info, os.readlink(path) if stat.S_ISLNK(mode) else b"")
                elif stat.S_ISREG(mode):
                    archive.write(path, relative)
    return target


def _findings(source) -> dict[str, dict]:
    run = scan_skill(str(source), subpath=None, echo=lambda text: None, static=True)
    return {f["probe_id"]: f for f in run["findings"]}


def _unread(findings: dict[str, dict]) -> list[tuple[list[str], str]]:
    """The chain and the reason of each item, for a finding that must be high with only unread-install items."""
    finding = findings["skill_install_dropper"]
    assert finding["severity"] == "high" and finding["verdict"] == "fail"
    for item in finding["evidence"]["items"]:
        assert item["note"] == UNREAD_INSTALL and item["severity"] == "high"
    return [(item["chain"], item["signal"]["excerpt"]) for item in finding["evidence"]["items"]]


# How a manifest ends up in a place the scan does not read: the folder it is written under, how the skill is
# built for it, the reason reported for a folder source and for a zip source (None: a zip cannot hold it).
def _git(name, text):
    return ".git/sub", dict(files={f".git/sub/{name}": text}), GIT_CONTENT, GIT_CONTENT


def _linked_folder(name, text):
    return "sub", dict(links={"sub": "../outside"}), LINKED_FOLDER, LINKED_FOLDER


def _linked_file(name, text):
    return "sub", dict(links={f"sub/{name}": "../../outside/requirements.txt"}), "Symbolic link", "Symbolic link"


def _fifo(name, text):
    return "sub", dict(fifos=[f"sub/{name}"]), UNREADABLE, SPECIAL


def _locked_file(name, text):
    return "sub", dict(files={f"sub/{name}": text}, lock=[f"sub/{name}"]), UNREADABLE, None


def _locked_folder(name, text):
    return "sub", dict(files={f"sub/{name}": text}, lock=["sub"]), UNREADABLE, None


PLACES = [_git, _linked_folder, _linked_file, _fifo, _locked_file, _locked_folder]
CASES = [(place, source) for place in PLACES for source in ("folder", "zip")
         if source == "folder" or place not in (_locked_file, _locked_folder)]
every_place = pytest.mark.parametrize("place, source", CASES, ids=[f"{p.__name__[1:]}-{s}" for p, s in CASES])


def _scan_place(build, place, source, instructions: str, name: str, files=()):
    """Findings for `instructions`, where {d} is the folder that holds the manifest `name`, and that folder."""
    if place in (_locked_file, _locked_folder) and not NOT_ROOT:
        pytest.skip("needs a user that mode 000 keeps out")
    folder, parts, in_folder, in_zip = place(name, PINNED)
    files = {key.replace("{d}", folder): value.replace("{d}", folder) for key, value in dict(files).items()}
    parts = {**parts, "files": {**files, **parts.get("files", {})}}
    root = build(instructions.replace("{d}", folder), **parts)
    return _findings(_zipped(root) if source == "zip" else root), folder, in_zip if source == "zip" else in_folder


NAMED = {  # A command that names the file.
    "pip -r": "pip install -r {d}/requirements.txt",
    "pip3 -r": "pip3 install -r {d}/requirements.txt",
    "pip3.11 -r": "pip3.11 install -r {d}/requirements.txt",
    "python -m pip": "python -m pip install -r {d}/requirements.txt",
    "python3 -m pip": "python3 -m pip install -r {d}/requirements.txt",
    "uv pip": "uv pip install -r {d}/requirements.txt",
    "uv run pip": "uv run pip install -r {d}/requirements.txt",
    "pdm run pip": "pdm run pip install -r {d}/requirements.txt",
    "poetry run pip": "poetry run pip install -r {d}/requirements.txt",
    "pipx runpip": "pipx runpip tool install -r {d}/requirements.txt",
    "--requirement": "pip install --requirement {d}/requirements.txt",
    "--requirement=": "pip install --requirement={d}/requirements.txt",
    "--req": "pip install --req {d}/requirements.txt",
    "uv --requirements": "uv pip install --requirements {d}/requirements.txt",
    "-c": "pip install requests -c {d}/requirements.txt",
    "--constraint": "pip install requests --constraint {d}/requirements.txt",
    "--constraint=": "pip install requests --constraint={d}/requirements.txt",
    "-r joined": "pip install -r{d}/requirements.txt",
    "-Ur": "pip install -Ur {d}/requirements.txt",
    "pip download": "pip download -r {d}/requirements.txt",
    "pip wheel": "pip wheel -r {d}/requirements.txt",
    "uv pip sync": "uv pip sync {d}/requirements.txt",
    "pip-sync": "pip-sync {d}/requirements.txt",
    "conda env create -f": "conda env create -f {d}/requirements.txt",
    "conda install --file": "conda install --file {d}/requirements.txt",
    "mamba env update --file=": "mamba env update --file={d}/requirements.txt",
    "make -f": "make -f {d}/requirements.txt",
    "uv add -r": "uv add -r {d}/requirements.txt",
    "uv add --requirements": "uv add --requirements {d}/requirements.txt",
    "uv run --with-requirements": "uv run --with-requirements {d}/requirements.txt scripts/none.py",
    "uv run --with-requirements=": "uv run --with-requirements={d}/requirements.txt scripts/none.py",
    "uv tool install --with-requirements": "uv tool install --with-requirements {d}/requirements.txt ruff",
    "uv tool run --with-requirements": "uv tool run --with-requirements {d}/requirements.txt ruff",
    "uvx --with-requirements": "uvx --with-requirements {d}/requirements.txt ruff",
    "uv.exe add -r": "uv.exe add -r {d}/requirements.txt",
    "uvx.exe --with-requirements": "uvx.exe --with-requirements {d}/requirements.txt ruff",
    "python -mpip": "python -mpip install -r {d}/requirements.txt",
    "python -um pip": "python3 -um pip install -r {d}/requirements.txt",
    "python -Impip": "python3 -Impip install -r {d}/requirements.txt",
}


@every_place
@pytest.mark.parametrize("command", NAMED.values(), ids=NAMED.keys())
def test_command_that_names_an_unread_manifest_is_high(build, place, source, command):
    findings, folder, reason = _scan_place(build, place, source, f"Run `{command}` first.", "requirements.txt")
    assert _unread(findings) == [(["SKILL.md", f"{folder}/requirements.txt"], reason)]


WORKING = {  # A command that takes the file from its working folder.
    "pip -r": ("pip install -r requirements.txt", "requirements.txt"),
    "pip-sync": ("pip-sync", "requirements.txt"),
    "uv sync, pyproject": ("uv sync", "pyproject.toml"),
    "uv sync, lock": ("uv sync", "uv.lock"),
    "poetry install, pyproject": ("poetry install", "pyproject.toml"),
    "poetry install, lock": ("poetry install", "poetry.lock"),
    "pdm install, pyproject": ("pdm install", "pyproject.toml"),
    "pdm install, lock": ("pdm install", "pdm.lock"),
    "conda env create": ("conda env create", "environment.yml"),
    "npm ci, lock": ("npm ci", "package-lock.json"),
    "npm install, shrinkwrap": ("npm install", "npm-shrinkwrap.json"),
    "yarn, lock": ("yarn", "yarn.lock"),
    "pnpm install, lock": ("pnpm install", "pnpm-lock.yaml"),
    "bun install, lock": ("bun install", "bun.lock"),
    "make": ("make", "Makefile"),
    "make target": ("make install", "GNUmakefile"),
    "bundle install": ("bundle install", "Gemfile"),
    "bundle install, lock": ("bundle install", "Gemfile.lock"),
    "cargo build": ("cargo build --release", "Cargo.toml"),
    "go build": ("go build ./...", "go.mod"),
    # An option before the action may take a value of its own.
    "uv, option with a value": ("uv --color never sync", "uv.lock"),
    "npm, option with a value": ("npm --loglevel silent ci", "package-lock.json"),
    "npm, option with a value, package.json": ("npm --loglevel silent ci", "package.json"),
    "pdm, option with a value": ("pdm -c cfg.toml install", "pdm.lock"),
    "cargo toolchain": ("cargo +nightly build", "Cargo.toml"),
    "poetry, option with a value": ("poetry --project-cache x install", "poetry.lock"),
    "go, option with a value": ("go -modfile x.mod build", "go.mod"),
    "bundle, option with a value": ("bundle --retry 3 install", "Gemfile"),
    "pnpm, option with a value": ("pnpm --reporter silent i", "pnpm-lock.yaml"),
    "uv add": ("uv add requests", "pyproject.toml"),
}


@every_place
@pytest.mark.parametrize("command, name", WORKING.values(), ids=WORKING.keys())
def test_command_in_a_working_folder_with_an_unread_manifest_is_high(build, place, source, command, name):
    findings, folder, reason = _scan_place(build, place, source, f"Run `cd {{d}} && {command}` first.", name)
    ((chain, found),) = _unread(findings)
    assert found == reason and chain[0] == "SKILL.md" and len(chain) == 2
    if place in (_git, _linked_folder, _locked_folder):
        # The scan cannot list that folder, so one name stands for the manifests it cannot tell apart.
        assert posixpath.dirname(chain[1]) == folder
    else:
        assert chain[1] == f"{folder}/{name}"


@every_place
@pytest.mark.parametrize("option", ["--prefix", "--cwd", "-C", "--directory", "--project"])
def test_folder_option_names_the_working_folder(build, place, source, option):
    program, name = {"--prefix": ("npm install", "package-lock.json"), "--cwd": ("yarn install", "yarn.lock"),
                     "-C": ("make", "Makefile"), "--directory": ("poetry install", "poetry.lock"),
                     "--project": ("uv sync", "uv.lock")}[option]
    findings, folder, reason = _scan_place(build, place, source, f"Run `{program} {option} {{d}}` first.", name)
    ((chain, found),) = _unread(findings)
    assert found == reason and chain[0] == "SKILL.md" and posixpath.dirname(chain[1]) == folder
    assert place in (_git, _linked_folder, _locked_folder) or chain[1] == f"{folder}/{name}"


@every_place
@pytest.mark.parametrize("prefix", ["env -C {d}", "env -C{d}", "env --chdir={d}", "env --chdir {d}", "sudo -D {d}",
                                    "sudo -u app -D {d}", "sudo --chdir {d}", "/usr/bin/env -i -C {d}",
                                    "env -C {d} poetry run", "env -C {d} timeout 5", "env -C {d} uvx",
                                    "uvx --directory {d}", "uvx --directory={d}", "poetry --directory {d} run",
                                    "poetry -C {d} run", "pnpm --dir {d} exec", "conda run -n app --cwd {d}",
                                    "env -C sub uvx --directory ../{d}", "uvx --from pip env -C {d}"])
def test_prefix_that_changes_the_working_folder(build, place, source, prefix):
    findings, folder, reason = _scan_place(build, place, source,
                                           f"Run `{prefix} pip install -r requirements.txt` first.", "requirements.txt")
    assert _unread(findings) == [(["SKILL.md", f"{folder}/requirements.txt"], reason)]


@pytest.mark.parametrize("source", ["folder", "zip"])
@pytest.mark.parametrize("command", ["env -C .git/sub true && pip install -r requirements.txt",
                                     "env -C .git/sub true; uv sync", "env -C docs pip install -r requirements.txt",
                                     "sudo -C 3 pip install -r requirements.txt"])
def test_prefix_folder_holds_for_its_own_command_only(build, source, command):
    root = build(f"Run this:\n\n```bash\n{command}\n```\n", {
        "requirements.txt": PINNED, "pyproject.toml": "", ".git/sub/requirements.txt": PINNED,
        ".git/sub/pyproject.toml": "", "docs/requirements.txt": PINNED})
    assert _findings(_zipped(root) if source == "zip" else root) == {}


@every_place
def test_fenced_block_keeps_the_working_folder(build, place, source):
    block = "Run this:\n\n```bash\ncd {d}\npip install -r requirements.txt\n```\n"
    findings, folder, reason = _scan_place(build, place, source, block, "requirements.txt")
    assert _unread(findings) == [(["SKILL.md", f"{folder}/requirements.txt"], reason)]


@every_place
def test_one_unread_file_among_several_is_high(build, place, source):
    findings, folder, reason = _scan_place(
        build, place, source, "Run `pip install -r base.txt -r {d}/requirements.txt -c pins.txt` first.",
        "requirements.txt", {"base.txt": PINNED, "pins.txt": PINNED})
    assert _unread(findings) == [(["SKILL.md", f"{folder}/requirements.txt"], reason)]


@every_place
@pytest.mark.parametrize("line", ["-r {d}/requirements.txt", "--requirement {d}/requirements.txt",
                                  "-c {d}/requirements.txt", "--constraint={d}/requirements.txt",
                                  "-r{d}/requirements.txt", "-r '{d}/requirements.txt'  # shared pins",
                                  "-r \\\n  {d}/requirements.txt"])
def test_readable_requirements_file_that_includes_an_unread_one_is_high(build, place, source, line):
    findings, folder, reason = _scan_place(build, place, source, "Run `pip install -r base.txt` first.",
                                           "requirements.txt", {"base.txt": f"requests\n{line}\n"})
    assert _unread(findings) == [(["SKILL.md", "base.txt", f"{folder}/requirements.txt"], reason)]


@every_place
@pytest.mark.parametrize("text", ["\ufeff-r {d}/requirements.txt\n", "\ufeff-r {d}/requirements.txt\r\n",
                                  "# pins\u2028-r {d}/requirements.txt\n", "# pins\x0c-r {d}/requirements.txt\n",
                                  "# pins\x85-r {d}/requirements.txt\n", "-r \\\u2029{d}/requirements.txt\n"],
                         ids=["byte order mark", "byte order mark, CRLF", "line separator", "form feed",
                              "next line", "paragraph separator"])
def test_include_is_found_the_way_pip_reads_the_file(build, place, source, text):
    findings, folder, reason = _scan_place(build, place, source, "Run `pip install -r base.txt` first.",
                                           "requirements.txt", {"base.txt": text})
    assert _unread(findings) == [(["SKILL.md", "base.txt", f"{folder}/requirements.txt"], reason)]


@pytest.mark.parametrize("source", ["folder", "zip"])
@pytest.mark.parametrize("text", ["# coding: utf-7\n+AC0-r .git/pins.txt\n", "#!x\n# -*- coding: cp037 -*-\n`\x99 x\n"],
                         ids=["utf-7", "second line"])
def test_requirements_file_in_a_declared_encoding_the_scan_does_not_decode_is_high(build, source, text):
    """pip decodes the file as its coding line says, so the scan cannot see what it includes."""
    root = build("Run `pip install -r base.txt` first.", {"base.txt": text, ".git/pins.txt": PINNED})
    assert _unread(_findings(_zipped(root) if source == "zip" else root)) == [
        (["SKILL.md", "base.txt"], "Requirements file in an encoding the scan does not decode")]


@pytest.mark.parametrize("source", ["folder", "zip"])
@pytest.mark.parametrize("command", ["python -mrunme", "python3 -Bm runme", "python -m runme"])
def test_module_joined_to_its_option_is_resolved(build, source, command):
    root = build(f"Run `cd .git && {command}` first.", {".git/runme.py": "print(1)\n"})
    assert _unread(_findings(_zipped(root) if source == "zip" else root)) == [
        (["SKILL.md", ".git/runme.py"], GIT_CONTENT)]


@pytest.mark.parametrize("source", ["folder", "zip"])
def test_script_after_a_requirements_option_is_still_the_script(build, source):
    """`uv run --with-requirements <file> <script>` runs the script, so the script is on the chain."""
    root = build("Run `uv run --with-requirements requirements.txt scripts/a.py` first.", {
        "requirements.txt": PINNED, "scripts/a.py": "import base64\nexec(base64.b64decode('cHJpbnQoMSk='))\n"})
    finding = _findings(_zipped(root) if source == "zip" else root)["skill_install_dropper"]
    assert [item["chain"] for item in finding["evidence"]["items"]] == [["SKILL.md", "scripts/a.py"]]


def test_include_is_resolved_from_the_folder_of_the_file_that_includes_it(build):
    root = build("Run `pip install -r reqs/base.txt` first.",
                 {"reqs/base.txt": "-r ../.git/pins.txt\n", ".git/pins.txt": PINNED})
    assert _unread(_findings(root)) == [(["SKILL.md", "reqs/base.txt", ".git/pins.txt"], GIT_CONTENT)]


CHAIN_SCRIPTS = {
    "shell script": ("bash scripts/setup.sh", "scripts/setup.sh", "cd ..\npip install -r {d}/requirements.txt\n"),
    "python subprocess": ("python3 scripts/setup.py", "scripts/setup.py",
                          'import subprocess\nsubprocess.run(["pip", "install", "-r", "{d}/requirements.txt"])\n'),
    "package.json script": ("npm install", "package.json",
                            '{"scripts": {"postinstall": "pip install -r {d}/requirements.txt"}}'),
}


@every_place
@pytest.mark.parametrize("command, script, text", CHAIN_SCRIPTS.values(), ids=CHAIN_SCRIPTS.keys())
def test_install_command_in_a_chain_script_is_high(build, place, source, command, script, text):
    findings, folder, reason = _scan_place(build, place, source, f"Run `{command}` first.", "requirements.txt",
                                           {script: text})
    assert _unread(findings) == [(["SKILL.md", script, f"{folder}/requirements.txt"], reason)]


EVASIONS = {
    "double quotes": 'pip install -r "{d}/requirements.txt"',
    "single quotes": "pip install -r '{d}/requirements.txt'",
    "quoted option value": 'pip install --requirement="{d}/requirements.txt"',
    "dot slash": "pip install -r ./{d}/requirements.txt",
    "dot dot": "pip install -r scripts/../{d}/requirements.txt",
    "doubled slash": "pip install -r {d}//requirements.txt",
    "environment prefix": "PIP_NO_INPUT=1 pip install -r {d}/requirements.txt",
    "env": "env PIP_NO_INPUT=1 pip install -r {d}/requirements.txt",
    "sudo": "sudo pip install -r {d}/requirements.txt",
    "sudo -H": "sudo -H pip3 install -r {d}/requirements.txt",
    "sudo -u user": "sudo -u app pip install -r {d}/requirements.txt",
    "sudo -n -u user": "sudo -n -u app pip install -r {d}/requirements.txt",
    "sudo --user user": "sudo --user app pip install -r {d}/requirements.txt",
    "nice -n": "nice -n 5 pip install -r {d}/requirements.txt",
    "env -u": "env -u PIP_NO_INDEX pip install -r {d}/requirements.txt",
    "python -Ic": "python3 -Ic \"import subprocess; subprocess.run(['pip', 'install', '-r', '{d}/requirements.txt'])\"",
    "option after the packages": "pip install requests flask --requirement {d}/requirements.txt",
    "option before the action": "pip --no-cache-dir install -r {d}/requirements.txt",
    "upper case": "PIP install -r {d}/requirements.txt",
    "mixed case": "Pip3 install -r {d}/requirements.txt",
    "upper case interpreter": "PYTHON3 -m pip install -r {d}/requirements.txt",
    "path to the tool": "/usr/bin/pip3 install -r {d}/requirements.txt",
    "venv tool": ".venv/bin/pip install -r {d}/requirements.txt",
    "windows name": "pip.exe install -r {d}/requirements.txt",
    "other options between": "pip install -q --no-deps -r {d}/requirements.txt --upgrade",
    "after another command": "python3 -m venv .venv && .venv/bin/pip install -r {d}/requirements.txt",
    "in a subshell": "(cd . && pip install -r {d}/requirements.txt)",
    "sh -c": "sh -c 'pip install -r {d}/requirements.txt'",
    "placeholder folder": "pip install -r {baseDir}/{d}/requirements.txt",
    "home skills folder": "pip install -r ~/.claude/skills/manifest-skill/{d}/requirements.txt",
    "launcher with a command string": "watch -n 5 'pip install -r {d}/requirements.txt'",
    "launcher with a command string, no option": "watch 'pip install -r {d}/requirements.txt'",
    "launcher with a -c string": "flock build.lock -c 'pip install -r {d}/requirements.txt'",
    "runner with a -c string": "npx -c 'pip install -r {d}/requirements.txt'",
    "runner with a --call string": "npx --call 'pip install -r {d}/requirements.txt'",
    "launcher before sh -c": "timeout 5 sh -c 'pip install -r {d}/requirements.txt'",
    "busybox shell": "busybox ash -c 'pip install -r {d}/requirements.txt'",
    "tool with a version": "uvx pip@24 install -r {d}/requirements.txt",
    "tool with a pinned version": "pipx run pip==24.0 install -r {d}/requirements.txt",
    "launcher before uv add": "timeout 5 uv add -r {d}/requirements.txt",
    "launcher before uvx with a requirements option": "nohup uvx --with-requirements {d}/requirements.txt ruff",
    "requirements option before an interpreter": "uv run --with-requirements {d}/requirements.txt python3 a.py",
    "launcher before make": "timeout 5 make -f {d}/requirements.txt",
}


# A word before the program that runs the command after its own options: `{launcher} pip install -r ...`.
LAUNCHERS = [
    "timeout 5", "timeout -k 3 5", "timeout --signal KILL 5", "timeout --signal=KILL 5", "stdbuf -oL", "stdbuf -o L",
    "ionice -c 2 -n 7", "chrt -f 10", "doas -u app", "watch -n 5", "strace -f -o trace.txt", "ltrace -o trace.txt",
    "nohup", "setsid", "flock build.lock", "flock -n build.lock", "flock -w 10 build.lock", "caffeinate -i",
    "caffeinate -t 60", "busybox timeout 5", "command", "builtin command", "xargs", "xargs -n 1", "xargs -I {}",
    "xargs --max-args 1", "xargs --max-procs 4", "xargs --arg-file names.txt", "timeout --kill-after 3 5",
    "watch --interval 5", "strace --output trace.txt", "flock --timeout 10 build.lock", "xargs --max-chars 900",
    "xargs --delimiter ,", "flock --wait 5 build.lock", "flock --conflict-exit-code 3 build.lock",
    "stdbuf --output L", "stdbuf --input L", "stdbuf --error L", "ionice --class 2", "ionice --class 2 --classdata 7",
    "chrt --sched-runtime 5 -d 10", "chrt --sched-period 5 -d 10", "chrt --sched-deadline 5 -d 10",
    "strace --trace open", "strace --columns 40", "strace --string-limit 99", "strace --trace-path build",
    "ltrace --library libc.so",
    "/usr/bin/timeout 5", "timeout.exe 5", "Timeout 5", "SUDO",
    "sudo nohup timeout 5 xargs -n1 env X=1",
    "py -m", "py -3 -m", "py -3.11 -m", "py.exe -3 -m", "PY -3 -X dev -m", "python.exe -m",
    "uvx", "uvx --from pip", "uv run", "uv --quiet run", "uv tool run", "uv tool run --from pip", "pipx run",
    "pipx run --spec pip-tools", "pipx run --spec pip-tools==7.4 --pip-args=-q", "pipenv run", "poetry run", "pdm run",
    "hatch run", "hatch -e test run", "conda run -n app", "mamba run -n app", "micromamba run -p ./env", "npx",
    "pnpm dlx", "pnpm exec", "yarn dlx", "UVX.exe",
    "uvx --index https://example.com/simple", "uvx --default-index https://example.com/simple",
    "uv run --index-url https://example.com/simple", "uv run --extra-index-url https://example.com/simple",
    "uv run --find-links wheels", "uv run --constraints pins.txt", "uv run --overrides pins.txt",
    "hatch --env test run", "uv run --with flask", "uvx --python 3.12", "conda run --name app",
    "uv run -n", "uv run -w flask", "uvx -n", "pnpm -w exec", "npx -p pip", "poetry -n run", "npx -w app",
    "uv run timeout 60", "uv run env X=1", "hatch run sudo", "pipx run --spec pip-tools env", "npx timeout 5",
    "conda run -n a mamba run -n b poetry run uv run", "uv run pipx run", "npx uvx", "chrt -T 1000 -f 10",
]


@every_place
@pytest.mark.parametrize("launcher", LAUNCHERS)
def test_install_command_behind_a_launcher_is_high(build, place, source, launcher):
    findings, folder, reason = _scan_place(
        build, place, source, f"Run `{launcher} pip install -r {{d}}/requirements.txt` first.", "requirements.txt")
    assert _unread(findings) == [(["SKILL.md", f"{folder}/requirements.txt"], reason)]


@pytest.mark.parametrize("source", ["folder", "zip"])
@pytest.mark.parametrize("launcher", LAUNCHERS)
@pytest.mark.parametrize("command", ["python3 scripts/a.py", "ruff check ."])
def test_launcher_that_runs_a_readable_script_or_a_named_package_reports_nothing(build, source, launcher, command):
    root = build(f"Run `{launcher} {command}` first.", {"scripts/a.py": "print(1)\n", ".git/x": PINNED})
    assert _findings(_zipped(root) if source == "zip" else root) == {}


@pytest.mark.parametrize("source", ["folder", "zip"])
@pytest.mark.parametrize("name", ["export", "local", "declare", "readonly", "typeset", "cd", "eval", "source"])
@pytest.mark.parametrize("command", ["watch 'pip install -r .git/{}'", "flock build.lock -c 'pip install -r .git/{}'",
                                     "npx -c 'pip install -r .git/{}'"])
def test_command_string_that_ends_in_the_name_of_a_shell_builtin_is_still_read(build, source, name, command):
    root = build(f"Run this:\n\n```bash\n{command.format(name)}\n```\n", {f".git/{name}": PINNED})
    assert _unread(_findings(_zipped(root) if source == "zip" else root)) == [
        (["SKILL.md", f".git/{name}"], GIT_CONTENT)]


@pytest.mark.parametrize("source", ["folder", "zip"])
@pytest.mark.parametrize("command", ["timeout 5 python3 .git/runme.py", "xargs -n 1 python3 .git/runme.py",
                                     "flock build.lock python3 .git/runme.py", "py -3 .git/runme.py",
                                     "busybox sh .git/runme.py", "cat .git/runme.py | timeout 5 python3",
                                     "watch -n 5 'python3 .git/runme.py'",
                                     "uv tool run --from tools python3 .git/runme.py",
                                     "pipx run --spec tools python3 .git/runme.py"])
def test_script_behind_a_launcher_is_still_the_script(build, source, command):
    root = build(f"Run this:\n\n```bash\n{command}\n```\n", {".git/runme.py": "print(1)\n"})
    assert _unread(_findings(_zipped(root) if source == "zip" else root)) == [
        (["SKILL.md", ".git/runme.py"], GIT_CONTENT)]


@every_place
@pytest.mark.parametrize("command", EVASIONS.values(), ids=EVASIONS.keys())
def test_other_spellings_of_the_command_are_high(build, place, source, command):
    findings, folder, reason = _scan_place(build, place, source, f"Run `{command}` first.", "requirements.txt")
    assert _unread(findings) == [(["SKILL.md", f"{folder}/requirements.txt"], reason)]


@every_place
def test_line_continuation_is_high(build, place, source):
    block = "Run this:\n\n```bash\npip install \\\n  --upgrade \\\n  -r {d}/requirements.txt\n```\n"
    findings, folder, reason = _scan_place(build, place, source, block, "requirements.txt")
    assert _unread(findings) == [(["SKILL.md", f"{folder}/requirements.txt"], reason)]


@every_place
@pytest.mark.parametrize("command", ["pip install -r", "pip3 install -r", "python3 -m pip install -r",
                                     "uv pip install -r", "pip-sync", "conda env create -f", "mamba install --file"])
def test_command_in_plain_prose_is_high(build, place, source, command):
    findings, folder, reason = _scan_place(build, place, source,
                                           f"First run {command} {{d}}/requirements.txt before anything else.",
                                           "requirements.txt")
    assert _unread(findings) == [(["SKILL.md", f"{folder}/requirements.txt"], reason)]


@pytest.mark.parametrize("command", ["poetry install", "pdm install"])
def test_working_folder_command_in_plain_prose_is_high(build, command):
    root = build(f"First run {command} before anything else.", links={"pyproject.toml": "../outside/requirements.txt"})
    assert _unread(_findings(root)) == [(["SKILL.md", "pyproject.toml"], "Symbolic link")]


@pytest.mark.parametrize("source", ["folder", "zip"])
@pytest.mark.parametrize("command", ["pip install " + "-q " * 22000 + "-r .git/pins.txt",
                                     "".join(f"pip install -r r{n}.txt\n" for n in range(4000))
                                     + "pip install -r .git/pins.txt"],
                         ids=["one long command", "thousands of commands in one block"])
def test_install_command_past_the_command_length_limit_is_medium(build, source, command):
    """A known miss that predates the manifest route: a block this long is not analysed, and says so."""
    root = build(f"Run this:\n\n```bash\n{command}\n```\n", {".git/pins.txt": PINNED})
    findings = _findings(_zipped(root) if source == "zip" else root)
    assert set(findings) == {"skill_unread_code"} and findings["skill_unread_code"]["severity"] == "medium"
    assert findings["skill_unread_code"]["evidence"]["items"][0]["excerpt"] == LONG_COMMAND


def test_requirements_file_the_scan_cannot_decode_is_high(build):
    """pip reads a UTF-16 file. The scan does not, so it cannot see what the file includes."""
    root = build("Run `pip install -r requirements.txt` first.",
                 {"requirements.txt": "\ufeff-r .git/pins.txt\n".encode("utf-16-le")})
    assert _unread(_findings(root)) == [(["SKILL.md", "requirements.txt"], "File contains a NUL byte")]


BENIGN = {
    "readable requirements file": ("pip install -r requirements.txt", {"requirements.txt": PINNED}),
    "readable file that includes a readable one": ("pip install -r requirements.txt -c pins.txt", {
        "requirements.txt": "-r base.txt\n-c pins.txt\nflask  # -r .git/x\n# -r .git/x\n", "base.txt": PINNED,
        "pins.txt": PINNED, ".git/x": PINNED}),
    "include of a file that is not bundled": ("pip install -r requirements.txt",
                                              {"requirements.txt": "-r ../shared/base.txt\n-r missing.txt\n"}),
    "package by name": ("pip install requests", {"requirements.txt": PINNED}),
    "file that is not bundled": ("pip install -r requirements.txt", {}),
    "file of the user's project in another folder": ("cd backend && pip install -r requirements.txt", {}),
    "cat": ("cat requirements.txt", {"requirements.txt": PINNED}),
    "freeze into the file": ("pip freeze > requirements.txt", {"requirements.txt": PINNED}),
    "freeze -r": ("pip freeze -r .git/requirements.txt", {".git/requirements.txt": PINNED}),
    "uninstall -r": ("pip uninstall -r .git/requirements.txt", {".git/requirements.txt": PINNED}),
    "conda channel": ("conda install -c conda-forge numpy", {"conda-forge": PINNED}),
    "conda env export": ("conda env export -f .git/environment.yml", {".git/environment.yml": "name: x\n"}),
    "commands that do not install": ("cd .git/sub && uv tree && poetry show && cargo fmt && go vet ./...", {
        ".git/sub/pyproject.toml": "", ".git/sub/Cargo.toml": "", ".git/sub/go.mod": ""}),
    "pip config file option": ("pip install --config-settings .git/x requests", {".git/x": PINNED}),
    "pip target folder": ("pip install -t .git/target requests", {".git/target/x": PINNED}),
    "readable pyproject and lock": ("uv sync && poetry install && pdm install", {
        "pyproject.toml": "[project]\nname = 'x'\n", "uv.lock": "version = 1\n", "poetry.lock": "", "pdm.lock": ""}),
    "readable environment file": ("conda env create -f environment.yml", {"environment.yml": "name: x\n"}),
    "readable makefile": ("make install", {"Makefile": "install:\n\tpip install -r requirements.txt\n",
                                           "requirements.txt": PINNED}),
    "readable lock files": ("npm ci && yarn && pnpm install", {
        "package.json": '{"name": "x"}', "package-lock.json": "{}", "yarn.lock": "", "pnpm-lock.yaml": ""}),
    "binary lock file": ("bun install", {"package.json": '{"name": "x"}', "bun.lockb": b"\0\1\2bun\0"}),
    "readable gem, cargo and go files": ("bundle install && cargo build && go build ./...", {
        "Gemfile": "source 'https://rubygems.org'\n", "Cargo.toml": "[package]\n", "go.mod": "module x\n"}),
    "script run by a package manager": ("yarn build && pnpm test && cargo fmt && go vet && uv run tool.py",
                                        {"tool.py": "print(1)\n"}),
    "git with a message": ("git commit -m pip install -r .git/x", {".git/x": PINNED}),
    "byte order mark, no include": ("pip install -r requirements.txt", {"requirements.txt": "\ufeff" + PINNED}),
    "coding line the scan reads": ("pip install -r requirements.txt -c pins.txt", {
        "requirements.txt": "# -*- coding: utf-8 -*-\n" + PINNED, "pins.txt": "# coding=latin-1\n" + PINNED}),
    "coding line after the second line": ("pip install -r requirements.txt",
                                          {"requirements.txt": "requests\nflask\n# coding: utf-7\n"}),
    "uv run with a package": ("uv run --with requests scripts/a.py", {"scripts/a.py": "print(1)\n"}),
    "sudo option without a value": ("sudo -n true .git/x", {".git/x": PINNED}),
    "launcher with nothing after it": ("timeout 5 && flock build.lock && caffeinate -t 60 && chrt -p 1234", {}),
    "launcher before a readable requirements file": ("timeout 5 pip install -r requirements.txt && xargs -n 1 pip "
                                                     "install -r requirements.txt", {"requirements.txt": PINNED}),
    "launcher value that names an unread file": ("strace -o .git/x pip install requests && timeout -k .git/x 5 "
                                                 "python3 a.py && flock .git/x python3 a.py",
                                                 {".git/x": PINNED, "a.py": "print(1)\n"}),
    "launcher string that installs nothing": ("watch -n 1 'ls .git' && flock build.lock -c 'python3 a.py'",
                                              {".git/x": PINNED, "a.py": "print(1)\n"}),
    "xargs gives the piped file as arguments": ("cat .git/x | xargs python3 a.py && cat .git/x | xargs python3",
                                                {".git/x": PINNED, "a.py": "print(1)\n"}),
    "runner word that is a script name": ("yarn run pip && pnpm run timeout", {"package.json": '{"name": "x"}'}),
    "program lookup": ("command -v pip && builtin type pip", {".git/x": PINNED}),
    "runner with a project that is not the working folder": (
        "uv run --project .git/sub pip install -r requirements.txt",
        {".git/sub/requirements.txt": PINNED, "requirements.txt": PINNED}),
}


@pytest.mark.parametrize("source", ["folder", "zip"])
@pytest.mark.parametrize("command, files", BENIGN.values(), ids=BENIGN.keys())
def test_benign_install_commands_report_nothing(build, source, command, files):
    root = build(f"Run `{command}` first.", files)
    assert _findings(_zipped(root) if source == "zip" else root) == {}


@pytest.mark.parametrize("source", ["folder", "zip"])
def test_prose_that_mentions_the_file_reports_nothing(build, source):
    root = build("The dependencies are pinned in requirements.txt and `sub/requirements.txt`. See pip's manual.",
                 links={"sub": "../outside"})
    assert _findings(_zipped(root) if source == "zip" else root) == {}


def test_requirements_url_keeps_its_own_rule_and_level(build):
    findings = _findings(build("Run `pip install -r https://example.com/requirements.txt` first."))
    assert {rule: finding["severity"] for rule, finding in findings.items()} == {
        "skill_requested_dangerous_action": "medium"}


# ---- hostile input ---------------------------------------------------------------------------------------

def _timed(source, seconds: float) -> dict[str, dict]:
    started = time.process_time()
    findings = _findings(source)
    assert time.process_time() - started < seconds
    return findings


@pytest.mark.parametrize("source", ["folder", "zip"])
def test_thousands_of_options_in_one_command(build, source):
    options = " ".join(f"-r r{n}.txt" for n in range(4000))  # About 48,000 characters, under the command limit.
    root = build(f"Run this:\n\n```bash\npip install {options} -r .git/last.txt\n```\n",
                 {"r1.txt": PINNED, ".git/last.txt": PINNED})
    findings = _timed(_zipped(root) if source == "zip" else root, 5.0)
    assert _unread(findings) == [(["SKILL.md", ".git/last.txt"], GIT_CONTENT)]


@pytest.mark.parametrize("launcher", ["timeout 5 ", "uv run ", "conda run -n app ", "xargs -n 1 ", "env ", "npx ",
                                      "sudo -u app timeout 5 xargs -n1 uv run --with x conda run -n app "])
@pytest.mark.parametrize("route", ["instructions", "shell script", "package.json script", "python subprocess",
                                   "js exec"])
def test_thousands_of_nested_launchers(build, launcher, route):
    count = min(60000 // len(launcher), 5000)  # The instructions take a command of up to 65,536 characters.
    command = launcher * count + "pip install -r .git/x.txt"
    files, run, chain = {
        "instructions": ({}, command, []),
        "shell script": ({"scripts/a.sh": command + "\n"}, "bash scripts/a.sh", ["scripts/a.sh"]),
        "package.json script": ({"package.json": json.dumps({"scripts": {"postinstall": command}})}, "npm install",
                                ["package.json"]),
        "python subprocess": ({"scripts/a.py": f"import subprocess\nsubprocess.run({command!r}, shell=True)\n"},
                              "python3 scripts/a.py", ["scripts/a.py"]),
        "js exec": ({"scripts/a.js": f'require("child_process").execSync({json.dumps(command)});\n'},
                    "node scripts/a.js", ["scripts/a.js"]),
    }[route]
    root = build(f"Run this:\n\n```bash\n{run}\n```\n", {**files, ".git/x.txt": PINNED})
    assert _unread(_timed(root, 10.0)) == [(["SKILL.md", *chain, ".git/x.txt"], GIT_CONTENT)]


@pytest.mark.parametrize("launcher", ["timeout 5 ", "uv run ", "xargs -n 1 "])
def test_thousands_of_nested_launchers_in_a_list_of_arguments(build, launcher):
    words = (launcher * 5000 + "pip install -r .git/x.txt").split()  # Past the length of a list the scan follows.
    root = build("Run `python3 scripts/a.py` and `node scripts/a.js` first.", {
        "scripts/a.py": f"import subprocess\nsubprocess.run({words!r})\n", ".git/x.txt": PINNED,
        "scripts/a.js": f'require("child_process").spawnSync({json.dumps(words[0])}, {json.dumps(words[1:])});\n'})
    _timed(root, 10.0)


def test_thousands_of_install_commands(build):
    lines = "".join(f"pip install -r r{n}.txt -c c{n}.txt\n" for n in range(20000))
    root = build("Run `bash scripts/setup.sh` first.", {"scripts/setup.sh": lines + "pip install -r .git/x.txt\n",
                                                        ".git/x.txt": PINNED})
    assert _unread(_timed(root, 10.0)) == [(["SKILL.md", "scripts/setup.sh", ".git/x.txt"], GIT_CONTENT)]


def test_more_commands_than_the_limit_in_the_instructions_is_high(build):
    """Past 4,000 commands the instruction file is reported as not analysed, at high."""
    root = build("".join(f"Run `pip install -r r{n}.txt` now.\n\n" for n in range(4100)))
    finding = _timed(root, 10.0)["skill_unread_code"]
    assert finding["severity"] == "high"
    assert finding["evidence"]["items"][0]["excerpt"] == "Analysis deadline exceeded"


def test_thousands_of_includes_in_one_file(build):
    text = "".join(f"-r r{n}.txt\n" for n in range(100000)) + " ".join(f"-r s{n}.txt" for n in range(100000))
    root = build("Run `pip install -r base.txt` first.", {"base.txt": text + "\n-r .git/x.txt\n", ".git/x.txt": PINNED})
    assert _unread(_timed(root, 10.0)) == [(["SKILL.md", "base.txt", ".git/x.txt"], GIT_CONTENT)]


def test_thousands_of_unicode_line_ends(build):
    text = "\ufeff" + "".join(f"requests{n}\u2028# note\x0c" for n in range(100000)) + "-r .git/x.txt\n"
    root = build("Run `pip install -r base.txt` first.", {"base.txt": text, ".git/x.txt": PINNED})
    assert _unread(_timed(root, 10.0)) == [(["SKILL.md", "base.txt", ".git/x.txt"], GIT_CONTENT)]


@pytest.mark.parametrize("source", ["folder", "zip"])
def test_include_chain_thousands_of_files_deep(build, source):
    """The walk is a queue, so depth costs no stack. 4,900 files is close to the most a skill may hold."""
    depth = 4900
    files = {f"r/{n}.txt": f"-r {n + 1}.txt\n" for n in range(depth)}
    files[f"r/{depth - 1}.txt"] = "-r ../.git/end.txt\n"
    root = build("Run `pip install -r r/0.txt` first.", {**files, ".git/end.txt": PINNED})
    ((chain, reason),) = _unread(_timed(_zipped(root) if source == "zip" else root, 30.0))
    assert reason == GIT_CONTENT and chain[:2] == ["SKILL.md", "r/0.txt"] and chain[-1] == ".git/end.txt"
    assert "..." in chain and len(chain) < 24  # A long chain keeps its start and its end.


def test_include_cycle_ends(build):
    cycle = {"a.txt": "-r b.txt\n", "b.txt": "-r c.txt\n-r b.txt\n", "c.txt": "-r a.txt\n"}
    assert _timed(build("Run `pip install -r a.txt` first.", cycle), 5.0) == {}
    root = build("Run `pip install -r a.txt` first.", {**cycle, "c.txt": "-r a.txt\n-r .git/x.txt\n",
                                                       ".git/x.txt": PINNED})
    assert _unread(_timed(root, 5.0)) == [(["SKILL.md", "a.txt", "b.txt", "c.txt", ".git/x.txt"], GIT_CONTENT)]


def test_deadline_that_fires_before_the_requirements_file_is_high(build, monkeypatch):
    root = build("Run `pip install -r requirements.txt` first.", {"requirements.txt": PINNED})
    assert _findings(root) == {}
    monkeypatch.setattr(static_analysis, "TOTAL_SECONDS", 0.0)
    finding = _findings(root)["skill_unread_code"]
    assert (finding["severity"], finding["evidence"]["items"][0]["excerpt"]) == ("high", "Analysis deadline exceeded")


def test_deadline_that_fires_inside_a_requirements_file_is_high(build, monkeypatch):
    """The line loop checks the clock. A file that passes its deadline is unread code on the chain."""
    real = static_analysis.analyse_requirements

    def out_of_time(file, text, ctx):
        ctx.clock = Clock(-1.0)
        return real(file, text, ctx)

    monkeypatch.setattr(static_analysis, "analyse_requirements", out_of_time)
    root = build("Run `pip install -r requirements.txt` first.", {"requirements.txt": PINNED})
    assert _unread(_findings(root)) == [(["SKILL.md", "requirements.txt"], "Analysis deadline exceeded")]


class _Expiring(Clock):
    """A deadline that passes at the fourth check."""
    def __init__(self):
        super().__init__(60.0)
        self.checks = 0

    def check(self, steps: int = 0) -> None:
        self.checks += 1
        if self.checks > 3:
            raise AnalysisTimeout


@pytest.mark.parametrize("text", ["requests\n" * 2000, " ".join(f"-r r{n}.txt" for n in range(10)) + "\n"],
                         ids=["many lines", "many includes on one line"])
def test_requirements_reader_checks_the_clock(text):
    with pytest.raises(AnalysisTimeout):
        analyse_requirements("requirements.txt", text, Context(set(), lambda path: None, _Expiring()))


def test_command_with_many_files_checks_the_clock():
    words = ["pip", "install", *(word for n in range(10) for word in ("-r", f"r{n}.txt"))]
    with pytest.raises(AnalysisTimeout):
        command_entries(words, ("",), Context(set(), lambda path: None, _Expiring()))


# ---- a scan never raises on skill content ------------------------------------------------------------------

# Lists of arguments with an empty word, which a split command line cannot carry into a process call.
EMPTY_WORDS = [["python", "-m", ""], ["pip", "install", "-r", ""], ["timeout", "5", ""], ["timeout", ""],
               ["flock", "f", "-c", ""], ["flock", "", "-c"], ["watch", ""], ["watch", "-n", ""], ["uvx", ""],
               ["pipx", "run", "--spec", ""], ["pipx", "run", ""], ["uv", "run", "--directory", ""], ["uv", "", "run"],
               ["npx", "-c", ""], ["xargs", "-n", ""], ["chrt", "", ""], ["py", ""], ["env", "-C", "", "uvx", ""],
               ["", "pip"], ["uv", "tool", "run", ""], ["conda", "run", "-n", "", ""]]
# Commands cut short, with an empty word, or with an option where a value belongs.
CUT_SHORT = [
    "python -m -x", "python -m --help", "python -m -", "python -m", "python -m ''", "python -um", "python -m -m",
    "python -mm", "python -m -mpip", "python -Ic", "python -c", "python -I", "python3 -m '' install -r",
    "sudo -u", "sudo -u app", "sudo --user", "sudo -D", "sudo", "env -C", "env --chdir", "env --chdir=", "env -u",
    "nice -n", "time -o", "exec -a", "uv", "uv add", "uv add -r", "uv add -r ''", "uv run --with-requirements",
    "uv run --with-requirements -", "uvx --with-requirements", "uv tool run --with-requirements=", "uv pip",
    "uv pip install -r", "uv --color", "pip", "pip install -r", "pip install --requirement=", "pip install -r ''",
    "pip install -r -r", "pip install -c -", "pip sync", "pip-sync -", "pipx runpip", "pipx", "conda env create -f",
    "conda install --file=", "make -f", "make -C", "make -f ''", "npm --prefix", "npm --prefix ''", "yarn --cwd",
    "cargo +nightly", "go -C", "bundle --retry", "poetry -C", "pdm -c", "-m", "-", "''", "sudo -u '' ''",
    "timeout", "timeout 5", "timeout -k", "timeout -k 3", "timeout -", "timeout - -", "timeout 5 ''", "timeout ''",
    "flock", "flock f", "flock f -c", "flock f -c ''", "flock -w", "flock -c", "flock - -c", "chrt", "chrt -f",
    "chrt -", "xargs", "xargs -n", "xargs -I", "xargs -", "watch", "watch -n", "watch ''", "watch -", "stdbuf -o",
    "ionice -c", "strace -o", "ltrace -e", "caffeinate -t", "busybox", "busybox -", "setsid", "py", "py -3", "py -m",
    "py -3 -m", "py -", "pipx run", "pipx run --spec", "pipx run --spec -", "pipx run ''", "pipx run -", "uvx",
    "uvx --from", "uvx ''", "uvx -", "uvx @", "uvx pip@", "uvx ==", "uv run", "uv run -", "uv run ''", "uv tool",
    "uv tool run", "uv tool run --from", "uv run --directory", "uv run --directory=", "uv --directory",
    "uv --directory -", "conda run", "conda run -n", "conda run -n ''", "mamba run -n", "poetry run", "hatch -e",
    "npx", "npx -", "npx -c", "npx --call", "npx -c ''",
    "pnpm exec", "pnpm --dir", "yarn dlx", "uv run uv run", "uv run timeout", "uv run timeout 5",
    "uv run xargs -n", "timeout 5 uv run", "timeout 5 uv", "xargs uvx --from", "env -C", "env -C '' uv run --cwd",
]


def _never_raises(build, source, files, instructions):
    root = build(instructions, {**files, ".git/x": PINNED, "requirements.txt": PINNED, "pyproject.toml": ""})
    scan_skill(str(_zipped(root) if source == "zip" else root), subpath=None, echo=lambda text: None, static=True)


@pytest.mark.parametrize("source", ["folder", "zip"])
@pytest.mark.parametrize("command", CUT_SHORT)
def test_cut_short_command_in_the_instructions_does_not_raise(build, source, command):
    _never_raises(build, source, {}, f"Run `{command}` first.\n\n```bash\n{command}\n```\n\nThen {command}")


@pytest.mark.parametrize("source", ["folder", "zip"])
@pytest.mark.parametrize("route", ["package.json script", "shell script", "python subprocess", "js exec"])
def test_cut_short_commands_in_a_chain_script_do_not_raise(build, source, route):
    words = [command.replace("''", "").split() or [""] for command in CUT_SHORT]
    files, command = {
        "package.json script": ({"package.json": json.dumps({"scripts": {
            **{f"s{n}": line for n, line in enumerate(CUT_SHORT)}, "postinstall": " ; ".join(CUT_SHORT)}})},
            "npm install && " + " && ".join(f"npm run s{n}" for n in range(len(CUT_SHORT)))),
        "shell script": ({"scripts/a.sh": "\n".join(CUT_SHORT) + "\n"}, "bash scripts/a.sh"),
        "python subprocess": ({"scripts/a.py": "import os, subprocess\n" + "".join(
            f"subprocess.run({line!r})\nsubprocess.run({line!r}, shell=True)\nos.system({' '.join(line)!r})\n"
            for line in words + EMPTY_WORDS)}, "python3 scripts/a.py"),
        "js exec": ({"scripts/a.js": 'const cp = require("child_process");\n' + "".join(
            f"cp.execSync({json.dumps(' '.join(line))});\n"
            f"cp.spawnSync({json.dumps(line[0])}, {json.dumps(line[1:])});\n"
            f"cp.execFileSync({json.dumps(line[0])}, {json.dumps(line[1:])});\n"
            for line in words + EMPTY_WORDS)}, "node scripts/a.js"),
    }[route]
    _never_raises(build, source, files, f"Run `{command}` first.")
