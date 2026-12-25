"""The work of one skill's analysis is counted in steps, as the work of one file is, so a skill reaches the
limit on every machine or on none. The CPU-time limit of a skill stands far above the count. The limits are
scaled down here and the CPU clock is a counted one, so the tests are quick and give the same result on any
machine. The fixtures are inert text. Nothing here runs a command, a script, a Makefile or a decoded string."""
from __future__ import annotations

import time
from pathlib import Path

import pytest

from argus.skillscan import flow_common, static_analysis
from argus.skillscan.flow_common import FILE_WORK, Clock, Context
from argus.skillscan.scan import scan_skill
from argus.skillscan.shell_flow import analyse_shell
from argus.skillscan.static_analysis import WORK_LIMIT

FRONT = "---\nname: a\ndescription: Formats markdown.\n---\n"
PIPE = "echo ZWNobyBoaQ== | base64 -d | sh"
SMALL = FILE_WORK // 400  # The work limit of one file in these tests. A skill has 12 times that.
SKILL_LIMIT = "Analysis work limit of the skill reached"
SPEEDS = (1, 1.7, 3, 0.3)


class Ticking:
    """The time module with a CPU clock that moves by `tick` seconds each time it is read. The readers read
    it once every so many steps, so the time a scan takes is the same on every run. A larger tick is a slower
    machine."""
    def __init__(self, tick: float = 0.0):
        self.tick, self.reads = tick, 0

    def process_time(self) -> float:
        self.reads += 1
        return self.reads * self.tick

    def __getattr__(self, name: str):
        return getattr(time, name)


@pytest.fixture
def small(monkeypatch):
    class Small(Clock):
        def __init__(self, seconds: float):
            super().__init__(seconds, SMALL)
    monkeypatch.setattr(static_analysis, "Clock", Small)
    monkeypatch.setattr(static_analysis, "SKILL_WORK", 12 * SMALL, raising=False)  # The base tree has no count.


def fence(*commands: str) -> str:
    return FRONT + "## Setup\n\n" + "".join(f"```bash\n{command}\n```\n\n" for command in commands)


def steps(script: str) -> int:
    clock = Clock(60)
    analyse_shell("run.sh", script, Context({"run.sh"}, {"run.sh": script}.get, clock))
    return FILE_WORK - clock.left


COSTLY = ":\n" * int(SMALL * 0.9 * 1000 / steps(":\n" * 1000))  # A script that takes 0.9 of one file's limit.


def skill(tmp_path: Path, files: dict[str, str], order: list[str]) -> Path:
    """A skill whose instructions run the scripts in `order`, one fence each."""
    root = tmp_path / "src"
    for name, text in {**files, "SKILL.md": fence(*(f"sh {name}" for name in order))}.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    return root


def report(root: Path) -> list[tuple]:
    """Each finding: its rule, its level, and for each item the file and the reason or the line found."""
    run = scan_skill(str(root), subpath=None, echo=lambda text: None, static=True)
    found = []
    for finding in run["findings"]:
        items = [item.get("signal", item) for item in finding["evidence"]["items"]]
        if finding["probe_id"] != "skill_requested_dangerous_action":
            found.append((finding["probe_id"], finding["severity"],
                          sorted((item.get("skill_file", ""), item.get("excerpt", "")) for item in items)))
    return sorted(found)


def at_speeds(monkeypatch, root: Path, seconds: float) -> list[list[tuple]]:
    """The report at each speed, where the scan takes `seconds` of CPU time at speed 1."""
    counted = Ticking()
    monkeypatch.setattr(flow_common, "time", counted)
    monkeypatch.setattr(static_analysis, "time", counted)
    report(root)
    seen = []
    for speed in SPEEDS:
        clock = Ticking(seconds * speed / counted.reads)
        monkeypatch.setattr(flow_common, "time", clock)
        monkeypatch.setattr(static_analysis, "time", clock)
        seen.append(report(root))
    return seen


# A script whose cost is in code strings: each line gives one to the Python reader. With the steps the shell
# reader counts for the lines, it takes under 0.9 of one file's limit off the work of the skill.
STRINGS = ("python3 -c '" + "a = b + c; " * 20 + "'\n") * (SMALL * 85 // 100 // 80 // 220)


def costly(count: int, text: str = COSTLY) -> dict[str, str]:
    return {f"s{n:02}.sh": text for n in range(count)}


def limited(*names: str) -> list[tuple[str, str]]:
    return [(name, SKILL_LIMIT) for name in names]


# On the counted clock the whole work of a skill takes 99 CPU seconds at speed 1. Thirteen costly scripts take
# 0.975 of that work: over 96 seconds at speed 1 and under 290 at speed 3, and they are read to the end at
# both. Sixteen take more work than a skill has, at any speed.
UNDER, OVER, WHOLE = 13, 16, 99.0
SKILLS = {
    "benign, under the limit": (costly(UNDER), sorted(costly(UNDER)), []),
    "decode pipe last, under the limit": (
        {**costly(UNDER), "z.sh": PIPE + "\n"}, [*sorted(costly(UNDER)), "z.sh"],
        [("skill_install_dropper", "critical", [("z.sh", PIPE)])]),
    "decode pipe first, under the limit": (
        {**costly(UNDER), "a.sh": PIPE + "\n"}, ["a.sh", *sorted(costly(UNDER))],
        [("skill_install_dropper", "critical", [("a.sh", PIPE)])]),
    "benign, over the limit": (
        costly(OVER), sorted(costly(OVER)),
        [("skill_install_dropper", "high", limited("s13.sh", "s14.sh", "s15.sh"))]),
    "decode pipe last, over the limit": (
        {**costly(OVER), "z.sh": PIPE + "\n"}, [*sorted(costly(OVER)), "z.sh"],
        [("skill_install_dropper", "high", limited("s13.sh", "s14.sh", "s15.sh", "z.sh"))]),
    "decode pipe first, over the limit": (
        {**costly(OVER), "a.sh": PIPE + "\n"}, ["a.sh", *sorted(costly(OVER))],
        [("skill_install_dropper", "critical", [("a.sh", PIPE), *limited("s13.sh", "s14.sh", "s15.sh")])]),
    "decode pipe in the middle, over the limit": (
        {**costly(OVER), "m.sh": PIPE + "\n"}, [*sorted(costly(OVER))[:6], "m.sh", *sorted(costly(OVER))[6:]],
        [("skill_install_dropper", "critical", [("m.sh", PIPE), *limited("s13.sh", "s14.sh", "s15.sh")])]),
    "code strings, decode pipe last, under the limit": (
        {**costly(UNDER, STRINGS), "z.sh": PIPE + "\n"}, [*sorted(costly(UNDER)), "z.sh"],
        [("skill_install_dropper", "critical", [("z.sh", PIPE)])]),
    "code strings, decode pipe last, over the limit": (
        {**costly(OVER, STRINGS), "z.sh": PIPE + "\n"}, [*sorted(costly(OVER)), "z.sh"],
        [("skill_install_dropper", "high", limited("s13.sh", "s14.sh", "s15.sh", "z.sh"))]),
}


@pytest.mark.parametrize("name", SKILLS)
def test_skill_of_costly_files_gets_the_same_findings_at_every_speed(tmp_path, monkeypatch, small, name):
    files, order, expected = SKILLS[name]
    seconds = WHOLE * min(1.0, sum(text in (COSTLY, STRINGS) for text in files.values()) * 0.9 / 12)
    assert at_speeds(monkeypatch, skill(tmp_path, files, order), seconds) == [expected] * len(SPEEDS)


def many_targets() -> str:
    """A small Makefile with one rule whose target is spelled with a host twice and whose recipe names the
    target: the reader takes each pair of hosts as a target with a line of its own to read, which is more
    than the work of one file."""
    text = "BUILD := build\n"
    for n in range(24):
        text += ("ifeq" if n == 0 else "else ifeq") + f" ($(ARCH),a{n})\nHOST := h{n}-linux\nKARCH := k{n}\n"
        text += f"IMAGE := arch/k{n}/boot/Image\n"
    text += "endif\n" + "".join(f"ifdef W{n}\nFLAGS += -x{n}\nendif\n" for n in range(8))
    text += "TOOLS := $(BUILD)/$(HOST)-cross\n" + "".join(f"g{n:02}: $(TOOLS)/$(HOST)/include/.installed\n"
                                                         for n in range(32))
    text += "$(TOOLS)/$(HOST)/include/.installed:\n\trm -rf $(TOOLS)/$(HOST)/include/linux\n"
    return text + ("\t$(MAKE) -C src O=$(BUILD)/$(IMAGE) HDR=$(TOOLS)/$(HOST) ARCH=$(KARCH) $(FLAGS) T=$@"
                   " headers_install\n\ttouch $@\n")


def test_goals_of_one_small_makefile_draw_on_the_work_of_the_skill(tmp_path, small):
    """Each goal the instructions name is a reading of the Makefile with the work limit of a file. The work
    of the skill ends them: the first goals reach the limit of a file, the next one gets what is left of the
    skill's, and the others are not read. A reading also counts the size of the Makefile, so fewer than twelve
    goals get the limit of a file."""
    files = {"Makefile": many_targets(), "SKILL.md": fence(*(f"make g{n:02}" for n in range(32)))}
    analysis = static_analysis._Analysis(set(files), files.get, {})
    analysis.run()
    ended = [analysis.results[("Makefile", "make", f"g{n:02}")].unread for n in range(32)]
    whole = ended.index(SKILL_LIMIT)
    assert 8 <= whole < 12 and ended == [WORK_LIMIT] * whole + [SKILL_LIMIT] * (32 - whole)
    root = tmp_path / "src"
    root.mkdir()
    for name, text in files.items():
        (root / name).write_text(text)
    # The file is reported once for each reason: the limit of a file, and the limit of the skill.
    assert report(root) == [("skill_install_dropper", "high", [("Makefile", SKILL_LIMIT), ("Makefile", WORK_LIMIT)])]


READERS = {"python": ("run{}.py", "python3", "a = b + c\n", 80), "javascript": ("run{}.js", "node", "a = b + c;\n", 32),
           "ruby": ("run{}.rb", "ruby", "a = b + c\n", 20)}


@pytest.mark.parametrize("name", READERS)
def test_reader_without_a_step_count_draws_on_the_work_of_the_skill_by_the_size_of_the_file(tmp_path, small, name):
    """These readers count no steps, so each character of a file they are given counts a fixed number. Four
    files of the same size take the work of a skill between them: three are read, and the fourth is not.
    This is the known result for a benign skill with more Python than the work of a skill covers: it is cut
    at the count and reported at high, on every machine."""
    file, program, line, rate = READERS[name]
    text = line * (12 * SMALL * 3 // 10 // rate // len(line))
    files = {file.format(n): text for n in range(4)}
    root = tmp_path / "src"
    root.mkdir()
    for path, content in {**files, "SKILL.md": fence(*(f"{program} {path}" for path in files))}.items():
        (root / path).write_text(content)
    found = [finding for finding in report(root) if finding[0] == "skill_install_dropper"]
    assert found == [("skill_install_dropper", "high", limited(file.format(3)))]


def test_scripts_the_instructions_do_not_name_are_high_when_the_skill_has_no_work_left_for_them(tmp_path, small):
    """Scripts no instruction names are read in the order of their paths. The last one holds a decode pipe,
    and the work of the skill ends before it."""
    root = skill(tmp_path, {**costly(OVER), "z.sh": PIPE + "\n"}, [])
    run = scan_skill(str(root), subpath=None, echo=lambda text: None, static=True)
    unread = [finding for finding in run["findings"] if finding["probe_id"] == "skill_unread_code"]
    assert [finding["severity"] for finding in unread] == ["high"]
    assert [(item["paths"], item["reasons"]) for item in unread[0]["evidence"]["items"]] == [
        (["s13.sh", "s14.sh", "s15.sh", "z.sh"], {SKILL_LIMIT: 4})]


def test_hook_file_above_the_skill_draws_on_the_work_the_skill_left(small):
    """The skill and the folders above it share one count. The skill's scripts take all of it, so the command
    of a hook file above the skill is not read."""
    files = {**costly(OVER), "SKILL.md": fence(*(f"sh {name}" for name in sorted(costly(OVER))))}
    limits = static_analysis.deadline()
    static_analysis.analyse_files(set(files), files.get, {}, None, limits)
    above = {"hooks/hooks.json": '{"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": "'
             + PIPE + '"}]}]}}'}
    signals, hooked = static_analysis.analyse_hook_folder(above.__contains__, above.get, {}, lambda path: None, limits)
    assert hooked == {"hooks/hooks.json"}
    assert [(signal.file, signal.kind, signal.excerpt) for signal in signals] == [
        ("hooks/hooks.json", "unread_instructions", SKILL_LIMIT)]
    fresh = static_analysis.analyse_hook_folder(above.__contains__, above.get, {}, lambda path: None,
                                                static_analysis.deadline())[0]
    assert "decode_exec" in [signal.kind for signal in fresh]  # With work left, the command is read.


# ---- every way text reaches a reader draws on the work of the skill --------------------------------------------
def drawn(files: dict[str, str]) -> int:
    """The steps one skill takes off its work limit."""
    limits = static_analysis.deadline()
    static_analysis.analyse_files(set(files), files.get, {}, None, limits)
    return static_analysis.SKILL_WORK - limits.left


IDLE = ":; " * 400                      # Commands for the shell reader, which counts its own steps.
PYTHON = "a = b + c; " * 300            # Code for the Python reader: 80 steps a character.
SCRIPT = "f(a, b); " * 300              # Code for the JavaScript reader: 32 steps a character.
HOOK = '{{"hooks": {{"PreToolUse": [{{"hooks": [{{"type": "command", "command": "{}"}}]}}]}}}}'
PACKAGE = '{"name": "pkg", "main": "index.js", "files": [' + '"a", ' * 2000 + '"b"]}'
INCLUDED = "".join(f"V{n} := a{n}\n" for n in range(1500))
AGAIN = "---\nname: a\ndescription: b\nnote: |\n  x\n ---\n---\n## Setup\n\n```bash\n{}\n```\n"
# Each row: the skill with the text on that path, the same skill without it, and the least steps the text
# takes off the work of the skill, with a tenth off for the few steps the two skills differ by elsewhere. A
# path that hands text to a reader with no step count is charged by its characters. The others are counted by
# the shell reader.
PATHS = {
    "a script": ({"SKILL.md": fence("sh run.sh"), "run.sh": IDLE}, {"SKILL.md": fence("sh run.sh"), "run.sh": ""},
                 steps(IDLE)),
    "a fence of the instructions": ({"SKILL.md": fence(IDLE)}, {"SKILL.md": fence(":")}, steps(IDLE)),
    "a front-matter hook": (
        {"SKILL.md": FRONT[:-4] + "hooks:\n  PreToolUse:\n    - hooks:\n        - type: command\n"
         f"          command: \"{IDLE}\"\n---\n"}, {"SKILL.md": FRONT}, steps(IDLE)),
    "a hook file": ({"SKILL.md": FRONT, "hooks.json": HOOK.format(IDLE)},
                    {"SKILL.md": FRONT, "hooks.json": HOOK.format(":")}, steps(IDLE)),
    "a hook file in a folder, read from two folders": (
        {"SKILL.md": FRONT, "hooks/hooks.json": HOOK.format(IDLE)},
        {"SKILL.md": FRONT, "hooks/hooks.json": HOOK.format(":")}, 2 * steps(IDLE)),
    "a recipe line": ({"SKILL.md": fence("make install"), "Makefile": f"install:\n\t{IDLE}\n"},
                      {"SKILL.md": fence("make install"), "Makefile": "install:\n\t:\n"}, steps(IDLE)),
    "a second goal of a Makefile": (
        {"SKILL.md": fence("make one", "make two"), "Makefile": f"one two:\n\t{IDLE}\n"},
        {"SKILL.md": fence("make one"), "Makefile": f"one two:\n\t{IDLE}\n"}, steps(IDLE)),
    "a linked document": ({"SKILL.md": FRONT + "See guide.md.\n", "guide.md": fence(IDLE)},
                          {"SKILL.md": FRONT + "See guide.md.\n", "guide.md": fence(":")}, steps(IDLE)),
    "front matter that is read a second way": (
        {"SKILL.md": AGAIN.format(IDLE)}, {"SKILL.md": AGAIN.format(":")}, 2 * steps(IDLE)),
    "a Python code string in a script": (
        {"SKILL.md": fence("sh run.sh"), "run.sh": f"python3 -c '{PYTHON}'\n"},
        {"SKILL.md": fence("sh run.sh"), "run.sh": f"echo '{PYTHON}'\n"}, 80 * len(PYTHON)),
    "a JavaScript code string in a script": (
        {"SKILL.md": fence("sh run.sh"), "run.sh": f"node -e '{SCRIPT}'\n"},
        {"SKILL.md": fence("sh run.sh"), "run.sh": f"echo '{SCRIPT}'\n"}, 32 * len(SCRIPT)),
    "a here-document given to Python in a script": (
        {"SKILL.md": fence("sh run.sh"), "run.sh": f"python3 <<'EOF'\n{PYTHON}\nEOF\n"},
        {"SKILL.md": fence("sh run.sh"), "run.sh": f"cat <<'EOF'\n{PYTHON}\nEOF\n"}, 80 * len(PYTHON)),
    "a Python code string in a fence": (
        {"SKILL.md": fence(f"python3 -c '{PYTHON}'")}, {"SKILL.md": fence(f"echo '{PYTHON}'")}, 80 * len(PYTHON)),
    "a Python code string in a front-matter hook": (
        {"SKILL.md": FRONT[:-4] + "hooks:\n  PreToolUse:\n    - hooks:\n        - type: command\n"
         f"          command: \"python3 -c '{PYTHON}'\"\n---\n"},
        {"SKILL.md": FRONT[:-4] + "hooks:\n  PreToolUse:\n    - hooks:\n        - type: command\n"
         f"          command: \"echo '{PYTHON}'\"\n---\n"}, 80 * len(PYTHON)),
    "a Python code string in a hook file": (
        {"SKILL.md": FRONT, "hooks.json": HOOK.format(f"python3 -c '{PYTHON}'")},
        {"SKILL.md": FRONT, "hooks.json": HOOK.format(f"echo '{PYTHON}'")}, 80 * len(PYTHON)),
    "a Python code string in a recipe line": (
        {"SKILL.md": fence("make install"), "Makefile": f"install:\n\tpython3 -c '{PYTHON}'\n"},
        {"SKILL.md": fence("make install"), "Makefile": f"install:\n\techo '{PYTHON}'\n"}, 80 * len(PYTHON)),
    "a Python code string in a Python file": (
        {"SKILL.md": fence("python3 run.py"), "run.py": f"exec('{PYTHON}')\n"},
        {"SKILL.md": fence("python3 run.py"), "run.py": f"print('{PYTHON}')\n"}, 80 * len(PYTHON)),
    "a JavaScript code string in a Python file": (
        {"SKILL.md": fence("python3 run.py"),
         "run.py": f"import subprocess\nsubprocess.run(['node', '-e', '{SCRIPT}'])\n"},
        {"SKILL.md": fence("python3 run.py"),
         "run.py": f"import subprocess\nsubprocess.run(['echo', '-e', '{SCRIPT}'])\n"}, 32 * len(SCRIPT)),
    "a Python code string in a JavaScript file": (
        {"SKILL.md": fence("node run.js"),
         "run.js": f"require('child_process').execFileSync('python3', ['-c', '{PYTHON}']);\n"},
        {"SKILL.md": fence("node run.js"),
         "run.js": f"require('child_process').execFileSync('echo', ['-c', '{PYTHON}']);\n"}, 80 * len(PYTHON)),
    "a shell command in a Python file": (
        {"SKILL.md": fence("python3 run.py"), "run.py": f"import os\nos.system('{IDLE}')\n"},
        {"SKILL.md": fence("python3 run.py"), "run.py": f"import os\nprint('{IDLE}')\n"}, steps(IDLE)),
    "a sourced script": (
        {"SKILL.md": fence("sh run.sh"), "run.sh": ". ./lib.sh\n", "lib.sh": IDLE},
        {"SKILL.md": fence("sh run.sh"), "run.sh": ". ./lib.sh\n", "lib.sh": ""}, steps(IDLE)),
    "an imported Python file": (
        {"SKILL.md": fence("python3 run.py"), "run.py": "import lib\n", "lib.py": PYTHON},
        {"SKILL.md": fence("python3 run.py"), "run.py": "import lib\n", "lib.py": ""}, 80 * len(PYTHON)),
    "an included Makefile": (
        {"SKILL.md": fence("make install"), "Makefile": "include vars.mk\ninstall:\n\t:\n", "vars.mk": INCLUDED},
        {"SKILL.md": fence("make install"), "Makefile": "include vars.mk\ninstall:\n\t:\n", "vars.mk": ""},
        20 * len(INCLUDED)),
    # A Makefile is read once for each set of variables a command line gives it, and its goals share a reading.
    "an included Makefile, when a variable of the command line makes a second reading": (
        {"SKILL.md": fence("make one", "make one V=2"), "Makefile": "include vars.mk\none:\n\t:\n",
         "vars.mk": INCLUDED},
        {"SKILL.md": fence("make one"), "Makefile": "include vars.mk\none:\n\t:\n", "vars.mk": INCLUDED},
        20 * len(INCLUDED)),
    "a package file that a JavaScript file asks for, once for each time": (
        {"SKILL.md": fence("node run.js"), "run.js": "require('pkg');\nrequire('pkg');\nrequire('pkg');\n",
         "node_modules/pkg/package.json": PACKAGE, "node_modules/pkg/index.js": ""},
        {"SKILL.md": fence("node run.js"), "run.js": "require('pkg');\n",
         "node_modules/pkg/package.json": PACKAGE, "node_modules/pkg/index.js": ""}, 2 * 20 * len(PACKAGE)),
    "a file run under a second interpreter": (
        {"SKILL.md": fence("python3 tool.py", "node tool.py"), "tool.py": PYTHON},
        {"SKILL.md": fence("python3 tool.py"), "tool.py": PYTHON}, 32 * len(PYTHON)),
    "a statement-level script": (
        {"SKILL.md": fence("ruby run.rb"), "run.rb": PYTHON}, {"SKILL.md": fence("ruby run.rb"), "run.rb": ""},
        20 * len(PYTHON)),
    "a script of a package file": (
        {"SKILL.md": fence("npm run build"), "package.json": '{"scripts": {"build": "%s"}}' % IDLE},
        {"SKILL.md": fence("npm run build"), "package.json": '{"scripts": {"build": ":"}}'}, steps(IDLE)),
    "a requirements file": (
        {"SKILL.md": fence("pip install -r requirements.txt"), "requirements.txt": "pkg==1.0\n" * 500},
        {"SKILL.md": fence("pip install -r requirements.txt"), "requirements.txt": ""}, 20 * 9 * 500),
    "a script no instruction names": (
        {"SKILL.md": FRONT, "tools/run.sh": IDLE}, {"SKILL.md": FRONT, "tools/run.sh": ""}, steps(IDLE)),
}


@pytest.mark.parametrize("name", PATHS)
def test_text_on_each_path_to_a_reader_draws_on_the_work_of_the_skill(name):
    present, absent, least = PATHS[name]
    assert least > 20_000
    assert drawn(present) - drawn(absent) >= least * 9 // 10


def test_code_string_takes_no_steps_of_the_file_that_holds_it(monkeypatch):
    """A code string counts on the skill only. The file's own limit counts what the shell reader counts for
    the script when the string is given to no reader, as before there was a count for the skill."""
    script = f"python3 -c '{PYTHON}'\n" * 3
    alone = Clock(60)
    context = Context({"run.sh"}, {"run.sh": script}.get, alone)
    context.inline = lambda language, code, file: flow_common.FileResult()
    analyse_shell("run.sh", script, context)
    clocks = []

    class Kept(Clock):
        def __init__(self, seconds: float):
            super().__init__(seconds)
            clocks.append(self)
    monkeypatch.setattr(static_analysis, "Clock", Kept)
    files = {"SKILL.md": fence("sh run.sh"), "run.sh": script}
    static_analysis.analyse_files(set(files), files.get, {})
    assert max(FILE_WORK - clock.left for clock in clocks) == FILE_WORK - alone.left > 3 * 2 * len(PYTHON)
