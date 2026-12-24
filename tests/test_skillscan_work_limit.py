"""The work of one file's analysis is counted in steps of the readers, so a file reaches the limit on every
machine or on none: its level does not change with the speed or the load of the machine. The fixtures are
inert text. Nothing here runs a command, a script, a Makefile or a decoded string."""
from __future__ import annotations

import time
from pathlib import Path

import pytest

from argus.skillscan import flow_common, static_analysis
from argus.skillscan.flow_common import FILE_WORK, AnalysisTimeout, Clock, Context, WorkLimit
from argus.skillscan.make_flow import MAKE_UNEXPANDED, analyse_make
from argus.skillscan.scan import scan_skill
from argus.skillscan.static_analysis import WORK_LIMIT

FRONT = "---\nname: a\ndescription: Formats markdown.\n---\n"
PIPE = "echo ZWNobyBoaQ== | base64 -d | sh"
WRITE = "echo ZWNobyBoaQ== | base64 -d > k.sh"


def fence(*commands: str) -> str:
    return FRONT + "## Setup\n\n" + "".join(f"```bash\n{command}\n```\n\n" for command in commands)


def skill(tmp_path: Path, files: dict[str, str]) -> Path:
    root = tmp_path / "src"
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    return root


def report(root: Path) -> list[tuple]:
    """Each finding: its rule, its level, and for each item the file and the reason or the line found. Without
    the text rule, which reads a line as text wherever it stands in a file."""
    run = scan_skill(str(root), subpath=None, echo=lambda text: None, static=True)
    found = []
    for finding in run["findings"]:
        items = [item.get("signal", item) for item in finding["evidence"]["items"]]
        if finding["probe_id"] != "skill_requested_dangerous_action":
            found.append((finding["probe_id"], finding["severity"],
                          sorted((item["skill_file"], item["excerpt"]) for item in items)))
    return sorted(found)


def many_targets(per_target: str = "") -> str:
    """A Makefile that picks a host and a kernel folder by architecture, with one rule whose target is spelled
    with the host twice: the reader takes each pair of hosts as a target, and each gets the recipe."""
    text = "BUILD := build\n"
    for n in range(24):
        text += ("ifeq" if n == 0 else "else ifeq") + f" ($(ARCH),a{n})\nHOST := h{n}-linux\nKARCH := k{n}\n"
        text += f"IMAGE := arch/k{n}/boot/Image\n"
    text += "endif\n" + "".join(f"ifdef W{n}\nFLAGS += -x{n}\nendif\n" for n in range(8))
    text += "TOOLS := $(BUILD)/$(HOST)-cross\ninstall: $(TOOLS)/$(HOST)/include/.installed\n"
    text += "$(TOOLS)/$(HOST)/include/.installed:\n\trm -rf $(TOOLS)/$(HOST)/include/linux\n"
    return text + ("\t$(MAKE) -C src O=$(BUILD)/$(IMAGE) HDR=$(TOOLS)/$(HOST) ARCH=$(KARCH) $(FLAGS)" + per_target
                   + " headers_install\n\ttouch $@\n")


# ---- the same findings at every speed --------------------------------------------------------------------------
class Faster:
    """The time module with a CPU clock that runs `speed` times as fast: what the deadlines see on a machine
    that is that many times slower, or that busy."""
    def __init__(self, speed: float):
        self.speed = speed

    def process_time(self) -> float:
        return time.process_time() * self.speed

    def __getattr__(self, name: str):
        return getattr(time, name)


# A line that does nothing is one command for the shell reader: 60 steps of the work limit.
IDLE = ":\n"
SPEED = {
    "an ordinary Makefile, one rule for many targets": (
        {"SKILL.md": fence("make install"), "Makefile": many_targets()},
        [("skill_unread_code", "medium", [("Makefile", MAKE_UNEXPANDED)])]),
    "a script just under the work limit": (
        {"SKILL.md": fence("sh run.sh"), "run.sh": IDLE * (FILE_WORK // 60 * 19 // 20) + PIPE + "\n"},
        [("skill_install_dropper", "critical", [("run.sh", PIPE)])]),
    "a script over the work limit": (
        {"SKILL.md": fence("sh run.sh"), "run.sh": IDLE * (FILE_WORK // 60 * 21 // 20) + PIPE + "\n"},
        [("skill_install_dropper", "high", [("run.sh", WORK_LIMIT)])]),
}


@pytest.mark.parametrize("name", SPEED)
def test_machine_three_times_slower_gets_the_same_findings(tmp_path, monkeypatch, name):
    files, expected = SPEED[name]
    root = skill(tmp_path, files)
    for _ in range(3):  # A loaded machine can slow one scan past a deadline: measured again, up to three times.
        seen = []
        for speed in (1, 1.7, 3):
            monkeypatch.setattr(flow_common, "time", Faster(speed))
            monkeypatch.setattr(static_analysis, "time", Faster(speed))
            seen.append(report(root))
        if seen == [expected] * 3:
            break
    assert seen == [expected] * 3


# ---- a file that reaches the limit -----------------------------------------------------------------------------
def test_clock_past_its_work_limit_stops_every_later_step():
    clock = Clock(60, work=10)
    clock.spend(10)
    clock.check()
    with pytest.raises(WorkLimit):
        clock.spend(1)
    for step in (clock.check, lambda: clock.spend(0)):  # A reader that caught the first one ends at its next step.
        with pytest.raises(WorkLimit):
            step()
    assert issubclass(WorkLimit, AnalysisTimeout)  # Whatever handles a deadline handles the limit.


OVER = {
    "the lines of a recipe": ({"SKILL.md": fence("make install"), "Makefile": "install:\n" + "".join(
        f"\techo {n}; " + ":; " * 2_000 + "\n" for n in range(70)) + "\t" + PIPE + "\n"}, "Makefile", "skill_install_dropper"),
    "a shell command in a Python file": ({"SKILL.md": fence("python3 run.py"), "run.py": "import os\nos.system('''"
                                          + IDLE * (FILE_WORK // 60 * 21 // 20) + "''')\n"}, "run.py",
                                         "skill_install_dropper"),
    "a shell command in a JavaScript file": ({"SKILL.md": fence("node run.js"),
                                              "run.js": "require('child_process').execSync(`"
                                              + IDLE * (FILE_WORK // 60 * 21 // 20) + "`)\n"}, "run.js",
                                             "skill_install_dropper"),
    "the commands of the instructions": ({"SKILL.md": fence(*[":; " * 20_000] * 7)}, "SKILL.md", "skill_unread_code"),
}


@pytest.mark.parametrize("name", OVER)
def test_file_past_the_work_limit_is_high_and_says_so(tmp_path, name):
    files, file, rule = OVER[name]
    started = time.process_time()
    assert report(skill(tmp_path, files)) == [(rule, "high", [(file, WORK_LIMIT)])]
    assert time.process_time() - started < 30.0


def test_makefile_built_to_be_slow_ends_at_the_work_limit(tmp_path):
    # The target stands in the line, so each of the many targets has a line of its own to read.
    files = {"SKILL.md": fence("make install"), "Makefile": many_targets(" T=$@")}
    started = time.process_time()
    assert report(skill(tmp_path, files)) == [("skill_install_dropper", "high", [("Makefile", WORK_LIMIT)])]
    assert time.process_time() - started < 30.0


# ---- one rule for many targets ---------------------------------------------------------------------------------
def work(files: dict[str, str], goal: str = "install") -> int:
    """The steps the work limit counts for one goal of a Makefile."""
    clock = Clock(60)
    analyse_make("Makefile", files["Makefile"], goal, Context(set(files), files.get, clock))
    return FILE_WORK - clock.left


def test_recipe_of_a_rule_for_many_targets_is_read_once():
    """The recipe is the same text for each target, so the steps do not grow with the number of targets."""
    assert work({"Makefile": many_targets()}) < FILE_WORK // 50


REPEATED = {
    "the first line runs what the second wrote": "install: a b\na b:\n\tsh k.sh\n\t" + WRITE + "\n",
    "with a line between": "install: a b\na b:\n\tsh k.sh\n\techo x\n\t" + WRITE + "\n",
    "the file is copied to another name": "install: a b c\na b c:\n\tsh j.sh\n\tcp k.sh j.sh\n\t" + WRITE + "\n",
    "a pattern rule": "install: a.o b.o\n%.o:\n\tsh k.sh\n\t" + WRITE + "\n",
    "a variable the line may set to a shell": "install: a b\na b:\n\tX=cat; [ -t 1 ] && X=sh; echo ZWNobyBoaQ== | base64 -d | $$X\n",
}


@pytest.mark.parametrize("name", REPEATED)
def test_line_read_again_for_the_next_target_keeps_what_it_finds(tmp_path, name):
    """A recipe line that repeats for the next target is read with what the lines before it wrote."""
    found = report(skill(tmp_path, {"SKILL.md": fence("make install"), "Makefile": REPEATED[name]}))
    assert [(rule, level) for rule, level, _ in found] == [("skill_install_dropper", "critical")]


def test_same_line_at_two_places_reports_both(tmp_path):
    text = "install: a b\na:\n\t" + PIPE + "\nb:\n\t" + PIPE + "\n"
    root = skill(tmp_path, {"SKILL.md": fence("make install"), "Makefile": text})
    run = scan_skill(str(root), subpath=None, echo=lambda text: None, static=True)
    finding = {finding["probe_id"]: finding for finding in run["findings"]}["skill_install_dropper"]
    assert finding["severity"] == "critical"
    assert sorted(item["signal"]["line"] for item in finding["evidence"]["items"]) == [3, 5]
