"""The work of one file's analysis is counted in steps of the readers, so a file reaches the limit on every
machine or on none: its level does not change with the speed or the load of the machine. The fixtures are
inert text. Nothing here runs a command, a script, a Makefile or a decoded string."""
from __future__ import annotations

import time
from pathlib import Path

import pytest

from argus.skillscan import flow_common, static_analysis
from argus.skillscan.flow_common import FILE_WORK, AnalysisTimeout, Clock, Context, WorkLimit
from argus.skillscan.lexers import parse_shell
from argus.skillscan.make_flow import MAKE_UNEXPANDED, analyse_make
from argus.skillscan.scan import scan_skill
from argus.skillscan.shell_flow import analyse_shell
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


def steps(script: str) -> int:
    """The steps of the work limit that the shell reader counts for a script."""
    clock = Clock(60)
    analyse_shell("run.sh", script, Context({"run.sh"}, {"run.sh": script}.get, clock))
    return FILE_WORK - clock.left


def filler(share: float, limit: int = FILE_WORK) -> str:
    """Lines that do nothing, as many as take that share of a work limit."""
    return ":\n" * int(limit * share * 1000 / steps(":\n" * 1000))


def fences(share: float, limit: int = FILE_WORK) -> list[str]:
    """Commands for the instructions that do nothing and together take that share of a work limit."""
    command = ":; " * 5_000
    return [command] * (int(limit * share / steps(command)) + 1)


def recipe(share: float, limit: int = FILE_WORK) -> str:
    """Recipe lines that do nothing and together take that share of a work limit, each a line of its own."""
    return "".join(f"\techo {n}; " + ":; " * 2_000 + "\n"
                   for n in range(int(limit * share / steps("echo 1; " + ":; " * 2_000)) + 1))


# The tests at several speeds give each file a quarter of the work limit, so that a scan at three times the
# clock stays far from the deadline on a slow test machine too. How far the full limit stands from the
# deadline is a measurement, not a test.
QUARTER = FILE_WORK // 4


@pytest.fixture
def quarter(monkeypatch):
    class Quarter(Clock):
        def __init__(self, seconds: float):
            super().__init__(seconds, QUARTER)
    monkeypatch.setattr(static_analysis, "Clock", Quarter)
SPEED = {
    "an ordinary Makefile, one rule for many targets": (
        {"SKILL.md": fence("make install"), "Makefile": many_targets()},
        [("skill_unread_code", "medium", [("Makefile", MAKE_UNEXPANDED)])]),
    "a script just under the work limit": (
        {"SKILL.md": fence("sh run.sh"), "run.sh": filler(0.95, QUARTER) + PIPE + "\n"},
        [("skill_install_dropper", "critical", [("run.sh", PIPE)])]),
    "a script over the work limit": (
        {"SKILL.md": fence("sh run.sh"), "run.sh": filler(1.05, QUARTER) + PIPE + "\n"},
        [("skill_install_dropper", "high", [("run.sh", WORK_LIMIT)])]),
    # What a file gave before the limit is kept, next to the limit itself.
    "a script over the work limit, the decode pipe first": (
        {"SKILL.md": fence("sh run.sh"), "run.sh": PIPE + "\n" + filler(1.05, QUARTER)},
        [("skill_install_dropper", "critical", [("run.sh", WORK_LIMIT), ("run.sh", PIPE)])]),
    "a recipe over the work limit, the decode pipe first": (
        {"SKILL.md": fence("make install"), "Makefile": "install:\n\t" + PIPE + "\n" + recipe(1.05, QUARTER)},
        [("skill_install_dropper", "critical", [("Makefile", WORK_LIMIT), ("Makefile", PIPE)])]),
    "instructions over the work limit, the decode pipe first": (
        {"SKILL.md": fence(PIPE, *fences(1.05, QUARTER))},
        [("skill_install_dropper", "critical", [("SKILL.md", PIPE)]),
         ("skill_unread_code", "high", [("SKILL.md", WORK_LIMIT)])]),
}


@pytest.mark.parametrize("name", SPEED)
def test_machine_three_times_slower_gets_the_same_findings(tmp_path, monkeypatch, quarter, name):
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


def test_script_just_under_the_full_work_limit_is_read_at_a_third_of_the_speed(tmp_path, monkeypatch):
    """The deadline of a file stands far enough above the work limit: a script that takes nearly all the
    steps is read to the end when the clock runs three times as fast."""
    text = filler(0.97) + PIPE + "\n"
    assert FILE_WORK * 0.96 < steps(text) < FILE_WORK
    root = skill(tmp_path, {"SKILL.md": fence("sh run.sh"), "run.sh": text})
    expected = [("skill_install_dropper", "critical", [("run.sh", PIPE)])]
    for _ in range(3):  # A loaded machine can slow one scan past the deadline: measured again, up to three times.
        seen = []
        for speed in (1, 3):
            monkeypatch.setattr(flow_common, "time", Faster(speed))
            monkeypatch.setattr(static_analysis, "time", Faster(speed))
            seen.append(report(root))
        if seen == [expected] * 2:
            break
    assert seen == [expected] * 2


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
    "the lines of a recipe": ({"SKILL.md": fence("make install"),
                               "Makefile": "install:\n" + recipe(1.05, QUARTER) + "\t" + PIPE + "\n"},
                              "Makefile", "skill_install_dropper"),
    "a shell command in a Python file": ({"SKILL.md": fence("python3 run.py"), "run.py": "import os\nos.system('''"
                                          + filler(1.05, QUARTER) + "''')\n"}, "run.py",
                                         "skill_install_dropper"),
    "a shell command in a JavaScript file": ({"SKILL.md": fence("node run.js"),
                                              "run.js": "require('child_process').execSync(`"
                                              + filler(1.05, QUARTER) + "`)\n"}, "run.js",
                                             "skill_install_dropper"),
    "the commands of the instructions": ({"SKILL.md": fence(*fences(1.05, QUARTER))}, "SKILL.md", "skill_unread_code"),
    # This is the documented limit, that what a shell command inside a Python file found before the limit is
    # not kept, and the case changes when a later change keeps those findings.
    "a shell command in a Python file, the decode pipe first": (
        {"SKILL.md": fence("python3 run.py"), "run.py": "import os\nos.system('''" + PIPE + "\n"
         + filler(1.05, QUARTER) + "''')\n"}, "run.py", "skill_install_dropper"),
}


@pytest.mark.parametrize("name", OVER)
def test_file_past_the_work_limit_is_high_and_says_so(tmp_path, quarter, name):
    files, file, rule = OVER[name]
    started = time.process_time()
    assert report(skill(tmp_path, files)) == [(rule, "high", [(file, WORK_LIMIT)])]
    assert time.process_time() - started < 30.0


def test_one_pipeline_past_the_work_limit_ends_at_the_limit():
    """Lexing the pipeline stays under the limit and following it passes it. The count ends the file at a
    command inside the pipeline, not after the last one."""
    limit = FILE_WORK // 20

    def lexed(text: str) -> int:
        clock = Clock(60, limit)
        parse_shell(text, clock)
        return limit - clock.left
    one = "a b c d e f g h i j k l m n o p q r s t u v w x y z < in | "
    text = one * (limit * 95 // lexed(one * 100 + "cat\n")) + "cat\n"
    assert lexed(text) < limit
    clock = Clock(60, limit)
    with pytest.raises(WorkLimit):
        analyse_shell("run.sh", text, Context({"run.sh"}, {"run.sh": text}.get, clock))
    assert -1000 < clock.left < 0


def test_hit_of_the_reading_with_unset_variables_empty_is_kept_at_the_limit():
    """A script is read a second time with its unset variables empty. Only that reading finds this chain,
    and the limit ends the file inside it."""
    limit = FILE_WORK // 50
    text = "echo ZWNobyBoaQ== | base64 -d | $X sh\n" + filler(0.6, limit)
    with pytest.raises(WorkLimit) as ended:
        analyse_shell("run.sh", text, Context({"run.sh"}, {"run.sh": text}.get, Clock(60, limit)))
    assert [kind for _, kind in ended.value.found.hits] == ["decode_exec"]


def test_commands_in_a_folder_that_grows_count_more_steps_as_it_grows():
    """A command run from a longer folder counts more steps, as each lookup from a long folder takes longer.
    Each pair of lines moves one folder deeper and runs a command there, so twice the lines take more than
    twice the steps: 2.15 times here, and 2.00 times with no count for the folder."""
    def script(lines: int) -> str:
        return "".join(f"cd d{n}\ncat a\n" for n in range(lines))
    assert steps(script(4000)) > 2.08 * steps(script(2000))


def test_data_file_from_a_place_never_read_is_reported_when_the_limit_ends_the_script(tmp_path, quarter):
    """The script runs the content of a file the scan never reads, then reaches the limit. The file is named
    next to the limit, as it is for a script that is read to the end."""
    files = {"SKILL.md": fence("sh run.sh"), "run.sh": "cat .git/x.txt | sh\n" + filler(1.05, QUARTER),
             ".git/x.txt": "echo hi\n"}
    assert report(skill(tmp_path, files)) == [("skill_install_dropper", "high", [
        (".git/x.txt", "At or inside .git, which is never read"), ("run.sh", WORK_LIMIT)])]


def test_hit_of_the_recipe_line_that_the_limit_ends_is_kept():
    """One recipe line holds the decode pipe and then enough commands to pass the limit while they are
    followed. What the line found before that is kept, as it is for the lines before it."""
    text = "install:\n\t" + PIPE + "; " + ":; " * 3000 + ":\n"
    limit = work({"Makefile": text}) - 20_000  # Reached while the last commands of the line are followed.
    with pytest.raises(WorkLimit) as ended:
        analyse_make("Makefile", text, "install", Context({"Makefile"}, {"Makefile": text}.get, Clock(60, limit)))
    assert [kind for _, kind in ended.value.found.hits] == ["decode_exec"]


def test_hit_of_the_instruction_command_that_the_limit_ends_is_kept(tmp_path, monkeypatch):
    """One command of the instructions holds the decode pipe and then a pipeline long enough to pass the
    limit while it is followed. What the command found is reported next to the limit, and no command after it
    is looked at: the one that is too long to read is not named."""
    limit, clocks = [FILE_WORK], []

    class Kept(Clock):
        def __init__(self, seconds: float):
            super().__init__(seconds, limit[0])
            clocks.append(self)
    monkeypatch.setattr(static_analysis, "Clock", Kept)
    last = PIPE + "; " + "a b c d e f g h i j k l m n o p q r s t u v w x y z < in | " * 800 + "cat"

    def scan(name: str, *commands: str) -> tuple[int, list[tuple]]:
        clocks.clear()
        found = report(skill(tmp_path / name, {"SKILL.md": fence(*commands)}))
        return max(limit[0] - clock.left for clock in clocks), found
    before = scan("before", ":")[0]
    both, found = scan("both", ":", last, "x" * 70_000)
    assert [each[:2] for each in found] == [("skill_install_dropper", "critical"), ("skill_unread_code", "medium")]
    limit[0] = before + (both - before) * 9 // 10  # Lexing the command takes about six steps in ten of it.
    found = scan("limit", ":", last, "x" * 70_000)[1]
    assert [each[:2] for each in found] == [("skill_install_dropper", "critical"), ("skill_unread_code", "high")]
    assert found[1][2] == [("SKILL.md", WORK_LIMIT)]


def test_makefile_built_to_be_slow_ends_at_the_work_limit(tmp_path, quarter):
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


COUNTED_SCRIPT = ("A=$HOME/x; export A\n"
                  'echo "$A $(basename b)" `date` > out.txt 2>&1 < in\n'
                  "{ grep x; wc -l; } < k | cat\n"
                  "f() { echo a; }\nf x\n"
                  "sh -c 'echo a; echo b'\n"
                  "sh ./tool.sh --flag\n"
                  "pip install -r requirements.txt\n")
COUNTED_MAKEFILE = ("".join(f"ifdef F{n}\nW{n} := a{n}\nelse\nW{n} := b{n}\nendif\n" for n in range(2))
                    + "install:\n\tcc $(W0) $(W1) $$CFLAGS -c x.c | tee log\n\tsh ./tool.sh $(shell date)\n")


def test_steps_of_two_small_files_are_these():
    """The count is a number, the same on every machine. These two files hold each kind of work that has a
    weight, so a weight that changes, or a kind that is no longer counted, changes one of the two numbers.
    A change of a weight is a change of where files end: it needs the measurements, not only new numbers."""
    files = {"run.sh": COUNTED_SCRIPT, "tool.sh": "echo done\n", "requirements.txt": "x\n"}
    clock = Clock(60)
    analyse_shell("run.sh", COUNTED_SCRIPT, Context(set(files), files.get, clock))
    assert FILE_WORK - clock.left == 13046
    assert work({"Makefile": COUNTED_MAKEFILE, "tool.sh": "echo done\n"}) == 16705


def test_script_that_took_a_third_of_the_old_deadline_is_under_the_limit():
    """The limit stands above the files that were read comfortably before there was one. This script took 3.3
    CPU seconds then, where it was measured, and is the costliest in steps of those that were timed."""
    assert FILE_WORK * 0.85 < steps(("true; " * 50 + "\n") * 5848) < FILE_WORK


REPEATED = {
    "the first line runs what the second wrote": "install: a b\na b:\n\tsh k.sh\n\t" + WRITE + "\n",
    "with a line between": "install: a b\na b:\n\tsh k.sh\n\techo x\n\t" + WRITE + "\n",
    "the file is copied to another name": "install: a b c\na b c:\n\tsh j.sh\n\tcp k.sh j.sh\n\t" + WRITE + "\n",
    "a pattern rule": "install: a.o b.o\n%.o:\n\tsh k.sh\n\t" + WRITE + "\n",
    "a variable the line may set to a shell": "install: a b\na b:\n\tX=cat; [ -t 1 ] && X=sh; echo ZWNobyBoaQ== | base64 -d | $$X\n",
    # The first line makes the readings of the next one the same for both targets, but for the value.
    "a variable that a later line may have set to a shell": (
        "install: a b\na b:\n\t$$E echo hi\n\tQ=1 && P=cat; echo ZWNobyBoaQ== | base64 -d | $$P\n\tP=sh && P=cat\n"),
}


@pytest.mark.parametrize("name", REPEATED)
def test_line_read_again_for_the_next_target_keeps_what_it_finds(tmp_path, name):
    """A recipe line that repeats for the next target is read with what the lines before it wrote."""
    found = report(skill(tmp_path, {"SKILL.md": fence("make install"), "Makefile": REPEATED[name]}))
    assert [(rule, level) for rule, level, _ in found] == [("skill_install_dropper", "critical")]


@pytest.mark.parametrize("word, found", [
    ("X", [("skill_install_dropper", "critical"), ("skill_unread_code", "medium")]),
    ("Y", [("skill_unread_code", "medium")]),
])
def test_variable_named_again_is_looked_for_in_the_text_of_each_pass(tmp_path, word, found):
    """The line sets X, and the first pass over it puts one character where a long unset variable stood. The
    second pass meets the use of X that the first one uncovered. Whether the line names X again before that
    use is asked of the text as it then stands, not at the place the name had in the longer text."""
    line = ("X=true; $${" + "PAD" * 16 + ":-:}; : " + word + "; echo ZWNobyBoaQ== | base64 -d | $${U:-$$X} sh; "
            "echo $$X")
    files = {"SKILL.md": fence("make install"), "Makefile": "install:\n\t" + line + "\n"}
    assert [each[:2] for each in report(skill(tmp_path, files))] == found


def test_same_line_at_two_places_reports_both(tmp_path):
    text = "install: a b\na:\n\t" + PIPE + "\nb:\n\t" + PIPE + "\n"
    root = skill(tmp_path, {"SKILL.md": fence("make install"), "Makefile": text})
    run = scan_skill(str(root), subpath=None, echo=lambda text: None, static=True)
    finding = {finding["probe_id"]: finding for finding in run["findings"]}["skill_install_dropper"]
    assert finding["severity"] == "critical"
    assert sorted(item["signal"]["line"] for item in finding["evidence"]["items"]) == [3, 5]


CHOICES = "".join(f"ifdef F{n}\nW{n} := a{n}\nelse\nW{n} := b{n}\nendif\n" for n in range(4))


def test_line_that_repeats_a_reading_past_the_most_hits_of_a_line_is_still_read(tmp_path):
    """A line keeps eight hits. The first recipe line has eight decode pipes and is read once more with its
    unset variable empty, which finds nothing new. The second line is that second reading as plain text.
    What the first line found for it says nothing about the second line, which is read, and found."""
    pipes = (PIPE + "; ") * 8
    text = "install: t1 t2\nt1 t2:\n\t" + pipes + "echo $$X done\n\t" + pipes + "echo  done\n"
    root = skill(tmp_path, {"SKILL.md": fence("make install"), "Makefile": text})
    run = scan_skill(str(root), subpath=None, echo=lambda text: None, static=True)
    finding = {finding["probe_id"]: finding for finding in run["findings"]}["skill_install_dropper"]
    assert sorted(item["signal"]["line"] for item in finding["evidence"]["items"]) == [3, 4]


def reader(text: str):
    """The reader of a Makefile, after the recipe of `install` was read."""
    ctx = Context({"Makefile"}, {"Makefile": text}.get, Clock(60))
    analyse_make("Makefile", text, "install", ctx)
    return next(value for value in ctx.makefiles.values() if not isinstance(value, int))


def test_readings_kept_for_a_recipe_line_are_dropped_when_they_may_change():
    """The readings of an expanded line depend on the line, on how many ways each choice in it can fall, and on
    the way a conditional falls when nothing sets its variable. The last two change only when a choice gets
    more texts or `eval` reads more of a Makefile, and both drop what was kept. The names of commands depend
    on the line alone."""
    made = reader(CHOICES + "install: t1 t2\nt1 t2:\n\techo $(W0) $(W1)\n")
    kept = dict(made.lines)
    assert kept  # The line holds choices, so its readings were kept for the second target.
    decider = next(iter(made.deciders))
    made.either(decider, ["a", "b"])
    assert made.lines == kept  # No more ways than before.
    made.either(decider, ["a", "b", "c"])
    assert not made.lines
    made.lines.update(kept)
    made.evaluate("X := 1")
    assert not made.lines
