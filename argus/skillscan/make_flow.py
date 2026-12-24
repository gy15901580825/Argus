"""Reads a Makefile far enough to say what a `make` command runs: the recipe lines of each goal and of its
prerequisites, with variables and the text functions expanded, `call` and `eval` followed. The recipes are
analysed as shell commands. Conditionals and the other parts of GNU make are not evaluated. They are reported,
not guessed."""
from __future__ import annotations

import bisect
import itertools
import math
import posixpath
import re

from argus.skillscan.flow_common import MAX_PATH, SHELLS, Context, EntryPoint, FileResult, in_skill
from argus.skillscan.shell_flow import MAKE_ENV, MAKE_NEWLINE, UNEVALUATED, analyse_lines, command_names

MAKE_LIMIT = "Makefile is past a limit of the reader, so part of it was not analysed"
MAKE_UNDEFINED = "A make command names a goal the Makefile does not define"
MAKE_UNEXPANDED = "Makefile uses a part of make the scan does not evaluate, so a recipe was not fully analysed"
MAKE_COMMAND = "A Makefile recipe takes the name of a command from a part of make the scan does not evaluate"
MAKE_SHELL = "Makefile sets SHELL to a program that is not a shell, so its recipes were not analysed"
MAKE_SINK = "A Makefile recipe pipes decoded data to a program named by a variable that nothing sets"
MAKE_SINK_ARGUMENTS = "A Makefile recipe pipes decoded data, with arguments, to a program named by a variable that nothing sets"
_MAX_EXPANDED = 8 * 1024 * 1024  # Characters of expanded text for one Makefile and one goal.
_MAX_WORK = 4_000_000        # Steps of the reader for one Makefile and one goal.
_MAX_DEPTH = 32              # Variable references and brackets inside one another.
_MAX_TARGETS = 20000         # Targets reached from one goal.
_MAX_CHAIN = 16              # Pattern rules that build one another's prerequisites.
_MAX_INCLUDES = 64
_MAX_EVALS = 4               # `eval` inside the text of another `eval`.
_MAX_READINGS = 64         # Of one Makefile, each with other command-line variables.
_ASSIGNMENT = re.compile(r"\s*+((?:(?:override|export|private)\s++)*+)([^\s:#=+?!]++)\s*+(:{0,3}=|\+=|\?=|!=)(.*+)", re.S)
_FUNCTION = re.compile(r"([a-z][a-z-]*+)(?:\s++(.*+))?", re.S)
_FUNCTIONS = {"subst", "patsubst", "strip", "findstring", "filter", "filter-out", "sort", "word", "wordlist", "words",
              "firstword", "lastword", "dir", "notdir", "suffix", "basename", "addsuffix", "addprefix", "join",
              "wildcard", "realpath", "abspath", "if", "or", "and", "foreach", "file", "call", "value", "eval",
              "origin", "flavor", "error", "warning", "info", "guile", "let", "intcmp", "shell"}
_OTHER_SHELLS = {"cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe"}  # Shells the scan does not read.
_SHELL_LOOKUP = {"shell", "which", "command", "type", "echo", "env", "||", ""}  # Words of a command that finds a shell.
_CONDITIONALS = {"ifeq", "ifneq", "ifdef", "ifndef", "else", "endif"}
# Variables make or a login shell always has: `ifdef` on one of them is not decided.
_ALWAYS_SET = {"CURDIR", "MAKE", "MAKEFLAGS", "MFLAGS", "MAKELEVEL", "MAKE_VERSION", "MAKE_HOST", "MAKE_COMMAND",
               "MAKEOVERRIDES", "MAKECMDGOALS", "MAKEFILE_LIST", "SHELL", "HOME", "PATH", "USER", "LOGNAME", "PWD",
               "OLDPWD", "TERM", "LANG", "TMPDIR", "HOSTNAME", "SHLVL"}
_INCLUDES = {"include", "-include", "sinclude"}
_DEFAULTS = {"MAKE": "make", "CC": "cc", "CXX": "g++", "CPP": "cc -E", "AR": "ar", "AS": "as", "LD": "ld",
             "RM": "rm -f", "SHELL": "/bin/sh", "CURDIR": "."}
_COMMENT = re.compile(r"(?<!\\)#")
_SHELL_NAME = re.compile(r"[A-Za-z_]\w*+")
_RECIPE_PREFIX = re.compile(r"[\s@+-]*+")
_DEFINE = re.compile(r"(?:(?:override|export|private)\s++)*+define\s++(\S++)")
_WORD = re.compile(r"[^\s;|&()`<>]++")
# Texts of which make takes one: open, the number of what decides, a mark, the texts with a mark between, close.
# With `,branch` after the number there are two texts: the first when that branch of a conditional is taken.
_EITHER = "\ufdd3", "\ufdd4", "\ufdd5", "\ufdd7"  # Open, between, close, after the number.
_UNSET = "\ufdd8"            # In a value: what the variable holds when no assignment was reached.
_KEPT = "\ufdd9"             # Before a variable that nothing sets: not read again by make. See `_both`.
_NOTHING = re.compile("\ufdd9\\$\\{\\w+\\}")
_DECIDER = 0x100000          # From here on, one character for each decider: see `_render`.
_DECIDER_MARKS = 0xFFFD
_EITHERS = re.compile("([\ufdd3-\ufdd5\ufdd7])")
_DECIDERS = re.compile("\ufdd3[^\ufdd3-\ufdd5\ufdd7]*+\ufdd7")
_MAX_VARIANTS = 64           # Readings of one recipe line, one for each way its choices can fall.
_READING_ROOM = 1 << 14     # Characters of all the readings of one line: a long line has fewer.
_READING_WORK = 16  # Steps of the file's work limit for one reading of a line, before those of its pieces.
_NAME_ROOM = 1 << 18         # The same, for the choices that stand in the name of a command.
_MAX_SPELLED = 4096          # Spellings of one word that holds several choices.
_FLIP_ROOM = 1 << 21         # Characters of the readings of one line that each change one open choice.
_MAX_FEW = 8                 # Readings of the arguments of a text function, of a `foreach` list and of an `eval`.
_SUBSTITUTION = re.compile(r"\$\(|`")
_HOLD = 0xF0000              # From here on, one character for each command substitution that is held back.
_HELD = re.compile("[\U000f0000-\U000ffffd]")
_JOIN = "\ufdd6"
_DECIDED = re.compile("[\U00100000-\U0010fffd]")
_REFERENCE = re.compile(r"\$[({](?:call\s+)?([^\s,(){}$]+)")
# The reader's own marks are not text of a Makefile, nor of a value the command line gives.
_FOREIGN = re.compile("[\0\ufdd0-\ufdd9\U000f0000-\U000ffffd\U00100000-\U0010fffd]")
_MARKS = re.compile("[\ufdd0-\ufdd9\U000f0000-\U000ffffd\U00100000-\U0010fffd]")


class _Limit(Exception):
    """The reader passed one of its own limits."""


class _Rule:
    __slots__ = ("prerequisites", "recipe", "vague")

    def __init__(self, prerequisites: list[str], vague: bool):
        self.prerequisites, self.vague = prerequisites, vague
        self.recipe: list[tuple[int, str]] = []  # (line, text) with the tab removed.


def _closing(text: str, start: int, opener: str) -> int:
    """The index of the bracket that closes the one before `start`, or -1."""
    closer, depth = ")" if opener == "(" else "}", 1
    for i in range(start, len(text)):
        if text[i] == opener:
            depth += 1
        elif text[i] == closer:
            depth -= 1
            if not depth:
                return i
    return -1


def _outside(text: str, mark: str) -> int:
    """The index of the first `mark` that is not inside a variable reference, or -1."""
    depth = 0
    for i, character in enumerate(text):
        if character in "({":
            depth += 1
        elif character in ")}":
            depth = max(depth - 1, 0)
        elif character == mark and not depth:
            return i
    return -1


def _arguments(text: str, most: int) -> list[str]:
    """The arguments of a function: split at the commas outside brackets, into `most` parts or fewer."""
    parts, depth, start = [], 0, 0
    for i, character in enumerate(text):
        if character in "({":
            depth += 1
        elif character in ")}":
            depth = max(depth - 1, 0)
        elif character == "," and not depth and len(parts) + 1 != most:
            parts.append(text[start:i])
            start = i + 1
    return [*parts, text[start:]]


def _shell(value: str) -> bool | None:
    """Whether a value of SHELL names a shell: by name or path, with flags, through env. None when the value
    is a variable the Makefile does not set, a command that names a shell and something else, or a shell
    the scan does not read."""
    words = [re.split(r"[\\/]", word.strip("$()`\"'"))[-1] for word in value.split() if not word.startswith("-")
             and ">" not in word]
    if "$(" in value or "`" in value:  # $(shell which bash), $(shell command -v zsh || echo sh)
        found = {word in SHELLS for word in words if word not in _SHELL_LOOKUP}
        return None if len(found) != 1 else found.pop()
    if "$" in value or not words:
        return None
    name = "".join(words[words[0] == "env":][:1])
    return None if name.lower() in _OTHER_SHELLS else name in SHELLS


def _stem(pattern: str, word: str) -> str | None:
    """What `%` in the pattern stands for when the word matches it."""
    before, percent, after = pattern.partition("%")
    if not percent:
        return "" if word == pattern else None
    if len(word) >= len(before) + len(after) and word.startswith(before) and word.endswith(after):
        return word[len(before):len(word) - len(after)]
    return None


def _room(count: int, size: int) -> None:
    if count * size > _MAX_EXPANDED:
        raise _Limit


def _each(change):
    return lambda text: " ".join(change(word) for word in text.split())


def _subst(old: str, new: str, text: str) -> str:
    if not old:
        return text + new
    _room(text.count(old), len(new))
    return text.replace(old, new)


def _patsubst(pattern: str, new: str, text: str) -> str:
    words = text.split()
    _room(len(words), len(new))
    stems = [_stem(pattern, word) for word in words]
    return " ".join(word if stem is None else new.replace("%", stem, 1) if "%" in pattern else new
                    for word, stem in zip(words, stems))


def _filter(keep: bool):
    def function(patterns: str, text: str) -> str:
        patterns, words = patterns.split(), text.split()
        _room(len(patterns), len(words))
        return " ".join(word for word in words
                        if any(_stem(pattern, word) is not None for pattern in patterns) == keep)
    return function


def _affix(front: bool):
    def function(affix: str, text: str) -> str:
        words = text.split()
        _room(len(words), len(affix))
        return " ".join(affix + word if front else word + affix for word in words)
    return function


def _word(number: str, text: str) -> str | None:
    if not number.strip().isdecimal() or not int(number):
        return None
    return "".join(text.split()[int(number) - 1:int(number)])


def _wordlist(first: str, last: str, text: str) -> str | None:
    if not first.strip().isdecimal() or not last.strip().isdecimal() or not int(first):
        return None
    return " ".join(text.split()[int(first) - 1:int(last)])


# The functions that only work on text, each with the number of its arguments.
_TEXT = {
    "strip": (1, _each(str)), "subst": (3, _subst), "patsubst": (3, _patsubst),
    "findstring": (2, lambda find, text: find if find in text else ""),
    "filter": (2, _filter(True)), "filter-out": (2, _filter(False)),
    "sort": (1, lambda text: " ".join(sorted(set(text.split())))),
    "word": (2, _word), "wordlist": (3, _wordlist), "words": (1, lambda text: str(len(text.split()))),
    "firstword": (1, lambda text: "".join(text.split()[:1])), "lastword": (1, lambda text: "".join(text.split()[-1:])),
    "dir": (1, _each(lambda word: word[:word.rfind("/") + 1] or "./")),
    "notdir": (1, _each(posixpath.basename)),
    "suffix": (1, _each(lambda word: posixpath.splitext(word)[1])),
    "basename": (1, _each(lambda word: posixpath.splitext(word)[0])),
    "addsuffix": (2, _affix(False)), "addprefix": (2, _affix(True)),
    "join": (2, lambda left, right: " ".join(
        a + b for a, b in itertools.zip_longest(left.split(), right.split(), fillvalue=""))),
    # The folder make runs in is not known, and a relative path still names the bundled file.
    "abspath": (1, _each(str)), "realpath": (1, _each(str)),
}


def _exact(text: str) -> bool:
    """The text holds nothing that is only known when make runs."""
    return not any(mark in text for mark in ("$", "`", "\0", UNEVALUATED, _EITHER[0]))


def _tree(parts: list[str], i: int) -> tuple[list, int]:
    """The parts up to the end of one text of a choice: plain texts, and for each choice in them a tuple of
    the number of what decides it, the branch it stands for or None, and its texts."""
    out: list = []
    while i < len(parts) and parts[i] not in _EITHER[1:]:
        if parts[i] != _EITHER[0]:
            out.append(parts[i])
            i += 1
            continue
        if parts[i + 2:i + 3] != [_EITHER[3]]:
            raise ValueError
        number, _, branch = parts[i + 1].partition(",")
        texts: list = []
        i += 2
        while i < len(parts) and parts[i] != _EITHER[2]:
            text, i = _tree(parts, i + 1)
            texts.append(text)
        if i >= len(parts) or not texts or branch and len(texts) != 2:
            raise ValueError
        i += 1
        out.append((int(number), int(branch) if branch else None, texts))
    return out, i


def _deciders(nodes: list, found: dict[int, None]) -> None:
    for node in nodes:
        if not isinstance(node, str):
            found.setdefault(node[0])
            for text in node[2]:
                _deciders(text, found)


def _render(nodes: list, taken: dict[int, int], marks: int = 1) -> str:
    """One reading: each choice gives the text its decider takes. A choice whose decider is not among the
    taken is left open and gives its first text. `marks` says what stands at each end of that text, where it
    reaches the text it is joined to: 1 for the mark of a part that is not known, 2 for a mark that tells
    which decider it is, 0 for none."""
    out = []
    for node in nodes:
        if isinstance(node, str):
            out.append(node)
            continue
        number, branch, texts = node
        way = taken.get(number, 0)
        text = _render(texts[min(way, len(texts) - 1) if branch is None else int(way != branch)], taken, marks)
        if number not in taken and marks:
            mark = chr(_DECIDER + number) if marks == 2 and number < _DECIDER_MARKS else UNEVALUATED
            text = mark + text + mark
        out.append(text)
    return "".join(out)


def _settled(nodes: list, taken: dict[int, int]) -> tuple[str, bool]:
    """The text with each choice a taken decider decides replaced by the text it takes, and the other
    choices kept. Also whether each choice that is kept can stand inside one line of a Makefile."""
    out, inline = [], True
    for node in nodes:
        if isinstance(node, str):
            out.append(node)
            continue
        number, branch, texts = node
        if number in taken:
            way = taken[number]
            texts = [texts[min(way, len(texts) - 1) if branch is None else int(way != branch)]]
        found = [_settled(text, taken) for text in texts]
        inline = inline and all(fits for _, fits in found)
        if len(found) == 1:
            out.append(found[0][0])
        else:
            inline = inline and not any(mark in text for text, _ in found for mark in "\n:;#")
            out.append(_EITHER[0] + str(number) + ("" if branch is None else f",{branch}") + _EITHER[3]
                       + _EITHER[1].join(text for text, _ in found) + _EITHER[2])
    return "".join(out), inline


def _both(text: str) -> list[str]:
    """A line of shell with a variable that nothing sets, as make runs it: with nothing in its place, and
    with the variable left for the shell, which has it when the environment outside the skill sets it.
    The first has no mark of an unevaluated word: a tool that nothing sets, before arguments that are
    not all read, is not a command name that is not known."""
    kept = text.replace(_KEPT, "")
    empty = _NOTHING.sub("", text).replace(_KEPT, "").replace(UNEVALUATED, "")
    return [empty, kept] if empty != kept.replace(UNEVALUATED, "") and empty.strip() else [kept]


def _names(text: str) -> str:
    """Expanded text that is read as names, not as a command: every text of each choice."""
    return _EITHERS.sub(" ", _DECIDERS.sub(" ", text.replace(UNEVALUATED, "").replace(_KEPT, "")))


def _held(text: str) -> tuple[str, list[str]]:
    """The text with each command substitution replaced by one word that stands for it, and what was
    replaced. The output of the command is not known, so a function of make treats it as one word."""
    if "$(" not in text and "`" not in text:
        return text, []
    out, held, i = [], [], 0
    while len(held) < 0xFFFD and (at := _SUBSTITUTION.search(text, i)) is not None:
        end = text.find("`", at.end()) if at[0] == "`" else _closing(text, at.end(), "(")
        if end < 0:
            break
        out += [text[i:at.start()], chr(_HOLD + len(held))]
        held.append(text[at.start():end + 1])
        i = end + 1
    return "".join(out) + text[i:], held


def _released(text: str, held: list[str]) -> str:
    return _HELD.sub(lambda word: held[ord(word[0]) - _HOLD], text) if held else text


def _marked(text: str) -> str:
    """The text with a mark in each word, after its last slash: what the word names is not known."""
    def mark(word: re.Match) -> str:
        head, slash, name = word[0].rpartition("/")
        return word[0] if UNEVALUATED in word[0] else head + slash + UNEVALUATED + name
    if _EITHER[0] in text or _EITHER[2] in text:  # Every text of each choice.
        text = _EITHERS.sub(" ", _DECIDERS.sub(" ", text))
    text, held = _held(text)
    text = _released(_WORD.sub(mark, text), held)
    return text if UNEVALUATED in text else UNEVALUATED + text


class _Makefile:
    """One Makefile and the files it includes, as read for one set of command-line variables."""

    def __init__(self, ctx: Context, fixed: dict[str, str], goals: str, environment: dict[str, str]):
        self.ctx, self.fixed = ctx, fixed
        self.goals, self.by_goal = goals, False  # MAKECMDGOALS, and whether the reading asked for it.
        self.files: list[str] = []         # MAKEFILE_LIST.
        # make never takes SHELL from the environment.
        self.variables: dict[str, tuple[bool, str]] = {
            name: (True, value) for name, value in {**environment, **fixed}.items() if name != "SHELL" or name in fixed}
        self.maybe: set[str] = set()       # Variables a conditional may leave unset: their value holds _UNSET.
        self.freed: set[str] = set()       # Command-line variables that `override undefine` took away.
        self.exported = {*environment, *fixed}  # Variables a recipe's shell has for certain.
        self.export_all = False
        self.blocks: list[list[int]] = []  # The conditionals the line being read is inside: decider and branch.
        self.alternatives: dict[int, int] = {}  # The ways each decider can fall.
        self.verdicts: dict[int, list[bool | None]] = {}  # For each branch of a conditional: taken, when known.
        self.usual: dict[int, int] = {}    # The way a conditional falls when nothing outside the skill sets a variable.
        self.rules: dict[str, list[_Rule]] = {}
        self.patterns: dict[str, list[tuple[str, _Rule]]] = {}  # By the text before `%`: the text after it.
        self.lengths: list[int] = []       # The lengths of the keys of `patterns`, in order.
        self.sized = 0                     # Pattern rules read.
        self.first: str | None = None      # The default goal.
        self.fallback: _Rule | None = None  # The .DEFAULT rule.
        self.started: list[tuple[int, str]] = []  # $(shell ...) commands that run while the file is read.
        self.names: list[str] = []         # The Makefiles read. make runs a rule that has one as its target.
        self.unread: list[str] = []        # Included files the scan could not read.
        self.vague = False                 # A part of make the reader does not evaluate was met while reading.
        self.limit = False
        self.noshell = False               # SHELL is a program that is not a shell.
        self.oneshell = False              # .ONESHELL: the lines of a recipe are one script.
        self.prefix = "\t"                 # What a recipe line starts with.
        self.spent = self.steps = self.work = 0
        self.flag = False                  # Set by an expansion that met something it does not evaluate.
        self.reading = True                # While the file is read, $(shell ...) runs at once.
        self.globbing = False              # An include line is expanded: its patterns are matched afterwards.
        self.evals = 0                     # `eval` texts the line being read is inside.
        self.line = 0
        self.entered = 0                   # The line of the first Makefile that includes the file being read.
        self.active: list[str] = []
        self.deciders: dict[str, int] = {}  # What decides a choice, numbered.
        # The readings of each expanded recipe line, with the work they took. Emptied when the ways a choice
        # can fall change. One rule for many targets gives the same line once for each target.
        self.lines: dict[str, tuple[list[str], bool, int]] = {}
        if "SHELL" in fixed:
            shell = _shell(fixed["SHELL"])
            self.noshell, self.vague = shell is False, shell is None

    # ---- expansion -----------------------------------------------------------------------------------------
    def tick(self, work: int = 0) -> None:
        """One step of the reader, whatever it is doing: the deadline and the work limit are checked here."""
        self.work += work + 1
        self.steps += 1
        if self.work > _MAX_WORK:
            raise _Limit
        if not self.steps & 255:
            self.ctx.clock.check()

    def spend(self, size: int) -> None:
        self.spent += size + 1
        if self.spent > _MAX_EXPANDED:
            raise _Limit
        self.tick()

    def expand(self, text: str, automatic: dict[str, str] | None = None, depth: int = 0) -> str:
        """The text with its references replaced, as shell text: `$$` is a `$` of the shell, `$(shell x)` is a
        command substitution, and a variable that no Makefile sets is a variable of the environment. What a
        function the reader does not evaluate would give is not known: its arguments stand in, marked."""
        if "$" not in text:
            self.spend(len(text))
            return text
        if depth > _MAX_DEPTH:
            raise _Limit
        out, i, size = [], 0, len(text)
        while i < size:
            at = text.find("$", i)
            if at < 0:
                out.append(text[i:])
                break
            out.append(text[i:at])
            self.spend(at - i)
            following = text[at + 1:at + 2]
            if following == "$" or not following:
                out.append("$")
                i = at + 2
            elif following in "({" and text[at - 1:at] == _KEPT:
                out.append("$")
                i = at + 1
            elif following in "({":
                end = _closing(text, at + 2, following)
                self.spend(max(end - at, 0))
                if end < 0:  # No closing bracket: make stops with an error. The rest is kept as text.
                    self.flag = True
                    out.append(_marked(text[at + 2:]))
                    break
                out.append(self.reference(text[at + 2:end], automatic, depth + 1))
                i = end + 1
            else:
                out.append(self.value(following, automatic, depth + 1))
                i = at + 2
        return "".join(out)

    def either(self, decider: str, texts: list[str]) -> str:
        """One of the texts, when which one make takes is not known. Each is read: see `readings`. The
        decider is the text make tests: two choices with one decider and the same texts fall the same way."""
        if len(set(texts)) == 1:
            return texts[0]
        number = self.deciders.setdefault(decider, len(self.deciders))
        if self.alternatives.get(number, 0) < len(texts):
            self.alternatives[number] = len(texts)
            self.lines.clear()
        return _EITHER[0] + str(number) + _EITHER[3] + _EITHER[1].join(texts) + _EITHER[2]

    def branch(self, taken: str, other: str) -> str:
        """`taken` when make reads the branch of the conditional this line is in, `other` when it does not."""
        if taken == other:
            return taken
        number, branch = self.blocks[-1]
        return _EITHER[0] + f"{number},{branch}" + _EITHER[3] + taken + _EITHER[1] + other + _EITHER[2]

    def readings(self, text: str, most: int = _MAX_VARIANTS) -> tuple[list[str], bool]:
        """The readings of a text that holds choices, and whether some choices were left open. Each decider
        falls one way in a reading, so a variable used ten times, and the variables one conditional sets, do
        not multiply the readings. With more readings than are read, the deciders of a choice in the name
        of a command are tried first, and a long line has fewer readings for the others. The choices that
        are left open are marked in the line. A recipe line is then read once more for each other text of
        an open choice, with that text in its place, so a command or an option that one branch holds is read."""
        if not any(mark in text for mark in _EITHER):
            self.ctx.clock.spend(_READING_WORK)
            return [text], False
        parts = _EITHERS.split(text)
        try:
            nodes, end = _tree(parts, 0)
            if end != len(parts):
                raise ValueError
        except ValueError:  # A choice that was cut apart.
            return [UNEVALUATED + _marked(text) + UNEVALUATED], True
        every: dict[int, None] = {}
        _deciders(nodes, every)
        # Inside a conditional, the choices it decides fall the way of the branch being read.
        inside = {number: branch for number, branch in self.blocks}
        every = {number: None for number in every if number not in inside}
        recipe = most > _MAX_FEW
        names = max(1, min(most, _NAME_ROOM // len(text)))
        most = max(1, min(most, _MAX_FEW, _READING_ROOM // len(text)))
        ways = {number: self.alternatives.get(number, 2) for number in every}

        def render(taken: dict[int, int], marks: int = 1) -> str:
            # A reading costs what its pieces cost, however short it comes out: the work limit of the file counts them.
            self.ctx.clock.spend(_READING_WORK + (len(parts) >> 2))
            return _render(nodes, {**inside, **taken}, marks)
        first: dict[int, None] = {}
        while math.prod(ways.values()) > most:
            # A choice inside another text of a choice in a name only shows once that text is taken.
            more: dict[int, None] = {}
            for taken in itertools.product(*(range(ways[number]) for number in first)):
                self.tick(len(text) >> 6)
                named = render(dict(zip(first, taken)), 2)
                # In a recipe line. In text for `eval` the name of a variable or of what `call` calls comes first.
                for name in command_names(named, self.ctx) if recipe else _REFERENCE.findall(named):
                    more.update((ord(mark) - _DECIDER, None) for mark in _DECIDED.findall(name))
            first.update(more)
            if not more or math.prod(ways[number] for number in first) > names:
                break
        chosen, count = [], 1
        for number in (*first, *(number for number in every if number not in first)):
            if count * ways.get(number, 2) <= (names if number in first else most):
                chosen.append(number)
                count *= ways.get(number, 2)
        found: dict[str, None] = {}
        for taken in itertools.product(*(range(ways[number]) for number in chosen)):
            reading = render(dict(zip(chosen, taken)))
            self.tick(len(reading) >> 6)
            found.setdefault(reading)
        left = [(number, way) for number in every if number not in chosen for way in range(1, ways[number])]
        if recipe and left:
            if len(left) * len(text) > _FLIP_ROOM:
                raise _Limit
            # With each way the names can fall, when that is not too much to read.
            named = [number for number in chosen if number in first]
            # What make runs when nothing outside the skill sets a variable. The other choices stay open.
            usual = {number: self.usual[number] for number in every if number in self.usual}
            for taken in itertools.product(*(range(ways[number]) for number in named)) if usual else ():
                reading = render({**usual, **dict(zip(named, taken))})
                self.tick(len(reading) >> 6)
                found.setdefault(reading)
            if math.prod(ways[number] for number in named) * len(left) * len(text) > _FLIP_ROOM:
                named = []
            for taken in itertools.product(*(range(ways[number]) for number in named)):
                for number, way in left:
                    reading = render({**dict(zip(named, taken)), number: way})
                    self.tick(len(reading) >> 6)
                    found.setdefault(reading)
        return list(found), len(chosen) < len(every)

    def plain(self, text: str) -> str:
        text = self.expand(text)
        self.flag = self.flag or UNEVALUATED in text
        return self.words(text)

    def words(self, text: str) -> str:
        """Expanded text read as names: every word a reading can hold. A choice inside a word gives whole
        words, one for each text, and a choice between lists gives the words of each list."""
        if _EITHER[0] not in text:
            return _names(text)
        try:
            nodes, end = _tree(parts := _EITHERS.split(text), 0)
            if end != len(parts):
                raise ValueError
        except ValueError:  # A choice that was cut apart.
            self.flag = True
            return _names(text)
        whole, lead, inner, trail = self.spelled(nodes, {number: branch for number, branch in self.blocks})
        return " ".join(word for word in dict.fromkeys(_names(word).strip() for word in (*lead, *whole, *inner, *trail))
                        if word)

    def spelled(self, nodes: list, taken: dict[int, int]) -> tuple[dict, dict, dict, dict]:
        """The words of the readings of a text: the readings that are one word or nothing, and for the others
        their first word, the words inside and their last word. A first or last word is empty when the text
        starts or ends with a space. Two choices in one word give each pair of their texts."""
        whole, lead, inner, trail = {"": None}, {}, {}, {}

        def joined(left: dict, right: dict) -> dict:
            if len(left) * len(right) > _MAX_SPELLED:
                raise _Limit
            self.tick(len(left) * len(right))
            return {a + b: None for a in left for b in right}

        for node in nodes:
            if isinstance(node, str):
                words = node.split()
                if not node.strip():
                    if not node:
                        continue
                    found = ({}, {"": None}, {}, {"": None})
                elif len(words) == 1 and not node[0].isspace() and not node[-1].isspace():
                    found = ({node: None}, {}, {}, {})
                else:
                    first, last = "" if node[0].isspace() else words[0], "" if node[-1].isspace() else words[-1]
                    found = ({}, {first: None}, dict.fromkeys(words[bool(first):len(words) - bool(last)]), {last: None})
            else:
                number, branch, texts = node
                if number in taken:
                    way = taken[number]
                    texts = [texts[min(way, len(texts) - 1) if branch is None else int(way != branch)]]
                found = ({}, {}, {}, {})
                for text in texts:
                    for into, more in zip(found, self.spelled(text, taken)):
                        into.update(more)
            inner = {**inner, **found[2], **joined(trail, found[1])}
            lead, trail = {**lead, **joined(whole, found[1])}, {**found[3], **joined(trail, found[0])}
            whole = joined(whole, found[0])
            if len(inner) > _MAX_TARGETS:
                raise _Limit
        return whole, lead, inner, trail

    def reference(self, inner: str, automatic: dict[str, str] | None, depth: int) -> str:
        function = _FUNCTION.fullmatch(inner)
        if function and function[1] in _FUNCTIONS and (function[2] is not None or function[1] not in self.variables):
            return self.function(function[1], function[2] or "", automatic, depth)
        name = self.expand(inner, automatic, depth) if "$" in inner else inner
        if _EITHER[0] in name and UNEVALUATED not in name:
            texts, merged = self.readings(name, most=_MAX_FEW)  # One of a few names: the value of each.
            if not merged and all(_exact(text) for text in texts):
                return self.either("$" + _JOIN + name, [self.value(text.strip(), automatic, depth) for text in texts])
        if UNEVALUATED in name or _EITHER[0] in name:  # The name of the variable is not known.
            self.flag = True
            return _marked(self.value(_names(name).strip(), automatic, depth))
        if ":" in name and "=" in name:  # $(NAME:.c=.o)
            name, _, change = name.partition(":")
            old, _, new = change.partition("=")
            if "%" not in old:
                old, new = "%" + old, "%" + new
            return self.text("patsubst", [old, new, self.value(name.strip(), automatic, depth)])
        return self.value(name.strip(), automatic, depth)

    def text(self, name: str, parts: list[str]) -> str:
        """A text function over expanded arguments. Over a choice, it is worked out for each reading."""
        joined = _JOIN.join(parts)
        if _EITHER[0] in joined and len(parts) == _TEXT[name][0]:
            self.spend(len(joined))
            texts, _ = self.readings(joined, most=_MAX_FEW)
            return self.either(name + _JOIN + joined, [self.worked(name, text.split(_JOIN)) for text in texts])
        return self.worked(name, parts)

    def worked(self, name: str, parts: list[str]) -> str:
        count, function = _TEXT[name]
        joined, held = _held(_JOIN.join(parts))
        result = function(*joined.split(_JOIN)) if len(parts) == count else None
        if result is None:
            self.flag = True
            return _marked(" ".join(parts))
        self.spend(len(result))
        result = _released(result, held)
        # Worked out from a text that is not known, the result is not known either: from a marked text, or
        # from a variable of the environment or a command substitution that the result no longer holds.
        if UNEVALUATED in joined or (held or "$" in joined or "\0" in joined) and _exact(result):
            return _marked(result)
        return result

    def function(self, name: str, text: str, automatic: dict[str, str] | None, depth: int) -> str:
        def expand(part: str) -> str:
            return self.expand(part, automatic, depth)
        if name == "shell":
            command = expand(text)
            if self.reading:
                self.started.append((self.line, command))
            return "$(" + command + ")"
        if name in _TEXT:
            return self.text(name, [expand(part) for part in _arguments(text, _TEXT[name][0])])
        if name in ("info", "warning", "error"):
            expand(text)
            return ""
        if name == "eval":
            self.evaluate(expand(text))
            return ""
        if name == "call":
            called, *given = _arguments(text, 0)
            called = expand(called).strip()
            if _EITHER[0] in called and UNEVALUATED not in called:
                texts, merged = self.readings(called, most=_MAX_FEW)  # One of a few functions: what each gives.
                if not merged and all(_exact(text) for text in texts):
                    return self.either("call" + _JOIN + called + _JOIN + text, [
                        self.function("call", ",".join([name, *given]), automatic, depth + 1) for name in texts])
            if not _exact(called):  # Which function is called is not known.
                self.flag = True
                return _marked(" ".join([_names(called), *(expand(part) for part in given)]))
            known = self.variables.get(called)
            if known is None and called in _FUNCTIONS:
                return self.function(called, ",".join(given), automatic, depth + 1)
            bound = {**(automatic or {}), **{str(number): "" for number in range(1, 10)}, "0": called}
            bound.update((str(number), expand(part)) for number, part in enumerate(given[:9], 1))
            if known is None or known[0]:
                self.spend(len(known[1]) if known else 0)
                return known[1] if known else ""
            return self.expand(known[1], bound, depth + 1)
        if name == "foreach" and len(parts := _arguments(text, 3)) == 3:
            variable, results = _names(expand(parts[0])).strip(), []
            words = expand(parts[1])
            old = self.variables.get(variable)
            try:
                # A list that holds a choice: each reading of it.
                for reading in self.readings(words, most=_MAX_FEW)[0] if _EITHER[0] in words else [words]:
                    out = []
                    for word in reading.split():
                        self.variables[variable] = (True, word)
                        out.append(expand(parts[2]))
                    results.append(" ".join(out))
            finally:
                if old is None:
                    self.variables.pop(variable, None)
                else:
                    self.variables[variable] = old
            return self.either("foreach" + _JOIN + words + _JOIN + parts[2], results)
        if name == "if":
            condition, *branches = _arguments(text, 3)
            condition = expand(condition).strip()
            if _exact(condition):
                return expand((branches + ["", ""])[not condition])
            return self.either(condition, [expand(branch) for branch in (branches + [""])[:2]])
        if name in ("or", "and"):
            parts, result = _arguments(text, 0), ""
            for number, part in enumerate(parts):
                result = expand(part).strip()
                if not _exact(result):
                    later = [expand(part) for part in parts[number + 1:]]
                    texts = [result, *later] if name == "or" else ["", (later or [result])[-1]]
                    return self.either(name + " " + " ".join([result, *later]), texts)
                if bool(result) == (name == "or"):
                    return result
            return result
        if name == "wildcard":
            if self.globbing:
                return expand(text)
            branches = [expand(text)]
        elif name == "value":
            known = self.variables.get(_names(expand(text)).strip())
            branches = [known[1] if known else ""]
        else:  # `<` and `>` belong to `file`. In a recipe they would redirect the next command.
            branches = [expand(text.replace(",", " ")).translate({60: " ", 62: " "})]
        # Not evaluated. Its arguments are kept as text, so a command spelled out in them is still read.
        self.flag = True
        return _marked(" ".join(branches))

    def value(self, name: str, automatic: dict[str, str] | None, depth: int) -> str:
        if automatic is not None and name[:1] in automatic and (len(name) == 1 or len(name) == 2 and name[1] in "DF"):
            text = automatic[name[0]]
            if len(name) == 2:
                text = " ".join((posixpath.dirname(word) or ".") if name[1] == "D" else posixpath.basename(word)
                                for word in text.split())
            self.spend(len(text))
            return text
        known = self.variables.get(name)
        if known is None:
            return self.unset(name)
        simple, text = known
        if simple:
            self.spend(len(text))
        else:
            if name in self.active:  # A variable that refers to itself: make stops with an error.
                raise _Limit
            self.active.append(name)
            try:
                text = self.expand(text, automatic, depth)
            finally:
                self.active.pop()
        return text.replace(_UNSET, self.unset(name)) if name in self.maybe else text

    def unset(self, name: str) -> str:
        """What a variable holds that no assignment sets."""
        if name in _DEFAULTS:
            return _DEFAULTS[name]
        if name == "MAKECMDGOALS":
            self.by_goal = True
            return self.goals
        if name == "MAKEFILE_LIST":
            return " ".join(self.files)
        # make takes it from the environment, and so does the shell. The mark keeps an `eval` that reads the
        # text again from taking it for a variable the Makefile sets.
        return _KEPT + "${" + name + "}" if _SHELL_NAME.fullmatch(name) else ""

    def flagged(self, text: str) -> tuple[str, bool]:
        self.flag = False
        return self.expand(text), self.flag

    # ---- reading -------------------------------------------------------------------------------------------
    def assign(self, prefixes: str, name: str, operator: str, value: str) -> None:
        if "$" in name:
            name, vague = self.flagged(name)
            name = _names(name).strip()
            self.vague = self.vague or vague
        if name in self.fixed and name not in self.freed and "override" not in prefixes:
            return  # A variable given on the command line wins.
        if "export" in prefixes and not self.blocks:
            self.exported.add(name)
        value = value.strip()
        if name == ".RECIPEPREFIX":
            self.prefix = self.plain(value)[:1] or "\t"
        elif name == "SHELL" and operator != "?=":  # make always has a value for SHELL, so ?= sets nothing.
            # A program that is not a shell in one branch of a conditional, or in one reading of a choice,
            # may be what runs the recipes. Only an assignment outside a conditional takes its place.
            texts, merged = self.readings(self.expand(value))
            shells = {_shell(_names(reading)) for reading in texts}
            if False in shells or merged:
                self.noshell = True
            elif None in shells:
                self.vague = True  # Which program runs the recipes is not known.
            elif not self.blocks:
                self.noshell = False
        old = self.variables.get(name)
        if operator == "=":
            self.keep(name, False, value)
        elif operator == "?=":
            if old is None:
                self.keep(name, False, value)
            elif name in self.maybe:  # Set where a conditional left the variable unset.
                text = old[1].replace("$", "$$") if old[0] else old[1]
                self.variables[name] = (False, text.replace(_UNSET, self.branch(value, _UNSET) if self.blocks else value))
                if not self.blocks:
                    self.maybe.discard(name)
        elif operator == "+=":
            if self.blocks:  # Added in this branch only.
                if old is None:
                    old = (True, _UNSET)
                    self.maybe.add(name)
                added = self.branch(" " + (self.expand(value) if old[0] else value), "")
                self.variables[name] = (old[0], old[1] + added)
            elif old is not None and old[0]:
                self.variables[name] = (True, old[1] + " " + self.expand(value))
            else:
                self.variables[name] = (False, (old[1] + " " if old else "") + value)
        elif operator == "!=":
            command = self.expand(value)
            self.started.append((self.line, command))
            self.keep(name, True, "$(" + command + ")")
        else:  # := and its other spellings: expanded now.
            expanded, vague = self.flagged(value)
            self.vague = self.vague or vague
            self.keep(name, True, expanded)

    def verdict(self, word: str, condition: str) -> bool | None:
        """Whether make takes the branch of `ifdef NAME` or `ifndef NAME`, for a NAME that nothing in the skill
        sets: the Makefile so far, the command and its environment. None when that is not known. The
        environment outside the skill may set NAME, so the other branches are read as well."""
        name = condition.strip()
        if not word:
            return True  # A plain `else`.
        if word not in ("ifdef", "ifndef") or not _SHELL_NAME.fullmatch(name):
            return None
        if name in self.variables or name in _DEFAULTS or name in _ALWAYS_SET:
            return None
        return word == "ifndef"

    def directive(self, word: str, rest: str, override: bool) -> None:
        """`undefine`, `export` and `unexport` with names. `export` with an assignment is an assignment."""
        names = _names(self.expand(rest)).split()
        if word == "undefine":
            for name in names:
                old = self.variables.get(name)
                if old is None or name in self.fixed and name not in self.freed and not override:
                    continue
                if self.blocks:  # Unset in this branch only.
                    self.variables[name] = (old[0], self.branch(_UNSET, old[1]))
                    self.maybe.add(name)
                else:
                    del self.variables[name]
                    self.maybe.discard(name)
                    self.freed.add(name)
        elif word == "unexport":
            self.exported.difference_update(names)
            self.export_all = self.export_all and bool(names)
        elif word == "export" and not self.blocks:  # Inside a conditional the shell may not have it.
            self.exported.update(names)
            self.export_all = self.export_all or not names

    def shell_has(self) -> set[str]:
        """The variables the shell of a recipe has with a value, whatever the environment outside the skill
        holds. One that is empty, or may be in one branch, is not among them."""
        names = set(self.variables) if self.export_all else self.exported & set(self.variables)
        found = set()
        for name in names - self.maybe:
            text = self.value(name, None, 0)
            if _EITHER[0] not in text and _MARKS.sub("", text).strip():
                found.add(name)
        return found

    def keep(self, name: str, simple: bool, text: str) -> None:
        """Sets a variable. Inside a conditional the value it had stays one of its values: which branch make
        reads is not worked out, so each is read."""
        old = self.variables.get(name)
        if not self.blocks:
            self.variables[name] = (simple, text)
            self.maybe.discard(name)
            return
        if old is None:
            old = (True, _UNSET)
            self.maybe.add(name)
        if not (simple and old[0]):  # One of them is expanded when it is used, so the other is kept from that.
            text, was, simple = (text.replace("$", "$$") if simple else text,
                                 old[1].replace("$", "$$") if old[0] else old[1], False)
        else:
            was = old[1]
        # X := $(X) more, in one conditional after another, must not double the text each time.
        seen = was.replace(_UNSET, self.unset(name))
        if seen and text.startswith(seen):
            self.variables[name] = (simple, was + self.branch(text[len(seen):], ""))
        elif seen and text.endswith(seen):
            self.variables[name] = (simple, self.branch(text[:-len(seen)], "") + was)
        else:
            self.variables[name] = (simple, self.branch(text, was))

    def evaluate(self, text: str) -> None:
        """`$(eval text)`: the text is read as lines of the Makefile."""
        if self.evals >= _MAX_EVALS:
            raise _Limit
        state = self.flag, self.line, self.reading
        self.evals, self.reading = self.evals + 1, True
        self.lines.clear()
        if _EITHER[0] in text:
            # Choices that each stand inside one line stay in the lines, which are read once.
            try:
                nodes, end = _tree(parts := _EITHERS.split(text), 0)
                settled, inline = _settled(nodes, {number: branch for number, branch in self.blocks})
                if end == len(parts) and inline:
                    self.tick(len(text) >> 6)
                    text = settled
            except ValueError:
                inline = False
        texts, merged = self.readings(text, most=_MAX_FEW) if _EITHER[0] in text and not inline else ([text], False)
        self.vague = self.vague or merged
        number = len(self.deciders)
        self.deciders[("eval", number)] = number
        self.alternatives[number] = len(texts)
        try:
            for branch, reading in enumerate(texts):  # A text that holds a choice: each reading, as a branch.
                if len(texts) > 1:
                    self.blocks.append([number, branch])
                try:
                    self.read(self.names[0] if self.names else "", reading, line=self.line)
                finally:
                    if len(texts) > 1:
                        self.blocks.pop()
        finally:
            self.evals -= 1
            self.flag, self.line, self.reading = state
        if not self.reading:  # A rule made while a recipe runs comes too late for this reading.
            self.flag = True

    def read(self, path: str, text: str, depth: int = 0, line: int | None = None) -> None:
        """Reads the lines of a Makefile, or of an `eval` when `line` is the line the `eval` stands on."""
        folder = posixpath.dirname(path)
        if line is None:
            self.names += [path, posixpath.basename(path)]
            self.files.append(path)
        current: list[_Rule] = []
        defined: tuple[str, list[str]] | None = None
        lines = text.split("\n")
        count, i = len(lines), 0
        while i < count:
            raw, number = lines[i], line or self.entered or i + 1
            i += 1
            self.tick()
            if raw.endswith("\\") and not raw.endswith("\\\\"):
                parts = [raw[:-1]]  # A line that goes on in the next one. Joined once, in one pass.
                while i < count:
                    more = lines[i]
                    i += 1
                    if more.endswith("\\") and not more.endswith("\\\\"):
                        parts.append(more[:-1].lstrip())
                    else:
                        parts.append(more.lstrip())
                        break
                raw = " ".join(parts)
            self.line = number
            if defined is not None:
                if raw.strip() == "endef":
                    self.keep(defined[0], False, "\n".join(defined[1]))
                    defined = None
                else:
                    defined[1].append(raw)
                continue
            if raw.startswith(self.prefix) and current:
                for rule in current:
                    rule.recipe.append((number, raw[1:]))
                continue
            comment = _COMMENT.search(raw)
            stripped = (raw[:comment.start()] if comment else raw).strip()
            if not stripped:
                continue
            # make takes any blank after the word of a directive.
            word, rest = (stripped.split(None, 1) + [""])[:2]
            if word in _CONDITIONALS or word.startswith(("ifeq(", "ifneq(")):
                self.vague = True  # Every branch is read. Which one make takes is not worked out.
                block = None
                if word.startswith("if"):
                    number = len(self.deciders)
                    self.deciders[("block", number)] = number
                    block = [number, 0]
                    self.blocks.append(block)
                    self.alternatives[number] = 2  # This branch, or none.
                    self.verdicts[number] = []
                elif word == "else" and self.blocks:
                    block = self.blocks[-1]
                    block[1] += 1
                    # A plain `else` is the last branch. After `else ifeq ...` none may be taken.
                    self.alternatives[block[0]] = max(self.alternatives[block[0]], block[1] + 1 + bool(rest.strip()))
                elif word == "endif" and self.blocks:
                    # The first branch that is taken for certain, when each one before it is not taken.
                    number = self.blocks.pop()[0]
                    verdicts = self.verdicts.pop(number, [None])
                    known = verdicts[:verdicts.index(None)] if None in verdicts else verdicts
                    if True in known:
                        self.usual[number] = known.index(True)
                    elif None not in verdicts:
                        self.usual[number] = len(verdicts)  # No branch.
                condition = self.expand(rest)
                if block is not None and block[0] in self.verdicts:
                    if word == "else":
                        word, condition = (condition.split(None, 1) + ["", ""])[:2]
                    self.verdicts[block[0]].append(self.verdict(word, condition))
                continue
            if name := _DEFINE.match(stripped):
                defined = (self.plain(name[1]), [])
                continue
            if word in _INCLUDES:
                self.globbing = True
                try:
                    names, vague = self.flagged(rest)
                finally:
                    self.globbing = False
                self.vague = self.vague or vague
                for name in self.words(names).split()[:_MAX_INCLUDES + 1]:
                    if any(mark in name for mark in "*?["):
                        for found in self.glob(name, folder):
                            self.include(found, found, depth)
                    else:
                        self.include(name, self.ctx.bundled(name, folder), depth)
                current = []
                continue
            if word == "override" and rest.split(None, 1)[:1] == ["undefine"]:
                self.directive("undefine", (rest.split(None, 1) + [""])[1], True)
                continue
            if word in ("export", "unexport", "vpath", "undefine") and "=" not in rest:
                if word != "vpath":
                    self.directive(word, rest, False)
                continue
            if word == "load":
                self.vague = True
                continue
            if assignment := _ASSIGNMENT.fullmatch(stripped):
                self.assign(*assignment.groups())
                current = []
                continue
            colon = _outside(stripped, ":")
            if colon < 0:  # A function call on a line of its own, or text make would refuse.
                _, vague = self.flagged(stripped)
                self.vague = self.vague or vague
                continue
            head, rest = stripped[:colon], stripped[colon + 1:].removeprefix(":")
            if assignment := _ASSIGNMENT.fullmatch(rest):
                # A variable for one target. It is read as set for every target, which reads no less.
                self.assign(*assignment.groups())
                continue
            semicolon = _outside(rest, ";")
            inline = rest[semicolon + 1:].strip() if semicolon >= 0 else ""
            rest = rest[:semicolon] if semicolon >= 0 else rest
            self.flag = False
            if ":" in rest:  # A static pattern rule. Its prerequisites are read as written.
                self.flag = True
                rest = rest.rsplit(":", 1)[1]
            targets = self.plain(head).split()
            rule = _Rule(self.plain(rest).replace("|", " ").split(), self.flag)
            if inline:
                rule.recipe.append((number, inline))
            for target in targets:
                if target == ".DEFAULT":
                    self.fallback = rule
                elif target == ".SECONDEXPANSION":
                    self.vague = True
                elif target == ".ONESHELL":
                    self.oneshell = True
                elif target == ".EXPORT_ALL_VARIABLES":
                    self.export_all = True
                elif "%" in target:
                    before, _, after = target.partition("%")
                    if before not in self.patterns and len(before) not in self.lengths[
                            bisect.bisect_left(self.lengths, len(before)):][:1]:
                        bisect.insort(self.lengths, len(before))
                    self.patterns.setdefault(before, []).append((after, rule))
                    self.sized += 1
                elif not target.startswith(".") or "/" in target:
                    self.rules.setdefault(target, []).append(rule)
                    self.first = self.first or target
            current = [rule]
        if len(self.rules) + self.sized > _MAX_TARGETS:
            raise _Limit

    def glob(self, name: str, folder: str) -> list[str]:
        """The bundled files an include pattern matches. A place the scan cannot list may hold more."""
        pattern = posixpath.normpath(posixpath.join(folder, name))
        found = []
        if "[" not in name and in_skill(pattern) and len(pattern) <= MAX_PATH:
            parts = pattern.split("/")
            for path in sorted(self.ctx.paths):
                self.tick(1)
                names = path.split("/")
                if len(names) == len(parts) and all(map(self.globbed, parts, names)):
                    found.append(path)
        self.vague = self.vague or not found
        return found[:_MAX_INCLUDES + 1]

    def globbed(self, pattern: str, name: str) -> bool:
        """Whether a name matches a pattern of `*` and `?`. Each step back to a `*` is counted as work."""
        p = n = at = 0
        star = -1
        while n < len(name):
            if p < len(pattern) and pattern[p] == "*":
                star, at, p = p, n, p + 1
            elif p < len(pattern) and pattern[p] in ("?", name[n]):
                p, n = p + 1, n + 1
            elif star >= 0:
                self.tick(p - star)
                at += 1
                n, p = at, star + 1
            else:
                return False
        return not pattern[p:].strip("*")

    def include(self, name: str, path: str | None, depth: int) -> None:
        if path is None:
            # Outside the skill, the file is not read. A file that does not exist is one make builds or skips.
            self.vague = self.vague or not in_skill(posixpath.normpath(name))
            self.names.append(name)
            return
        if depth >= 8 or len(self.names) > _MAX_INCLUDES:
            raise _Limit
        text = None if self.ctx.unlisted(path) else self.ctx.read(path)
        if text is None:
            self.unread.append(path)
            return
        outer, self.entered = self.entered, self.entered or self.line
        try:  # A finding in an included file is shown at the line that includes it.
            self.read(path, _FOREIGN.sub("", text.replace("\r\n", "\n")), depth + 1)
        finally:
            self.entered = outer

    # ---- what a goal runs ----------------------------------------------------------------------------------
    def matching(self, target: str, chain: tuple[_Rule, ...] = ()) -> list[tuple[_Rule, str]]:
        """The rules that build a target, each with the stem its pattern matched. As in make, a pattern rule
        is not used again to build a prerequisite of its own."""
        found = [(rule, "") for rule in self.rules.get(target, ())]
        if not any(rule.recipe for rule, _ in found):
            size = len(target)
            for length in self.lengths:
                if length >= size:
                    break
                self.tick(length + 1)
                for after, rule in self.patterns.get(target[:length], ()):
                    self.tick(1)
                    # A pattern rule without a recipe builds nothing: it cancels a rule make has built in.
                    if size > length + len(after) and target.endswith(after) and rule.recipe and rule not in chain:
                        found.append((rule, target[length:size - len(after)]))
                        if len(found) >= 16:
                            return found
        return found

    def rows(self, goals: list[str], rows: list[tuple[int, str]]) -> tuple[list[str], bool]:
        """Adds the recipe lines the goals run to `rows`, prerequisites first. Returns the goals no rule
        builds, and whether a rule on the way holds something the reader does not evaluate."""
        missing, vague = [], False
        found: dict[str, list[tuple[_Rule, str]]] = {}
        stack: list[tuple] = [(goal, False, True, ()) for goal in reversed(goals)]
        self.reading = False
        while stack:
            target, done, named, chain = stack.pop()
            if not done:
                if target in found:
                    continue
                if len(found) >= _MAX_TARGETS or len(chain) > _MAX_CHAIN:
                    raise _Limit
                rules = found[target] = self.matching(target, chain)
                if not rules and named and self.fallback is None and self.ctx.bundled(target) is None:
                    missing.append(target)
                stack.append((target, True, named, ()))
                for rule, stem in rules:
                    self.tick(len(rule.prerequisites))
                    below = (*chain, rule) if stem else ()
                    stack.extend((name.replace("%", stem), False, False, below)
                                 for name in reversed(rule.prerequisites))
                continue
            rules = found[target]
            if not rules and self.fallback is not None and (named or self.ctx.bundled(target) is None):
                rules = [(self.fallback, "")]
            for rule, stem in rules:
                self.tick(len(rule.prerequisites))
                names = " ".join(name.replace("%", stem) for name in rule.prerequisites)
                self.spend(len(names))
                automatic = {"@": target, "<": names.split(" ", 1)[0], "^": names, "+": names, "?": names,
                             "*": stem, "|": ""}
                vague = vague or rule.vague
                recipe = rule.recipe
                if self.oneshell and recipe:  # One shell runs the lines, so a variable set in one is set in the next.
                    recipe = [(recipe[0][0], "\n".join(text for _, text in recipe))]
                for number, text in recipe:
                    self.flag = False
                    expanded = self.expand(text, automatic)
                    vague = vague or self.flag or UNEVALUATED in expanded
                    if expanded in self.lines:
                        variants, merged, work = self.lines[expanded]
                        self.work += work  # The same count as a line that is read again.
                        if self.work > _MAX_WORK:
                            raise _Limit
                    else:
                        work = self.work
                        variants, merged = self.readings(expanded)
                        self.lines[expanded] = variants, merged, self.work - work
                    vague = vague or merged
                    for variant in variants:
                        # A variable set with `define` holds several lines.
                        for both in _both(variant):
                            lines = [line[_RECIPE_PREFIX.match(line).end():] for line in both.split("\n")]
                            rows += [(number, "\n".join(lines))] if self.oneshell else [(number, line) for line in lines]
        return missing, vague


def analyse_make(path: str, text: str, arg: str | None, ctx: Context) -> FileResult:
    """What `make <goal>` runs from this Makefile. `arg` is the goal, or an empty first line for the default
    goal, then one line for each variable the command line sets. A last line `?` marks a command read from
    plain prose: a word after `make` there may not be a goal, so only what the reader found is reported. A
    line that starts with `:` holds all the goals of a command line that names more than one, and a line
    that starts with MAKE_ENV a variable of the environment the command runs in."""
    items = [_MARKS.sub("", item.replace(MAKE_NEWLINE, "\n")) if number and item[:1] != MAKE_ENV else item
             for number, item in enumerate((arg or "").split("\n"))]
    lenient = items[-1] == "?"
    goal, assignments = items[0].replace(MAKE_NEWLINE, "\n"), [item for item in items[1:] if item != "?"]
    named = "".join(item[1:] for item in assignments if item.startswith(":")) or goal
    fixed, environment = {}, {}
    for item in assignments:
        name, _, value = item.partition("=")
        if item.startswith(MAKE_ENV):
            environment[name[1:]] = _MARKS.sub("", value.replace(MAKE_NEWLINE, "\n"))
        elif not item.startswith(":"):
            fixed[name.rstrip(":+?!")] = value  # Kept as the shell passed it.
    result = FileResult()
    key = (path, tuple(fixed.items()), tuple(environment.items()))
    # A reading that asked for the goals of the command line is kept for those goals only.
    makefile = ctx.makefiles.get((*key, named)) or ctx.makefiles.get(key)
    if makefile is None:
        # Each set of command-line variables is a reading of its own. A recipe that runs make again with a
        # longer value each time has no end, so the readings of one file are counted.
        ctx.makefiles[path] = ctx.makefiles.get(path, 0) + 1
        if ctx.makefiles[path] > _MAX_READINGS:
            return FileResult(unread=MAKE_LIMIT)
        makefile = _Makefile(ctx, fixed, named, environment)
        try:
            makefile.read(path, _FOREIGN.sub("", text))
            if ".DEFAULT_GOAL" in makefile.variables:
                makefile.first = makefile.plain("$(.DEFAULT_GOAL)").strip() or makefile.first
        except (_Limit, RecursionError):
            makefile.limit = True
        ctx.makefiles[(*key, named) if makefile.by_goal else key] = makefile  # Not reached when the deadline ends the reading.
    makefile.spent = makefile.work = 0
    makefile.goals = named
    goals = [goal] if goal else [makefile.first] if makefile.first else []
    # make first rebuilds each Makefile it read that has a rule of its own.
    goals = [name for name in dict.fromkeys(makefile.names) if name in makefile.rules] + goals
    limit, rows, started, missing, vague = makefile.limit, [], [], [], False
    try:
        for number, command in makefile.started:
            variants, merged = makefile.readings(command)
            vague = vague or merged
            started += [(number, both) for variant in variants for both in _both(variant)]
        missing, more = makefile.rows(goals, rows)
        vague = vague or more
    except (_Limit, RecursionError):  # The lines found so far are still analysed.
        limit = True
    try:
        known = makefile.shell_has()
    except (_Limit, RecursionError):
        known, limit = set(), True
    found = analyse_lines(path, started + rows, ctx, posixpath.dirname(path), MAKE_COMMAND, MAKE_SINK, MAKE_SINK_ARGUMENTS,
                          known)
    result.hits, result.deps = found.hits, found.deps
    result.deps += [EntryPoint(file, "manifest") for file in makefile.unread]
    if limit:
        result.unread = MAKE_LIMIT
    elif rows and makefile.noshell:
        result.unread = MAKE_SHELL
    else:
        result.unread = found.unread
    if not lenient:
        unexpanded = vague or makefile.vague
        result.partial = [reason for reason, wanted in ((MAKE_UNDEFINED, missing), (MAKE_UNEXPANDED, unexpanded))
                          if wanted] + found.partial
    return result
