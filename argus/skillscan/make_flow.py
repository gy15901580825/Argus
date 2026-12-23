"""Reads a Makefile far enough to say what a `make` command runs: the recipe lines of each goal and of its
prerequisites, with variables and the text functions expanded, `call` and `eval` followed. The recipes are
analysed as shell commands. Conditionals and the other parts of GNU make are not evaluated. They are reported,
not guessed."""
from __future__ import annotations

import bisect
import itertools
import posixpath
import re

from argus.skillscan.flow_common import MAX_PATH, SHELLS, Context, EntryPoint, FileResult, in_skill
from argus.skillscan.shell_flow import MAKE_NEWLINE, UNEVALUATED, analyse_lines

MAKE_LIMIT = "Makefile is past a limit of the reader, so part of it was not analysed"
MAKE_UNDEFINED = "A make command names a goal the Makefile does not define"
MAKE_UNEXPANDED = "Makefile uses a part of make the scan does not evaluate, so a recipe was not fully analysed"
MAKE_COMMAND = "A Makefile recipe takes the name of a command from a part of make the scan does not evaluate"
MAKE_SHELL = "Makefile sets SHELL to a program that is not a shell, so its recipes were not analysed"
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
_SHELL_LOOKUP = {"shell", "which", "command", "type", "echo", "env", "||", ""}  # Words of a command that finds a shell.
_CONDITIONALS = {"ifeq", "ifneq", "ifdef", "ifndef", "else", "endif"}
_INCLUDES = {"include", "-include", "sinclude"}
_DEFAULTS = {"MAKE": "make", "CC": "cc", "CXX": "g++", "CPP": "cc -E", "AR": "ar", "AS": "as", "LD": "ld",
             "RM": "rm -f", "SHELL": "/bin/sh", "CURDIR": "."}
_COMMENT = re.compile(r"(?<!\\)#")
_SHELL_NAME = re.compile(r"[A-Za-z_]\w*+")
_RECIPE_PREFIX = re.compile(r"[\s@+-]*+")
_DEFINE = re.compile(r"(?:(?:override|export|private)\s++)*+define\s++(\S++)")
_WORD = re.compile(r"[^\s;|&()`<>]++")
# Texts of which make takes one: open, the number of what decides, a mark, the texts with a mark between, close.
_EITHER = "\ufdd3", "\ufdd4", "\ufdd5", "\ufdd7"  # Open, between, close, after the number.
_EITHERS = re.compile("([\ufdd3-\ufdd5\ufdd7])")
_DECIDERS = re.compile("\ufdd3[^\ufdd3-\ufdd5\ufdd7]*+\ufdd7")
_MAX_VARIANTS = 8            # Readings of one recipe line, one for each choice between such texts.
_SUBSTITUTION = re.compile(r"\$\(|`")
_HOLD = 0xF0000              # From here on, one character for each command substitution that is held back.
_HELD = re.compile("[\U000f0000-\U000ffffd]")
_JOIN = "\ufdd6"
_FOREIGN = re.compile("[\0\ufdd0-\ufdd7\U000f0000-\U000ffffd]")  # The reader's own marks are not text of a Makefile.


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
    is a variable the Makefile does not set, or a command that names a shell and something else."""
    words = [posixpath.basename(word.strip("$()`\"'")) for word in value.split() if not word.startswith("-")
             and ">" not in word]
    if "$(" in value or "`" in value:  # $(shell which bash), $(shell command -v zsh || echo sh)
        found = {word in SHELLS for word in words if word not in _SHELL_LOOKUP}
        return None if len(found) != 1 else found.pop()
    if "$" in value or not words:
        return None
    return words[words[0] == "env":][:1] in ([shell] for shell in SHELLS)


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


def _parsed(parts: list[str], i: int) -> tuple[list, int]:
    """The parts up to the end of one text of a choice: plain texts, and for each choice in them a tuple of its
    own text, which names what decides it, and its texts."""
    out: list = []
    while i < len(parts) and parts[i] not in _EITHER[1:]:
        if parts[i] != _EITHER[0]:
            out.append(parts[i])
            i += 1
            continue
        start, texts = i, []
        if parts[i + 2:i + 3] != [_EITHER[3]]:
            raise ValueError
        i += 2
        while i < len(parts) and parts[i] != _EITHER[2]:
            text, i = _parsed(parts, i + 1)
            texts.append(text)
        if i >= len(parts):
            raise ValueError
        i += 1
        out.append(("".join(parts[start:i]), texts))
    return out, i


def _readings(nodes: list, taken: dict[str, int]) -> list[tuple[str, dict[str, int]]]:
    """Each reading of the nodes, with the text it takes of each choice. The same choice is decided once for
    the whole line, so a variable that holds one and is used ten times gives two readings."""
    found = [("", taken)]
    for node in nodes:
        if isinstance(node, str):
            found = [(text + node, taken) for text, taken in found]
            continue
        choice, texts = node
        found = [(text + more, later) for text, taken in found
                 for number in ([taken[choice]] if choice in taken else range(len(texts)))
                 for more, later in _readings(texts[number], {**taken, choice: number})]
        if len(found) > _MAX_VARIANTS:
            raise ValueError
    return found


def _variants(text: str) -> list[str] | None:
    """The readings of a line that holds texts of which make takes one. None with too many readings, or
    when a function cut such a text apart: see `_merged`."""
    if not any(mark in text for mark in _EITHER):
        return [text]
    parts = _EITHERS.split(text)
    try:
        nodes, end = _parsed(parts, 0)
        return list(dict.fromkeys(text for text, _ in _readings(nodes, {}))) if end == len(parts) else None
    except ValueError:
        return None


def _merged(text: str) -> str:
    """One reading of such a line: each choice gives all its texts, marked, as an unevaluated function does."""
    out, inside, depth = [], [], 0
    for part in _EITHERS.split(_DECIDERS.sub(_EITHER[0], text)):
        if part == _EITHER[0]:
            depth += 1
        elif part == _EITHER[2] and depth:
            depth -= 1
            if not depth:
                out.append(_marked(" ".join(inside)))
                inside = []
        elif part not in _EITHER:
            (inside if depth else out).append(part)
    return "".join(out) + (_marked(" ".join(inside)) if inside else "")


def _names(text: str) -> str:
    """Expanded text that is read as names, not as a command."""
    return _EITHERS.sub(" ", _DECIDERS.sub(" ", text.replace(UNEVALUATED, "")))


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
    text, held = _held(text)
    text = _released(_WORD.sub(mark, text), held)
    return text if UNEVALUATED in text else UNEVALUATED + text


class _Makefile:
    """One Makefile and the files it includes, as read for one set of command-line variables."""

    def __init__(self, ctx: Context, fixed: dict[str, str], goals: str):
        self.ctx, self.fixed = ctx, fixed
        self.goals, self.by_goal = goals, False  # MAKECMDGOALS, and whether the reading asked for it.
        self.files: list[str] = []         # MAKEFILE_LIST.
        self.variables: dict[str, tuple[bool, str]] = {name: (True, value) for name, value in fixed.items()}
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
        self.conditional = self.evals = 0  # Conditionals and `eval` texts the line being read is inside.
        self.line = 0
        self.entered = 0                   # The line of the first Makefile that includes the file being read.
        self.active: list[str] = []
        self.deciders: dict[str, int] = {}  # What decides a choice, numbered.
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
        """One of the texts, when which one make takes is not known. Each is read: see `_variants`. The
        decider is the text make tests: two choices with one decider and the same texts fall the same way."""
        if len(set(texts)) == 1:
            return texts[0]
        number = self.deciders.setdefault(decider, len(self.deciders))
        return _EITHER[0] + str(number) + _EITHER[3] + _EITHER[1].join(texts) + _EITHER[2]

    def plain(self, text: str) -> str:
        text = self.expand(text)
        self.flag = self.flag or UNEVALUATED in text
        return _names(text)

    def reference(self, inner: str, automatic: dict[str, str] | None, depth: int) -> str:
        function = _FUNCTION.fullmatch(inner)
        if function and function[1] in _FUNCTIONS and (function[2] is not None or function[1] not in self.variables):
            return self.function(function[1], function[2] or "", automatic, depth)
        name = self.expand(inner, automatic, depth) if "$" in inner else inner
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
        """A text function over expanded arguments."""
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
            variable, out = _names(expand(parts[0])).strip(), []
            old = self.variables.get(variable)
            try:
                for word in expand(parts[1]).split():
                    self.variables[variable] = (True, word)
                    out.append(expand(parts[2]))
            finally:
                if old is None:
                    self.variables.pop(variable, None)
                else:
                    self.variables[variable] = old
            return " ".join(out)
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
            if name in _DEFAULTS:
                return _DEFAULTS[name]
            if name == "MAKECMDGOALS":
                self.by_goal = True
                return self.goals
            if name == "MAKEFILE_LIST":
                return " ".join(self.files)
            # make takes it from the environment, and so does the shell.
            return "${" + name + "}" if _SHELL_NAME.fullmatch(name) else ""
        simple, text = known
        if simple:
            self.spend(len(text))
            return text
        if name in self.active:  # A variable that refers to itself: make stops with an error.
            raise _Limit
        self.active.append(name)
        try:
            return self.expand(text, automatic, depth)
        finally:
            self.active.pop()

    def flagged(self, text: str) -> tuple[str, bool]:
        self.flag = False
        return self.expand(text), self.flag

    # ---- reading -------------------------------------------------------------------------------------------
    def assign(self, prefixes: str, name: str, operator: str, value: str) -> None:
        if "$" in name:
            name, vague = self.flagged(name)
            name = _names(name).strip()
            self.vague = self.vague or vague
        if name in self.fixed and "override" not in prefixes:
            return  # A variable given on the command line wins.
        value = value.strip()
        if name == ".RECIPEPREFIX":
            self.prefix = self.plain(value)[:1] or "\t"
        elif name == "SHELL" and operator != "?=":  # make always has a value for SHELL, so ?= sets nothing.
            shell = _shell(self.plain(value))
            if shell and not self.conditional:
                self.noshell = False
            elif shell is None or self.conditional and not shell:
                self.vague = True  # Which program runs the recipes is not known.
            elif not shell:
                self.noshell = True
        old = self.variables.get(name)
        if operator == "=":
            self.variables[name] = (False, value)
        elif operator == "?=":
            if old is None:
                self.variables[name] = (False, value)
        elif operator == "+=":
            if old is not None and old[0]:
                self.variables[name] = (True, old[1] + " " + self.expand(value))
            else:
                self.variables[name] = (False, (old[1] + " " if old else "") + value)
        elif operator == "!=":
            command = self.expand(value)
            self.started.append((self.line, command))
            self.variables[name] = (True, "$(" + command + ")")
        else:  # := and its other spellings: expanded now.
            expanded, vague = self.flagged(value)
            self.vague = self.vague or vague
            self.variables[name] = (True, expanded)

    def evaluate(self, text: str) -> None:
        """`$(eval text)`: the text is read as lines of the Makefile."""
        if self.evals >= _MAX_EVALS:
            raise _Limit
        state = self.flag, self.line, self.reading
        self.evals, self.reading = self.evals + 1, True
        try:
            self.read(self.names[0] if self.names else "", text, line=self.line)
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
                    self.variables[defined[0]] = (False, "\n".join(defined[1]))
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
                self.conditional = max(self.conditional + (word.startswith("if")) - (word == "endif"), 0)
                self.expand(rest)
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
                for name in _names(names).split()[:_MAX_INCLUDES + 1]:
                    if any(mark in name for mark in "*?["):
                        for found in self.glob(name, folder):
                            self.include(found, found, depth)
                    else:
                        self.include(name, self.ctx.bundled(name, folder), depth)
                current = []
                continue
            if word in ("export", "unexport", "vpath", "undefine") and "=" not in rest:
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
                    variants = _variants(expanded)
                    vague = vague or variants is None
                    for variant in variants or [_merged(expanded)]:
                        # A variable set with `define` holds several lines.
                        lines = [line[_RECIPE_PREFIX.match(line).end():] for line in variant.split("\n")]
                        rows += [(number, "\n".join(lines))] if self.oneshell else [(number, line) for line in lines]
        return missing, vague


def analyse_make(path: str, text: str, arg: str | None, ctx: Context) -> FileResult:
    """What `make <goal>` runs from this Makefile. `arg` is the goal, or an empty first line for the default
    goal, then one line for each variable the command line sets. A last line `?` marks a command read from
    plain prose: a word after `make` there may not be a goal, so only what the reader found is reported. A
    line that starts with `:` holds all the goals of a command line that names more than one."""
    items = (arg or "").split("\n")
    lenient = items[-1] == "?"
    goal, assignments = items[0], [item for item in items[1:] if item != "?" and not item.startswith(":")]
    named = "".join(item[1:] for item in items[1:] if item.startswith(":")) or goal
    goal, named = goal.replace(MAKE_NEWLINE, "\n"), named.replace(MAKE_NEWLINE, "\n")
    fixed = {}
    for item in assignments:
        name, _, value = item.partition("=")
        fixed[name.rstrip(":+?!")] = value.replace(MAKE_NEWLINE, "\n")  # Kept as the shell passed it.
    result = FileResult()
    key = (path, tuple(fixed.items()))
    # A reading that asked for the goals of the command line is kept for those goals only.
    makefile = ctx.makefiles.get((*key, named)) or ctx.makefiles.get(key)
    if makefile is None:
        # Each set of command-line variables is a reading of its own. A recipe that runs make again with a
        # longer value each time has no end, so the readings of one file are counted.
        ctx.makefiles[path] = ctx.makefiles.get(path, 0) + 1
        if ctx.makefiles[path] > _MAX_READINGS:
            return FileResult(unread=MAKE_LIMIT)
        makefile = _Makefile(ctx, fixed, named)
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
    limit, rows, missing, vague = makefile.limit, [], [], False
    try:
        missing, vague = makefile.rows(goals, rows)
    except (_Limit, RecursionError):  # The lines found so far are still analysed.
        limit = True
    started = [(number, variant) for number, command in makefile.started
               for variant in _variants(command) or [_merged(command)]]
    found = analyse_lines(path, started + rows, ctx, posixpath.dirname(path), MAKE_COMMAND)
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
                          if wanted]
    return result
