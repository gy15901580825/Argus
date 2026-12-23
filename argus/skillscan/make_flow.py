"""Reads a Makefile far enough to say what a `make` command runs: the recipe lines of each goal and of its
prerequisites, with simple variables expanded. The recipes are analysed as shell commands. Conditionals,
functions other than `shell` and the other parts of GNU make are not evaluated. They are reported, not guessed."""
from __future__ import annotations

import posixpath
import re

from argus.skillscan.flow_common import SHELLS, Context, EntryPoint, FileResult, in_skill
from argus.skillscan.shell_flow import analyse_lines

MAKE_LIMIT = "Makefile is past a limit of the reader, so part of it was not analysed"
MAKE_UNDEFINED = "A make command names a goal the Makefile does not define"
MAKE_UNEXPANDED = "Makefile uses a part of make the scan does not evaluate, so a recipe was not fully analysed"
_MAX_EXPANDED = 1024 * 1024  # Characters of expanded text for one Makefile and one goal.
_MAX_DEPTH = 32              # Variable references and brackets inside one another.
_MAX_TARGETS = 20000         # Targets reached from one goal.
_MAX_INCLUDES = 64
_MAX_READINGS = 64         # Of one Makefile, each with other command-line variables.
_ASSIGNMENT = re.compile(r"\s*+((?:(?:override|export|private)\s++)*+)([^\s:#=+?!]++)\s*+(:{0,3}=|\+=|\?=|!=)(.*+)", re.S)
_FUNCTION = re.compile(r"([a-z][a-z-]*+)(?:\s++(.*+))?", re.S)
_FUNCTIONS = {"subst", "patsubst", "strip", "findstring", "filter", "filter-out", "sort", "word", "wordlist", "words",
              "firstword", "lastword", "dir", "notdir", "suffix", "basename", "addsuffix", "addprefix", "join",
              "wildcard", "realpath", "abspath", "if", "or", "and", "foreach", "file", "call", "value", "eval",
              "origin", "flavor", "error", "warning", "info", "guile", "let", "intcmp", "shell"}
_CONDITIONALS = {"ifeq", "ifneq", "ifdef", "ifndef", "else", "endif"}
_INCLUDES = {"include", "-include", "sinclude"}
_DEFAULTS = {"MAKE": "make", "CC": "cc", "CXX": "g++", "CPP": "cc -E", "AR": "ar", "AS": "as", "LD": "ld",
             "RM": "rm -f", "SHELL": "/bin/sh", "CURDIR": ".", "MAKEFLAGS": "", "MAKECMDGOALS": ""}
_COMMENT = re.compile(r"(?<!\\)#")
_SHELL_NAME = re.compile(r"[A-Za-z_]\w*+")
_RECIPE_PREFIX = re.compile(r"[\s@+-]*+")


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


class _Makefile:
    """One Makefile and the files it includes, as read for one set of command-line variables."""

    def __init__(self, ctx: Context, fixed: dict[str, str]):
        self.ctx, self.fixed = ctx, fixed
        self.variables: dict[str, tuple[bool, str]] = {name: (True, value) for name, value in fixed.items()}
        self.rules: dict[str, list[_Rule]] = {}
        self.patterns: list[tuple[str, _Rule]] = []
        self.first: str | None = None      # The default goal.
        self.fallback: _Rule | None = None  # The .DEFAULT rule.
        self.started: list[tuple[int, str]] = []  # $(shell ...) commands that run while the file is read.
        self.names: list[str] = []         # The Makefiles read. make runs a rule that has one as its target.
        self.unread: list[str] = []        # Included files the scan could not read.
        self.vague = False                 # A part of make the reader does not evaluate was met while reading.
        self.limit = False
        self.prefix = "\t"                 # What a recipe line starts with.
        self.spent = self.steps = 0
        self.flag = False                  # Set by an expansion that met something it does not evaluate.
        self.reading = True                # While the file is read, $(shell ...) runs at once.
        self.line = 0
        self.active: list[str] = []

    # ---- expansion -----------------------------------------------------------------------------------------
    def spend(self, size: int) -> None:
        self.spent += size + 1
        self.steps += 1
        if self.spent > _MAX_EXPANDED:
            raise _Limit
        if not self.steps & 255:
            self.ctx.clock.check()

    def expand(self, text: str, automatic: dict[str, str] | None = None, depth: int = 0) -> str:
        """The text with its references replaced, as shell text: `$$` is a `$` of the shell, `$(shell x)` is a
        command substitution, and a variable that no Makefile sets is a variable of the environment."""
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
                    out.append(text[at + 2:])
                    break
                out.append(self.reference(text[at + 2:end], automatic, depth + 1))
                i = end + 1
            else:
                out.append(self.value(following, automatic, depth + 1))
                i = at + 2
        return "".join(out)

    def reference(self, inner: str, automatic: dict[str, str] | None, depth: int) -> str:
        function = _FUNCTION.fullmatch(inner)
        if function and function[1] in _FUNCTIONS and (function[2] is not None or function[1] not in self.variables):
            arguments = function[2] or ""
            if function[1] == "shell":
                command = self.expand(arguments, automatic, depth)
                if self.reading:
                    self.started.append((self.line, command))
                return "$(" + command + ")"
            # Not evaluated. Its arguments are kept as text, so a command spelled out in them is still read.
            self.flag = True
            return self.expand(arguments.replace(",", " "), automatic, depth)
        name = self.expand(inner, automatic, depth) if "$" in inner else inner
        if ":" in name and "=" in name:  # $(NAME:.c=.o)
            self.flag = True
            name = name.split(":", 1)[0]
        return self.value(name.strip(), automatic, depth)

    def value(self, name: str, automatic: dict[str, str] | None, depth: int) -> str:
        if automatic is not None and name[:1] in automatic and (len(name) == 1 or len(name) == 2 and name[1] in "DF"):
            words = automatic[name[0]].split()
            if len(name) == 2:
                words = [(posixpath.dirname(word) or ".") if name[1] == "D" else posixpath.basename(word)
                         for word in words]
            return " ".join(words)
        known = self.variables.get(name)
        if known is None:
            if name in _DEFAULTS:
                return _DEFAULTS[name]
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
            self.vague = self.vague or vague
        if name in self.fixed and "override" not in prefixes:
            return  # A variable given on the command line wins.
        value = value.strip()
        if name == ".RECIPEPREFIX":
            self.prefix = self.expand(value)[:1] or "\t"
        elif name == "SHELL":
            words = [posixpath.basename(word) for word in self.expand(value).split() if not word.startswith("-")]
            if not words or words[words[0] == "env":][:1] not in ([shell] for shell in SHELLS):
                self.vague = True  # The recipes are not shell commands.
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

    def read(self, path: str, text: str, depth: int = 0) -> None:
        folder = posixpath.dirname(path)
        self.names += [path, posixpath.basename(path)]
        current: list[_Rule] = []
        defined: tuple[str, list[str]] | None = None
        lines = text.split("\n")
        count, i = len(lines), 0
        while i < count:
            raw, number = lines[i], i + 1
            i += 1
            if not i & 255:
                self.ctx.clock.check()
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
            line = (raw[:comment.start()] if comment else raw).strip()
            if not line:
                continue
            word, _, rest = line.partition(" ")
            rest = rest.strip()
            if word in _CONDITIONALS or word.startswith(("ifeq(", "ifneq(")):
                self.vague = True  # Every branch is read. Which one make takes is not worked out.
                self.expand(rest)
                continue
            if word == "define":
                name = rest.split()[0] if rest.split() else ""
                defined = (self.expand(name), [])
                continue
            if word in _INCLUDES:
                names, vague = self.flagged(rest)
                self.vague = self.vague or vague
                for name in names.split()[:_MAX_INCLUDES + 1]:
                    self.include(name, folder, depth)
                current = []
                continue
            if word in ("export", "unexport", "vpath", "undefine") and "=" not in rest:
                continue
            if word == "load":
                self.vague = True
                continue
            if assignment := _ASSIGNMENT.fullmatch(line):
                self.assign(*assignment.groups())
                current = []
                continue
            colon = _outside(line, ":")
            if colon < 0:  # A function call on a line of its own, or text make would refuse.
                _, vague = self.flagged(line)
                self.vague = self.vague or vague
                continue
            head, rest = line[:colon], line[colon + 1:].removeprefix(":")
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
            targets = self.expand(head).split()
            rule = _Rule(self.expand(rest).replace("|", " ").split(), self.flag)
            if inline:
                rule.recipe.append((number, inline))
            for target in targets:
                if target == ".DEFAULT":
                    self.fallback = rule
                elif target == ".SECONDEXPANSION":
                    self.vague = True
                elif "%" in target:
                    self.patterns.append((target, rule))
                elif not target.startswith(".") or "/" in target:
                    self.rules.setdefault(target, []).append(rule)
                    self.first = self.first or target
            current = [rule]
        if len(self.rules) + len(self.patterns) > _MAX_TARGETS:
            raise _Limit

    def include(self, name: str, folder: str, depth: int) -> None:
        path = self.ctx.bundled(name, folder)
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
        else:
            self.read(path, text.replace("\r\n", "\n"), depth + 1)

    # ---- what a goal runs ----------------------------------------------------------------------------------
    def matching(self, target: str) -> list[tuple[_Rule, str]]:
        """The rules that build a target, each with the stem its pattern matched."""
        found = [(rule, "") for rule in self.rules.get(target, ())]
        if not any(rule.recipe for rule, _ in found):
            for pattern, rule in self.patterns:
                before, _, after = pattern.partition("%")
                if len(target) > len(before) + len(after) and target.startswith(before) and target.endswith(after):
                    found.append((rule, target[len(before):len(target) - len(after)]))
                    if len(found) >= 16:
                        break
        return found

    def rows(self, goals: list[str], rows: list[tuple[int, str]]) -> tuple[list[str], bool]:
        """Adds the recipe lines the goals run to `rows`, prerequisites first. Returns the goals no rule
        builds, and whether a rule on the way holds something the reader does not evaluate."""
        missing, vague = [], False
        seen: set[str] = set()
        stack: list[tuple[str, bool, bool]] = [(goal, False, True) for goal in reversed(goals)]
        self.reading = False
        while stack:
            target, done, named = stack.pop()
            if not done:
                if target in seen:
                    continue
                seen.add(target)
                if len(seen) > _MAX_TARGETS:
                    raise _Limit
                found = self.matching(target)
                if not found and named and self.fallback is None and self.ctx.bundled(target) is None:
                    missing.append(target)
                stack.append((target, True, named))
                for rule, stem in found:
                    stack.extend((name.replace("%", stem), False, False) for name in reversed(rule.prerequisites))
                continue
            found = self.matching(target)
            if not found and self.fallback is not None and (named or self.ctx.bundled(target) is None):
                found = [(self.fallback, "")]
            for rule, stem in found:
                self.ctx.clock.check()
                names = " ".join(name.replace("%", stem) for name in rule.prerequisites)
                automatic = {"@": target, "<": names.split(" ", 1)[0], "^": names, "+": names, "?": names,
                             "*": stem, "|": ""}
                vague = vague or rule.vague
                for number, text in rule.recipe:
                    self.flag = False
                    expanded = self.expand(text[_RECIPE_PREFIX.match(text).end():], automatic)
                    vague = vague or self.flag
                    for line in expanded.split("\n"):  # A variable set with `define` holds several lines.
                        rows.append((number, line[_RECIPE_PREFIX.match(line).end():]))
        return missing, vague


def analyse_make(path: str, text: str, arg: str | None, ctx: Context) -> FileResult:
    """What `make <goal>` runs from this Makefile. `arg` is the goal, or an empty first line for the default
    goal, then one line for each variable the command line sets. A last line `?` marks a command read from
    plain prose: a word after `make` there may not be a goal, so only what the reader found is reported."""
    items = (arg or "").split("\n")
    lenient = items[-1] == "?"
    goal, assignments = items[0], [item for item in items[1:] if item != "?"]
    fixed = {}
    for item in assignments:
        name, _, value = item.partition("=")
        fixed[name.rstrip(":+?!")] = value  # Kept as the shell passed it.
    result = FileResult()
    key = (path, tuple(fixed.items()))
    makefile = ctx.makefiles.get(key)
    if makefile is None:
        # Each set of command-line variables is a reading of its own. A recipe that runs make again with a
        # longer value each time has no end, so the readings of one file are counted.
        ctx.makefiles[path] = ctx.makefiles.get(path, 0) + 1
        if ctx.makefiles[path] > _MAX_READINGS:
            return FileResult(unread=MAKE_LIMIT)
        makefile = _Makefile(ctx, fixed)
        try:
            makefile.read(path, text)
        except _Limit:
            makefile.limit = True
        if ".DEFAULT_GOAL" in makefile.variables:
            try:
                makefile.first = makefile.expand("$(.DEFAULT_GOAL)").strip() or makefile.first
            except _Limit:
                makefile.limit = True
        ctx.makefiles[key] = makefile  # Not reached when the deadline ends the reading.
    makefile.spent = 0
    goals = [goal] if goal else [makefile.first] if makefile.first else []
    # make first rebuilds each Makefile it read that has a rule of its own.
    goals = [name for name in dict.fromkeys(makefile.names) if name in makefile.rules] + goals
    limit, rows, missing, vague = makefile.limit, [], [], False
    try:
        missing, vague = makefile.rows(goals, rows)
    except _Limit:  # The lines found so far are still analysed.
        limit = True
    found = analyse_lines(path, makefile.started + rows, ctx, posixpath.dirname(path))
    result.hits, result.deps = found.hits, found.deps
    result.deps += [EntryPoint(file, "manifest") for file in makefile.unread]
    if limit:
        result.unread = MAKE_LIMIT
    if not lenient:
        unexpanded = vague or makefile.vague
        result.partial = [reason for reason, wanted in ((MAKE_UNDEFINED, missing), (MAKE_UNEXPANDED, unexpanded))
                          if wanted]
    return result
