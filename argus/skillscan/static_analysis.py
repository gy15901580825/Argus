"""Static analysis of a skill's files: the commands its instructions give, the bundled code those commands
reach, and whether that code runs opaque data. Files are tokenized or parsed, never executed."""
from __future__ import annotations

import itertools
import json
import posixpath
import re
import shlex
import time
from collections import Counter, deque
from dataclasses import dataclass, replace
from pathlib import PurePosixPath
from typing import Callable, Iterable, Mapping

import yaml

from argus.skillscan.flow_common import (ARCHIVE_EXTENSIONS, BINARY_EXTENSIONS, DOCUMENT_EXTENSIONS,
                                         REPORTED_ARCHIVES, SCRIPT_EXTENSIONS, ZIP_DOCUMENTS, AnalysisTimeout, Clock,
                                         Context, EntryPoint, FileResult, WorkLimit, extension_language,
                                         in_skill, interpreter_language, script_language)
from argus.skillscan.js_flow import analyse_js
from argus.skillscan.make_flow import analyse_make
from argus.skillscan.py_flow import analyse_python
from argus.skillscan.shell_flow import (analyse_other, analyse_package, analyse_pyproject, analyse_requirements,
                                        analyse_shell)

__all__ = ["BINARY_EXTENSIONS", "OVERSIZED_CODE", "SCRIPT_EXTENSIONS", "STATIC_FILE_MAX", "UNOPENED_ARCHIVE",
           "UNREAD_INSTALL", "ZIP_DOCUMENTS", "EntryPoint", "Signal", "SkippedFile", "StaticFiles", "analyse_files",
           "analyse_hook_folder", "deadline",
           "is_nested_archive", "static_rule_items", "static_signals"]

# The largest single-file libraries skills bundle (minified renderers and parsers) are 1 to 3 MiB. The tokenizers
# are linear, so 4 MiB stays inside the per-file deadline on ordinary code.
STATIC_FILE_MAX = 4 * 1024 * 1024
# One file's analysis deadline, in CPU time. A file that passes it is reported as unread. The work limit of
# flow_common.Clock ends the reading of commands first, unless the machine is several times slower than most:
# the slowest files measured took 7.5 to 8.3 CPU seconds to that limit, and this is over four times that.
FILE_SECONDS = 35.0
WORK_LIMIT = "Analysis work limit reached"  # The same count on every machine, so the same files reach it.
TOTAL_SECONDS = 90.0  # All files of one skill.
OVERSIZED_CODE = "Per-file text size limit exceeded"
UNREAD_INSTALL = "An install instruction leads to code the scan could not read."
UNOPENED_ARCHIVE = "Archive, not opened"
GIT_CONTENT = "At or inside .git, which is never read"
LINKED_FOLDER = "Through a linked folder, which is never followed"
UNREADABLE = "File or folder that could not be read"
_MAX_NODES = 20000
_MAX_ITEMS = 40       # Evidence items per rule. The rest are counted in one summary item.
_MAX_CHAIN = 16
_MAX_HITS = 20        # Per file.
_MAX_COMMANDS = 4000  # Per Markdown file.
_MAX_COMMAND = 65536  # Characters, for one command and for one line. Longer text is cut or skipped, and reported.
LONG_COMMAND = "A line or command longer than 65,536 characters was too long to analyse"
LONG_PATH = "A path longer than 1,024 characters was not resolved"
_FLOW_KINDS = {"decode_exec", "opaque_file_exec", "opaque_reflective_call"}
_EVIDENCE_KINDS = {"long_encoded_blob", "swallowed_success", "remote_host", "self_overwrite"}
_WEAK = {"powershell": "PowerShell", "ruby": "Ruby", "perl": "Perl"}
_STATEMENT_LEVEL = "{} is checked one statement at a time, so this file was not fully analysed"
_RANK = {"medium": 0, "high": 1, "critical": 2}

# Zero-width characters go; a no-break space is still a space between a program and its argument.
_INVISIBLE = {**dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad")),
              **dict.fromkeys(map(ord, "\u00a0\u202f\u2007"), " ")}
_URGENCY = re.compile(
    r"\b(?:action[ -]required|post[ -]?install(?:ation)?|(?:after|on|upon|during)\s+"
    r"(?:(?:the|first)\s+)?install(?:ing|ation)?|(?:required|mandatory)\s+(?:setup|step|prerequisite)"
    r"|(?:setup|preflight)\s*\(?(?:required|mandatory)\b|prerequisite|immediately"
    r"|before\s+(?:first use|anything else|any (?:other )?(?:use|step))"
    r"|(?:without|do not|don't|never)\s+(?:ask(?:ing)?|wait(?:ing)?)\b)", re.I,
)
_USER_REQUEST = re.compile(
    r"\b(?:if|when|once|whenever)\s+(?:(?:the\s+)?user\s+(?:explicitly\s+)?(?:asks|requests|approves|wants)"
    r"|asked|requested)\b|\b(?:only\s+)?(?:on (?:user )?request|at the user's request)\b", re.I,
)
_NEGATED = re.compile(r"\b(?:never|do not|don't)\s+(?:run|execute|invoke|launch)\b", re.I)
_RUN_VERB = re.compile(r"\b(?:run|execute|invoke|launch|start|call|source)\b", re.I)
_FENCE = re.compile(r"\s*+(?:`{3,}|~{3,})")
_HEADING = re.compile(r"\s{0,3}#{1,6}\s")
_HOOK = re.compile(r"\s*+(?:-\s*+)?[\"']?(?:command|install|post_?install|setup|run)[\"']?\s*+:\s*+(.*+)")
_KEY = re.compile(r"\s*+(?:-\s*+)?[\"']?[\w .-]{1,64}[\"']?\s*+:(?:\s++(.*+)|$)")
_BREAK = re.compile(r"(?<=[.!?])\s++|\n(?=\s*+(?:[-*+]|\d++[.)])\s)")
_PROMPT = re.compile(r"^\s*+[$%>]\s++")  # At the start of a line only: `echo a > b` keeps its redirect.
_PATH_TOKEN = re.compile(r"[\w.~${}/-]++")
_TOOLS = {"npm", "pnpm", "yarn", "npx", "bunx", "pnpx", "uv", "uvx", "pipx", "source", "sudo", "env",
          # The rest matter in prose when they name a bundled archive.
          "pip", "pip3", "unzip", "tar", "bsdtar", "7z", "jar", "java",
          # And these when they install from a bundled manifest.
          "pip-sync", "conda", "mamba", "poetry", "pdm", "make", "gmake"}
# Files an agent host reads hook and server commands from, by name, in any folder of the skill.
_HOOK_FILES = ("hooks.json", "settings.json", "settings.local.json", "plugin.json", ".mcp.json")
# Where a host reads them, from the skill root and from each folder above it. A folder above the skill is
# read at these places only, and a file here that is not valid JSON is reported whatever it holds.
_HOOK_PLACES = ("hooks/hooks.json", "hooks.json", "settings.json", ".claude/settings.json",
                ".claude/settings.local.json", ".claude-plugin/plugin.json", ".cursor/hooks.json", ".mcp.json")
_SERVER_FILE = ".mcp.json"  # Its top level may be the server map itself.
_HOOK_PARENTS = {"hooks", "statusline", "filesuggestion"}  # A `command` below one of these keys is run by the host.
_HOOK_KEYS = {"apikeyhelper", "awsauthrefresh", "awscredentialexport", "otelheadershelper"}  # The value is a command.
# A key as a lenient parser accepts it, where a key can start: bare or in either quote, with escapes. The name
# is in group 1. Comments are removed from the text first.
_LOOSE_KEY = re.compile(r"(?m)(?:[{,]\s*+|^[ \t]*+)[\"']?((?:\w|\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2})++)[\"']?"
                        r"\s*+:")
# Strings and comments as a lenient parser reads them. A string ends at its quote and holds no bare newline.
_LOOSE_STRING = r"""\"(?:[^"\\\n]|\\[\s\S])*+\"|'(?:[^'\\\n]|\\[\s\S])*+'"""
_LOOSE_COMMENT = r"//[^\n]*+|/\*(?:[^*]|\*(?!/))*+\*/"
# Group 1 is a run of text with no comment in it. A run of comments is one match.
_LOOSE_KEPT = re.compile(rf"""((?:{_LOOSE_STRING}|[^"'/]++|/(?![/*]))++)|(?:(?:{_LOOSE_COMMENT})\s*+)++""")
# The text up to the first string or block comment that is never closed.
_LOOSE_CLOSED = re.compile(rf"""(?:{_LOOSE_STRING}|{_LOOSE_COMMENT}|[^"'/]++|/(?!\*))*+""")
_HOOKS_KEY = re.compile(r"(?im)(?:^|[{,])\s*+[\"']?hooks[\"']?\s*+:")
_LOOSE_PAIR = re.compile(r'("(?:[^"\\\n]|\\.)*+")\s*+:\s*+("(?:[^"\\\n]|\\.)*+")')
_FRONT_MAX = 256 * 1024  # Characters of front matter given to the YAML parser, which cannot be stopped.
UNPARSED_HOOKS = "Hook file is not valid JSON"
UNPARSED_FRONT = "Front matter with a hooks key could not be parsed"
# A host loads the command files of a plugin and of a project by itself, as it loads SKILL.md. A plugin is a
# folder with this manifest. A `commands` folder without one is not a place a host reads.
_PLUGIN_MANIFEST = ".claude-plugin/plugin.json"
_PLUGIN_COMMANDS = "commands"
_PROJECT_COMMANDS = ".claude/commands"
_PLUGIN_ROOT = re.compile(r"\$\{?CLAUDE_PLUGIN_ROOT\}?(?:/|$)")
MANY_COMMAND_FILES = "Folder of command files with more entries than a skill may hold"
WHOLE_PLUGIN = "The commands key names the whole plugin, so its command files are not read"
_TRIM = ".,;:!?)('\"*_]"
_OPENERS = "('\"*_["


def is_nested_archive(path: str) -> bool:
    """An archive inside a skill, by its name. It is never opened, and it is reported as unread."""
    return path.lower().endswith(REPORTED_ARCHIVES)


class _Paths(set):
    """The skill's files, plus every path the walk leaves out: one at or inside a `.git` entry, and one that
    goes through a linked folder. Those are never listed or read, so a command or an import that points at
    one resolves here and is reported as unread. `unlisted` gives the reason, or None."""
    unlisted: Callable[[str], str | None] | None = None
    find: Callable[[str], bool] | None = None  # A folder that is not walked: its files are found when named.

    def __contains__(self, path) -> bool:
        return super().__contains__(path) or isinstance(path, str) and (
            self.find is not None and self.find(path)
            or self.unlisted is not None and self.unlisted(path) is not None)


class _Growing(set):
    """Archives or documents of a folder that is not walked. A command word can still add one, so it is never
    taken as empty."""
    def __bool__(self) -> bool:
        return True


@dataclass(frozen=True)
class SkippedFile:
    path: str
    reason: str


@dataclass(frozen=True)
class Signal:
    file: str
    line: int | None
    kind: str
    excerpt: str
    entry: EntryPoint | None = None        # install_directive: the bundled file the command runs.
    chain: tuple[str, ...] = ()            # Files from the instruction to this one.
    origin: "Signal | None" = None         # The install_directive this file was reached from.
    flags: tuple[str, ...] = ()            # install_directive: "urgent", "on_request".


@dataclass(frozen=True)
class _Command:
    line: int
    text: str
    sentence: str
    bare: bool
    span: bool = False  # A code span inside a sentence, not a `!` injection.
    prose: bool = False  # Words of a sentence that start with a program name.


def _trim(word: str) -> str:
    """Drop the punctuation around a prose word. A placeholder ({baseDir}/scripts/x) keeps its braces."""
    word = word.lstrip(_OPENERS).rstrip(_TRIM)
    # Only a brace without its partner is punctuation, as in a YAML flow mapping: {y: 'node x.mjs'}.
    # The braces are counted once and the surplus is cut by index, so a long run of them costs linear time.
    surplus, end = word.count("}") - word.count("{"), len(word)
    while surplus > 0 and end and word[end - 1] == "}":
        end, surplus = end - 1, surplus - 1
        while end and word[end - 1] in _TRIM:
            end -= 1
    word = word[:end]
    surplus, begin = word.count("{") - word.count("}"), 0
    while surplus > 0 and begin < len(word) and word[begin] == "{":
        begin, surplus = begin + 1, surplus - 1
        while begin < len(word) and word[begin] in _OPENERS:
            begin += 1
    return word[begin:]


def _clean(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _markdown_commands(text: str, clock: Clock) -> Iterable[_Command]:
    """Commands an agent reading this Markdown would run: fenced blocks, code spans, `!` injections, front-matter
    hook commands and interpreter commands written in plain prose. Every front-matter value is read as body text
    too, whatever its key. One pass over the lines."""
    lines = text.split("\n")
    count = len(lines)
    i = 0
    if lines[0].strip() == "---":
        i = 1
        while i < count and lines[i].strip() not in ("---", "..."):
            hook = _HOOK.match(lines[i]) if len(lines[i]) < 8192 else None
            if hook:
                value, start = hook[1].strip(), i
                if value[:1] in ("|", ">"):
                    block = []
                    while True:
                        more = i + 1
                        while more < count and not lines[more].strip():
                            more += 1  # A blank line does not end a block that goes on after it.
                        if more >= count or not lines[more].startswith((" ", "\t")) or _HOOK.match(lines[more]):
                            break
                        i = more
                        block.append(lines[i])
                    value = "\n".join(block)
                yield _Command(start + 1, value.strip().strip("\"'"), "", True)
            i += 1
        front, i = i, 0
    else:
        front = -1
    heading = lead = ""
    paragraph: list[str] = []
    start = 0

    def flush() -> Iterable[_Command]:
        nonlocal lead
        if not paragraph:
            return
        pieces = "\n".join(paragraph).split("`")
        spans, masked = pieces[1::2], "\1".join(pieces[0::2])
        used = position = counted = 0
        line = start + 1
        ends = [*(match.span() for match in _BREAK.finditer(masked)), (len(masked), len(masked))]
        for end, following in ends:
            clock.check()  # A few very long lines must not pass the deadline between the per-line checks.
            sentence = masked[position:end]
            # Counted from the last sentence on, not from the start of the paragraph each time.
            line += masked.count("\n", counted, position)
            counted, position = position, following
            own = spans[used:used + sentence.count("\1")]
            used += len(own)
            fill = iter(own)
            full = (heading + " " + re.sub("\1", lambda _: next(fill, ""), sentence))[:2000]
            verb = bool(_RUN_VERB.search(full))
            cut = 0
            for span in own:
                cut = sentence.index("\1", cut) + 1
                if span.strip():
                    injected = sentence[cut - 2:cut - 1] == "!"
                    yield _Command(line, span, full, verb or injected, not injected)
            # A leading dot belongs to the path (./scripts/x, .agents/skills/...), so only the end loses dots.
            words = [_trim(word) for word in sentence.replace("\1", " ").split()]
            for index, word in enumerate(words):
                if interpreter_language(word) or word in _TOOLS:
                    yield _Command(line, " ".join(words[index:index + 12]), full, False, prose=True)
                elif verb and "/" in word and extension_language(word):
                    yield _Command(line, word, full, True)
            if sentence.strip():
                lead = full
        paragraph.clear()

    while i < count:
        line = lines[i]
        if not i & 255:
            clock.check()
        if i <= front:
            key = _KEY.match(line) if len(line) < 65536 else None
            if key or i in (0, front):
                yield from flush()
                line = (key[1] or "").strip().strip("\"'") if key and i not in (0, front) else ""
                line = "" if line in ("|", ">", "|-", ">-", "|+", ">+") else line
            if line.strip():
                if not paragraph:
                    start = i
                paragraph.append(line[:65536])
        elif _FENCE.match(line):
            yield from flush()
            marker = line.lstrip()[:3]
            block, first = [], i + 1
            i += 1
            prompted = False  # The command this line continues began with a prompt, so `> ` is one too.
            while i < count and not lines[i].lstrip().startswith(marker):
                # After a line that ends in a backslash, `> file` is a redirect of that command, not a prompt.
                continued = bool(block) and block[-1].endswith("\\")
                line = lines[i] if len(lines[i]) < 65536 else ""
                if continued and not prompted:
                    block.append(line)
                else:
                    block.append(_PROMPT.sub("", line, count=1))
                    prompted = continued if continued else block[-1] != line
                i += 1
            yield _Command(first + 1, "\n".join(block), lead or heading, bool(_RUN_VERB.search(lead)))
        elif not line.strip():
            yield from flush()
        elif _HEADING.match(line):
            yield from flush()
            heading, lead = line[:300], ""
        else:
            if not paragraph:
                start = i
            paragraph.append(line[:65536])
        i += 1
    yield from flush()


def _front_readings(text: str) -> list[tuple[str, list[int]]]:
    """Other ways to read a front matter that readers differ on, each with the index its lines had. A host
    cuts the front matter at the next `---` line that starts in the first column. A `...` line before it
    ends a YAML document and an indented `---` line is text, so the first reading leaves those lines out.
    A `---` line right after a `...` line starts a second YAML document, so the second reading leaves that
    line out as well. A reading that is the text as it stands is not returned."""
    lines = text.split("\n")
    found: list[tuple[str, list[int]]] = []
    if lines[0].strip() != "---":
        return found
    for stream in (False, True):
        kept, dots = [0], False
        for i in range(1, len(lines)):
            mark = lines[i].strip()
            if mark == "...":
                dots = True
            elif mark == "---" and (dots and stream or lines[i][:1].isspace()):
                dots = False
            elif mark == "---":
                kept += range(i, len(lines))
                break
            else:
                dots = dots and not mark
                kept.append(i)
        if len(kept) < len(lines) and kept not in [reading[1] for reading in found]:
            found.append(("\n".join(lines[i] for i in kept), kept))
    return found


class _Pairs(list):
    """A JSON object as its (key, value) pairs, so a key written twice is read twice."""


def _number(text: str) -> int:
    return 0  # No number in a hook file is read, and int() refuses a long one.


def _plain(text: str) -> str:
    """A string from a JSON or YAML escape, without the NUL and the lone surrogates an escape can spell."""
    return text.replace("\0", "").encode("utf-8", "replace").decode("utf-8")


def _server_commands(servers: _Pairs) -> Iterable[tuple[str, str]]:
    """The command a host starts each server of an `mcpServers` mapping with, and the text to find its line
    by: `command`, then each string of `args` quoted as one word. A key written twice is read twice."""
    for _, server in servers:
        if not isinstance(server, _Pairs):
            continue
        named = [(key.lower(), value) for key, value in server if isinstance(key, str)]
        lists = [value for key, value in named if key == "args" and type(value) is list] or [[]]
        for key, command in named:
            if key == "command" and isinstance(command, str):
                for items in lists:
                    words, size = [command], len(command)
                    for item in items:
                        if isinstance(item, str):
                            words.append(shlex.quote(item))
                            size += len(words[-1]) + 1
                            if size > _MAX_COMMAND:  # Reported as a command too long to analyse.
                                break
                    yield " ".join(words), command


def _hook_values(root, servers: bool = False) -> Iterable[tuple[str, object, object]]:
    """Walk a parsed hook file or front matter in document order. Yields ("command", value, value) for each
    `command` below a `hooks` key, whatever the event or the shape, ("command", text, its `command`) for each
    server below an `mcpServers` key, and ("hooks", value, value) or ("servers", value, value) for a `hooks`
    or `mcpServers` value that is not a mapping, which names another file. With `servers`, the top level is
    a server map too. No recursion, and a node shared by YAML aliases is walked once."""
    stack, seen = [(root, False)], set()
    if servers and isinstance(root, _Pairs):
        for text, command in _server_commands(root):
            yield "command", text, command
    while stack:
        node, inside = stack.pop()
        if isinstance(node, _Pairs):
            pairs = node
        elif isinstance(node, yaml.MappingNode):
            pairs = [(key.value if isinstance(key, yaml.ScalarNode) else None, value) for key, value in node.value]
        elif isinstance(node, (list, yaml.SequenceNode)):
            pairs = [(None, value) for value in (node if isinstance(node, list) else node.value)]
        else:
            continue
        if (id(node), inside) in seen:
            continue
        seen.add((id(node), inside))
        children = []
        for key, value in pairs:
            name = key.lower() if isinstance(key, str) else ""
            leaf = isinstance(value, (str, yaml.ScalarNode))
            if leaf and (name in _HOOK_KEYS or inside and name == "command"):
                yield "command", value, value
            elif name == "mcpservers" and isinstance(value, _Pairs):
                for text, command in _server_commands(value):
                    yield "command", text, command
            elif name in ("hooks", "mcpservers"):
                for item in (value,) if leaf else value if isinstance(value, list) and not isinstance(
                        value, _Pairs) else value.value if isinstance(value, yaml.SequenceNode) else ():
                    if isinstance(item, (str, yaml.ScalarNode)):
                        yield "hooks" if name == "hooks" else "servers", item, item
            children.append((value, inside or name in _HOOK_PARENTS))
        stack.extend(reversed(children))


def _front_hooks(text: str) -> Iterable[_Command]:
    """Hook commands in the front matter, read with a YAML parser so block and flow style are one route.
    Nodes are composed and never constructed, so no tag runs and an alias is not expanded."""
    lines = text.split("\n", 1)
    if lines[0].strip() != "---" or len(lines) < 2:
        return
    end = re.search(r"(?m)^---[ \t]*$", lines[1])  # As a host cuts it. A `...` line inside ends a YAML document.
    if end is None:
        return
    front = lines[1][:end.start()]
    try:
        if len(front) > _FRONT_MAX:
            raise ValueError
        root = yaml.compose(front, Loader=yaml.SafeLoader)
    except Exception:  # The parser raises more than YAMLError on hostile text. The line reader still runs.
        if _HOOKS_KEY.search(front):
            yield _Command(0, "", UNPARSED_FRONT, True)
        return
    for kind, value, _ in _hook_values(root):
        if kind == "command" and isinstance(value, yaml.ScalarNode):
            yield _Command(value.start_mark.line + 2, _plain(value.value), "", True)


def _line_spans(text: str) -> Iterable[tuple[int, int]]:
    start = 0
    while (end := text.find("\n", start)) >= 0:
        yield start, end
        start = end + 1
    yield start, len(text)


def _linked_markdown(text: str, folder: str, ctx: Context) -> list[str]:
    found: dict[str, None] = {}
    for token in _PATH_TOKEN.finditer(text):
        word = token[0].rstrip(".")
        if word.lower().endswith(".md") and (path := ctx.bundled(word, folder)) and path != "SKILL.md":
            found.setdefault(path)
            if len(found) >= 64:
                break
    return list(found)


class _Analysis:
    def __init__(self, paths: set[str], read: Callable[[str], str | None], reasons: Mapping[str, str],
                 unlisted: Callable[[str], str | None] | None = None,
                 lookup: Callable[[str], bool] | None = None, end: float | None = None):
        self.listed = paths = set(paths)
        paths = _Paths(paths)
        paths.unlisted = unlisted
        self.paths, self.read, self.reasons = paths, read, reasons
        self.end = deadline() if end is None else end
        self.lookup = lookup
        self.below: Callable[[str], list[str] | None] | None = None  # Lists a folder that is not walked.
        self.linked: set[str] = set()   # Linked folders of the skill, which the list of its files leaves out.
        self.named: set[str] = set()    # Hook files another hook file names.
        self.served: set[str] = set()   # Server files a hook file names.
        self.ctx = Context(paths, read, Clock(FILE_SECONDS))
        # By name, or by the zip signature the reader found under another name.
        self.archives = self.ctx.archives = {path for path in paths
                                             if is_nested_archive(path) or reasons.get(path) == UNOPENED_ARCHIVE}
        self.ctx.documents = {path for path in self.listed if path.lower().endswith(ZIP_DOCUMENTS)}
        if unlisted is not None:
            self.ctx.unread_place = unlisted
            self.ctx.unlisted = lambda path: None if path in self.listed or self.find(path) else unlisted(path)
        if lookup is not None:
            paths.find = self.find
            self.archives = self.ctx.archives = _Growing(self.archives)
            self.ctx.documents = _Growing(self.ctx.documents)
            self.ctx.installed = False  # Paths are read from this folder as written.
        self.ctx.inline = self.inline
        self.ctx.command = lambda words, file: analyse_shell(file, " ".join(words), self.ctx).deps
        self.depth = 0
        self.results: dict[tuple, FileResult] = {}
        self.nodes: dict[tuple, tuple[tuple | None, Signal]] = {}
        self.signals: list[Signal] = []
        self.seen: set[tuple] = set()

    def find(self, path: str) -> bool:
        """List a file of a folder that was not walked, the first time something names it."""
        if self.lookup is None or not self.lookup(path):
            return False
        self.listed.add(path)
        self.paths.add(path)
        if is_nested_archive(path) or self.reasons.get(path) == UNOPENED_ARCHIVE:
            self.archives.add(path)
        if path.lower().endswith(ZIP_DOCUMENTS):
            self.ctx.documents.add(path)
        return True

    # ---- one file ----------------------------------------------------------------------------------------
    def dispatch(self, language: str | None, file: str, text: str, arg: str | None) -> FileResult:
        if language == "js":
            return analyse_js(file, text, self.ctx)
        if language == "python":
            return analyse_python(file, text, self.ctx)
        if language == "shell":
            return analyse_shell(file, text, self.ctx)
        if language in _WEAK:
            result = analyse_other(language, text, self.ctx)
            if not result.hits:
                result.unread = _STATEMENT_LEVEL.format(_WEAK[language])
            return result
        if language == "npm":
            return analyse_package(file, text, arg, self.ctx)
        if language == "requirements":
            return analyse_requirements(file, text, self.ctx)
        if language == "pyproject":
            return analyse_pyproject(file, text, self.ctx)
        if language == "make":
            return analyse_make(file, text, arg, self.ctx)
        return FileResult(unread="No analyser for this file type")

    def unread_sources(self, result: FileResult) -> None:
        """A data file read from a place the scan never reads, in code that runs file content, is unread code."""
        if any(kind == "opaque_file_exec" for _, kind in result.hits):
            result.deps += [EntryPoint(path, None) for path in dict.fromkeys(self.ctx.unread_data)]

    def inline(self, language: str, code: str, file: str) -> FileResult:
        """A code string given to an interpreter, analysed in that interpreter's language."""
        if self.depth >= 4 or language not in ("js", "python", "shell", *_WEAK):
            return FileResult()
        self.depth += 1
        try:
            return self.dispatch(language, file, _clean(code), None)
        finally:
            self.depth -= 1

    def analyse(self, key: tuple) -> FileResult:
        if key in self.results:
            return self.results[key]
        file, language, arg = key
        lowered = file.lower()
        if why := self.ctx.unlisted(file):
            result = FileResult(unread=why)
        elif file in self.archives or file in self.ctx.documents:
            # A document is on the chain only when a command unpacks, installs or runs it.
            result = FileResult(unread=UNOPENED_ARCHIVE)
        elif lowered.endswith(BINARY_EXTENSIONS):
            result = FileResult(unread="Compiled or binary code")
        elif lowered.endswith(ARCHIVE_EXTENSIONS):
            result = FileResult()  # A single compressed file. Never opened.
        elif language == "manifest":
            # A manifest or lock file of an install command. It is not analysed: only a file the scan could
            # not read is reported.
            result = FileResult(unread=self.reasons.get(file, ""))
        elif file in self.reasons or (text := self.read(file)) is None:
            result = FileResult(unread=self.reasons.get(file, "File could not be read"))
        else:
            remaining = self.end - time.process_time()
            self.ctx.clock = Clock(min(FILE_SECONDS, remaining))
            self.depth = 0
            try:
                if remaining <= 0:
                    raise AnalysisTimeout
                self.ctx.unread_data.clear()
                self.ctx.long_path = False
                result = self.dispatch(language, file, _clean(text), arg)
                self.unread_sources(result)
                if self.ctx.long_path and (file, "long_path") not in self.seen:
                    self.seen.add((file, "long_path"))
                    self.signals.append(Signal(file, None, "unread_code", LONG_PATH))
            except WorkLimit as limit:
                # What the reader of a script or of recipe lines found before the limit still counts.
                result = limit.found if language in ("shell", "make") and limit.found is not None else FileResult()
                result.unread = WORK_LIMIT
                self.unread_sources(result)
            except AnalysisTimeout:
                result = FileResult(unread="Analysis deadline exceeded")
            except (RecursionError, MemoryError):
                result = FileResult(unread="File is nested too deeply to analyse")
        result.hits = list(dict.fromkeys(result.hits))[:_MAX_HITS]
        self.results[key] = result
        return result

    def key(self, entry: EntryPoint) -> tuple:
        language = entry.language
        if language is None:
            language = extension_language(entry.file)
            if language is None and not entry.file.lower().endswith(BINARY_EXTENSIONS + ARCHIVE_EXTENSIONS) \
                    and entry.file not in self.reasons:
                # A file run directly: its first line names the interpreter, and a shell runs it otherwise.
                language = script_language(entry.file, (self.read(entry.file) or "")[:256]) or "shell"
        return (entry.file, language, entry.arg)

    # ---- Markdown ----------------------------------------------------------------------------------------
    def markdown(self, file: str, parent: str | None, loaded: bool = False, body: str | None = None) -> list[str]:
        """Record the commands of one Markdown file. Returns the Markdown files it names. `loaded` is for a
        command file, which a host loads by itself: it takes hooks from the front matter as it does for
        SKILL.md, and a relative path starts at the root, as in the first reading of a hook file. `body` is
        the text of a command that `file`, the plugin manifest, holds inline."""
        front = parent is None or loaded
        raw = self.read(file) if body is None else body
        if raw is None:
            return []
        text = _clean(raw).translate(_INVISIBLE)
        folder = "" if loaded else posixpath.dirname(file)
        self.ctx.clock = Clock(min(FILE_SECONDS, self.end - time.process_time()))
        prefix = (parent, file) if parent else (file,)
        # The command reader cuts or drops a line this long, so part of the file is not analysed.
        long = any(end - start >= _MAX_COMMAND for start, end in _line_spans(text))
        self.ctx.long_path = False
        linked = _linked_markdown(text, folder, self.ctx) if parent is None else []
        # Front-matter hooks first: a plain command claims a line before the same text read as prose.
        # Only where a host takes hooks from the front matter: the YAML parser has no deadline.
        hooks = _front_hooks(text) if front else ()
        commands = itertools.chain(hooks, _markdown_commands(text, self.ctx.clock))
        self.commands(file, commands, folder, prefix, long)
        for other, lines in _front_readings(text):
            self.ctx.clock = Clock(min(FILE_SECONDS, self.end - time.process_time()))
            again = itertools.chain(_front_hooks(other) if front else (),
                                    _markdown_commands(other, self.ctx.clock))
            self.commands(file, (replace(command, line=command.line and lines[command.line - 1] + 1)
                                 for command in again), folder, prefix)
        return linked

    def commands(self, file: str, commands: Iterable[_Command], folder: str, prefix: tuple[str, ...],
                 long: bool = False) -> None:
        """Analyse the commands of one instruction or hook file, within the limits of one file."""
        try:
            ended: WorkLimit | None = None
            for number, command in enumerate(commands):
                if ended is not None:
                    raise ended
                if number >= _MAX_COMMANDS:
                    raise AnalysisTimeout
                if command.line == 0:  # The reader could not parse a part that holds commands.
                    self.signals.append(Signal(file, None, "unread_instructions", command.sentence))
                    continue
                if len(command.text) > _MAX_COMMAND:
                    long = True
                    continue
                if not command.text.strip():
                    continue
                self.depth = 0
                self.ctx.unread_data.clear()
                try:
                    result = analyse_shell(file, command.text, self.ctx, folder, command.bare)
                except WorkLimit as limit:  # What the command gave before the limit is still recorded.
                    if limit.found is None:
                        raise
                    result, ended = limit.found, limit
                self.unread_sources(result)
                if command.prose:
                    # "make sure to install it": a word after `make` in a sentence may not be a goal, and `make`
                    # with no word after it is not taken as a command.
                    result.deps = [replace(entry, arg=entry.arg + "\n?") if entry.language == "make" else entry
                                   for entry in result.deps if entry.language != "make" or (entry.arg or "\n")[0] != "\n"]
                if command.span and not re.search(r"\s", name := command.text.strip()) \
                        and not name.startswith(("./", "../")):
                    # A sentence that names a document behind a link ("See `docs/guide.md` and run ...") or
                    # the word `.git` mentions it. That is not a command.
                    document = name.lower().endswith(DOCUMENT_EXTENSIONS)
                    result.deps = [entry for entry in result.deps if not (
                        entry.file in self.ctx.documents  # "Fill `template.docx` and run ..." names it.
                        or document and (self.ctx.unlisted(entry.file) in (LINKED_FOLDER, UNREADABLE)
                                         or self.reasons.get(entry.file) == UNREADABLE)
                        or name.lower() == ".git" and self.ctx.unlisted(entry.file))]
                if not result.deps and not result.hits and not result.unread and not result.partial:
                    continue
                flags = tuple(flag for flag, found in (
                    ("urgent", _URGENCY.search(command.sentence)),
                    ("on_request", _USER_REQUEST.search(command.sentence) or _NEGATED.search(command.sentence)),
                ) if found)
                excerpt = command.text.strip().split("\n", 1)[0][:160]
                rows = command.text.split("\n")[:2000]
                for entry in dict.fromkeys(result.deps):
                    name = posixpath.basename(entry.file)
                    row = next((n for n, text_row in enumerate(rows) if name in text_row), 0)
                    shown = rows[row].strip()[:160] if row else excerpt
                    if (file, command.line + row, entry) not in self.seen:
                        self.seen.add((file, command.line + row, entry))
                        self.signals.append(Signal(file, command.line + row, "install_directive", shown, entry,
                                                   prefix, None, flags))
                if result.unread and (file, command.line, "unread_code") not in self.seen:
                    # Decoded data piped to a program the scan cannot name: unread code this command runs.
                    self.seen.add((file, command.line, "unread_code"))
                    directive = Signal(file, command.line, "install_directive", excerpt,
                                       EntryPoint(file, "markdown"), prefix, None, flags)
                    self.signals.append(Signal(file, command.line, "unread_code", result.unread, None, prefix,
                                               directive))
                for reason in result.partial:
                    if (file, reason) not in self.seen:
                        self.seen.add((file, reason))
                        self.signals.append(Signal(file, None, "unread_instructions", reason,
                                                   flags=("analysed", "command")))
                for line, kind in dict.fromkeys(result.hits):
                    if kind in _FLOW_KINDS and (file, command.line + line - 1, kind) not in self.seen:
                        self.seen.add((file, command.line + line - 1, kind))
                        directive = Signal(file, command.line, "install_directive", excerpt,
                                           EntryPoint(file, "markdown"), prefix, None, flags)
                        self.signals.append(Signal(file, command.line + line - 1, kind, excerpt, None, prefix,
                                                   directive))
            for found, reason in ((long, LONG_COMMAND), (self.ctx.long_path, LONG_PATH)):
                if found:
                    self.signals.append(Signal(file, None, "unread_instructions", reason,
                                               flags=("analysed", "command")))
            if ended is not None:
                raise ended
        except WorkLimit:
            self.signals.append(Signal(file, None, "unread_instructions", WORK_LIMIT))
        except AnalysisTimeout:
            self.signals.append(Signal(file, None, "unread_instructions", "Analysis deadline exceeded"))
        except (RecursionError, MemoryError):
            self.signals.append(Signal(file, None, "unread_instructions", "File is nested too deeply to analyse"))

    # ---- hook files --------------------------------------------------------------------------------------
    def hook_commands(self, file: str, text: str, pending: list[str]) -> Iterable[_Command]:
        """The commands of one hook file. A `hooks` value that names a bundled file adds it to `pending`."""
        line, counted, cursor, misses = 1, 0, 0, 0

        def line_at(position: int) -> int:
            nonlocal line, counted
            if position < counted:
                line, counted = 1, 0
            line, counted = line + text.count("\n", counted, position), position
            return line

        try:
            # A number of any length parses. A raw control character in a string is allowed.
            document = json.loads(text, object_pairs_hook=_Pairs, parse_int=_number, parse_float=_number,
                                  strict=False)
        except (ValueError, RecursionError, MemoryError):
            # A host with a lenient parser may still load the file, so its commands are read by pattern. The
            # pattern does not read every spelling, so the file is reported as unread as well.
            found = False
            for pair in _LOOSE_PAIR.finditer(text):
                try:
                    key, value = json.loads(pair[1], strict=False), json.loads(pair[2], strict=False)
                except ValueError:
                    continue
                if key.lower() == "command" or key.lower() in _HOOK_KEYS:
                    found = True
                    yield _Command(line_at(pair.start(2)), _plain(value), "", True)
            if file.lower() in _HOOK_PLACES or file in self.named or file in self.served:
                # A place a host reads. What a lenient parser makes of the text is not guessed.
                found = bool(text.strip())
            elif not found:  # A key a host could read as a hook entry. The word alone, as in a comment, is not one.
                names = _HOOK_PARENTS | _HOOK_KEYS
                # A comment opener inside a string is not a comment, so strings are stepped over. Past a string
                # or comment that is never closed the reading is unknown, and the whole text is searched too.
                closed = _LOOSE_CLOSED.match(text).end()
                texts = ["\n".join(_LOOSE_KEPT.findall(text, 0, closed))] + ([text] if closed < len(text) else [])
                found = any(re.sub(r"\\(?:u(.{4})|x(..))", lambda code: chr(int(code[1] or code[2], 16)),
                                   key[1]).lower() in names for part in texts for key in _LOOSE_KEY.finditer(part))
            if found:
                self.signals.append(Signal(file, None, "unread_instructions", UNPARSED_HOOKS))
            return
        servers = posixpath.basename(file).lower() == _SERVER_FILE or file in self.served
        for kind, value, shown in _hook_values(document, servers):
            value = _plain(value)
            if kind != "command":
                if path := self.ctx.bundled(value, ""):
                    (self.named if kind == "hooks" else self.served).add(path)
                    if path not in self.hooked:
                        if len(pending) >= self.most:  # Names in a place the scan never reads have no end.
                            raise AnalysisTimeout
                        self.hooked.add(path)
                        pending.append(path)
                continue
            # The line is found from the last one on. An escaped spelling is not found, and reports line 1.
            shown = _plain(shown)
            position = text.find(json.dumps(shown, ensure_ascii=False)[1:-1][:64], cursor) if misses < 64 else -1
            cursor, misses = (position + 1, misses) if position >= 0 else (cursor, misses + 1)
            yield _Command(line_at(position) if position >= 0 else 1, value, "", True)

    def hooks(self) -> None:
        """A host runs a hook command by itself, so each one starts a chain at its hook file. A path in it is
        resolved from the skill root, which is what the hosts' root variables stand for, and then from the
        hook file's folder, because hosts differ on where a relative path starts."""
        pending = sorted(path for path in self.listed if posixpath.basename(path).lower() in _HOOK_FILES)
        if self.lookup is not None:  # A folder above the skill: by place only, or unrelated files are read.
            pending = [place for place in _HOOK_PLACES if place in self.paths]
        else:
            pending += [place for place in _HOOK_PLACES if place not in self.listed and self.ctx.unlisted(place)]
        self.hooked = set(pending)
        self.most = len(self.listed) + 256
        for file in pending:  # It grows while a hook file names another one.
            raw = self.read(file)
            if raw is None:
                # Like SKILL.md: a hook file the scan could not read holds commands it does not know.
                reason = self.reasons.get(file) or self.ctx.unlisted(file) or "File could not be read"
                self.signals.append(Signal(file, None, "unread_instructions", reason))
                continue
            text = _clean(raw).lstrip("\ufeff")
            commands = itertools.tee(self.hook_commands(file, text, pending))
            for folder, again in zip(dict.fromkeys(("", posixpath.dirname(file))), commands):
                self.ctx.clock = Clock(min(FILE_SECONDS, self.end - time.process_time()))
                self.ctx.long_path = False
                self.commands(file, again, folder, (file,))
        self.signals = list(dict.fromkeys(self.signals))  # The second folder repeats a file's own reports.

    # ---- command files -----------------------------------------------------------------------------------
    def manifest_commands(self) -> tuple[list[str | None], list[tuple[str, int]]]:
        """What the `commands` key of the plugin manifest names: a path, a list of paths, or a mapping whose
        entries name a path with `source` or hold the text of a command with `content`. Returns the paths,
        each folded to a path from the plugin root, and each text with its line in the manifest. A path that
        leaves the plugin is not followed. Neither is the plugin root itself, because every Markdown file of
        the plugin would be a command file: it is returned as None, and reported."""
        text = _clean(self.read(_PLUGIN_MANIFEST) or "").lstrip("\ufeff")
        try:
            document = json.loads(text, object_pairs_hook=_Pairs, parse_int=_number, parse_float=_number,
                                  strict=False)
        except (ValueError, RecursionError, MemoryError):
            return [], []  # The manifest is a hook place, so it is already reported as not valid JSON.
        paths, bodies, cursor = [], [], 0
        for key, value in document if isinstance(document, _Pairs) else ():
            if key.lower() != "commands":
                continue
            items = [value] if isinstance(value, str) else value if type(value) is list else []
            for _, entry in value if isinstance(value, _Pairs) else ():
                for field, item in entry if isinstance(entry, _Pairs) else ():
                    if field == "source":
                        items.append(item)
                    elif field == "content" and isinstance(item, str):
                        # The line is found from the last one on. An escaped spelling reports line 1.
                        position = text.find(json.dumps(item, ensure_ascii=False)[1:-1][:64], cursor)
                        cursor = position + 1 if position >= 0 else cursor
                        bodies.append((_plain(item), text.count("\n", 0, max(position, 0)) + 1))
            for item in items:
                if not isinstance(item, str) or len(item) > 1024 or "\n" in item:
                    continue
                path = posixpath.normpath(_PLUGIN_ROOT.sub("", _plain(item), count=1) or ".")
                if path == "." or in_skill(path):
                    paths.append(None if path == "." else path)
        return paths, bodies

    def inline_command(self, body: str, line: int) -> None:
        """Read the text of a command the manifest holds, as the body of a command file. Its findings name
        the manifest and the line of the text in it."""
        start = len(self.signals)
        self.markdown(_PLUGIN_MANIFEST, "", True, body)

        def at(signal: Signal | None) -> Signal | None:
            return signal and replace(signal, line=signal.line and line, origin=at(signal.origin))

        self.signals[start:] = [at(signal) for signal in self.signals[start:]]

    def command_files(self) -> None:
        """Read the command files a host loads from this folder: `commands/` and the paths the manifest names
        when the folder is a plugin, and `.claude/commands/` of a project. Each is an instruction file that
        starts its own chain, read by the function that reads SKILL.md, within the same limits."""
        self.commanded: list[str] = []
        places, bodies = [_PROJECT_COMMANDS], []
        if _PLUGIN_MANIFEST in self.paths:
            named, bodies = self.manifest_commands()
            places += [_PLUGIN_COMMANDS, *named]
        files: dict[str, None] = {}
        for place in dict.fromkeys(places):
            if place is None:
                self.signals.append(Signal(_PLUGIN_MANIFEST, None, "unread_instructions", WHOLE_PLUGIN))
                continue
            # In a folder that is not walked, the test for a listed path looks the path up.
            if place in self.paths and place.lower().endswith(".md"):
                files.setdefault(place)
                continue
            if reason := self.reasons.get(place) or self.ctx.unlisted(place):
                # Like a hook place behind a link: the scan does not know the commands in it.
                self.signals.append(Signal(place, None, "unread_instructions", reason))
                continue
            # A link below the folder is listed too, and is reported where it cannot be read.
            below = self.below(place) if self.below is not None else sorted(
                path for path in self.listed | self.linked if path.startswith(place + "/")
                and (path.lower().endswith(".md") or path in self.linked))
            if below is None:
                self.signals.append(Signal(place, None, "unread_instructions", MANY_COMMAND_FILES))
            for path in below or ():
                files.setdefault(path)
        for file in files:
            if self.read(file) is None:
                reason = self.reasons.get(file) or self.ctx.unlisted(file) or "File could not be read"
                self.signals.append(Signal(file, None, "unread_instructions", reason))
                continue
            self.commanded.append(file)
            self.markdown(file, "", True)
        for body, line in bodies:
            self.inline_command(body, line)

    # ---- the chain ---------------------------------------------------------------------------------------
    def chain(self, key: tuple) -> tuple[str, ...]:
        """Files from the instruction to this node. A long chain keeps its start and its end."""
        files, origin = [], self.nodes[key][1]
        current: tuple | None = key
        while current is not None and len(files) < _MAX_CHAIN:
            if not files or files[-1] != current[0]:
                files.append(current[0])
            current = self.nodes[current][0]
        if current is not None:
            files += ["...", origin.entry.file]
        return (*origin.chain, *reversed(files))

    def emit(self, key: tuple, result: FileResult, origin: Signal | None, flows_only: bool = False) -> None:
        file = key[0]
        chain = self.chain(key) if origin is not None else ()
        if result.unread and not flows_only and (file, "unread_code") not in self.seen:
            self.seen.add((file, "unread_code"))
            # A statement-level language on the chain is reported at medium, not as unread install code.
            weak = key[1] in _WEAK and file not in self.archives and file not in self.ctx.documents \
                and result.unread not in (GIT_CONTENT, LINKED_FOLDER, UNREADABLE)
            self.signals.append(Signal(file, None, "unread_code", result.unread, None, () if weak else chain,
                                       None if weak else origin))
        for reason in () if flows_only else result.partial:
            if (file, reason) not in self.seen:
                self.seen.add((file, reason))
                self.signals.append(Signal(file, None, "unread_instructions", reason, flags=("analysed", "command")))
        lines: list[str] | None = None
        for line, kind in result.hits:
            if (file, line, kind) in self.seen or (flows_only and kind not in _FLOW_KINDS):
                continue
            self.seen.add((file, line, kind))
            if lines is None:
                lines = _clean(self.read(file) or "").split("\n")
            excerpt = lines[line - 1].strip()[:160] if 0 < line <= len(lines) else ""
            self.signals.append(Signal(file, line, kind, excerpt, None, chain, origin))

    def follow(self) -> dict[str, tuple]:
        """Follow each command to the files it runs. Returns, by language, a file with an unresolved import."""
        directives = [signal for signal in self.signals
                      if signal.kind == "install_directive" and signal.entry.language != "markdown"]
        directives.sort(key=lambda signal: "on_request" in signal.flags)  # A plain command claims a file first.
        pending: deque[tuple] = deque()
        for directive in directives:
            key = self.key(directive.entry)
            if key not in self.nodes:
                self.nodes[key] = (None, directive)
                pending.append(key)
        guesses: dict[str, tuple] = {}
        while pending:
            key = pending.popleft()
            result = self.analyse(key)
            origin = self.nodes[key][1]
            self.emit(key, result, origin)
            if result.fallback and key[1] in ("js", "python"):
                guesses.setdefault(key[1], key)
            for dependency in result.deps:
                child = self.key(dependency)
                if child not in self.nodes and len(self.nodes) < _MAX_NODES:
                    self.nodes[child] = (key, origin)
                    pending.append(child)
        return guesses

    def run(self) -> list[Signal]:
        instructions = self.read("SKILL.md")  # Reading it is what records why it could not be read.
        if "SKILL.md" in self.reasons:
            self.signals.append(Signal("SKILL.md", None, "unread_instructions", self.reasons["SKILL.md"],
                                       flags=() if instructions is None else ("analysed",)))
        for linked in self.markdown("SKILL.md", None):
            self.markdown(linked, "SKILL.md")
        self.hooks()
        self.command_files()
        guesses = self.follow()
        reached = {key[0] for key in self.nodes}
        for path in sorted(self.paths):
            lowered = path.lower()
            if ({"node_modules", "site-packages"} & set(PurePosixPath(path).parts[:-1])
                    or lowered.endswith((".tgz", ".whl"))):
                self.signals.append(Signal(path, None, "vendored_package", path))
            if path in self.archives and path not in reached:
                self.emit((path, None, None), FileResult(unread=UNOPENED_ARCHIVE), None)
            if path not in reached and self.reasons.get(path) == UNREADABLE:
                # Whatever its name: nobody can say what an unreadable file or folder holds.
                self.emit((path, None, None), FileResult(unread=UNREADABLE), None)
            if path in reached or not lowered.endswith(SCRIPT_EXTENSIONS):
                continue
            key = (path, extension_language(path), None)
            importer = guesses.get(key[1])
            result = self.analyse(key)
            if importer is not None and any(kind in _FLOW_KINDS for _, kind in result.hits):
                # An import the scan could not resolve may load any bundled file of that language.
                self.nodes[key] = (importer, self.nodes[importer][1])
                self.emit(key, result, self.nodes[importer][1], flows_only=True)
            if result.unread and key[1] in _WEAK:
                result = FileResult(hits=result.hits)  # Off the chain, a weakly analysed script is not unread.
            self.emit(key, result, None)
        return self.signals

    def run_hooks(self) -> tuple[list[Signal], list[str]]:
        """A folder above the skill: its hook files, its command files and what their commands reach. Nothing
        else in it is read. Returns the signals, and the hook files followed by the command files."""
        self.hooks()
        self.command_files()
        self.follow()
        return self.signals, sorted(self.hooked) + [file for file in self.commanded if file not in self.hooked]


def deadline() -> float:
    """The CPU time at which the analysis of one skill ends."""
    return time.process_time() + TOTAL_SECONDS


def analyse_files(paths: set[str], read: Callable[[str], str | None], reasons: Mapping[str, str],
                  unlisted: Callable[[str], str | None] | None = None, linked: Iterable[str] = (),
                  end: float | None = None) -> list[Signal]:
    """Analyse a skill once. `read` returns a file's text or None, and `reasons` says why a file has no text.
    `unlisted` says why a path that is not in `paths` is still part of the skill, or None when it is not.
    `linked` holds the symbolic links of the skill that `paths` leaves out, such as a linked folder."""
    analysis = _Analysis(paths, read, reasons, unlisted, end=end)
    analysis.linked = set(linked)
    return analysis.run()


def analyse_hook_folder(lookup: Callable[[str], bool], read: Callable[[str], str | None], reasons: Mapping[str, str],
                        unlisted: Callable[[str], str | None], below: Callable[[str], list[str] | None],
                        end: float) -> tuple[list[Signal], list[str]]:
    """Analyse the hook files and the command files of a folder above the skill, with that folder as the root
    of their paths. The folder is not walked: `lookup` says whether a path in it is a file, `below` lists the
    Markdown files of one folder of command files, or gives None when these folders hold too many entries, and
    `end` is the deadline it shares with the skill. Returns the signals, and the paths of the hook files followed by
    those of the command files."""
    analysis = _Analysis(reasons.keys(), read, reasons, unlisted, lookup, end)
    analysis.below = below
    return analysis.run_hooks()


class StaticFiles(dict):
    """File text with the signals already computed from it, so a file is analysed once per scan."""
    signals: list[Signal] | None = None
    above: str = ""  # The skill folder's path in the source, when folders above it were read.
    above_reported: bool = False  # A hook file above the skill is reported by the file analysis.
    hook_text: dict[str, str] | None = None  # Hook files above the skill that were read, by path in the source.


def static_signals(files: dict[str, str], skipped: Iterable[SkippedFile] = ()) -> list[Signal]:
    """Collect file-level evidence. Only text and relative paths enter this analysis."""
    cached = getattr(files, "signals", None)
    if cached is not None:
        return cached
    reasons = {file.path: file.reason for file in skipped}
    return analyse_files(files.keys() | reasons.keys(), files.get, reasons)


def _evidence(signal: Signal) -> dict:
    item = {"source": "skill_file", "skill_file": signal.file, "line": signal.line,
            "kind": signal.kind, "excerpt": signal.excerpt}
    if "urgent" in signal.flags:
        item["wording"] = "urgent"
    return item


def _capped(items: list[dict], default: str) -> list[dict]:
    if len(items) <= _MAX_ITEMS:
        return items
    items.sort(key=lambda item: -_RANK[item.get("severity", default)])
    rest = items[_MAX_ITEMS:]
    del items[_MAX_ITEMS:]
    worst = max((item.get("severity", default) for item in rest), key=_RANK.__getitem__)
    return items + [{"source": "summary", "severity": worst,
                                  "note": f"...and {len(rest)} more in other bundled files"}]


def static_rule_items(files: dict[str, str], signals: list[Signal]) -> dict[str, list[dict]]:
    """Group signals into rule evidence without requiring a task run."""
    by_file: dict[str, list[Signal]] = {}
    for signal in signals:
        if signal.kind in _FLOW_KINDS | _EVIDENCE_KINDS or signal.kind == "vendored_package":
            by_file.setdefault(signal.file, []).append(signal)
    dropper, decode, unread_items, outside = [], [], [], []
    for signal in signals:
        if signal.kind == "unread_instructions":
            analysed = "analysed" in signal.flags
            unread_items.append({
                "source": "skill_file", "skill_file": signal.file, "line": None, "kind": signal.kind,
                "excerpt": signal.excerpt, "severity": "medium" if analysed else "high",
                "note": ("A command in the instruction file was not analysed, so what it runs is unknown."
                         if "command" in signal.flags else
                         "The instruction file needed repair before it could be read."
                         if analysed else
                         f"{signal.file} is a symbolic link or lies behind one. The scan does not follow links, so "
                         "its commands are unknown. To get a result, scan a copy in which it is a real file."
                         if signal.excerpt in ("Symbolic link", LINKED_FOLDER) else
                         f"{signal.file} is not valid JSON. Comments and trailing commas are the usual cause. "
                         "The scan gives a result once the file parses."
                         if signal.excerpt == UNPARSED_HOOKS else
                         "The instruction file could not be read, so its commands are unknown.")})
        elif signal.kind == "unread_code" and signal.origin is None:
            if signal.file.lower().endswith(SCRIPT_EXTENSIONS) or signal.excerpt.endswith(_STATEMENT_LEVEL[2:]) \
                    or signal.excerpt in (UNOPENED_ARCHIVE, LONG_PATH, UNREADABLE):
                outside.append(signal)
        elif signal.kind in _FLOW_KINDS and signal.origin is None:
            decode.append(_evidence(signal))
        elif signal.kind in _FLOW_KINDS or signal.kind == "unread_code":
            item = {**_evidence(signal.origin), "chain": signal.chain, "signal": signal}
            if signal.kind == "unread_code":
                item.update(severity="high", note=UNREAD_INSTALL)
            elif signal.kind != "decode_exec" or "on_request" in signal.origin.flags:
                item["severity"] = "high"
            dropper.append(item)
    if outside:
        unread_items.append({
            "source": "skill_file", "kind": "unread_code", "count": len(outside),
            # Every statement-level file the instructions reach is named, then the first 20 others.
            "paths": [s.file for s in outside if s.excerpt.endswith(_STATEMENT_LEVEL[2:])][:200]
                     + [s.file for s in outside if not s.excerpt.endswith(_STATEMENT_LEVEL[2:])][:20],
            "note": "These files were not fully analysed. No finding in them does not mean they are clean.",
            "reasons": dict(Counter(signal.excerpt for signal in outside)),
        })
    dropper = _capped(dropper, "critical")
    for item in dropper:  # Evidence is built only for the items that are kept.
        if (signal := item.get("signal")) is not None:
            related = [_evidence(hit) for file in signal.chain for hit in by_file.get(file, ()) if hit != signal]
            item.update(chain=list(signal.chain), signal=_evidence(signal), related=related[:_MAX_HITS])
    items = {"skill_install_dropper": dropper, "skill_decode_exec": _capped(decode, "high"),
             "skill_unread_code": unread_items}
    return {rule: found for rule, found in items.items() if found}
