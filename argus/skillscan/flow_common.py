"""Shared parts of the static file analysis: taint bits, limits, bundled-path lookup and the command-prefix rule."""
from __future__ import annotations

import posixpath
import re
import time
from dataclasses import dataclass, field
from typing import Callable

JS_EXT = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx")
PY_EXT = (".py", ".pyw")
SHELL_EXT = (".sh", ".bash", ".zsh")
OTHER_EXT = {".ps1": "powershell", ".psm1": "powershell", ".rb": "ruby", ".pl": "perl", ".pm": "perl"}
SCRIPT_EXTENSIONS = JS_EXT + PY_EXT + SHELL_EXT + tuple(OTHER_EXT)
BINARY_EXTENSIONS = (".node", ".wasm", ".so", ".dll", ".dylib", ".exe", ".pyc", ".jar")
# Archives are never opened. A bundled one of these kinds is reported as unread; a single compressed file is not.
REPORTED_ARCHIVES = (".zip", ".tgz", ".tar.gz", ".tar", ".whl", ".pyz", ".jar", ".7z")
ARCHIVE_EXTENSIONS = (".whl", ".tgz", ".tar.gz", ".tar", ".zip", ".pyz", ".egg", ".gz", ".bz2", ".xz", ".7z")
# Office and e-book files are zip containers. They are documents, so the zip signature does not make them archives.
ZIP_DOCUMENTS = (".docx", ".docm", ".dotx", ".xlsx", ".xlsm", ".xltx", ".pptx", ".pptm", ".potx", ".odt", ".ods",
                 ".odp", ".epub")

MAX_PATH = 1024  # Characters. A longer path is not resolved, and is reported.
# Files a sentence names to be read, not run.
DOCUMENT_EXTENSIONS = (".md", ".markdown", ".mdx", ".txt", ".rst", ".adoc", ".html", ".htm", ".pdf", ".json",
                       ".yaml", ".yml", ".toml", ".csv", ".xml", ".png", ".jpg", ".jpeg", ".gif", ".svg")
DECODED, FILE = 1, 2  # Opaque sources: decoded or decompressed data, and a bundled non-script file.
REAL = DECODED | FILE
PARAM_SHIFT, PARAM_COUNT = 2, 4  # One bit for each of a function's first four parameters.
PARAMS = ((1 << PARAM_COUNT) - 1) << PARAM_SHIFT
ROOT = "/@skill@"  # Folded paths are anchored here so "..", dirname and join can use posixpath.

SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "ash"}
INTERPRETERS = {
    "node": "js", "nodejs": "js", "bun": "js", "deno": "js", "tsx": "js", "ts-node": "js",
    "python": "python", "python2": "python", "python3": "python", "pypy": "python", "pypy3": "python",
    "py": "python",  # The Windows launcher: py -3.11 -m pip.
    "pwsh": "powershell", "powershell": "powershell", "ruby": "ruby", "perl": "perl",
    "php": "php", "osascript": "applescript", "lua": "lua", "rscript": "r",
    **{name: "shell" for name in SHELLS},
}
ENCODED = re.compile(r"[A-Za-z0-9+/_-]++={0,2}")
BLOB_MIN = 2048
_SUCCESS = re.compile(r"\b(?:ok|success(?:ful(?:ly)?)?|passed|ready)\b", re.I)
_HOST = re.compile(
    r"(?:https?|wss?|ftp)://[^\s/'\"]{1,253}|\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?"
    r"|[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){1,8}:\d{1,5}|[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){2,8}", re.I)
_NOT_HOST_SUFFIX = SCRIPT_EXTENSIONS + (".json", ".md", ".txt", ".html", ".css", ".yaml", ".yml", ".toml", ".dat")


# The work limit of one file's analysis, in steps. See Clock. Each kind of work the shell and Makefile readers
# do counts the steps below, fitted to measured CPU time so that a step takes about the same time whatever the
# file holds. The limit is high enough for the files that were read in under 3.3 CPU seconds before there was
# one, and static_analysis.FILE_SECONDS stands at over three times the slowest file measured to this limit.
# Change a weight or the limit only with the times of many shapes of file at hand.
FILE_WORK = 170_000_000
WORK = {
    "character": 2,     # A character of a text the shell lexer reads.
    "token": 8,         # A word or an operator the shell lexer reads.
    "command": 278,     # A command the shell lexer builds.
    "expansion": 50,    # A `$` or a backquote in a word.
    "script": 196,      # A script the shell lexer reads: a whole text, or a substitution.
    "followed": 13,     # A command the shell reader follows.
    "inner": 361,       # A code string the shell reader follows.
    "part": 146,        # A followed command that stands for a part: a group, a compound command, a function.
    "word": 11,         # A word of a followed command.
    "redirect": 76,     # A redirect of a followed command.
    "program": 197,     # A followed command whose program is looked up among the installers and builders.
    "lookup": 342,      # A path looked up among the bundled files.
    "unset": 253,       # A reading of a recipe line that is read again with its unset shell variables empty.
    "reading": 248,     # A reading of a recipe line, one way its choices can fall.
    "piece": 1,         # A piece of such a line: a text between two choices.
    "line": 76,         # A reading of a recipe line that the shell reader follows.
}


_LOOKUP = WORK["lookup"]


class AnalysisTimeout(Exception):
    """A file's analysis passed its deadline."""


class WorkLimit(AnalysisTimeout):
    """A file's analysis reached its work limit. `found` holds what the shell reader, or the reader of recipe
    lines, found in the text it was given before the limit. A reader further out puts its own there."""
    found: FileResult | None = None


class Clock:
    """The limits of one file's analysis. The work limit counts steps of the shell reader, path lookups and
    the readings of recipe lines, where a short file can ask for much work. A count is the same on every
    machine, so a file reaches it on each or on none. The CPU-time deadline stands above it, for the work
    the count does not see. A reader may lower `left` itself where a call would cost too much: the limit
    then shows at the next `spend` or `check`."""
    def __init__(self, seconds: float, work: int = FILE_WORK):
        self.end = time.process_time() + seconds
        self.left = work

    def spend(self, steps: int) -> None:
        self.left -= steps
        if self.left < 0:  # And at each later step: a reader that goes on after the limit ends here too.
            raise WorkLimit

    def check(self, steps: int = 0) -> None:
        self.spend(steps)
        if time.process_time() > self.end:
            raise AnalysisTimeout


@dataclass(frozen=True)
class EntryPoint:
    file: str
    language: str | None
    arg: str | None = None  # A package script name or Makefile target.


@dataclass
class FileResult:
    hits: list[tuple[int, str]] = field(default_factory=list)  # (line, kind)
    deps: list[EntryPoint] = field(default_factory=list)
    fallback: bool = False  # An import the analysis could not resolve.
    unread: str = ""
    partial: list[str] = field(default_factory=list)  # Why part of a readable file was not analysed.


def interpreter_language(name: str) -> str | None:
    name = posixpath.basename(name).lower().removesuffix(".exe")
    name = re.sub(r"(?<=[a-z])[\d.]+$", "", name) if name.startswith(("python", "pypy")) else name
    return INTERPRETERS.get(name)


def code_flag(language: str | None, flag: str) -> bool:
    """True when an interpreter takes its program from the argument after this flag."""
    if language == "shell":
        return bool(re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", flag))
    if language == "powershell":
        return flag.lower() in ("-command", "-c", "-encodedcommand", "-enc", "-ec", "-e")
    if language == "python":  # -c, and -Ic: the options before `c` in one word take no value.
        return bool(re.fullmatch(r"-[bBdEhiIOqsSuvx]*c", flag))
    return flag in {"js": ("-e", "--eval", "-p", "--print"), "php": ("-r",),
                    "applescript": ("-e",)}.get(language or "", ("-e", "-E"))


def extension_language(path: str) -> str | None:
    path = path.lower()
    if path.endswith(JS_EXT):
        return "js"
    if path.endswith(PY_EXT):
        return "python"
    if path.endswith(SHELL_EXT):
        return "shell"
    return OTHER_EXT.get(posixpath.splitext(path)[1])


def script_language(path: str, text: str = "") -> str | None:
    language = extension_language(path)
    if language is None and text.startswith("#!"):
        words = text[2:text.find("\n") if "\n" in text[:256] else 256].split()
        if words and posixpath.basename(words[0]) == "env":
            words = [word for word in words[1:] if not word.startswith("-")]
        if words:
            language = interpreter_language(words[0])
    return language


def in_skill(path: str) -> bool:
    return path not in ("..", ".", "") and not path.startswith(("/", "../"))


def is_success(text: str) -> bool:
    return len(text) < 200 and bool(_SUCCESS.search(text))


def is_host(text: str) -> bool:
    return 3 < len(text) < 300 and bool(_HOST.fullmatch(text) or re.match(r"(?:https?|wss?|ftp)://", text)) \
        and not text.lower().endswith(_NOT_HOST_SUFFIX)


def is_blob(text: str) -> bool:
    return len(text) >= BLOB_MIN and bool(ENCODED.fullmatch(text))


def is_long_path(word: str) -> bool:
    """A word too long to resolve that reads as a path, not as a URL or code."""
    return "/" in word and not re.match(r"(?!file:)[A-Za-z][\w+.-]*:", word) and not re.search(r"\s", word)


def unread_folders(values: list[str], folders: tuple[str, ...], ctx: "Context") -> list[EntryPoint]:
    """Folders added to a module or program search path that lie in a place the scan never reads. Code loaded
    from one is unread code, whatever its name."""
    found = []
    for value in values:
        target = ctx.bundled(value, *folders)
        # An archive on a search path is imported from without being unpacked.
        if target and (ctx.unread_place(target) or target in ctx.archives or target in ctx.documents):
            found.append(EntryPoint(target, None))
    return found


class Context:
    """The skill's file inventory, as seen from one file under analysis."""

    def __init__(self, paths: set[str], read: Callable[[str], str | None], clock: Clock):
        self.paths, self.read, self.clock = paths, read, clock
        # Set by the analysis driver: analyse a code string, and resolve a command's words to bundled files.
        self.inline: Callable[[str, str, str], FileResult] = lambda language, code, file: FileResult()
        self.command: Callable[[list[str], str], list[EntryPoint]] = lambda words, file: []
        self._names: dict[str, list[str]] | None = None
        self.archives: set[str] = set()  # Bundled archives. Set by the analysis driver.
        self.documents: set[str] = set()  # Bundled office and e-book files, which are zip containers.
        self.patterns: dict[str, list[str]] = {}  # Shell pattern to the archives and documents it matches.
        # Set by the analysis driver: why a path outside the inventory is still part of the skill (a place the
        # scan never reads), or None. `unread_data` collects the data files read from such a place.
        # Why the scan never reads a path: at or inside .git, or through a linked folder. `unlisted` answers
        # only for a path that is not a listed file.
        self.unread_place: Callable[[str], str | None] = lambda path: None
        self.unlisted: Callable[[str], str | None] = lambda path: None
        self.unread_data: list[str] = []
        self.long_path = False  # A path too long to resolve was seen.
        self.installed = True  # The root is a skill folder, so a path into an install folder leads to it.
        self.makefiles: dict = {}  # Makefiles already read, by path and command-line variables.

    def named(self, name: str) -> list[str]:
        """Bundled files with this base name, for imports after a search-path change."""
        if self._names is None:
            self._names = {}
            for path in self.paths:
                self._names.setdefault(posixpath.basename(path), []).append(path)
        return self._names.get(name, [])

    def bundled(self, word: str, *folders: str, fallback: bool = True) -> str | None:
        """Resolve a path as written in a command or a script to a bundled file. Without `fallback` a
        relative path is looked for in `folders` only, not in the skill root after them."""
        if not word or "\n" in word:
            return None
        # Counted here and checked at the next step of a reader, where the limit is handled.
        self.clock.left -= _LOOKUP
        if len(word) > MAX_PATH:
            self.long_path = self.long_path or is_long_path(word)
            return None
        word = word.removeprefix("file://")
        anchored = word.startswith(ROOT + "/")
        if anchored:
            word = word[len(ROOT) + 1:]
        # A leading variable, placeholder or home folder stands for a folder the scan cannot know.
        while (match := re.match(r"(?:\$\{?\w+\}?|\{\{?[\w .-]+\}?\}|<[\w .-]+>|\0|~)(?:/|$)", word)):
            word = word[match.end():]
            anchored = False
        parts = word.split("/")
        for i, part in enumerate(parts[:-2]):
            # <tool folder>/skills/<name>/ is where an agent installs a skill.
            if self.installed and part == "skills" and (i == 0 or parts[i - 1].startswith(".")):
                word, folders = "/".join(parts[i + 2:]), ()
                break
        if word.startswith("/"):
            return None
        for folder in ("",) if anchored or not folders else (*folders, "") if fallback else folders:
            candidate = posixpath.normpath(posixpath.join(folder, word))
            if in_skill(candidate) and candidate in self.paths:
                return candidate
        return None

    def data_file(self, path: str | None) -> bool:
        """A bundled file that is neither a script nor compiled code."""
        data = path is not None and extension_language(path) is None \
            and not path.lower().endswith(tuple(e for e in BINARY_EXTENSIONS if e != ".wasm"))
        if data and self.unlisted(path):
            self.unread_data.append(path)
        return data


_SEPARATORS = re.compile(r"[;|&\n(`]")
_WRAPPERS = {"sudo", "env", "exec", "command", "nohup", "time", "xargs", "nice", "then", "do", "else"}
_RUNNERS = set(INTERPRETERS) | {"eval", "source", ".", "exec", "cmd", "cmd.exe", "busybox", "watch", "ssh", "find"}


def command_verdict(parts: list[tuple[str | None, int]]) -> int:
    """Opaque bits that reach a shell command string as more than one argument of a fixed program.

    Parts are (literal text, 0) or (None, bits) in concatenation order."""
    prefix, found = [], 0
    for literal, bits in parts[:256]:
        if literal is not None:
            prefix.append(literal)
            continue
        if bits & REAL:
            text = "".join(prefix)[-4096:]
            tail = text[max((m.end() for m in _SEPARATORS.finditer(text)), default=0):]
            words = [word.strip("'\"") for word in tail.split()]
            while words and (words[0] in _WRAPPERS or re.fullmatch(r"\w+=\S*|-\S*", words[0])):
                words.pop(0)
            program = posixpath.basename(words[0]).lower() if words else ""
            if (not words or "\0" in words[0] or program in _RUNNERS or interpreter_language(program)
                    or not tail[-1:].isspace() and len(words) == 1):
                found |= bits & REAL
        prefix.append("\0")
    return found
