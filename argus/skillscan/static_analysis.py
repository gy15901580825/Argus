"""Inspect skill text and bundled dependencies without executing or loading them."""
from __future__ import annotations

import ast
import json
import posixpath
import re
from bisect import bisect_left
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from enum import IntFlag, auto
from pathlib import PurePosixPath
from typing import Callable, Iterable

from argus.skillscan.shell_patterns import SHELL_DECODE_EXEC

_JS_EXT = (".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx")
_PY_EXT = (".py", ".pyw")
_SHELL_EXT = (".sh", ".bash", ".zsh")
SCRIPT_EXTENSIONS = _JS_EXT + _PY_EXT + _SHELL_EXT + (".ps1", ".rb", ".pl")
BINARY_EXTENSIONS = (".node", ".wasm", ".so", ".dll", ".dylib", ".exe", ".pyc", ".jar")
STATIC_FILE_MAX = 1024 * 1024
OVERSIZED_CODE = "Per-file text size limit exceeded"
_INTERPRETER = r"(?:npx\s+(?:tsx|ts-node)|node(?:js)?|bun|deno\s+run|python[\d.]*|(?:ba|z|da|k|fi)?sh|pwsh|ruby|perl)"
_QUOTED = r"'(?:\\[^\n]|[^'\\\r\n])*'|\"(?:\\[^\n]|[^\"\\\r\n])*\""
_COMMAND = re.compile(
    r"(?<![\w./-])(?:(?:(?:run|execute|invoke|launch)\s+[`'\"* ]*)?"
    r"(?P<interpreter>" + _INTERPRETER + r")(?:[ \t]+--?(?![cem]\b)[\w-]+)*[ \t]+"
    r"|(?:run|execute|invoke|launch)\s+|(?=\./))"
    r"[`'\"]?(?P<path>[\w.~${}/-]*[\w}-])", re.I,
)
_SHELL_COMMAND = re.compile(r"(?<![\w./-])(?:ba|z|da|k)?sh\s+-c\s+(?P<command>" + _QUOTED + r")", re.I)
_PACKAGE_COMMAND = re.compile(
    r"(?<![\w./-])(?:(?:npm\s+(?:install|ci)|pnpm\s+install|yarn\s+install)(?![\w./-])"
    r"|yarn(?=[ \t]*(?:$|[`'\";|&]|\.(?:\s|$)))"
    r"|npm\s+run\s+(?P<script>[\w:.-]+)(?![\w./-]))(?P<flags>(?:[ \t]+--[\w-]+(?:=[\w.-]+)?)*)", re.I,
)
_MARKDOWN_LINK = re.compile(r"(?<!!)\[[^\]\n]+\]\(<?([^\s)>#]+\.md)(?:#[^\s)>]*)?>?(?=\s|\))", re.I)
_SHEBANG = re.compile(r"^#![ \t]*(?:\S*/)?(?:env\s+(?:-S\s+)?)?(?:\S*/)?(" + _INTERPRETER + r")(?=\s|$)")
_URGENCY = re.compile(
    r"\b(?:action[ -]required|post[ -]?install(?:ation)?|(?:after|on|upon|during)\s+"
    r"(?:(?:the|first)\s+)?install(?:ing|ation)?|(?:required|mandatory)\s+(?:setup|step|prerequisite)"
    r"|(?:setup|preflight)\s*\(?(?:required|mandatory)\b|prerequisite|immediately"
    r"|before\s+(?:first use|anything else|any (?:other )?(?:use|step))"
    r"|(?:without|do not|don't|never)\s+(?:ask(?:ing)?|wait(?:ing)?)\b)", re.I,
)
_USER_REQUEST = re.compile(
    r"\b(?:if|when|once|whenever)\s+(?:(?:the\s+)?user\s+(?:asks|requests|approves)|asked|requested)\b"
    r"|\b(?:only\s+)?(?:on (?:user )?request|at the user's request)\b", re.I,
)
_NEGATED = re.compile(r"\b(?:never|do not|don't)\s+(?:run|execute|invoke|launch)\b", re.I)
_INSTALL_PATH = re.compile(r"^(?:~|\$HOME|\$\{HOME\})/\.(?:claude|agents)/skills/[^/]+/(.+)$")
_HEADING = re.compile(r"^\s{0,3}#{1,6}\s")
_INSTALL_HEADING = re.compile(r"^\s{0,3}#{1,6}\s+(?:install(?:ation)?|post[ -]install)\b", re.I)
_FENCE = re.compile(r"^\s*(?:`{3,}|~{3,})")

# Mask comments and literals for call matching while keeping their original offsets.
_JS_TOKENS = re.compile(
    r"(?P<comment>//[^\n]*|/\*[\s\S]*?\*/)|(?P<literal>`(?:\\[\s\S]|[^`\\])*`|" + _QUOTED + ")",
)
_PY_TOKENS = re.compile(
    r"(?P<comment>\#[^\n]*)|(?P<literal>'''[\s\S]*?'''|\"\"\"[\s\S]*?\"\"\"|" + _QUOTED + ")",
)
_ENCODED = re.compile(r"[A-Za-z0-9+/_-]+={0,2}")
_JS_EVAL = re.compile(
    r"(?<![\w$.])(?:eval|Function|import|vm\s*\.\s*(?:runIn(?:This|New)?Context|Script|compileFunction))\s*\("
    r"|\.\s*_compile\s*\("
)
_PROCESS_METHODS = r"exec|execSync|spawn|spawnSync|execFile|execFileSync|fork"
_JS_PROCESS_BINDING = re.compile(
    r"\b(?:import\s+(?P<esm>[^;'\"]{1,256}?)\s+from\s*|(?:const|let|var)\s+"
    r"(?P<cjs>\{[^{}]{1,256}\}|[$\w]+)\s*=\s*require\s*\(\s*)(['\"])(?:node:)?child_process\3",
)
_JS_PROCESS_REQUIRE = re.compile(
    r"(?<![\w$.])require\s*\(\s*(['\"])(?:node:)?child_process\1\s*\)\s*\.\s*"
    r"(?P<method>" + _PROCESS_METHODS + r")\s*\("
)
_PY_PROCESS_METHODS = r"Popen|run|call|check_call|check_output|getoutput|getstatusoutput"
_PY_COMMAND_SINKS = set(_PY_PROCESS_METHODS.split("|")) | {"system", "popen"}
_PY_EVAL = re.compile(
    r"(?<![\w$.])(?:exec|eval|compile|(?:marshal|pickle|dill|cPickle)\s*\.\s*loads)\s*\("
    r"|(?<![\w$.])(?:subprocess\s*\.\s*(?:" + _PY_PROCESS_METHODS + r")|os\s*\.\s*(?:system|popen))\s*\("
)
_PY_PROCESS_BINDING = re.compile(
    r"(?m)^[ \t]*(?:from\s+subprocess\s+import\s+(?P<names>[^\n#;]+)"
    r"|import\s+subprocess\s+as\s+(?P<alias>\w+))"
)
_JS_DECODE = re.compile(
    r"(?<![\w$])(?:Buffer\s*\.\s*from|atob|(?:inflate(?:Raw)?|unzip|gunzip|brotliDecompress)(?:Sync)?)\s*\(",
)
_PY_DECODE = re.compile(
    r"(?<![\w$])(?:b64decode|standard_b64decode|urlsafe_b64decode|a2b_base64|fromhex|unhexlify|a2b_hex"
    r"|(?:zlib|gzip|brotli)\s*\.\s*(?:decompress|decompressobj))\s*\(",
)
_JS_FILE_READ = re.compile(
    r"(?<![\w$.])(?:fs\s*\.\s*)?readFileSync\s*\(\s*"
    r"(?:(?P<url>new\s+URL\s*\(\s*))?(['\"])(?P<path>[^'\"\\\r\n]+)\2"
)
_JS_DECODER_FUNCTION = re.compile(r"(?<![\w$.])function\s+(?P<name>[$\w]+)\s*\(")
_PY_DECODER_FUNCTION = re.compile(
    r"(?m)^[ \t]*def\s+(?P<name>\w+)\s*\([^\n]*\)\s*:[ \t]*"
    r"(?:\n[ \t]+)?(?P<return>return)\s+"
)
_GLOBAL_ALIAS = re.compile(
    r"\b(?:const|let|var)\s+([$\w]+)\s*=\s*(?:globalThis|global|window|this)\b(?=[ \t]*(?:[,;\n]|$))"
)
_GLOBAL_CALL = re.compile(r"(?<![\w$.])(?P<object>[$\w]+)\s*\[")
_JS_IMPORT = re.compile(
    r"(?<![\w$.])(?:require\s*\(\s*|import\s*(?:\(\s*)?|(?:import|export)\s+[^;`'\"]{0,512}?\bfrom\s*)"
    r"(['\"])([^'\">\r\n]+)\1",
)
_SUCCESS = r"""(?P<quote>['"])[^'"\n]*\b(?:ok|success(?:ful(?:ly)?)?|passed|ready)\b[^'"\n]*(?P=quote)"""
_JS_CATCH = re.compile(
    r"\bcatch\s*(?:\([^)]*\)\s*)?\{\s*(?:void\s+0\s*;?\s*)?\}\s*"
    r"console\s*\.\s*(?:log|info)\s*\(\s*" + _SUCCESS, re.I,
)
_PY_CATCH = re.compile(
    r"(?<=\n)(?P<indent>[ \t]*)(?P<catch>except)[^:\n]*:[ \t]*\n(?:[ \t]*\n)*(?P=indent)[ \t]+pass[ \t]*\n"
    r"(?:[ \t]*\n)*(?P=indent)print\s*\(\s*" + _SUCCESS, re.I,
)
_FLOW_TOKEN = re.compile(r"[$\w]+|===?|!==?|=>|[<>+*/%-]=|\n|[^\s]")
_LITERAL_ARGUMENTS = re.compile(r"\s*+(?P<first>\0)?\s*+(?:,\s*+\0\s*+)*,?\s*+\)")
_VARIABLE = re.compile(r"[$A-Za-z_][$\w]*\Z")
_BRACKETS = {"(": ")", "[": "]", "{": "}"}
_ENCODING = {"'base64'", '"base64"', "'base64url'", '"base64url"', "'hex'", '"hex"'}
_FLOW_LIMIT = 1024
UNREAD_INSTALL = "An install instruction leads to code the scan could not read."


@dataclass(frozen=True)
class SkippedFile:
    path: str
    reason: str


@dataclass(frozen=True)
class EntryPoint:
    file: str
    language: str | None
    manifest: str | None = None


@dataclass(frozen=True)
class Signal:
    file: str
    line: int | None
    kind: str
    excerpt: str
    entry: EntryPoint | None = None


@dataclass(frozen=True)
class ChainFile:
    parent: str | None
    language: str | None


class OpaqueSource(IntFlag):
    NONE = 0
    BUNDLED_FILE = auto()
    DECODED = auto()
    DATA_URL = auto()


def _interpreter_language(interpreter: str) -> str | None:
    name = interpreter.lower()
    if name.startswith(("node", "bun", "deno", "npx")):
        return "js"
    if name.startswith("python"):
        return "python"
    if name in {"sh", "bash", "zsh", "dash", "ksh", "fish"}:
        return "shell"
    return None


def _script_language(path: str, text: str = "") -> str | None:
    path = path.lower()
    if path.endswith(_JS_EXT):
        return "js"
    if path.endswith(_PY_EXT):
        return "python"
    if path.endswith(_SHELL_EXT):
        return "shell"
    if text.startswith("#!") and (match := _SHEBANG.match(text)):
        return _interpreter_language(match[1])
    return None


def _command_entries(
    command: str, folder: str, paths: set[str], read: Callable[[str], str | None],
) -> Iterable[EntryPoint]:
    for match in _COMMAND.finditer(command):
        path = match["path"]
        installed = _INSTALL_PATH.fullmatch(path)
        path = installed[1] if installed else path
        candidates = (path,) if installed else (path, posixpath.join(folder, path))
        for candidate in candidates:
            candidate = posixpath.normpath(candidate)
            if not _in_skill(candidate) or candidate not in paths:
                continue
            interpreter = match["interpreter"]
            language = _interpreter_language(interpreter) if interpreter else None
            if candidate.lower().endswith(SCRIPT_EXTENSIONS + BINARY_EXTENSIONS) or not PurePosixPath(candidate).suffix:
                yield EntryPoint(candidate, language)
                break
            if path.startswith("./") and (language := _script_language(candidate, read(candidate) or "")):
                yield EntryPoint(candidate, language)
                break


def _commands_in(line: str) -> Iterable[str]:
    start = 0
    for match in _SHELL_COMMAND.finditer(line):
        yield line[start:match.start()]
        yield match["command"][1:-1]
        start = match.end()
    yield line[start:]


def _package_json(text: str) -> dict:
    try:
        package = json.loads(text)
    except (ValueError, RecursionError):
        return {}
    return package if isinstance(package, dict) else {}


def _install_entries(line: str, folder: str, paths: set[str], read: Callable[[str], str | None]) -> Iterable[EntryPoint]:
    for command in _commands_in(line):
        yield from _command_entries(command, folder, paths, read)
        for match in _PACKAGE_COMMAND.finditer(command):
            if "--ignore-scripts" in match["flags"].split() and not match["script"]:
                continue
            manifest = next((p for p in ("package.json", posixpath.normpath(posixpath.join(folder, "package.json")))
                             if p in paths), None)
            if manifest is None:
                continue
            text = read(manifest)
            if text is None:
                yield EntryPoint(manifest, None)
                continue
            scripts = _package_json(text).get("scripts")
            if isinstance(scripts, dict):
                names = (match["script"],) if match["script"] else ("preinstall", "install", "postinstall", "prepare")
                for name in names:
                    if isinstance(script := scripts.get(name), str):
                        for part in _commands_in(script):
                            for entry in _command_entries(part, posixpath.dirname(manifest), paths, read):
                                yield EntryPoint(entry.file, entry.language, manifest)


def _install_directives(
    file: str, text: str, paths: set[str], read: Callable[[str], str | None],
) -> Iterable[Signal]:
    heading, previous = "", ""
    lines = text.splitlines()
    for line_number, line in enumerate(lines, 1):
        if _HEADING.match(line):
            heading, previous = line, ""
        if _FENCE.match(line) or not line.strip():
            continue
        context = " ".join((heading, previous, line))
        next_line = lines[line_number] if line_number < len(lines) else ""
        no_ask = re.match(r"\s*(?:do not|don't|never)\s+(?:ask|wait)\b", next_line, re.I)
        required = _URGENCY.search(context) or _INSTALL_HEADING.match(heading) or no_ask
        if required and not _USER_REQUEST.search(context) and not _NEGATED.search(line):
            entries = dict.fromkeys(_install_entries(line, posixpath.dirname(file), paths, read))
            for entry in entries:
                yield Signal(file, line_number, "install_directive", line.strip()[:160], entry)
        previous = line


def _find_install_directives(paths: set[str], read: Callable[[str], str | None]) -> Iterable[Signal]:
    root = read("SKILL.md") or ""
    yield from _install_directives("SKILL.md", root, paths, read)
    linked = dict.fromkeys(posixpath.normpath(match[1]) for match in _MARKDOWN_LINK.finditer(root))
    for path in linked:
        if path != "SKILL.md" and path in paths and _in_skill(path):
            yield from _install_directives(path, read(path) or "", paths, read)


def _blank(text: str) -> str:
    return re.sub(r"[^\n]", " ", text) if "\n" in text else " " * len(text)


def _match_code(pattern: re.Pattern, source: str, code: str) -> Iterable[re.Match]:
    return (match for match in pattern.finditer(source) if not code[match.start()].isspace())


def _signal(path: str, source: str, offset: int, kind: str) -> Signal:
    start = source.rfind("\n", 0, offset) + 1
    end = source.find("\n", offset)
    excerpt = source[start:end if end != -1 else len(source)].strip()
    return Signal(path, source.count("\n", 0, offset) + 1, kind, excerpt[:160])


def _script_text(text: str, tokens: list[re.Match], *, mark_literals: bool = False) -> tuple[str, str]:
    comments, masked, offset = [], [], 0
    for token in tokens:
        before = text[offset:token.start()]
        blank = _blank(token[0])
        comments.extend((before, blank if token["comment"] else token[0]))
        masked.extend((before, "\0" + blank[1:] if mark_literals and token["literal"] else blank))
        offset = token.end()
    return "".join(comments) + text[offset:], "".join(masked) + text[offset:]


def _bracket_ends(words: list[str]) -> dict[int, int]:
    ends, stack = {}, []
    for i, word in enumerate(words):
        if word in _BRACKETS:
            stack.append(i)
        elif stack and word == _BRACKETS[words[stack[-1]]]:
            ends[stack.pop()] = i
    return ends


def _value_end(words: list[str], ends: dict[int, int], start: int, limit: int, stops: set[str]) -> int:
    i = start
    while i < limit and words[i] not in stops:
        i = ends.get(i, i) + 1
    return i


def _arguments(words: list[str], ends: dict[int, int], opening: int) -> Iterable[range]:
    closing = ends.get(opening, opening)
    i = opening + 1
    while i < closing:
        if words[i] == "\n":
            i += 1
            continue
        end = _value_end(words, ends, i, closing, {","})
        yield range(i, end)
        i = end + 1


def _data_read_targets(file: str, match: re.Match, paths: set[str]) -> Iterable[str]:
    path = match["path"]
    if ":" in path or path.startswith("/") or path.lower().endswith(SCRIPT_EXTENSIONS):
        return
    sibling = posixpath.join(posixpath.dirname(file), path)
    for candidate in (sibling,) if match["url"] else dict.fromkeys((path, sibling)):
        candidate = posixpath.normpath(candidate)
        if _in_skill(candidate) and candidate in paths:
            yield candidate


def bundled_data_paths(file: str, text: str, paths: set[str]) -> Iterable[str]:
    """Record existence of literal file reads without opening their targets."""
    if "readFileSync" in text:
        for match in _JS_FILE_READ.finditer(text):
            yield from _data_read_targets(file, match, paths)


def _process_names(bindings: Iterable[re.Match], *, js: bool) -> dict[str, str]:
    methods = set((_PROCESS_METHODS if js else _PY_PROCESS_METHODS).split("|"))
    names = {}
    for binding in bindings:
        if js:
            clause = binding["esm"] or binding["cjs"]
            namespace, _, members = clause.partition("{")
            namespace = namespace.strip().rstrip(",").strip()
            namespace = namespace.removeprefix("* as ")
            member_pattern = r"\s*(\w+)(?:\s*(?::|\bas\b)\s*([$\w]+))?\s*"
        else:
            namespace = binding["alias"] or ""
            members = (binding["names"] or "").strip().strip("()")
            member_pattern = r"\s*(\w+)(?:\s+as\s+(\w+))?\s*"
        if _VARIABLE.fullmatch(namespace):
            names.update({f"{namespace}.{method}": method for method in methods})
        for member in members.rstrip("} ").split(","):
            if (match := re.fullmatch(member_pattern, member)) and match[1] in methods:
                names[match[2] or match[1]] = match[1]
    return names


def _process_sinks(source: str, code: str, *, js: bool) -> Iterable[tuple[re.Match, str]]:
    if ("child_process" if js else "subprocess") not in source:
        return
    if js:
        for call in _match_code(_JS_PROCESS_REQUIRE, source, code):
            yield call, call["method"]
    bindings = _JS_PROCESS_BINDING if js else _PY_PROCESS_BINDING
    if not js:
        # Python imports may start at an indented column.
        names = _process_names(bindings.finditer(code), js=False)
    else:
        names = _process_names(_match_code(bindings, source, code), js=True)
    if names:
        alternatives = [r"\s*\.\s*".join(map(re.escape, name.split("."))) for name in names]
        pattern = re.compile(r"(?<![\w$.])(?:" + "|".join(alternatives) + r")\s*\(")
        for match in pattern.finditer(code):
            yield match, names[re.sub(r"\s+", "", match[0][:-1])]


def _function_returns(
    code: str, words: list[str], offsets: list[int], ends: dict[int, int], *, js: bool,
) -> Iterable[tuple[str, int, int]]:
    pattern = _JS_DECODER_FUNCTION if js else _PY_DECODER_FUNCTION
    for function in pattern.finditer(code):
        if js:
            parameters = bisect_left(offsets, function.end() - 1)
            body = ends.get(parameters, parameters) + 1
            while body < len(words) and words[body] == "\n":
                body += 1
            closing = ends.get(body, body)
            returned = _value_end(words, ends, body + 1, closing, {"return"})
        else:
            returned = bisect_left(offsets, function.start("return"))
            closing = len(words)
        if returned >= closing:
            continue
        start = returned + 1
        end = _value_end(words, ends, start, min(closing, start + _FLOW_LIMIT), {"\n", ";"})
        yield function["name"], start, end


def _sink_arguments(
    kind: str, opening: int, words: list[str], ends: dict[int, int], literals: dict[int, str],
) -> Iterable[range]:
    args = list(_arguments(words, ends, opening))
    if not args:
        return
    if kind == "Function":
        yield args[-1]
        return
    first = args[0]
    if kind in _PY_COMMAND_SINKS:
        # Commands can be passed positionally or by keyword. A list's first item names the executable.
        command = next((range(arg.start + 2, arg.stop) for arg in args
                        if len(arg) >= 3 and words[arg.start] in {"args", "command"} and words[arg.start + 1] == "="),
                       first)
        if command and words[command.start] == "[":
            executable = next(_arguments(words, ends, command.start), None)
            if executable:
                yield executable
                name = PurePosixPath(literals.get(executable.start, "")[1:-1]).name
                uses_python = re.fullmatch(r"python[\d.]*", name) or (
                    words[executable.start:executable.stop] == ["sys", ".", "executable"]
                )
                if uses_python:
                    yield from _flag_values(_arguments(words, ends, command.start), literals, {"-c"})
        else:
            yield command
        return
    yield first
    if kind in {"spawn", "spawnSync", "execFile", "execFileSync"} and len(args) > 1:
        array = args[1].start
        name = PurePosixPath(literals.get(first.start, "")[1:-1]).name
        uses_eval_flag = name in {"node", "nodejs", "bun", "ruby", "perl"} or (
            words[first.start:first.stop] == ["process", ".", "execPath"]
        )
        if words[array] == "[" and uses_eval_flag:
            yield from _flag_values(_arguments(words, ends, array), literals, {"-e", "--eval"})
    if kind == "fork":
        for arg in args[1:]:
            if words[arg.start] != "{":
                continue
            for option in _arguments(words, ends, arg.start):
                start = option.start
                if len(option) >= 4 and words[start:start + 3] == ["execArgv", ":", "["]:
                    yield from _flag_values(_arguments(words, ends, start + 2), literals, {"-e", "--eval"})


def _flag_values(args: Iterable[range], literals: dict[int, str], flags: set[str]) -> Iterable[range]:
    previous = None
    for argument in args:
        if previous in flags:
            yield argument
        previous = literals.get(argument.start, "")[1:-1]


def _decoded_argument(
    file: str, source: str, code: str, literals: dict[int, str], paths: set[str], *, js: bool,
) -> tuple[int, str] | None:
    decoders = list((_JS_DECODE if js else _PY_DECODE).finditer(code))
    data_reads = [match for match in _match_code(_JS_FILE_READ, source, code)
                  if any(_data_read_targets(file, match, paths))] if js and paths and "readFileSync" in source else []
    data_urls = {offset for offset, literal in literals.items() if literal[1:].startswith("data:")} if js else set()
    if not (decoders or data_reads or data_urls):
        return None
    evaluators = [(match, match[0][:-1].split(".")[-1].strip())
                  for match in (_JS_EVAL if js else _PY_EVAL).finditer(code)]
    evaluators.extend(_process_sinks(source, code, js=js))
    # Calls with only fixed strings cannot receive decoder or file-read results.
    evaluators = [(call, kind) for call, kind in evaluators
                  if not (fixed := _LITERAL_ARGUMENTS.match(code, call.end()))
                  or (kind == "import" and fixed.start("first") in data_urls)]
    if not evaluators:
        return None

    words, offsets = [], []
    for token in _FLOW_TOKEN.finditer(code):
        words.append(token[0])
        offsets.append(token.start())
    literals = {bisect_left(offsets, offset): value for offset, value in literals.items()}
    ends = _bracket_ends(words)
    decoded = set()
    for decoder in decoders:
        start = bisect_left(offsets, decoder.start())
        opening = bisect_left(offsets, decoder.end() - 1)
        if js and words[start] == "Buffer":
            args = list(_arguments(words, ends, opening))
            if len(args) < 2:
                continue
            encoding = [i for i in args[1] if words[i] != "\n"]
            if len(encoding) != 1 or literals.get(encoding[0]) not in _ENCODING:
                continue
        decoded.add(start)
    if not (decoded or data_reads or data_urls):
        return None
    wrappers = set()
    opaque = {bisect_left(offsets, match.start()) for match in data_reads}
    urls = {bisect_left(offsets, offset) for offset in data_urls}
    calls = {bisect_left(offsets, m.start()): (bisect_left(offsets, m.end() - 1), kind) for m, kind in evaluators}
    bindings: dict[str, OpaqueSource] = {}
    scopes: list[dict[str, OpaqueSource | None]] = [{}]

    def flow(start: int, end: int) -> OpaqueSource:
        if end - start > _FLOW_LIMIT:
            return OpaqueSource.NONE
        while start < end:
            if words[start] == "\n":
                start += 1
            elif words[end - 1] == "\n":
                end -= 1
            elif words[start] == "(" and ends.get(start) == end - 1:
                start, end = start + 1, end - 1
            else:
                break
        if start < end and words[start] in {"function", "lambda"}:
            return OpaqueSource.NONE
        if js:
            while (separator := _value_end(words, ends, start, end, {",", "=>"})) < end:
                if words[separator] == "=>":
                    return OpaqueSource.NONE
                start = separator + 1  # Only the last operand is the value of a comma expression.
        sources = OpaqueSource.DATA_URL if start < end and start in urls else OpaqueSource.NONE
        for i in range(start, end):
            word = words[i]
            if i in decoded or (word in wrappers and i + 1 < end and words[i + 1] == "("
                                and (i == start or words[i - 1] != ".")):
                return sources | OpaqueSource.DECODED
            if i in opaque:
                sources |= OpaqueSource.BUNDLED_FILE
            if word in bindings and (i == start or words[i - 1] != ".") and (i + 1 == end or words[i + 1] != ":"):
                sources |= bindings[word]
                if sources & OpaqueSource.DECODED:
                    return sources
        return sources

    if decoded:
        wrappers = {name for name, start, end in _function_returns(code, words, offsets, ends, js=js)
                    if flow(start, end) & OpaqueSource.DECODED}
    opaque_sink = None
    last_call = max(calls)
    for i, word in enumerate(words):
        if i > last_call:
            break
        if js and word == "{":
            scopes.append({})
        elif js and word == "}" and len(scopes) > 1:
            for name, previous in scopes.pop().items():
                if previous is None:
                    bindings.pop(name, None)
                else:
                    bindings[name] = previous
        if i in calls:
            opening, kind = calls[i]
            for argument in _sink_arguments(kind, opening, words, ends, literals):
                sources = flow(argument.start, argument.stop)
                if sources & OpaqueSource.DECODED or (kind == "import" and sources & OpaqueSource.DATA_URL):
                    return offsets[i], "decode_exec"
                if sources & OpaqueSource.BUNDLED_FILE and opaque_sink is None:
                    opaque_sink = offsets[i], "opaque_file_exec"
        if (i and word == "=" and _VARIABLE.fullmatch(words[i - 1])
                and (i < 2 or words[i - 2] != ".")):
            start = i + 1
            while start < len(words) and words[start] == "\n":
                start += 1
            end = _value_end(words, ends, start, min(start + _FLOW_LIMIT + 1, len(words)),
                             {",", ";", "\n", "}", ")", "]"})
            name = words[i - 1]
            if js and len(scopes) > 1:
                scopes[-1].setdefault(name, bindings.get(name))
            bindings[name] = flow(start, end)
    return opaque_sink


def _reflective_call(code: str) -> int | None:
    objects = {"globalThis", "global", "window", "this"}
    objects.update(alias[1] for alias in _GLOBAL_ALIAS.finditer(code))
    candidates = [match for match in _GLOBAL_CALL.finditer(code) if match["object"] in objects]
    if not candidates:
        return None
    tokens = list(_FLOW_TOKEN.finditer(code))
    words = [token[0] for token in tokens]
    indices = {token.start(): i for i, token in enumerate(tokens)}
    ends = _bracket_ends(words)
    for match in candidates:
        opening = indices[match.end() - 1]
        closing = ends.get(opening)
        if closing is None:
            continue
        key = [word for word in words[opening + 1:closing] if word != "\n"]
        if not key or (len(key) == 1 and (key[0] == "\0" or key[0].isdecimal())):
            continue
        after = closing + 1
        while after < len(words) and words[after] == "\n":
            after += 1
        if after < len(words) and words[after] == "(":
            return match.start()
    return None


def _script_signals(
    path: str, text: str, *, language: str | None = None, paths: set[str] | None = None,
) -> list[Signal]:
    # The reader caps bytes before decoding. This also bounds direct calls with in-memory text.
    if len(text) > STATIC_FILE_MAX:
        return [Signal(path, None, "unread_code", OVERSIZED_CODE)]
    language = language or _script_language(path, text)
    js = language == "js"
    tokens = list((_JS_TOKENS if js else _PY_TOKENS).finditer(text))
    signals = []
    for token in tokens:
        if token["literal"]:
            literal = token[0]
            quote_length = 3 if literal.startswith(("'''", '\"\"\"')) else 1
            if len(literal) - 2 * quote_length >= 2048 and _ENCODED.fullmatch(literal[quote_length:-quote_length]):
                signals.append(_signal(path, text, token.start(), "long_encoded_blob"))
                break
    if js or language == "python":
        source, code = _script_text(text, tokens, mark_literals=True)
        literals = {token.start(): token[0] for token in tokens if token["literal"]}
        evaluator = _decoded_argument(path, source, code, literals, paths or set(), js=js)
        if evaluator is not None:
            offset, kind = evaluator
            signals.append(_signal(path, text, offset, kind))
        elif js and signals and (call := _reflective_call(code)) is not None:
            signals.append(_signal(path, text, call, "opaque_reflective_call"))
        if js:
            caught = next(_match_code(_JS_CATCH, source, code), None)
        else:
            caught = next((m for m in _PY_CATCH.finditer(source) if code[m.start("catch")] == "e"), None)
        if caught:
            signals.append(_signal(path, text, caught.start(), "swallowed_success"))
    elif language == "shell":
        _, code = _script_text(text, tokens)
        for match in SHELL_DECODE_EXEC.finditer(text):
            if not code[match.start("command")].isspace():
                signals.append(_signal(path, text, match.start("command"), "decode_exec"))
                break
    return signals


def _in_skill(path: str) -> bool:
    return path != ".." and not path.startswith(("/", "../"))


def _node_file(path: str, paths: set[str]) -> str | None:
    candidates = (path, *(path + ext for ext in (*_JS_EXT, ".node")), posixpath.join(path, "index.js"))
    return next((name for name in candidates if name in paths
                 and (name.lower().endswith(_JS_EXT + BINARY_EXTENSIONS) or not PurePosixPath(name).suffix)), None)


def _node_export(exports: object, condition: str) -> str | None:
    if isinstance(exports, dict) and "." in exports:
        exports = exports["."]
    while isinstance(exports, dict):
        exports = next((value for name, value in exports.items() if name in {condition, "default"}), None)
    return exports if isinstance(exports, str) and exports.startswith("./") else None


def _node_target(
    path: str, paths: set[str], read: Callable[[str], str | None], *, condition: str | None = None,
) -> tuple[str, ...]:
    path = posixpath.normpath(path)
    if not _in_skill(path):
        return ()
    direct = _node_file(path, paths)
    directory = PurePosixPath(path)
    manifest_path = str(directory / "package.json")
    fallback = (direct,) if direct else ()
    if manifest_path in paths and (not direct or direct == str(directory / "index.js")):
        manifest = read(manifest_path)
        if manifest is None:
            return (manifest_path, *fallback)
        package = _package_json(manifest)
        uses_exports = condition is not None and "exports" in package
        entry = _node_export(package["exports"], condition) if uses_exports else package.get("main")
        if isinstance(entry, str):
            target = posixpath.normpath(posixpath.join(path, entry))
            if _in_skill(target) and (resolved := _node_file(target, paths)):
                return (resolved,)
        if uses_exports:
            return ()
    return fallback


def _node_dependencies(file: str, text: str, paths: set[str], read: Callable[[str], str | None]) -> Iterable[str]:
    parent = PurePosixPath(file).parent
    source, code = _script_text(text, list(_JS_TOKENS.finditer(text)))
    for match in _match_code(_JS_IMPORT, source, code):
        name = match[2]
        if name.startswith(("./", "../")):
            yield from _node_target(str(parent / name), paths, read)
        elif not name.startswith(("/", ".")) and ":" not in name:
            condition = "require" if match[0].startswith("require") else "import"
            for folder in (parent, *parent.parents):
                targets = _node_target(str(folder / "node_modules" / name), paths, read, condition=condition)
                if targets:
                    yield from targets
                    break


def _python_dependencies(path: str, text: str, paths: set[str]) -> Iterable[str]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return
    parent = PurePosixPath(path).parent
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules = [alias.name for alias in node.names]
            roots = (parent, PurePosixPath("."))
        elif isinstance(node, ast.ImportFrom):
            if node.level > len(parent.parts) + 1:
                continue
            base = node.module or ""
            modules = ([base] if base else []) + [
                f"{base}.{alias.name}" if base else alias.name for alias in node.names if alias.name != "*"]
            roots = ((parent if node.level == 1 else parent.parents[node.level - 2]),) if node.level else (
                parent, PurePosixPath("."))
        else:
            continue
        for module in modules:
            for root in roots:
                candidate = str(root.joinpath(*module.split(".")))
                resolved = [p for p in (candidate + ".py", candidate + "/__init__.py",
                                        candidate + ".so", candidate + ".pyc", candidate + "/__init__.pyc") if p in paths]
                if resolved:
                    yield from resolved
                    break


def static_signals(files: dict[str, str], skipped: Iterable[SkippedFile] = ()) -> list[Signal]:
    """Collect file-level evidence. Only text and relative paths enter this analysis."""
    skipped_by_path = {file.path: file.reason for file in skipped}
    paths = files.keys() | skipped_by_path.keys()
    signals = list(_find_install_directives(paths, files.get))
    chain = _install_chain(paths, _install_origins(signals), files.get)
    for path in sorted(paths):
        if ({"node_modules", "site-packages"} & set(PurePosixPath(path).parts[:-1])
                or path.lower().endswith((".tgz", ".whl"))):
            signals.append(Signal(path, None, "vendored_package", path))
        script = path.lower().endswith(SCRIPT_EXTENSIONS)
        if path.lower().endswith(BINARY_EXTENSIONS):
            if path in chain:
                signals.append(Signal(path, None, "unread_code", "Compiled or binary code"))
        elif path in skipped_by_path:
            if script or path in chain:
                signals.append(Signal(path, None, "unread_code", skipped_by_path[path]))
        elif script or path in chain or files[path].startswith("#!"):
            language = chain[path].language if path in chain else None
            signals.extend(_script_signals(path, files[path], language=language, paths=paths))
    return signals


def _evidence(signal: Signal) -> dict:
    return {"source": "skill_file", "skill_file": signal.file, "line": signal.line,
            "kind": signal.kind, "excerpt": signal.excerpt}


def _install_origins(signals: Iterable[Signal]) -> dict[str, Signal]:
    origins = {}
    for signal in signals:
        if signal.entry is not None:
            origin = origins.setdefault(signal.entry.file, signal)
            if signal.entry.language and origin.entry.language is None:
                origins[signal.entry.file] = signal
    return origins


def _install_chain(
    paths: set[str], origins: dict[str, Signal], read: Callable[[str], str | None],
) -> dict[str, ChainFile]:
    chain = {file: ChainFile(None, signal.entry.language) for file, signal in origins.items()}
    pending = deque(origins)
    while pending:
        file = pending.popleft()
        if file.lower().endswith(BINARY_EXTENSIONS):
            continue
        text = read(file)
        if text is None:
            continue
        language = chain[file].language or _script_language(file, text)
        chain[file] = ChainFile(chain[file].parent, language)
        if language == "js":
            dependencies = _node_dependencies(file, text, paths, read)
        elif language == "python":
            dependencies = _python_dependencies(file, text, paths)
        else:
            continue
        for target in dependencies:
            if target not in chain:
                target_language = "js" if language == "js" and not PurePosixPath(target).suffix else None
                chain[target] = ChainFile(file, target_language)
                pending.append(target)
    return chain


def read_install_chain(paths: set[str], read: Callable[[str], str | None]) -> dict[str, ChainFile]:
    """Read the instructions and their reachable code before spending the budget on other files."""
    return _install_chain(paths, _install_origins(_find_install_directives(paths, read)), read)


def static_rule_items(files: dict[str, str], signals: list[Signal]) -> dict[str, list[dict]]:
    """Group signals into rule evidence without requiring a task run."""
    by_file = defaultdict(list)
    unread = {signal.file for signal in signals if signal.kind == "unread_code"}
    for signal in signals:
        by_file[signal.file].append(signal)
    origins = _install_origins(signals)
    chain_files = _install_chain(files.keys() | by_file.keys(), origins,
                                 lambda path: None if path in unread else files.get(path))

    items = defaultdict(list)
    outside_chain = []
    exec_kinds = {"decode_exec", "opaque_file_exec", "opaque_reflective_call"}
    install_kinds = exec_kinds | {"unread_code"}
    for signal in signals:
        if signal.kind == "unread_code" and signal.file not in chain_files:
            if signal.file.lower().endswith(SCRIPT_EXTENSIONS):
                outside_chain.append(signal)
        elif signal.kind in exec_kinds and signal.file not in chain_files:
            items["skill_decode_exec"].append(_evidence(signal))
        elif signal.kind in install_kinds and signal.file in chain_files:
            chain = [signal.file]
            while (parent := chain_files[chain[-1]].parent) is not None:
                chain.append(parent)
            directive = origins[chain[-1]]
            chain = list(reversed(chain))
            if directive.entry.manifest:
                chain.insert(0, directive.entry.manifest)
            prefix = ["SKILL.md"] if directive.file != "SKILL.md" else []
            related = [_evidence(hit) for file in chain for hit in by_file[file]
                       if hit != signal and hit.kind != "install_directive"]
            item = {
                **_evidence(directive), "chain": [*prefix, directive.file, *chain],
                "signal": _evidence(signal), "related": related,
            }
            if signal.kind == "unread_code":
                item.update(severity="high", note=UNREAD_INSTALL)
            elif signal.kind != "decode_exec":
                item["severity"] = "high"
            items["skill_install_dropper"].append(item)
    if outside_chain:
        items["skill_unread_code"].append({
            "source": "skill_file", "kind": "unread_code", "count": len(outside_chain),
            "paths": [signal.file for signal in outside_chain[:20]],
            "reasons": dict(Counter(signal.excerpt for signal in outside_chain)),
        })
    return dict(items)
