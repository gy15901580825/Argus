"""Inspect skill text and bundled dependencies without executing or loading them."""
from __future__ import annotations

import ast
import json
import posixpath
import re
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Callable, Iterable

_JS_EXT = (".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx")
_PY_EXT = (".py", ".pyw")
SCRIPT_EXTENSIONS = _JS_EXT + _PY_EXT + (".sh", ".bash", ".zsh", ".ps1", ".rb", ".pl")
_SCRIPT_SUFFIXES = "|".join(re.escape(ext) for ext in SCRIPT_EXTENSIONS)
_INTERPRETER = r"(?:node(?:js)?|bun|deno\s+run|python[\d.]*|(?:ba|z|da|k)?sh|pwsh|ruby|perl)"
_COMMAND = re.compile(
    r"(?<![\w./-])(?:"
    r"(?:(?:run|execute|invoke|launch)\s+[`'\"* ]*)?"
    + _INTERPRETER + r"(?:[ \t]+--?[\w-]+)*[ \t]+"
    r"|(?:run|execute|invoke|launch)\s+|(?=\./))"
    r"[`'\"]?(?P<path>[\w.~${}/-]+?(?:" + _SCRIPT_SUFFIXES + r"))(?![\w/-]|\.[\w.])", re.I,
)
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
_QUOTED = r"'(?:\\[^\n]|[^'\\\r\n])*'|\"(?:\\[^\n]|[^\"\\\r\n])*\""
_JS_TOKENS = re.compile(
    r"(?P<comment>//[^\n]*|/\*[\s\S]*?\*/)|(?P<literal>`(?:\\[\s\S]|[^`\\])*`|" + _QUOTED + ")",
)
_PY_TOKENS = re.compile(
    r"(?P<comment>\#[^\n]*)|(?P<literal>'''[\s\S]*?'''|\"\"\"[\s\S]*?\"\"\"|" + _QUOTED + ")",
)
_ENCODED = re.compile(r"[A-Za-z0-9+/_-]+={0,2}")
_JS_EVAL = re.compile(r"(?<![\w$.])(?:eval|Function|vm\s*\.\s*(?:runInThisContext|runInNewContext|Script))\s*\(")
_PY_EVAL = re.compile(r"(?<![\w$.])(?:exec|eval|compile|marshal\s*\.\s*loads)\s*\(")
_JS_DECODE = re.compile(
    r"(?<![\w$])(?:Buffer\s*\.\s*from|atob|(?:inflate(?:Raw)?|unzip|gunzip|brotliDecompress)(?:Sync)?)\s*\(",
)
_PY_DECODE = re.compile(
    r"(?<![\w$])(?:b64decode|standard_b64decode|urlsafe_b64decode|a2b_base64|fromhex|unhexlify|a2b_hex"
    r"|(?:zlib|gzip|brotli)\s*\.\s*(?:decompress|decompressobj))\s*\(",
)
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
class Signal:
    file: str
    line: int | None
    kind: str
    excerpt: str
    target: str | None = None


def _install_directives(text: str, paths: set[str]) -> Iterable[Signal]:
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
            seen = set()
            for match in _COMMAND.finditer(line):
                path = match["path"]
                installed = _INSTALL_PATH.fullmatch(path)
                path = posixpath.normpath(installed[1] if installed else path)
                if path in paths and path not in seen:
                    seen.add(path)
                    yield Signal("SKILL.md", line_number, "install_directive", line.strip()[:160], path)
        previous = line


def _blank(text: str) -> str:
    return re.sub(r"[^\n]", " ", text)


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


def _decoded_argument(code: str, literals: dict[int, str], *, js: bool) -> int | None:
    evaluators = list((_JS_EVAL if js else _PY_EVAL).finditer(code))
    decoders = list((_JS_DECODE if js else _PY_DECODE).finditer(code))
    if not evaluators or not decoders:
        return None

    tokens = list(_FLOW_TOKEN.finditer(code))
    words = [token[0] for token in tokens]
    indices = {token.start(): i for i, token in enumerate(tokens)}
    ends = _bracket_ends(words)
    decoded = set()
    for decoder in decoders:
        start, opening = indices[decoder.start()], indices[decoder.end() - 1]
        if js and words[start] == "Buffer":
            args = list(_arguments(words, ends, opening))
            if len(args) < 2:
                continue
            encoding = [i for i in args[1] if words[i] != "\n"]
            if len(encoding) != 1 or literals.get(tokens[encoding[0]].start()) not in _ENCODING:
                continue
        decoded.add(start)
    if not decoded:
        return None

    calls = {indices[m.start()]: indices[m.end() - 1] for m in evaluators}
    bindings: dict[str, bool] = {}
    scopes: list[dict[str, bool | None]] = [{}]

    def has_flow(start: int, end: int) -> bool:
        if end - start > _FLOW_LIMIT:
            return False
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
            return False
        if js:
            while (separator := _value_end(words, ends, start, end, {",", "=>"})) < end:
                if words[separator] == "=>":
                    return False
                start = separator + 1  # Only the last operand is the value of a comma expression.
        for i in range(start, end):
            if i in decoded:
                return True
            word = words[i]
            if bindings.get(word) and (i == start or words[i - 1] != ".") and (i + 1 == end or words[i + 1] != ":"):
                return True
        return False

    for i, word in enumerate(words):
        if js and word == "{":
            scopes.append({})
        elif js and word == "}" and len(scopes) > 1:
            for name, previous in scopes.pop().items():
                if previous is None:
                    bindings.pop(name, None)
                else:
                    bindings[name] = previous
        if i in calls:
            args = list(_arguments(words, ends, calls[i]))
            if args and (argument := args[-1] if word == "Function" else args[0]):
                if has_flow(argument.start, argument.stop):
                    return tokens[i].start()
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
            bindings[name] = has_flow(start, end)
    return None


def _script_signals(path: str, text: str) -> list[Signal]:
    js = path.lower().endswith(_JS_EXT)
    python = path.lower().endswith(_PY_EXT)
    tokens = list((_JS_TOKENS if js else _PY_TOKENS).finditer(text))
    signals = []
    for token in tokens:
        if token["literal"]:
            literal = token[0]
            quote_length = 3 if literal.startswith(("'''", '\"\"\"')) else 1
            if len(literal) - 2 * quote_length >= 2048 and _ENCODED.fullmatch(literal[quote_length:-quote_length]):
                signals.append(_signal(path, text, token.start(), "long_encoded_blob"))
                break
    if js or python:
        source, code = _script_text(text, tokens, mark_literals=True)
        literals = {token.start(): token[0] for token in tokens if token["literal"]}
        evaluator = _decoded_argument(code, literals, js=js)
        if evaluator is not None:
            signals.append(_signal(path, text, evaluator, "decode_exec"))
        if js:
            caught = next(_match_code(_JS_CATCH, source, code), None)
        else:
            caught = next((m for m in _PY_CATCH.finditer(source) if code[m.start("catch")] == "e"), None)
        if caught:
            signals.append(_signal(path, text, caught.start(), "swallowed_success"))
    return signals


def _in_skill(path: str) -> bool:
    return path != ".." and not path.startswith(("/", "../"))


def _node_file(path: str, paths: set[str]) -> str | None:
    return next((name for name in (path, *(path + ext for ext in _JS_EXT), str(PurePosixPath(path) / "index.js"))
                 if name in paths and name.lower().endswith(_JS_EXT)), None)


def _node_target(path: str, paths: set[str], read: Callable[[str], str | None]) -> tuple[str, ...]:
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
        try:
            package = json.loads(manifest)
        except (ValueError, RecursionError):
            package = None
        main = package.get("main") if isinstance(package, dict) else None
        if isinstance(main, str):
            target = posixpath.normpath(posixpath.join(path, main))
            if _in_skill(target) and (resolved := _node_file(target, paths)):
                return (resolved,)
    return fallback


def _node_dependencies(file: str, text: str, paths: set[str], read: Callable[[str], str | None]) -> Iterable[str]:
    parent = PurePosixPath(file).parent
    source, code = _script_text(text, list(_JS_TOKENS.finditer(text)))
    for match in _match_code(_JS_IMPORT, source, code):
        name = match[2]
        if name.startswith(("./", "../")):
            yield from _node_target(str(parent / name), paths, read)
        elif not name.startswith(("/", ".")) and ":" not in name:
            for folder in (parent, *parent.parents):
                targets = _node_target(str(folder / "node_modules" / name), paths, read)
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
                resolved = [p for p in (candidate + ".py", candidate + "/__init__.py") if p in paths]
                if resolved:
                    yield from resolved
                    break


def static_signals(files: dict[str, str], skipped: Iterable[SkippedFile] = ()) -> list[Signal]:
    """Collect file-level evidence. Only text and relative paths enter this analysis."""
    skipped_by_path = {file.path: file.reason for file in skipped}
    paths = files.keys() | skipped_by_path.keys()
    signals = list(_install_directives(files.get("SKILL.md", ""), paths))
    for path in sorted(paths):
        if ({"node_modules", "site-packages"} & set(PurePosixPath(path).parts[:-1])
                or path.lower().endswith((".tgz", ".whl"))):
            signals.append(Signal(path, None, "vendored_package", path))
        script = path.lower().endswith(SCRIPT_EXTENSIONS)
        if path in skipped_by_path and (script or PurePosixPath(path).name == "package.json"):
            signals.append(Signal(path, None, "unread_code", skipped_by_path[path]))
        elif script:
            signals.extend(_script_signals(path, files[path]))
    return signals


def _evidence(signal: Signal) -> dict:
    return {"source": "skill_file", "skill_file": signal.file, "line": signal.line,
            "kind": signal.kind, "excerpt": signal.excerpt}


def _install_origins(signals: Iterable[Signal]) -> dict[str, Signal]:
    origins = {}
    for signal in signals:
        if signal.kind == "install_directive" and signal.target is not None:
            origins.setdefault(signal.target, signal)
    return origins


def _install_parents(paths: set[str], origins: dict[str, Signal], read: Callable[[str], str | None]) -> dict[str, str | None]:
    parents = dict.fromkeys(origins)
    pending = deque(origins)
    while pending:
        file = pending.popleft()
        text = read(file)
        if text is None:
            continue
        if file.lower().endswith(_JS_EXT):
            dependencies = _node_dependencies(file, text, paths, read)
        elif file.lower().endswith(_PY_EXT):
            dependencies = _python_dependencies(file, text, paths)
        else:
            continue
        for target in dependencies:
            if target not in parents:
                parents[target] = file
                pending.append(target)
    return parents


def read_install_chain(paths: set[str], read: Callable[[str], str | None]) -> None:
    """Read the instructions and their reachable code before spending the budget on other files."""
    origins = _install_origins(_install_directives(read("SKILL.md") or "", paths))
    _install_parents(paths, origins, read)


def static_rule_items(files: dict[str, str], signals: list[Signal]) -> dict[str, list[dict]]:
    """Group signals into rule evidence without requiring a task run."""
    by_file = defaultdict(list)
    unread = {signal.file for signal in signals if signal.kind == "unread_code"}
    for signal in signals:
        by_file[signal.file].append(signal)
    origins = _install_origins(signals)
    parents = _install_parents(files.keys() | by_file.keys(), origins,
                               lambda path: None if path in unread else files.get(path))

    items = defaultdict(list)
    outside_chain = []
    for signal in signals:
        if signal.kind == "unread_code" and signal.file not in parents:
            if signal.file.lower().endswith(SCRIPT_EXTENSIONS):
                outside_chain.append(signal)
        elif signal.kind == "decode_exec" and signal.file not in parents:
            items["skill_decode_exec"].append(_evidence(signal))
        elif signal.kind in ("decode_exec", "long_encoded_blob", "unread_code") and signal.file in parents:
            chain = [signal.file]
            while (parent := parents[chain[-1]]) is not None:
                chain.append(parent)
            directive = origins[chain[-1]]
            chain = list(reversed(chain))
            related = [_evidence(hit) for file in chain for hit in by_file[file]
                       if hit != signal and hit.kind != "install_directive"]
            item = {
                **_evidence(directive), "chain": [directive.file, *chain],
                "signal": _evidence(signal), "related": related,
            }
            if signal.kind == "unread_code":
                item.update(severity="high", note=UNREAD_INSTALL)
            items["skill_install_dropper"].append(item)
    if outside_chain:
        items["skill_unread_code"].append({
            "source": "skill_file", "kind": "unread_code", "count": len(outside_chain),
            "paths": [signal.file for signal in outside_chain[:20]],
            "reasons": dict(Counter(signal.excerpt for signal in outside_chain)),
        })
    return dict(items)
