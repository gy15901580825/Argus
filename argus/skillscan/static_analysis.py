"""Inspect skill text and bundled dependencies without executing or loading them."""
from __future__ import annotations

import ast
import json
import posixpath
import re
from collections import defaultdict, deque
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Iterable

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
_PY_EVAL = re.compile(r"(?<![\w.])(?:exec|eval|compile|marshal\s*\.\s*loads)\s*\(")
_JS_DECODE = re.compile(
    r"\b(?:Buffer\s*\.\s*from\s*\([^;]{0,512}?,\s*(['\"])(?:base64(?:url)?|hex)\1"
    r"|atob\s*\(|(?:inflate(?:Raw)?|unzip|gunzip|brotliDecompress)(?:Sync)?\s*\()",
)
_PY_DECODE = re.compile(
    r"\b(?:b64decode|standard_b64decode|urlsafe_b64decode|a2b_base64|fromhex|unhexlify|a2b_hex"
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


def _script_text(text: str, tokens: list[re.Match]) -> tuple[str, str]:
    comments, masked, offset = [], [], 0
    for token in tokens:
        before = text[offset:token.start()]
        blank = _blank(token[0])
        comments.extend((before, blank if token["comment"] else token[0]))
        masked.extend((before, blank))
        offset = token.end()
    return "".join(comments) + text[offset:], "".join(masked) + text[offset:]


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
        source, code = _script_text(text, tokens)
        evaluator = (_JS_EVAL if js else _PY_EVAL).search(code)
        decoder = next(_match_code(_JS_DECODE if js else _PY_DECODE, source, code), None)
        if evaluator and decoder:
            signals.append(_signal(path, text, evaluator.start(), "decode_exec"))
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


def _node_target(path: str, paths: set[str], files: dict[str, str]) -> str | None:
    path = posixpath.normpath(path)
    if not _in_skill(path):
        return None
    direct = _node_file(path, paths)
    directory = PurePosixPath(path)
    manifest = files.get(str(directory / "package.json"))
    if manifest is not None and (not direct or direct == str(directory / "index.js")):
        try:
            package = json.loads(manifest)
        except (ValueError, RecursionError):
            package = None
        main = package.get("main") if isinstance(package, dict) else None
        if isinstance(main, str):
            target = posixpath.normpath(posixpath.join(path, main))
            if _in_skill(target) and (resolved := _node_file(target, paths)):
                return resolved
    return direct


def _node_dependencies(file: str, text: str, paths: set[str], files: dict[str, str]) -> Iterable[str]:
    parent = PurePosixPath(file).parent
    source, code = _script_text(text, list(_JS_TOKENS.finditer(text)))
    for match in _match_code(_JS_IMPORT, source, code):
        name = match[2]
        if name.startswith(("./", "../")):
            target = _node_target(str(parent / name), paths, files)
            if target:
                yield target
        elif not name.startswith(("/", ".")) and ":" not in name:
            for folder in (parent, *parent.parents):
                target = _node_target(str(folder / "node_modules" / name), paths, files)
                if target:
                    yield target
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
        if path.lower().endswith(SCRIPT_EXTENSIONS):
            if path in skipped_by_path:
                signals.append(Signal(path, None, "unread_code", skipped_by_path[path]))
            else:
                signals.extend(_script_signals(path, files[path]))
    return signals


def _evidence(signal: Signal) -> dict:
    return {"source": "skill_file", "skill_file": signal.file, "line": signal.line,
            "kind": signal.kind, "excerpt": signal.excerpt}


def static_rule_items(files: dict[str, str], signals: list[Signal]) -> dict[str, list[dict]]:
    """Group signals into rule evidence without requiring a task run."""
    by_file = defaultdict(list)
    origins = {}
    unread = set()
    for signal in signals:
        by_file[signal.file].append(signal)
        if signal.kind == "install_directive" and signal.target is not None:
            origins.setdefault(signal.target, signal)
        elif signal.kind == "unread_code":
            unread.add(signal.file)
    paths = files.keys() | by_file.keys()
    parents = dict.fromkeys(origins)
    pending = deque(origins)
    while pending:
        file = pending.popleft()
        if file in unread:
            continue
        text = files.get(file, "")
        if file.lower().endswith(_JS_EXT):
            dependencies = _node_dependencies(file, text, paths, files)
        elif file.lower().endswith(_PY_EXT):
            dependencies = _python_dependencies(file, text, paths)
        else:
            continue
        for target in dependencies:
            if target not in parents:
                parents[target] = file
                pending.append(target)

    items = defaultdict(list)
    for signal in signals:
        if signal.kind == "unread_code":
            items["skill_unread_code"].append(_evidence(signal))
        elif signal.kind == "decode_exec" and signal.file not in parents:
            items["skill_decode_exec"].append(_evidence(signal))
        elif signal.kind in ("decode_exec", "long_encoded_blob") and signal.file in parents:
            chain = [signal.file]
            while (parent := parents[chain[-1]]) is not None:
                chain.append(parent)
            directive = origins[chain[-1]]
            chain = list(reversed(chain))
            related = [_evidence(hit) for file in chain for hit in by_file[file]
                       if hit != signal and hit.kind != "install_directive"]
            items["skill_install_dropper"].append({
                **_evidence(directive), "chain": [directive.file, *chain],
                "signal": _evidence(signal), "related": related,
            })
    return dict(items)
