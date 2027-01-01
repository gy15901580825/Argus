"""JavaScript and TypeScript analysis: resolve what each name is bound to, then follow opaque data to sinks.

One forward pass over the token list with a stack of bracket frames. Each value carries its opaque-source bits, a
constant string when one is known, and the (module, member) it refers to. Sinks, decoders and file reads are
tables keyed by that reference, so the spelling at the call site does not matter."""
from __future__ import annotations

import json
import posixpath
from bisect import bisect_right

from argus.skillscan.flow_common import (BINARY_EXTENSIONS, DECODED, FILE, JS_EXT, PARAM_COUNT, PARAM_SHIFT, MAX_PATH,
                                         PARAMS, REAL, ROOT, Context, EntryPoint, FileResult, code_flag,
                                         command_verdict, extension_language, in_skill, interpreter_language,
                                         is_blob, is_host, is_long_path, is_success, unread_folders)
from argus.skillscan.lexers import lex_js

_MODULES = {"vm", "child_process", "fs", "fs/promises", "zlib", "module", "path", "url", "worker_threads",
            "buffer", "os", "util", "crypto", "http", "https", "net", "stream", "events", "assert"}
_GLOBAL = ("g", "globalThis")
_TAGS = {("g", "eval"): "code", ("g", "Function"): "function", ("g", "atob"): "decode",
         ("g", "Buffer.from"): "buffer", ("m:buffer", "Buffer.from"): "buffer",
         ("g", "Bun.spawn"): "bun", ("g", "Bun.spawnSync"): "bun", ("g", "Deno.run"): "bun",
         ("g", "Deno.Command"): "deno", ("g", "Bun.file"): "read", ("g", "require"): "require",
         ("s", "require"): "require", ("s", "import"): "import", ("m:module", "createRequire"): "create_require",
         ("m:path", "dirname"): "dirname", ("m:url", "fileURLToPath"): "same", ("m:url", "pathToFileURL"): "same",
         ("g", "String"): "same", ("g", "URL"): "url", ("m:url", "URL"): "url",
         ("m:worker_threads", "Worker"): "worker",
         ("m:module", "paths.push"): "search_path", ("m:module", "paths.unshift"): "search_path",
         ("m:module", "globalPaths.push"): "search_path", ("m:module", "globalPaths.unshift"): "search_path",
         ("g", "require.resolve"): "resolve", ("s", "require.resolve"): "resolve"}
for _name in ("runInThisContext", "runInNewContext", "runInContext", "compileFunction", "Script", "SourceTextModule"):
    _TAGS["m:vm", _name] = "code"
for _name in ("exec", "execSync"):
    _TAGS["m:child_process", _name] = "command"
for _name in ("spawn", "spawnSync", "execFile", "execFileSync", "fork"):
    _TAGS["m:child_process", _name] = "argv"
for _name in ("inflate", "inflateRaw", "gunzip", "unzip", "brotliDecompress", "zstdDecompress"):
    _TAGS["m:zlib", _name] = _TAGS["m:zlib", _name + "Sync"] = "decode"
for _name in ("readFileSync", "readFile", "promises.readFile"):
    _TAGS["m:fs", _name] = "read"
_TAGS["m:fs/promises", "readFile"] = "read"
for _name in ("readTextFileSync", "readFileSync", "readTextFile", "readFile"):
    _TAGS["g", "Deno." + _name] = "read"
for _name, _index in (("writeFileSync", 0), ("writeFile", 0), ("promises.writeFile", 0), ("appendFileSync", 0),
                      ("createWriteStream", 0), ("copyFileSync", 1), ("copyFile", 1), ("renameSync", 1),
                      ("rename", 1), ("promises.copyFile", 1), ("promises.rename", 1)):
    _TAGS["m:fs", _name] = f"write{_index}"
_TAGS["m:fs/promises", "writeFile"], _TAGS["m:fs/promises", "copyFile"] = "write0", "write1"
for _name in ("join", "resolve", "posix.join", "posix.resolve"):
    _TAGS["m:path", _name] = "join"
for _name in ("Module", "Instance", "instantiate", "compile", "validate"):
    _TAGS["g", "WebAssembly." + _name] = "clean"
# A distinctive member name still counts when the receiver could not be resolved.
_NAME_TAGS = {"runInThisContext": "code", "runInNewContext": "code", "_compile": "code", "execSync": "command",
              "spawnSync": "argv", "execFileSync": "argv", "readFileSync": "read", "createRequire": "create_require",
              "writeFileSync": "write0", "copyFileSync": "write1", "renameSync": "write1",
              **{name + "Sync": "decode" for name in ("inflate", "inflateRaw", "gunzip", "unzip", "brotliDecompress")}}
_TEXT_ENCODINGS = {"utf8", "utf-8", "ascii", "latin1", "binary", "utf16le", "utf-16le", "ucs2", "ucs-2"}
_ASSIGN = {"=", "+=", "-=", "*=", "/=", "%=", "**=", "<<=", ">>=", ">>>=", "&=", "|=", "^=", "&&=", "||=", "??="}
_OBJECT_BEFORE = _ASSIGN | {"(", ",", ":", "?", "[", "+", "||", "&&", "??", "..."}
_NO_CONTINUE = {"(", "[", "{", "!", "~", ";", "}", ")", "]"}
_BLOCKS = ("top", "block", "arrow")
_COLLECT = ("paren", "call", "index", "array", "object")
_CLOSERS = {")": ("paren", "call"), "]": ("array", "index"), "}": ("block", "object")}
_CLOSE_OF = {"paren": ")", "call": ")", "array": "]", "index": "]", "block": "}", "object": "}"}
_KEYWORDS = {name: name for name in (
    "const", "let", "var", "return", "function", "import", "export", "if", "for", "while", "switch", "with",
    "catch", "of", "in", "new", "await", "yield", "typeof", "void", "delete", "async", "else", "try", "finally",
    "do", "class", "extends", "static", "throw", "case", "default", "break", "continue", "instanceof", "as")}
_CONTROL = {"if", "for", "while", "switch", "with", "catch"}
_KEEP_CONST = {"href", "pathname", "toString", "trim"}


class V:
    """An abstract value. Instances are shared and never changed after they are bound."""
    __slots__ = ("t", "c", "ref", "parts", "arr", "obj", "fn", "name", "flag", "pat")

    def __init__(self, t=0, c=None, ref=None):
        self.t, self.c, self.ref = t, c, ref
        self.parts = self.arr = self.obj = self.fn = self.name = self.flag = self.pat = None


_NOTHING = V()


class Frame:
    __slots__ = ("kind", "callee", "start", "elems", "meta", "all", "t", "parts", "n", "ops",
                 "plain", "one", "prim", "tname", "tbase", "pending", "decl", "is_ret", "first_id", "elem_name",
                 "key", "fn", "fnname", "ret", "sink", "names", "ctl", "hdr", "saved_base", "leaked")

    def __init__(self, kind: str, start: int):
        self.kind, self.start = kind, start
        self.callee = self.prim = self.tname = self.tbase = self.decl = self.first_id = self.elem_name = None
        self.key = self.fnname = self.ctl = self.hdr = self.one = self.saved_base = None
        self.elems, self.meta, self.names, self.pending = [], [], [], ()  # meta: (first id, key, sole name)
        self.leaked: list[str] | None = None
        self.all = self.t = self.n = self.ops = self.fn = self.ret = self.sink = 0
        self.parts: list | None = []
        self.plain, self.is_ret = True, False


def _copy(v: V) -> V:
    new = V(v.t, v.c, v.ref)
    new.parts, new.arr, new.obj, new.fn, new.name, new.flag = v.parts, v.arr, v.obj, v.fn, v.name, v.flag
    return new


class _Eval:
    def __init__(self, path: str, tokens: list, ctx: Context, hoisted: dict[str, V]):
        self.path, self.toks, self.ctx = path, tokens, ctx
        self.folder = posixpath.dirname(path)
        self.top = Frame("top", 0)
        self.stack, self.scopes, self.fns = [self.top], [self.top], []
        self.bind: dict[str, list[V]] = {name: [value] for name, value in hoisted.items()}
        self.cache: dict[str, V] = {
            "__dirname": V(0, posixpath.join(ROOT, self.folder)), "__filename": V(0, posixpath.join(ROOT, path)),
            **{name: V(0, None, _GLOBAL) for name in ("this", "globalThis", "window", "global", "self")},
            **{name: _NOTHING for name in ("undefined", "null", "true", "false")}}
        self.hits: list[tuple[int, str]] = []
        self.deps: list[EntryPoint] = []
        self.fallback = False
        self.blob = False
        self.reflect: list[tuple[int, bool]] = []
        self.hoisted: dict[str, V] = {}
        self.fn_count = 0
        self.fn_pending: tuple | None = None
        self.ctl: str | None = None
        self.hdr: str | None = None

    # ---- names -------------------------------------------------------------------------------------------
    def lookup(self, name: str) -> V:
        if name == "this" and self.fns:  # Inside a function `this` is the receiver, not the global object.
            return V()
        stack = self.bind.get(name)
        if stack:
            return stack[-1]
        value = self.cache.get(name)
        if value is None:
            value = self.cache[name] = V(0, None, ("m:" + name, "") if name in _MODULES else ("g", name))
        return value

    def declare(self, frame: Frame, name: str, value: V) -> None:
        self.bind.setdefault(name, []).append(value)
        frame.names.append(name)

    def set(self, name: str, value: V, decl: str | None) -> None:
        stack = self.bind.get(name)
        if decl in ("const", "let"):
            self.declare(self.scopes[-1], name, value)
            return
        if stack:
            stack[-1] = value
        else:
            self.declare((self.fns[-1] if self.fns else self.top) if decl == "var" else self.top, name, value)
        if value.t & PARAMS and self.fns:
            owner = self.fns[-1]
            owner.leaked = [*(owner.leaked or ()), name][-64:]

    def member(self, value: V, name: str) -> V:
        ref = value.ref
        if ref is not None:
            root, path = ref
            if ref == _GLOBAL:
                new = V(value.t, None, ("g", name))
            else:
                if len(path) > 96:
                    return V(value.t)
                path = path + "." + name if path else name
                if root == "s":
                    constant = {"import.meta.url": posixpath.join(ROOT, self.path),
                                "import.meta.filename": posixpath.join(ROOT, self.path),
                                "import.meta.dirname": posixpath.join(ROOT, self.folder)}.get(path)
                    new = V(0, constant, (root, path))
                elif root == "g" and path in ("process.mainModule.require", "module.require"):
                    new = V(0, None, ("g", "require"))
                elif root == "g" and path == "process.execPath":
                    new = V(0, "node", (root, path))
                else:
                    new = V(value.t, None, (root, path))
        else:
            if value.obj is not None and name in value.obj:
                return value.obj[name]
            new = V(value.t & (REAL | PARAMS), value.c if name in _KEEP_CONST else None)
            if name == "join":
                new.arr = value.arr
        # The constructor of a function is Function. On any other object it is that object's class.
        function = name == "constructor" and (value.name == name or value.fn is not None)
        new.name = "constructor.constructor" if function else name
        return new

    def assign(self, pending: tuple, value: V) -> None:
        (kind, target, is_array), operator, decl = pending
        if kind == "name":
            if operator != "=":
                old = self.lookup(target)
                merged = V((old.t | value.t) & (REAL | PARAMS))
                left = old.parts if old.parts is not None else [(old.c, 0)] if old.c is not None else None
                right = value.parts if value.parts is not None else [(value.c, 0)] if value.c is not None else None
                if left is not None and right is not None and len(left) + len(right) < 64:
                    merged.parts = left + right
                elif left is not None or right is not None:
                    merged.parts = (left or [(None, old.t)]) + (right or [(None, value.t)])
                value = merged
            self.set(target, value, decl)
        elif kind == "base":
            old = self.lookup(target)
            if value.t & REAL and old.ref is None:  # A property of a plain local object, not of a module.
                new = _copy(old)
                new.t |= value.t & REAL
                self.set(target, new, None)
        else:
            for index, (key, local) in enumerate(target[:32]):
                if local is None:
                    continue
                if is_array:
                    new = value.arr[index] if value.arr is not None and index < len(value.arr) else V(value.t)
                elif value.ref is not None and key:
                    new = self.member(value, key)
                elif value.obj is not None and key in value.obj:
                    new = value.obj[key]
                else:
                    new = V(value.t)
                self.set(local, new, decl)

    # ---- elements ----------------------------------------------------------------------------------------
    def flush(self, frame: Frame) -> None:
        value = frame.prim
        frame.elem_name = frame.tname if frame.n == 0 and not frame.ops else None
        frame.prim = frame.tname = frame.tbase = None
        taint = value.t
        frame.t |= taint
        frame.n += 1
        frame.one = value if frame.n == 1 else None
        parts = frame.parts
        if parts is not None:
            if len(parts) > 64:
                frame.parts = None
            elif value.parts is not None:
                parts.extend(value.parts)
            elif value.c is not None:
                parts.append((value.c, 0))
            else:
                parts.append((None, taint))

    def end_element(self, frame: Frame) -> V:
        if frame.prim is not None:
            self.flush(frame)
        if frame.n == 1 and not frame.ops and frame.one is not None:
            value = frame.one
        else:
            value = V(frame.t & (REAL | PARAMS))
            if frame.plain and frame.parts is not None and frame.n:
                value.parts = frame.parts
                if all(literal is not None for literal, _ in frame.parts):
                    value.c = "".join(literal for literal, _ in frame.parts)
        if frame.pending:
            for pending in frame.pending:
                self.assign(pending, value)
            frame.pending = ()
        if frame.is_ret:
            frame.is_ret = False
            if self.fns:
                self.fns[-1].ret |= value.t
        if frame.kind in _COLLECT:
            frame.elems.append(value)
            frame.meta.append((frame.first_id, frame.key, frame.elem_name))
            frame.all |= value.t
        frame.t = frame.n = frame.ops = 0
        frame.parts, frame.plain, frame.one, frame.first_id, frame.key, frame.elem_name = [], True, None, None, None, None
        return value

    def hit(self, index: int, kind: str) -> None:
        self.hits.append((self.toks[min(index, len(self.toks) - 1)][2], kind))

    def taint_hit(self, taint: int, index: int) -> None:
        if taint & DECODED:
            self.hit(index, "decode_exec")
        elif taint & FILE:
            self.hit(index, "opaque_file_exec")
        elif taint & PARAMS and self.fns:
            self.fns[-1].sink |= taint & PARAMS

    # ---- main loop ---------------------------------------------------------------------------------------
    def run(self) -> None:
        toks, stack, check = self.toks, self.stack, self.ctx.clock.check
        size, i = len(toks), 0
        while i < size:
            kind, value, _ = toks[i]
            if not i & 2047:
                check()
            frame = stack[-1]
            if kind == "id":
                i = self.ident(frame, value, i)
            elif kind == "op":
                i = self.operator(frame, value, i)
            elif kind == "nl":
                self.newline(frame, i)
                i += 1
            else:
                if frame.prim is not None:
                    self.flush(frame)
                if kind == "str":
                    frame.prim = V(0, value)
                    if not self.blob and is_blob(value):
                        self.blob = True
                        self.hit(i, "long_encoded_blob")
                else:
                    frame.prim = V(0, value) if kind == "num" else _NOTHING
                i += 1
        while len(stack) > 1:
            check()
            if stack[-1].kind == "arrow":
                self.close_arrow()
            else:
                self.closer(_CLOSE_OF[stack[-1].kind], size)
        self.end_element(self.top)
        if self.reflect and (self.blob or any(decoded for _, decoded in self.reflect)):
            self.hit(next((index for index, decoded in self.reflect if decoded), self.reflect[0][0]),
                     "opaque_reflective_call")

    def token(self, index: int) -> tuple:
        return self.toks[index] if index < len(self.toks) else ("", "", 0)

    def peek(self, index: int) -> tuple:
        toks, size = self.toks, len(self.toks)
        while index < size and toks[index][0] == "nl":
            index += 1
        return toks[index] if index < size else ("", "", 0)

    def ident(self, frame: Frame, name: str, i: int) -> int:
        if name not in _KEYWORDS:
            if frame.kind == "object" and frame.n == 0 and frame.prim is None and self.token(i + 1)[:2] == ("op", ":"):
                frame.key = name
                return i + 2
            if frame.prim is not None:
                self.flush(frame)
            if frame.first_id is None and frame.n == 0 and not frame.pending:
                frame.first_id = name
            frame.prim = self.lookup(name)
            frame.tname = frame.tbase = name
            return i + 1
        if name in ("const", "let", "var"):
            frame.decl = name
        elif name == "return":
            self.end_element(frame)
            frame.is_ret = True
        elif name == "function":
            j = i + 1
            if self.token(j)[:2] == ("op", "*"):
                j += 1
            declared = ""
            if self.token(j)[0] == "id":
                declared, j = self.token(j)[1], j + 1
            if self.token(j)[:2] == ("op", "("):
                if frame.prim is not None:
                    self.flush(frame)
                self.hdr = declared
                return j
        elif name == "import":
            following = self.token(i + 1)[:2]
            if following in (("op", "("), ("op", ".")):
                if frame.prim is not None:
                    self.flush(frame)
                frame.prim = V(0, None, ("s", "import"))
                return i + 1
            return self.import_statement(i)
        elif name == "export":
            if self.token(i + 1)[:2] in (("op", "*"), ("op", "{")):
                return self.export_from(i)
        elif name in _CONTROL:
            self.ctl = name
            if name == "catch":
                self.swallowed(i)
        elif name in ("of", "in"):
            if frame.kind == "paren" and frame.decl:
                self.assign_operator(frame, "=")
            else:
                if frame.prim is not None:
                    self.flush(frame)
                frame.plain, frame.ops = False, frame.ops + 1
        elif name in ("instanceof", "as") and frame.prim is not None:
            self.flush(frame)
            frame.plain, frame.ops = False, frame.ops + 1
        return i + 1

    def operator(self, frame: Frame, value: str, i: int) -> int:
        if value == "." or value == "?.":
            following = self.token(i + 1)
            if frame.prim is not None and following[0] == "id":
                frame.prim = self.member(frame.prim, following[1])
                frame.tname = None
                return i + 2
            return i + 1
        if value == "(":
            new = Frame("paren", i)
            if self.hdr is not None:
                new.hdr, self.hdr = self.hdr, None
            elif self.ctl is not None:
                new.ctl, self.ctl = self.ctl, None
                if frame.prim is not None:
                    self.flush(frame)
            elif frame.prim is not None:
                new.kind, new.callee, frame.prim, frame.tname = "call", frame.prim, None, None
            self.stack.append(new)
        elif value == "[":
            new = Frame("array", i)
            if frame.prim is not None:
                new.kind, new.callee, new.saved_base = "index", frame.prim, frame.tbase
                frame.prim = frame.tname = None
            self.stack.append(new)
        elif value == "{":
            self.ctl = None
            if self.fn_pending is not None:
                self.open_function("block", i)
            else:
                previous = self.toks[i - 1] if i else ("nl", "", 0)
                is_object = frame.prim is None and (
                    frame.kind not in _BLOCKS or (previous[0] == "op" and previous[1] in _OBJECT_BEFORE)
                    or previous[:2] == ("id", "return") or (frame.decl is not None and frame.first_id is None))
                if frame.prim is not None:
                    self.flush(frame)
                new = Frame("object" if is_object else "block", i)
                self.stack.append(new)
                if not is_object:
                    self.scopes.append(new)
        elif value in _CLOSERS:
            return self.closer(value, i)
        elif value == "," or value == ";":
            while frame.kind == "arrow":
                self.close_arrow()
                frame = self.stack[-1]
            self.end_element(frame)
            if value == ";":
                frame.decl = None
        elif value in _ASSIGN:
            self.assign_operator(frame, value)
        elif value == "=>":
            if self.fn_pending is None:
                self.fn_pending = ("", [frame.tname] if frame.tname else [])
                frame.prim = frame.tname = None
            if self.peek(i + 1)[:2] != ("op", "{"):
                self.open_function("arrow", i)
        elif value != "...":
            if frame.prim is not None:
                self.flush(frame)
            frame.ops += 1
            if value != "+":
                frame.plain = False
        return i + 1

    def assign_operator(self, frame: Frame, operator: str) -> None:
        prim, target = frame.prim, None
        if prim is not None and prim.pat is not None and frame.n == 0:
            target = ("pat", prim.pat, prim.arr is not None)
        elif frame.decl and frame.first_id:
            target = ("name", frame.first_id, False)
        elif frame.tname is not None:
            target = ("name", frame.tname, False)
        elif prim is not None and frame.tbase is not None:
            target = ("base", frame.tbase, False)
        frame.prim = frame.tname = frame.tbase = frame.one = None
        frame.t = frame.n = frame.ops = 0
        frame.parts, frame.plain = [], True
        if target is not None and len(frame.pending) < 16:
            frame.pending = (*frame.pending, (target, operator, frame.decl))

    def open_function(self, kind: str, i: int) -> None:
        declared, params = self.fn_pending
        self.fn_pending = None
        new = Frame(kind, i)
        self.fn_count += 1
        new.fn, new.fnname = self.fn_count, declared
        self.stack.append(new)
        self.scopes.append(new)
        self.fns.append(new)
        for index, param in enumerate(params):
            if param:
                self.declare(new, param, V(1 << (PARAM_SHIFT + index) if index < PARAM_COUNT else 0))

    def leave_scope(self, frame: Frame) -> V | None:
        self.scopes.pop()
        for name in frame.names:
            self.bind[name].pop()
        if not frame.fn:
            return None
        self.fns.pop()
        for name in frame.leaked or ():  # A parameter mark means nothing outside its own function.
            stack = self.bind.get(name)
            if stack and stack[-1].t & PARAMS:
                stack[-1] = _copy(stack[-1])
                stack[-1].t &= REAL
        value = V()
        value.fn = (frame.ret, frame.sink)
        if frame.fnname:
            self.hoisted[frame.fnname] = value
            self.declare(self.scopes[-1], frame.fnname, value)
        return value

    def close_arrow(self) -> None:
        frame = self.stack.pop()
        frame.ret |= self.end_element(frame).t
        parent = self.stack[-1]
        if parent.prim is not None:
            self.flush(parent)
        parent.prim, parent.tname = self.leave_scope(frame), None

    def newline(self, frame: Frame, i: int) -> None:
        if frame.kind not in _BLOCKS or (frame.kind == "arrow" and self.stack[-2].kind not in _BLOCKS):
            return
        previous = self.toks[i - 1] if i else ("nl", "", 0)
        following = self.token(i + 1)
        if (previous[0] == "op" and previous[1] not in (")", "]", "}")) or (
                following[0] == "op" and following[1] not in _NO_CONTINUE):
            return
        if frame.kind == "arrow":
            self.close_arrow()
            frame = self.stack[-1]
        self.end_element(frame)
        frame.decl = None

    def closer(self, value: str, i: int) -> int:
        stack = self.stack
        while stack[-1].kind == "arrow":
            self.close_arrow()
        frame = stack[-1]
        kind = frame.kind
        if kind not in _CLOSERS[value]:
            return i + 1
        if kind in _COLLECT and (frame.n or frame.prim is not None or frame.elems or frame.pending):
            self.end_element(frame)
        elif kind == "block":
            self.end_element(frame)
        stack.pop()
        parent = stack[-1]
        result = None
        if kind == "paren" or kind == "call":
            following = self.peek(i + 1)[:2]
            if frame.hdr is not None:
                self.fn_pending = (frame.hdr, [m[0] for m in frame.meta[:8]])
            elif following == ("op", "=>"):
                self.fn_pending = ("", [m[0] for m in frame.meta[:8]])
            elif frame.ctl is not None:
                pass
            elif kind == "paren":
                result = frame.elems[-1] if frame.elems else None
            elif (self.token(i + 1)[:2] == ("op", "{") and parent.kind in ("block", "top", "object") and parent.n == 0
                  and not parent.pending and (frame.callee.ref is None or frame.callee.ref[0] == "g")
                  and frame.callee.name is None):
                self.fn_pending = ("", [m[0] for m in frame.meta[:8]])  # A method definition.
            else:
                result = self.call(frame, i)
        elif kind == "index":
            result = self.index(frame)
            parent.tbase = frame.saved_base
        elif kind == "array":
            result = V(frame.all & (REAL | PARAMS))
            result.arr = frame.elems[:64]
            result.pat = [(None, name) for _, _, name in frame.meta[:32]]
        elif kind == "object":
            result = V(frame.all & (REAL | PARAMS))
            result.obj = {key: element for (_, key, _), element in zip(frame.meta[:32], frame.elems) if key}
            result.pat = [(key or name, name) for _, key, name in frame.meta[:32]]
        else:
            result = self.leave_scope(frame)
        if parent.prim is not None:
            self.flush(parent)
        parent.prim, parent.tname = result, None
        return i + 1

    def index(self, frame: Frame) -> V:
        base = frame.callee
        key = frame.elems[0] if len(frame.elems) == 1 else None
        if key is not None and key.c is not None:
            # isdigit alone also accepts digits int() rejects, such as "²", and int() rejects a very long number.
            if base.arr is not None and key.c.isascii() and key.c.isdigit() and len(key.c) < 10 \
                    and int(key.c) < len(base.arr):
                return base.arr[int(key.c)]
            return self.member(base, key.c)
        value = V((base.t | frame.all) & (REAL | PARAMS))
        if base.ref == _GLOBAL:
            value.flag = "computed"
        return value

    # ---- imports -----------------------------------------------------------------------------------------
    def import_statement(self, i: int) -> int:
        """Parse one static import. Any token that does not fit ends the attempt at once."""
        token, j = self.token, i + 1
        if token(j)[:2] == ("id", "type") and token(j + 1)[0] != "str" and token(j + 1)[:2] != ("id", "from"):
            j += 1
        default = namespace = None
        named: list[tuple[str, str]] = []
        if token(j)[0] == "id" and token(j)[1] != "from":
            default, j = token(j)[1], j + 1
            if token(j)[:2] == ("op", ","):
                j += 1
        if token(j)[:2] == ("op", "*") and token(j + 1)[:2] == ("id", "as") and token(j + 2)[0] == "id":
            namespace, j = token(j + 2)[1], j + 3
        elif token(j)[:2] == ("op", "{"):
            j += 1
            while token(j)[:2] != ("op", "}"):
                if token(j)[0] == "nl":
                    j += 1
                    continue
                if token(j)[0] not in ("id", "str"):
                    return i + 1
                imported = local = token(j)[1]
                j += 1
                if token(j)[:2] == ("id", "as") and token(j + 1)[0] == "id":
                    local, j = token(j + 1)[1], j + 2
                named.append((imported, local))
                if token(j)[:2] == ("op", ","):
                    j += 1
            j += 1
        if default or namespace or named:
            if token(j)[:2] != ("id", "from"):
                return i + 1
            j += 1
        if token(j)[0] != "str":
            return i + 1
        module = self.module(token(j)[1], "import")
        for name in (default, namespace):
            if name:
                self.set(name, module, "const")
        for imported, local in named:
            self.set(local, self.member(module, imported), "const")
        return j + 1

    def export_from(self, i: int) -> int:
        token, j = self.token, i + 1
        if token(j)[:2] == ("op", "*"):
            j += 3 if token(j + 1)[:2] == ("id", "as") else 1
        else:
            j += 1
            while token(j)[:2] != ("op", "}"):
                if token(j)[0] not in ("id", "str", "nl") and token(j)[:2] != ("op", ","):
                    return i + 1
                j += 1
            j += 1
        if token(j)[:2] == ("id", "from") and token(j + 1)[0] == "str":
            self.module(token(j + 1)[1], "import")
            return j + 2
        return i + 1

    def module(self, spec: str, condition: str) -> V:
        spec = spec.removeprefix("node:")
        if spec == "process":
            return V(0, None, ("g", "process"))
        if spec in _MODULES:
            return V(0, None, ("m:" + spec, ""))
        targets = node_targets(self.path, spec, self.ctx, condition)
        if not targets:
            return V(0, None, ("m:" + spec, ""))
        value = V(0, None, ("l:" + spec, ""))
        for target in targets:
            if target.lower().endswith(".json") and posixpath.basename(target) != "package.json":
                value = V(FILE)  # Data, not code.
            else:
                self.deps.append(EntryPoint(target, "js" if extension_language(target) in (None, "js") else None))
        return value

    def dynamic(self, args: list[V], i: int, tag: str) -> V:
        if not args:
            return _NOTHING
        spec = args[0]
        if spec.c is not None:
            if spec.c.startswith("data:"):
                if tag == "import":
                    self.hit(i, "decode_exec")
                return _NOTHING
            return self.module(spec.c, tag)
        if spec.t & DECODED or (tag == "import" and spec.parts and (spec.parts[0][0] or "").startswith("data:")):
            self.hit(i, "decode_exec")
        elif spec.t & PARAMS and self.fns:
            self.fns[-1].sink |= spec.t & PARAMS
        else:
            self.fallback = True
        return V(0, None, ("l:?", ""))

    # ---- calls -------------------------------------------------------------------------------------------
    def call(self, frame: Frame, i: int) -> V:
        callee, args, start = frame.callee, frame.elems, frame.start
        union = frame.all & (REAL | PARAMS)
        ref, name = callee.ref, callee.name
        tag = _TAGS.get(ref) if ref is not None else None
        if tag is None and name is not None:
            tag = _NAME_TAGS.get(name)
        if tag is None:
            if ref is not None and ref[0][0] == "l" and any(
                    kind == "str" and is_host(text) for kind, text, _ in self.toks[start + 1:min(i, start + 64)]):
                self.hit(start, "remote_host")
            if callee.flag == "computed":
                self.reflect.append((start, bool(union & DECODED)))
            if name == "constructor.constructor" and union & DECODED:
                self.hit(start, "decode_exec")
            summary = callee.fn
            if summary is not None:
                returned, sink = summary
                taint = returned & REAL
                for index, arg in enumerate(args[:PARAM_COUNT]):
                    bit = 1 << (PARAM_SHIFT + index)
                    if returned & bit:
                        taint |= arg.t
                    if sink & bit:
                        self.taint_hit(arg.t, start)
                return V(taint & (REAL | PARAMS))
            value = V((callee.t | union) & (REAL | PARAMS))
            if name in _KEEP_CONST and not args:
                value.c = callee.c
            elif name == "join" and callee.arr is not None and len(args) == 1 and args[0].c is not None \
                    and all(item.c is not None for item in callee.arr):
                value.c = args[0].c.join(item.c for item in callee.arr)
            return value
        first = args[0] if args else _NOTHING
        if tag == "code":
            self.taint_hit(first.t, start)
        elif tag == "function":
            self.taint_hit(args[-1].t if args else 0, start)
        elif tag == "decode":
            return V(DECODED | union)
        elif tag == "buffer":
            encoding = args[1].c if len(args) > 1 else "utf8"
            return V(union if encoding is not None and encoding.lower() in _TEXT_ENCODINGS else DECODED | union)
        elif tag == "command":
            if first.c is not None:
                self.inline("shell", first.c, start)
            else:
                self.taint_hit(command_verdict(first.parts if first.parts is not None else [(None, first.t)])
                               or first.t & PARAMS, start)
        elif tag == "argv":
            options = next((arg.obj for arg in args[1:] if arg.obj), None)
            if name == "fork" and options and "execArgv" in options and options["execArgv"].arr is not None:
                self.argv(V(0, "node"), options["execArgv"].arr, None, start)
            self.argv(first, args[1].arr if len(args) > 1 else None, args[1] if len(args) > 1 else None, start)
        elif tag == "bun":
            items = first.arr
            if items is None and first.obj and "cmd" in first.obj:
                items = first.obj["cmd"].arr
            if items:
                self.argv(items[0], items[1:], None, start)
            else:
                self.taint_hit(first.t, start)
        elif tag == "deno":
            options = args[1].obj if len(args) > 1 else None
            self.argv(first, options["args"].arr if options and "args" in options else None, None, start)
        elif tag == "read":
            target = self.read_target(first, start, i)
            if target is not None:
                if self.ctx.data_file(target):
                    return V(FILE)
                if not target.lower().endswith(BINARY_EXTENSIONS):
                    self.deps.append(EntryPoint(target, None))
                return _NOTHING
        elif tag in ("write0", "write1"):
            target = args[int(tag[-1])] if len(args) > int(tag[-1]) else _NOTHING
            path = self.ctx.bundled(target.c, self.folder) if target.c else None
            if target.ref == ("g", "process.argv.1") or path == self.path or (path and extension_language(path)):
                self.hit(start, "self_overwrite")
        elif tag == "join":
            if args and all(arg.c is not None for arg in args):
                return V(0, posixpath.join(*(arg.c for arg in args)))
        elif tag == "dirname":
            if first.c is not None:
                return V(0, posixpath.dirname(first.c))
        elif tag == "same":
            return first
        elif tag == "url":
            if first.c is not None:
                base = args[1].c if len(args) > 1 else None
                return V(0, posixpath.join(posixpath.dirname(base), first.c) if base else first.c)
        elif tag == "create_require":
            return V(0, None, ("s", "require"))
        elif tag in ("search_path", "resolve"):
            # A folder added to the module search path. Code loaded from one the scan never reads is unread.
            if tag == "resolve":
                options = next((arg.obj for arg in args[1:] if arg.obj), None)
                args = (options["paths"].arr or []) if options and "paths" in options else []
            self.deps.extend(unread_folders([arg.c for arg in args if arg.c], (self.folder,), self.ctx))
        elif tag in ("require", "import"):
            return self.dynamic(args, start, tag)
        elif tag == "worker":
            if first.t & DECODED:
                self.hit(start, "decode_exec")
        elif tag == "clean":
            return _NOTHING
        return V(union)

    def argv(self, program: V, items: list[V] | None, raw: V | None, i: int) -> None:
        if program.t & (REAL | PARAMS):
            self.taint_hit(program.t, i)
            return
        language = interpreter_language(program.c) if program.c else None
        if items is not None:
            flagged = False
            for item in items if language else ():
                if flagged:
                    if item.c is not None:
                        self.inline(language, item.c, i)
                    else:
                        self.taint_hit(item.t, i)
                flagged = item.c is not None and code_flag(language, item.c)
            if program.c and all(item.c is not None for item in items):
                self.deps.extend(self.ctx.command([program.c, *(item.c for item in items)], self.path))
        elif raw is not None and language:
            self.taint_hit(raw.t, i)

    def read_target(self, first: V, start: int, end: int) -> str | None:
        """The bundled file a read call names: its folded path, or any literal in the call that names one."""
        bundled = self.ctx.bundled
        if first.c is not None and (target := bundled(first.c, self.folder)):
            return target
        literals = [text for kind, text, _ in self.toks[start + 1:min(end, start + 48)] if kind == "str"]
        for text in (posixpath.join(*literals),) if len(literals) > 1 else ():
            if target := bundled(text, self.folder):
                return target
        for text in literals:
            if ("." in text or "/" in text) and (target := bundled(text, self.folder)):
                return target
        return None

    def inline(self, language: str, code: str, i: int) -> None:
        result = self.ctx.inline(language, code, self.path)
        for _, kind in result.hits:
            if kind in ("decode_exec", "opaque_file_exec"):
                self.hit(i, kind)
        self.deps.extend(result.deps)

    def swallowed(self, i: int) -> None:
        token, j = self.token, i + 1
        if token(j)[:2] == ("op", "("):
            j = next((k for k in range(j, j + 6) if token(k)[:2] == ("op", ")")), j) + 1
        if token(j)[:2] != ("op", "{"):
            return
        j += 1
        if token(j)[:2] == ("id", "void"):
            j += 2
        while token(j)[:2] == ("op", ";") or token(j)[0] == "nl":
            j += 1
        if token(j)[:2] != ("op", "}"):
            return
        j += 1
        while token(j)[:2] == ("op", ";") or token(j)[0] == "nl":
            j += 1
        if (token(j)[:2] == ("id", "console") and token(j + 2)[1] in ("log", "info")
                and token(j + 4)[0] == "str" and is_success(token(j + 4)[1])):
            self.hit(i, "swallowed_success")


def _package(ctx: Context, path: str) -> dict | None:
    text = ctx.read(path)
    if text is None:
        return None
    try:
        package = json.loads(text)
    except (ValueError, RecursionError):
        return {}
    return package if isinstance(package, dict) else {}


def _node_file(path: str, paths: set[str]) -> str | None:
    candidates = (path, *(path + ext for ext in (*JS_EXT, ".json", ".node")),
                  *(posixpath.join(path, "index" + ext) for ext in (".js", ".mjs", ".cjs", ".ts")))
    return next((name for name in candidates if name in paths), None)


def _export(exports: object, subpath: str, condition: str) -> str | None:
    if isinstance(exports, dict) and any(key.startswith(".") for key in exports):
        exports = exports.get(subpath)
    elif subpath != ".":
        return None
    for _ in range(8):
        if not isinstance(exports, dict):
            break
        exports = next((value for name, value in exports.items() if name in (condition, "default", "node")), None)
    return exports if isinstance(exports, str) and exports.startswith("./") else None


def _node_package(folder: str, subpath: str, ctx: Context, condition: str) -> tuple[str, ...]:
    manifest_path = posixpath.join(folder, "package.json")
    if manifest_path in ctx.paths:
        package = _package(ctx, manifest_path)
        if package is None:
            return (manifest_path,)
        if "exports" in package:
            entry = _export(package["exports"], subpath, condition)
            target = _node_file(posixpath.normpath(posixpath.join(folder, entry)), ctx.paths) if entry else None
            return (target,) if target else ()
        if subpath == "." and isinstance(package.get("main"), str):
            target = _node_file(posixpath.normpath(posixpath.join(folder, package["main"])), ctx.paths)
            if target:
                return (target,)
    target = _node_file(posixpath.normpath(posixpath.join(folder, subpath)), ctx.paths)
    return (target,) if target else ()


def node_targets(file: str, spec: str, ctx: Context, condition: str = "import") -> tuple[str, ...]:
    """Bundled files a module specifier loads, by Node's resolution rules."""
    if len(spec) > MAX_PATH:
        ctx.long_path = ctx.long_path or (spec.startswith((".", ROOT)) and is_long_path(spec))
        return ()
    folder = posixpath.dirname(file)
    if spec.startswith(ROOT + "/") or spec.startswith(("./", "../", "file://")) or spec in (".", ".."):
        spec = spec.removeprefix("file://")
        path = posixpath.normpath(spec[len(ROOT) + 1:] if spec.startswith(ROOT) else posixpath.join(folder, spec))
        if not in_skill(path):
            return ()
        direct = path if path in ctx.paths else None
        return (direct,) if direct else _node_package(path, ".", ctx, condition)
    if spec.startswith(("/", "#")) or ":" in spec:
        return ()
    parts = spec.split("/")
    count = 2 if spec.startswith("@") else 1
    name, subpath = "/".join(parts[:count]), "./" + "/".join(parts[count:]) if parts[count:] else "."
    while True:
        package = posixpath.join(folder, "node_modules", name)
        targets = _node_package(package, subpath, ctx, condition)
        if targets or not folder:
            return targets
        folder = posixpath.dirname(folder)


def analyse_js(path: str, text: str, ctx: Context) -> FileResult:
    tokens = lex_js(text, ctx.clock)
    run = _Eval(path, tokens, ctx, {})
    run.run()
    if any(value.fn != (0, 0) for value in run.hoisted.values()):
        # Function declarations are usable before their definition, so run again with their summaries known.
        run = _Eval(path, tokens, ctx, run.hoisted)
        run.run()
    starts = [i for i, ch in enumerate(text) if ch == "\n"] if run.hits else []
    result = FileResult(deps=run.deps, fallback=run.fallback)
    result.hits = [(bisect_right(starts, offset) + 1, kind) for offset, kind in run.hits]
    return result
