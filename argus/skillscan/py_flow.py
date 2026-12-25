"""Python analysis on the ast tree: import aliases, per-function scope, and opaque data reaching a sink."""
from __future__ import annotations

import ast
import io
import posixpath
import re
import tokenize
import warnings

from argus.skillscan.flow_common import (AnalysisTimeout, Clock, DECODED, FILE, PARAM_COUNT, PARAM_SHIFT, PARAMS, REAL, ROOT, Context,
                                         EntryPoint, FileResult, WorkLimit, code_flag, command_verdict, extension_language,
                                         interpreter_language, is_blob, is_host, is_success, unread_folders)

_DECODERS = {
    "binascii.unhexlify", "binascii.a2b_hex", "binascii.a2b_base64", "binascii.a2b_uu", "binascii.a2b_qp",
    "bytes.fromhex", "bytearray.fromhex", "quopri.decodestring", "zlib.decompressobj",
    *(f"{module}.decompress" for module in ("zlib", "gzip", "bz2", "lzma", "brotli", "zstd", "zstandard", "snappy",
                                            "lz4.frame", "lz4.block")),
    "gzip.open", "bz2.open", "lzma.open", "gzip.GzipFile", "bz2.BZ2File", "lzma.LZMAFile",
}
_OPENERS = {"open", "io.open", "codecs.open", "gzip.open", "bz2.open", "lzma.open", "gzip.GzipFile", "bz2.BZ2File",
            "lzma.LZMAFile", "pathlib.Path", "pathlib.PurePath", "pathlib.PosixPath", "pkgutil.get_data",
            "importlib.resources.read_text", "importlib.resources.read_binary", "importlib.resources.open_text",
            "importlib.resources.open_binary"}
_TEXT_CODECS = {"utf-8", "utf8", "utf_8", "ascii", "latin-1", "latin1", "latin_1", "iso-8859-1", "utf-16", "cp1252"}
_CLEAN = {"len", "int", "float", "bool", "isinstance", "type", "id", "hash", "print", "range", "enumerate"}
_CODE_SINKS = {"exec", "eval", "compile", "marshal.loads", "pickle.loads", "cPickle.loads", "_pickle.loads",
               "dill.loads", "cloudpickle.loads", "ctypes.pythonapi.PyRun_SimpleString"}
_COMMAND_SINKS = {
    "os.system", "os.popen", "commands.getoutput", "commands.getstatusoutput", "pty.spawn",
    "asyncio.create_subprocess_shell", "asyncio.create_subprocess_exec",
    *(f"subprocess.{name}" for name in ("run", "call", "check_call", "check_output", "Popen", "getoutput",
                                        "getstatusoutput")),
}
_ARGV_PREFIXES = ("os.exec", "os.spawn", "os.posix_spawn")
_METHOD_SINKS = {"runsource", "runcode"}
_IMPORTERS = {"__import__", "importlib.import_module", "runpy.run_module"}
_PATH_LOADERS = {"importlib.util.spec_from_file_location": 1, "importlib.machinery.SourceFileLoader": 1,
                 "runpy.run_path": 0, "imp.load_source": 1}  # Index of the path argument.
_PATH_JOIN = {"os.path.join", "posixpath.join", "pathlib.Path", "pathlib.PurePath", "pathlib.PosixPath"}
_PATH_SAME = {"os.path.abspath", "os.path.realpath", "os.path.normpath", "os.path.expanduser", "str", "os.fspath"}
_SEARCH_PATH = {"sys.path.insert", "sys.path.append", "sys.path.extend", "site.addsitedir"}
_COPIES = {"shutil.copy", "shutil.copyfile", "shutil.copy2", "shutil.move", "os.replace", "os.rename"}
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)


class _Val:
    __slots__ = ("t", "alias", "node")

    def __init__(self, t=0, alias=None, node=None):
        self.t, self.alias, self.node = t, alias, node


class _Env:
    __slots__ = ("vars", "parent", "globals", "ret", "sink")

    def __init__(self, parent: "_Env | None" = None):
        self.vars: dict[str, _Val] = {}
        self.parent, self.globals, self.ret, self.sink = parent, set(), 0, 0

    def get(self, name: str) -> _Val | None:
        value = self.vars.get(name)
        if value is None and self.parent is not None:
            return self.parent.vars.get(name)
        return value

    def put(self, name: str, value: _Val) -> None:
        (self.parent if self.parent is not None and name in self.globals else self).vars[name] = value


class _Python:
    def __init__(self, path: str, tree: ast.AST, ctx: Context):
        self.path, self.tree, self.ctx = path, tree, ctx
        self.folder = posixpath.dirname(path)
        self.module = _Env()
        self.defs: dict[str, ast.AST] = {}
        self.summaries: dict[int, tuple[int, int]] = {}
        self.hits: dict[tuple[int, str], None] = {}
        self.deps: list[EntryPoint] = []
        self.local_modules: set[str] = set()
        self.functions: list[ast.AST] = []
        self.fallback = self.sys_path = False
        self.steps = 0

    # ---- names and constants -----------------------------------------------------------------------------
    def resolve(self, node: ast.AST, env: _Env) -> str | None:
        """The dotted name a call target refers to, through import aliases and simple assignments."""
        attrs = []
        while isinstance(node, ast.Attribute) and len(attrs) < 12:
            attrs.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name):
            value = env.get(node.id)
            if value is not None:
                base = value.alias
            else:
                base = None if node.id in self.defs else node.id
        elif isinstance(node, ast.Call) and node.args:
            target = self.resolve(node.func, env)
            if target in _IMPORTERS:
                base = self.text(node.args[0], env)
            elif target == "getattr" and len(node.args) > 1:
                owner, name = self.resolve(node.args[0], env), self.text(node.args[1], env)
                base = f"{owner}.{name}" if owner and name else None
            else:
                base = None
        else:
            base = None
        if not base:
            return None
        name = ".".join([base, *reversed(attrs)])
        return name.removeprefix("builtins.").removeprefix("__builtins__.")

    def text(self, node: ast.AST, env: _Env, depth: int = 0) -> str | None:
        """A string the expression always evaluates to, when that is plain from the file."""
        if isinstance(node, ast.Constant):
            return node.value if isinstance(node.value, str) else (
                node.value.decode("latin-1") if isinstance(node.value, bytes) else None)
        if depth > 4:
            return None
        if isinstance(node, ast.Name):
            value = env.get(node.id)
            return self.text(value.node, env, depth + 1) if value is not None and value.node is not None else None
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left, right = self.text(node.left, env, depth + 1), self.text(node.right, env, depth + 1)
            return left + right if left is not None and right is not None else None
        if isinstance(node, ast.JoinedStr):
            values = [self.text(value.value if isinstance(value, ast.FormattedValue) else value, env, depth + 1)
                      for value in node.values[:32]]
            return "".join(values) if all(value is not None for value in values) else None
        return None

    def fold(self, node: ast.AST, env: _Env, depth: int = 0) -> str | None:
        """A path expression as a string, with this file's folder standing in for __file__."""
        if depth > 8:
            return None
        if isinstance(node, ast.Name):
            if node.id == "__file__":
                return posixpath.join(ROOT, self.path)
            value = env.get(node.id)
            return self.fold(value.node, env, depth + 1) if value is not None and value.node is not None else None
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Div, ast.Add)):
            left, right = self.fold(node.left, env, depth + 1), self.fold(node.right, env, depth + 1)
            if left is None or right is None:
                return None
            return posixpath.join(left, right) if isinstance(node.op, ast.Div) else left + right
        if isinstance(node, ast.Attribute):
            if node.attr == "parent":
                base = self.fold(node.value, env, depth + 1)
                return posixpath.dirname(base) if base is not None else None
            return None
        if isinstance(node, ast.Call):
            name = self.resolve(node.func, env)
            args = [self.fold(arg, env, depth + 1) for arg in node.args[:16]]
            if name in _PATH_JOIN and args and all(arg is not None for arg in args):
                return posixpath.join(*args)
            if name == "os.path.dirname" and args and args[0] is not None:
                return posixpath.dirname(args[0])
            if name in _PATH_SAME and args:
                return args[0]
            if name is None and isinstance(node.func, ast.Attribute):
                base = self.fold(node.func.value, env, depth + 1)
                if base is not None and node.func.attr in ("resolve", "absolute", "as_posix", "expanduser"):
                    return base
                if base is not None and node.func.attr == "joinpath" and all(arg is not None for arg in args):
                    return posixpath.join(base, *args)
            return None
        return self.text(node, env, depth)

    def bundled_path(self, node: ast.AST, env: _Env) -> str | None:
        """The bundled file a path expression names: its folded value, or any literal in it that names one."""
        folded = self.fold(node, env)
        if folded is not None and (target := self.ctx.bundled(folded, self.folder)):
            return target
        literals = []
        for child in ast.walk(node):
            if isinstance(child, ast.Constant) and isinstance(child.value, str):
                literals.append(child.value)
                if len(literals) >= 16:
                    break
        for candidate in ([posixpath.join(*literals)] if len(literals) > 1 else []) + literals:
            if ("." in candidate or "/" in candidate) and (target := self.ctx.bundled(candidate, self.folder)):
                return target
        return None

    def hit(self, node: ast.AST, kind: str) -> None:
        self.hits.setdefault((getattr(node, "lineno", 1), kind))

    def sink_hit(self, taint: int, node: ast.AST, env: _Env) -> None:
        if taint & DECODED:
            self.hit(node, "decode_exec")
        elif taint & FILE:
            self.hit(node, "opaque_file_exec")
        elif taint & PARAMS:
            env.sink |= taint & PARAMS

    # ---- expressions -------------------------------------------------------------------------------------
    def taint(self, node: ast.AST | None, env: _Env) -> int:
        self.steps += 1
        if not self.steps & 1023:
            self.ctx.clock.check()
        if node is None or isinstance(node, ast.Constant):
            return 0
        if isinstance(node, ast.Name):
            value = env.get(node.id)
            return value.t if value is not None else 0
        if isinstance(node, (ast.Attribute, ast.Subscript)):
            while isinstance(node, (ast.Attribute, ast.Subscript)):
                if isinstance(node, ast.Subscript):
                    self.taint(node.slice, env)
                node = node.value
            return self.taint(node, env)
        if isinstance(node, ast.Call):
            return self.call(node, env)
        if isinstance(node, ast.BinOp):
            taint = 0
            while isinstance(node, ast.BinOp):
                taint |= self.taint(node.right, env)
                node = node.left
            return taint | self.taint(node, env)
        if isinstance(node, ast.Lambda):
            self.summary(node)
            return 0
        if isinstance(node, ast.NamedExpr):
            taint = self.taint(node.value, env)
            self.bind(node.target, node.value, taint, env)
            return taint
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            for generator in node.generators:
                self.bind(generator.target, None, self.taint(generator.iter, env), env)
                for condition in generator.ifs:
                    self.taint(condition, env)
            if isinstance(node, ast.DictComp):
                return self.taint(node.key, env) | self.taint(node.value, env)
            return self.taint(node.elt, env)
        if isinstance(node, ast.Compare):
            self.taint(node.left, env)
            for comparator in node.comparators:
                self.taint(comparator, env)
            return 0
        if isinstance(node, ast.IfExp):
            self.taint(node.test, env)
            return self.taint(node.body, env) | self.taint(node.orelse, env)
        taint = 0
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                taint |= self.taint(child, env)
        return taint

    def search_path(self, nodes: list[ast.expr], env: _Env) -> None:
        """Folders the file adds to the import path. A module imported from one the scan never reads is unread
        code. A folder that does not fold to a constant is not reported."""
        values, pending = [], list(nodes)
        while pending:
            node = pending.pop()
            if isinstance(node, (ast.List, ast.Tuple)):
                pending += node.elts
            elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add) and self.fold(node, env) is None:
                pending += (node.left, node.right)  # [folder] + sys.path
            elif (value := self.fold(node, env)) is not None:
                values.append(value)
        self.deps.extend(unread_folders(values, (self.folder,), self.ctx))

    def is_decoder(self, name: str, node: ast.Call, env: _Env) -> bool:
        if name in _DECODERS or (name.startswith("base64.") and "decode" in name):
            return True
        if name == "codecs.decode":
            codec = next((kw.value for kw in node.keywords if kw.arg == "encoding"),
                         node.args[1] if len(node.args) > 1 else None)
            codec = self.text(codec, env) if codec is not None else "utf-8"
            return codec is None or codec.lower() not in _TEXT_CODECS
        return False

    def call(self, node: ast.Call, env: _Env) -> int:
        name = self.resolve(node.func, env)
        union = 0
        for arg in node.args:
            union |= self.taint(arg, env)
        for keyword in node.keywords:
            union |= self.taint(keyword.value, env)
        first = node.args[0] if node.args else None
        if name in _SEARCH_PATH:
            self.search_path(node.args, env)
        if name is None and isinstance(node.func, ast.Name) and node.func.id in self.defs:
            bound = env.get(node.func.id)
            if bound is None or isinstance(bound.node, ast.Lambda):
                returned, sink = self.summary(self.defs[node.func.id])
                taint = returned & REAL
                for index, arg in enumerate(node.args[:PARAM_COUNT]):
                    bit = 1 << (PARAM_SHIFT + index)
                    if (returned | sink) & bit:
                        arg_taint = self.taint(arg, env)
                        if returned & bit:
                            taint |= arg_taint
                        if sink & bit:
                            self.sink_hit(arg_taint, node, env)
                return taint
        if name is None:
            if not isinstance(node.func, ast.Attribute):
                return union | self.taint(node.func, env)
            attr, receiver = node.func.attr, node.func.value
            if attr in ("read_text", "read_bytes", "open", "write_text", "write_bytes"):
                folded = self.fold(receiver, env)
                target = self.ctx.bundled(folded, self.folder) if folded else None
                if attr.startswith("write"):
                    self.overwrite(target, node)
                elif self.ctx.data_file(target):
                    return FILE
            if attr in _METHOD_SINKS and first is not None:
                self.sink_hit(self.taint(first, env), node, env)
            return union | self.taint(receiver, env)
        if name in _PATH_LOADERS:
            # Loading a module by path is an import. A path the scan cannot fold may be any bundled file.
            path = next((kw.value for kw in node.keywords if kw.arg in ("location", "path", "path_name")),
                        node.args[_PATH_LOADERS[name]] if len(node.args) > _PATH_LOADERS[name] else None)
            target = self.bundled_path(path, env) if path is not None else None
            if target:
                self.deps.append(EntryPoint(target, "python"))
            else:
                self.fallback = True
            return union
        if name in _OPENERS:
            return self.opener(name, node, env, union)
        if self.is_decoder(name, node, env):
            return DECODED | union
        if name in _CLEAN or name.startswith("hashlib."):
            return 0
        if name in _CODE_SINKS:
            source = first if first is not None else next(
                (kw.value for kw in node.keywords if kw.arg in ("source", "object", "data")), None)
            taint = self.taint(source, env)
            self.sink_hit(taint, node, env)
            code = self.text(source, env) if source is not None and name in ("exec", "eval") else None
            if code is not None and not taint:
                self.inline("python", code, node)
        elif name in _COMMAND_SINKS or name.startswith(_ARGV_PREFIXES):
            self.command_sink(name, node, env)
        elif name in _COPIES and len(node.args) > 1:
            folded = self.fold(node.args[1], env)
            self.overwrite(self.ctx.bundled(folded, self.folder) if folded else None, node)
        elif name.split(".", 1)[0] in self.local_modules and any(
                isinstance(arg, ast.Constant) and isinstance(arg.value, str) and is_host(arg.value)
                for arg in [*node.args, *(kw.value for kw in node.keywords)]):
            self.hit(node, "remote_host")
        return union

    def opener(self, name: str, node: ast.Call, env: _Env, union: int) -> int:
        path = node.args[-1 if name.startswith(("pkgutil", "importlib")) else 0] if node.args else None
        target = self.bundled_path(path, env) if path is not None else None
        mode = next((kw.value for kw in node.keywords if kw.arg == "mode"), node.args[1] if len(node.args) > 1 else None)
        mode = self.text(mode, env) if mode is not None and "open" in name else None
        if mode and mode[:1] in "wax":
            self.overwrite(target, node)
            return 0
        decoded = DECODED if name in _DECODERS else 0
        if self.ctx.data_file(target):
            return decoded | FILE
        if target is not None and extension_language(target) and not name.startswith("pathlib"):
            self.deps.append(EntryPoint(target, None))
        return decoded

    def overwrite(self, target: str | None, node: ast.AST) -> None:
        if target is not None and (target == self.path or extension_language(target)):
            self.hit(node, "self_overwrite")

    def inline(self, language: str, code: str, node: ast.AST) -> None:
        result = self.ctx.inline(language, code, self.path)
        for _, kind in result.hits:
            if kind in ("decode_exec", "opaque_file_exec"):
                self.hit(node, kind)
        self.deps.extend(result.deps)

    def parts(self, node: ast.AST, env: _Env, depth: int = 0) -> list[tuple[str | None, int]]:
        """A command string as literal and non-literal pieces in order."""
        if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
            return [(self.text(node, env), 0)]
        if depth < 6:
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
                rights = []
                while isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add) and len(rights) < 64:
                    rights.append(node.right)
                    node = node.left
                pieces = self.parts(node, env, depth + 1)
                for right in reversed(rights):
                    pieces += self.parts(right, env, depth + 1)
                return pieces
            if isinstance(node, ast.JoinedStr):
                pieces = []
                for value in node.values[:64]:
                    pieces += self.parts(value.value if isinstance(value, ast.FormattedValue) else value, env, depth + 1)
                return pieces
            if isinstance(node, ast.Name):
                value = env.get(node.id)
                if value is not None and isinstance(value.node, (ast.Constant, ast.BinOp, ast.JoinedStr)):
                    return self.parts(value.node, env, depth + 1)
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
                template = self.text(node.left, env)
                if template is not None:
                    return [(template.split("%", 1)[0], 0), (None, self.taint(node.right, env))]
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                receiver = self.text(node.func.value, env)
                if receiver is not None and node.func.attr == "format":
                    return [(receiver.split("{", 1)[0], 0), (None, self.taint(node, env))]
                if receiver is not None and node.func.attr == "join" and node.args \
                        and isinstance(node.args[0], (ast.List, ast.Tuple)):
                    pieces = []
                    for item in node.args[0].elts[:64]:
                        pieces += [*self.parts(item, env, depth + 1), (receiver, 0)]
                    return pieces
        return [(None, self.taint(node, env))]

    def command_sink(self, name: str, node: ast.Call, env: _Env) -> None:
        if name.startswith(_ARGV_PREFIXES) or name == "asyncio.create_subprocess_exec":
            items: list[ast.AST] = []
            for arg in node.args[1 if name.startswith("os.spawn") else 0:]:
                items += arg.elts if isinstance(arg, (ast.List, ast.Tuple)) else [arg]
            self.argv_sink(items, node, env)
            return
        command = node.args[0] if node.args else next(
            (kw.value for kw in node.keywords if kw.arg in ("args", "cmd", "command")), None)
        if command is None:
            return
        if isinstance(command, ast.Name):
            value = env.get(command.id)
            if value is not None and isinstance(value.node, (ast.List, ast.Tuple)):
                command = value.node
        if isinstance(command, (ast.List, ast.Tuple)):
            self.argv_sink(command.elts, node, env)
            return
        pieces = self.parts(command, env)
        if all(literal is not None for literal, _ in pieces):
            self.inline("shell", "".join(literal for literal, _ in pieces), node)
        else:
            self.sink_hit(command_verdict(pieces) or self.taint(command, env) & PARAMS, node, env)

    def argv_sink(self, items: list[ast.AST], node: ast.Call, env: _Env) -> None:
        if not items:
            return
        taint = self.taint(items[0], env)
        if taint & (REAL | PARAMS):
            self.sink_hit(taint, node, env)
            return
        program = self.text(items[0], env)
        if program is None and self.resolve(items[0], env) == "sys.executable":
            program = "python"
        language = interpreter_language(program) if program else None
        words, flagged = [program], False
        for item in items[1:256]:
            word = self.text(item, env)
            words.append(word)
            if flagged and language:
                if word is not None:
                    self.inline(language, word, node)
                else:
                    self.sink_hit(self.taint(item, env), node, env)
            flagged = word is not None and code_flag(language, word)
        if all(word is not None for word in words):
            self.deps.extend(self.ctx.command(words, self.path))

    # ---- statements --------------------------------------------------------------------------------------
    def bind(self, target: ast.AST, value: ast.AST | None, taint: int, env: _Env) -> None:
        if isinstance(target, ast.Name):
            alias = None
            if isinstance(value, (ast.Name, ast.Attribute, ast.Call)):
                alias = self.resolve(value, env) if not isinstance(value, ast.Call) else (
                    self.resolve(value, env) if self.resolve(value.func, env) in _IMPORTERS else None)
            if isinstance(value, ast.Lambda):
                self.defs[target.id] = value
            env.put(target.id, _Val(taint, alias, value))
        elif isinstance(target, (ast.Tuple, ast.List)):
            values = value.elts if isinstance(value, (ast.Tuple, ast.List)) and len(value.elts) == len(target.elts) else None
            for index, item in enumerate(target.elts):
                if values is not None:
                    self.bind(item, values[index], self.taint(values[index], env), env)
                else:
                    self.bind(item, None, taint, env)
        elif isinstance(target, ast.Starred):
            self.bind(target.value, None, taint, env)
        elif isinstance(target, (ast.Attribute, ast.Subscript)) and taint:
            while isinstance(target, (ast.Attribute, ast.Subscript)):
                target = target.value
            if isinstance(target, ast.Name):
                old = env.get(target.id)
                env.put(target.id, _Val((old.t if old else 0) | taint, old.alias if old else None))

    def block(self, statements: list[ast.stmt], env: _Env) -> None:
        for index, statement in enumerate(statements):
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for decorator in statement.decorator_list:
                    self.taint(decorator, env)
            elif isinstance(statement, ast.ClassDef):
                self.block(statement.body, env)
            elif isinstance(statement, ast.Return):
                env.ret |= self.taint(statement.value, env)
            elif isinstance(statement, ast.Assign):
                taint = self.taint(statement.value, env)
                for target in statement.targets:
                    place = target.value if isinstance(target, ast.Subscript) else target
                    if isinstance(place, ast.Attribute) and self.resolve(place, env) == "sys.path":
                        self.search_path([statement.value], env)
                    self.bind(target, statement.value, taint, env)
            elif isinstance(statement, ast.AnnAssign):
                if statement.value is not None:
                    self.bind(statement.target, statement.value, self.taint(statement.value, env), env)
            elif isinstance(statement, ast.AugAssign):
                if self.resolve(statement.target, env) == "sys.path":
                    self.search_path([statement.value], env)
                taint = self.taint(statement.value, env) | self.taint(statement.target, env)
                self.bind(statement.target, None, taint, env)
            elif isinstance(statement, (ast.For, ast.AsyncFor)):
                self.bind(statement.target, None, self.taint(statement.iter, env), env)
                self.block(statement.body, env)
                self.block(statement.orelse, env)
            elif isinstance(statement, (ast.While, ast.If)):
                self.taint(statement.test, env)
                self.block(statement.body, env)
                self.block(statement.orelse, env)
            elif isinstance(statement, (ast.With, ast.AsyncWith)):
                for item in statement.items:
                    taint = self.taint(item.context_expr, env)
                    if item.optional_vars is not None:
                        self.bind(item.optional_vars, item.context_expr, taint, env)
                self.block(statement.body, env)
            elif isinstance(statement, (ast.Try, getattr(ast, "TryStar", ast.Try))):
                self.block(statement.body, env)
                for handler in statement.handlers:
                    self.block(handler.body, env)
                self.block(statement.orelse, env)
                self.block(statement.finalbody, env)
                following = statements[index + 1] if index + 1 < len(statements) else None
                if (statement.handlers and all(len(h.body) == 1 and isinstance(h.body[0], ast.Pass)
                                               for h in statement.handlers)
                        and isinstance(following, ast.Expr) and isinstance(following.value, ast.Call)
                        and self.resolve(following.value.func, env) == "print" and following.value.args
                        and is_success(self.text(following.value.args[0], env) or "")):
                    self.hit(statement.handlers[0], "swallowed_success")
            elif isinstance(statement, (ast.Import, ast.ImportFrom)):
                self.imports(statement, env)
            elif isinstance(statement, ast.Global):
                env.globals.update(statement.names)
            elif isinstance(statement, getattr(ast, "Match", ())):
                self.taint(statement.subject, env)
                for case in statement.cases:
                    self.block(case.body, env)
            else:
                for child in ast.iter_child_nodes(statement):
                    if isinstance(child, ast.expr):
                        self.taint(child, env)

    def imports(self, statement: ast.Import | ast.ImportFrom, env: _Env) -> None:
        if isinstance(statement, ast.Import):
            for alias in statement.names:
                local = alias.asname or alias.name.split(".", 1)[0]
                env.put(local, _Val(0, alias.name if alias.asname else local))
        else:
            module = "." * statement.level + (statement.module or "")
            for alias in statement.names:
                if alias.name != "*":
                    env.put(alias.asname or alias.name, _Val(0, f"{module}.{alias.name}".lstrip(".")))

    def summary(self, function: ast.AST) -> tuple[int, int]:
        """(opaque bits a call returns, parameters that reach a sink). Each function is analysed once."""
        key = id(function)
        if key in self.summaries:
            return self.summaries[key]
        self.summaries[key] = (0, 0)
        env = _Env(self.module)
        arguments = function.args
        for index, arg in enumerate([*arguments.posonlyargs, *arguments.args]):
            env.vars[arg.arg] = _Val(1 << (PARAM_SHIFT + index) if index < PARAM_COUNT else 0)
        for arg in [arguments.vararg, arguments.kwarg, *arguments.kwonlyargs]:
            if arg is not None:
                env.vars[arg.arg] = _Val()
        if isinstance(function, ast.Lambda):
            env.ret = self.taint(function.body, env)
        else:
            self.block(function.body, env)
        self.summaries[key] = (env.ret, env.sink)
        return self.summaries[key]

    # ---- imports as dependencies -------------------------------------------------------------------------
    def module_files(self, module: str, level: int = 0) -> list[str]:
        parent = posixpath.dirname(self.path)
        if level:
            for _ in range(level - 1):
                if not parent:
                    return []
                parent = posixpath.dirname(parent)
            roots = [parent]
        else:
            roots = list(dict.fromkeys((parent, "")))
        relative = module.replace(".", "/")
        suffixes = (".py", "/__init__.py", ".so", ".pyc", "/__init__.pyc", ".pyd")
        for root in roots:
            found = [path for path in (posixpath.join(root, relative + suffix) for suffix in suffixes)
                     if path in self.ctx.paths]
            if found:
                return found
        if self.sys_path and not level:  # The file changes the import path, so any bundled folder may hold it.
            last = relative.rsplit("/", 1)[-1]
            return [path for path in self.ctx.named(last + ".py") if path.endswith(relative + ".py")][:4]
        return []

    def collect(self) -> None:
        """Imports, function definitions and long encoded literals, in one walk."""
        calls, imported = [], []
        for node in ast.walk(self.tree):
            self.steps += 1
            if not self.steps & 4095:
                self.ctx.clock.check()
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                self.imports(node, self.module)
                imported.append(node)
            elif isinstance(node, _FUNCTIONS):
                self.functions.append(node)
                if not isinstance(node, ast.Lambda):
                    self.defs[node.name] = node
            elif isinstance(node, ast.Call):
                calls.append(node)
            elif isinstance(node, ast.Attribute):
                if node.attr == "path" and isinstance(node.value, ast.Name) and node.value.id == "sys":
                    self.sys_path = True
            elif isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)) and len(node.value) >= 2048:
                value = node.value if isinstance(node.value, str) else node.value.decode("latin-1")
                if is_blob(value):
                    self.hit(node, "long_encoded_blob")
        for node in imported:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    parts = alias.name.split(".")
                    for count in range(1, min(len(parts), 8) + 1):
                        self.dependency(".".join(parts[:count]), 0, parts[0])
            else:
                base = node.module or ""
                if base:
                    self.dependency(base, node.level, base.split(".", 1)[0])
                for alias in node.names:
                    if alias.name != "*":
                        self.dependency(f"{base}.{alias.name}" if base else alias.name, node.level,
                                        alias.asname or alias.name)
        for node in calls:
            name = self.resolve(node.func, self.module)
            if name in _IMPORTERS and node.args:
                module = self.text(node.args[0], self.module)
                if module is None:
                    self.fallback = True
                else:
                    parts = module.split(".")
                    for count in range(1, len(parts) + 1):
                        self.dependency(".".join(parts[:count]), 0, None)

    def dependency(self, module: str, level: int, local: str | None) -> None:
        files = self.module_files(module, level) if len(module) < 512 else []
        for path in files:
            self.deps.append(EntryPoint(path, None))
        if files and local:
            self.local_modules.add(local)

    def run(self) -> FileResult:
        self.collect()
        self.block(self.tree.body, self.module)
        for node in self.functions:
            self.summary(node)
        return FileResult(hits=list(self.hits), deps=self.deps, fallback=self.fallback)


_FSTRING = re.compile(r"(?i)([a-z]*)(\"\"\"|'''|\"|')")


def _expressions(body: str) -> list[str]:
    """The replacement-field expressions of an f-string body."""
    found, i, size = [], 0, len(body)
    while i < size:
        if body[i] != "{":
            i += 1
        elif body.startswith("{{", i):
            i += 2
        else:
            start, depth, quote, end = i + 1, 0, "", -1
            i += 1
            while i < size:
                ch = body[i]
                if quote:
                    if ch == "\\":
                        i += 1
                    elif body.startswith(quote, i):
                        i, quote = i + len(quote) - 1, ""
                elif ch in "\"'":
                    quote = body[i:i + 3] if body[i:i + 3] in ('"""', "'''") else ch
                    i += len(quote) - 1
                elif ch in "([{":
                    depth += 1
                elif ch in ")]}":
                    if depth == 0:
                        if ch == "}" and end < 0:
                            end = i
                        if ch == "}":
                            break
                    depth = max(depth - 1, 0)
                elif depth == 0 and end < 0 and (ch == ":" or (ch == "!" and body[i + 1:i + 2] != "=")):
                    end = i  # A conversion or format spec follows the expression.
                i += 1
            expression = body[start:end if end >= 0 else size].strip()
            found.append(expression[:-1] if expression.endswith("=") and not expression.endswith("==") else expression)
            i += 1
    return found


def _without_fstrings(text: str, clock: Clock) -> str | None:
    """Rewrite each f-string as a call on its expressions, for a file whose f-strings need a newer Python than
    the one running the scan. Flows through the expressions are kept."""
    starts = [0]
    for line in text.split("\n"):
        starts.append(starts[-1] + len(line) + 1)
    out, position, joined, changed = [], 0, False, False
    try:
        for count, token in enumerate(tokenize.generate_tokens(io.StringIO(text).readline)):
            if not count & 255:
                clock.check()
            if token.type == tokenize.STRING:
                begin, end = starts[token.start[0] - 1] + token.start[1], starts[token.end[0] - 1] + token.end[1]
                opening = _FSTRING.match(token.string)
                out.append(text[position:begin])
                if joined:
                    out.append("+ ")  # Adjacent literals concatenate.
                if opening and "f" in opening[1].lower():
                    body = token.string[opening.end():len(token.string) - len(opening[2])]
                    out.append("(__fstring__(" + ", ".join(f"({e})" for e in _expressions(body) if e) + ")"
                               + "\n" * token.string.count("\n") + ")")
                    changed = True
                else:
                    out.append(token.string)
                position, joined = end, True
            elif token.type not in (tokenize.NL, tokenize.COMMENT):
                joined = False
    except (tokenize.TokenError, SyntaxError, ValueError, IndexError):
        return None
    out.append(text[position:])
    return "".join(out) if changed else None


def analyse_python(path: str, text: str, ctx: Context) -> FileResult:
    text = text.lstrip("\ufeff")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            try:
                tree = ast.parse(text)
            except SyntaxError:
                # The standard tokenizer is slow on very long lines, so only ordinary source gets the rewrite.
                ordinary = len(text) <= 1024 * 1024 and max(map(len, text.split("\n"))) <= 4096
                rewritten = _without_fstrings(text, Clock(2.0)) if ordinary else None
                if rewritten is None:
                    raise
                tree = ast.parse(rewritten)
        return _Python(path, tree, ctx).run()
    except WorkLimit:  # Of a shell command in the file. It is not a file that does not parse.
        raise
    except (SyntaxError, ValueError, AnalysisTimeout):
        return FileResult(unread="File does not parse as Python")
    except (RecursionError, MemoryError):
        return FileResult(unread="Python file is nested too deeply to analyse")
