"""Single-pass lexers for JavaScript and shell text.

Each pattern is one character class or a possessive group, and each is matched once at the current position.
Nothing is rescanned after a failed match, so the cost is linear in the input."""
from __future__ import annotations

import re

from argus.skillscan.flow_common import Clock

_JS = re.compile(
    r"(?P<ws>[ \t\f\v\ufeff\xa0]++)"
    r"|(?P<nl>(?:\r\n?|[\n\u2028\u2029])[ \t\r\n\u2028\u2029]*+)"
    r"|(?P<skip>//[^\n\r\u2028\u2029]*+|/\*(?:[^*]++|\*(?!/))*+(?:\*/)?)"
    r"|(?P<id>(?:[^\W\d]|[$#@])[\w$]*+)"
    r"|(?P<str>\"(?:[^\"\\\n\r]++|\\(?:\r\n|[\s\S]))*+\"?|'(?:[^'\\\n\r]++|\\(?:\r\n|[\s\S]))*+'?)"
    r"|(?P<num>\d[\w.]*+)"
    r"|(?P<op>=>|\.\.\.|\?\.(?!\d)|[=!]==?|(?:\*\*|<<|>>>?|&&|\|\||\?\?|[-+*/%&|^<>])=?|[\s\S])"
)
_REGEX = re.compile(r"/(?:[^/\\\[\n\r]++|\\[^\n\r]|\[(?:[^\]\\\n\r]++|\\[^\n\r])*+\])++/[A-Za-z]*+")
_TEMPLATE = re.compile(r"(?:[^`\\$]++|\\[\s\S]|\$(?!\{))*+")
_LINE_END = re.compile(r"[\n\r\u2028\u2029]")
_BEFORE_REGEX = {"return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "throw", "case", "do",
                 "else", "yield", "await"}
Token = tuple[str, str, int]  # kind (id, str, num, re, op, nl), text, offset


def lex_js(text: str, clock: Clock) -> list[Token]:
    """Tokens of JavaScript or TypeScript. A template literal becomes ( text + ( expression ) + text )."""
    tokens: list[Token] = []
    add, match = tokens.append, _JS.match
    pos, size, braces, regex_ok, dead = 0, len(text), [], True, -1

    def template(start: int, first: bool) -> int:
        chunk = _TEMPLATE.match(text, start)
        end = chunk.end()
        substitution = text.startswith("${", end)
        if first and not substitution:
            add(("str", chunk[0], start))
            return end + 1
        if first:
            add(("op", "(", start))
        if chunk[0]:
            add(("str", chunk[0], start))
        if substitution:
            add(("op", "+", end))
            add(("op", "(", end))
            braces.append(1)
            return end + 2
        add(("op", ")", end))
        return end + 1

    while pos < size:
        token = match(text, pos)
        kind, end = token.lastgroup, token.end()
        if kind == "id":
            value = token[0]
            add(("id", value, pos))
            regex_ok = value in _BEFORE_REGEX
        elif kind == "op":
            value = token[0]
            if value[0] == "/" and regex_ok and pos > dead:
                regex = _REGEX.match(text, pos)
                if regex:
                    add(("re", "", pos))
                    pos, regex_ok = regex.end(), False
                    continue
                line_end = _LINE_END.search(text, pos)
                dead = line_end.start() if line_end else size
            if value == "`":
                pos, regex_ok = template(end, True), False
                continue
            if value == "{":
                braces.append(0)
            elif value == "}" and braces and braces.pop():
                add(("op", ")", pos))
                add(("op", "+", pos))
                pos, regex_ok = template(end, False), False
                continue
            add(("op", value, pos))
            regex_ok = value not in (")", "]", "}")
            if not len(tokens) & 4095:
                clock.check()
        elif kind == "str":
            value = token[0]
            add(("str", value[1:-1] if len(value) > 1 and value[-1] == value[0] else value[1:], pos))
            regex_ok = False
        elif kind == "num":
            add(("num", token[0], pos))
            regex_ok = False
        elif kind == "nl":
            add(("nl", "\n", pos))
        pos = end
    return tokens


class Command:
    __slots__ = ("words", "subs", "redirects", "start", "heredoc", "unsure", "group", "body", "defines")

    def __init__(self, start: int):
        self.words: list[str] = []
        self.subs: list[list] = []  # For each word, the scripts of its command substitutions.
        self.redirects: list[tuple[str, str, list]] = []
        self.start = start
        self.heredoc = ""
        # In a subshell, a substitution, a group or function body, or under a condition (&&, ||, if, case,
        # a loop): the shell this script runs in may never make an assignment found here.
        self.unsure = False
        self.group = (0, 0)  # How many ( ) subshells the command stands in, and a number for the innermost.
        # The command takes the output of a group, a subshell or a compound command: it is the `}`, `fi`, `done`
        # or `esac` that ends one, or it stands after `) |` or holds the redirects after `)`. `body` is the
        # index, in the command's script, of the pipeline that part starts in. When the part is the body of a
        # function, `defines` is the name, and nothing is written until the function is called.
        self.body: int | None = None
        self.defines = ""


Script = list[list[Command]]  # Pipelines in order.
_BARE = re.compile(r"[^\s\"'`$\\|&;()<>]++")
_BLANK = re.compile(r"[ \t\r]++")
_IN_QUOTES = re.compile(r"[^\"\\$`]++")
_VARIABLE = re.compile(r"\$(?:\w++|[@*#?$!-]|\{[^}\n]{0,256}\}?)")
_REDIRECT = re.compile(r"\d*(?:>>|>\||>&|&>>?|<<<|<<-?|<&|<>|>|<)(?!\()")
_MAX_DEPTH = 24
_OPENERS = {"if", "while", "until", "for", "select", "case", "{"}
_CLOSERS = {"fi", "done", "esac", "}"}
_KEYWORDS = {"then", "do", "else", "elif", "!", "time"}  # Words that an opener may follow in one command.
_DEFINES = re.compile(r"\([ \t]*+\)")  # The `()` of a function definition.


class _Shell:
    def __init__(self, text: str, clock: Clock):
        self.text, self.size, self.pos, self.clock, self.steps = text, len(text), 0, clock, 0
        self.groups = 0  # Subshells opened so far: each gets a number of its own.

    def script(self, closer: str, depth: int) -> Script:
        text, size = self.text, self.size
        pipelines: Script = []
        pipeline: list[Command] = []
        command: Command | None = None
        redirect, parens, heredocs = "", [], []
        blocks, chained = 0, False  # Open compound commands, and whether `&&` or `||` stands before the command.
        # For each open compound command and each open subshell: the index of the pipeline it starts in, and
        # the name of the function it is the body of.
        opened: list[tuple[int, str]] = []
        starts: list[tuple[int, str]] = []
        closed = piped = None  # Where the subshell that has just ended starts, and the same after its `|`.
        function = ""  # The name of a function definition whose body comes next.

        def end_command(end_pipeline: bool, defines: bool = False) -> None:
            nonlocal command, pipeline, blocks, function
            if command is not None:
                first = command.words[0] if command.words else ""
                named, function = function, ""
                if first in _CLOSERS:
                    if opened:
                        command.body, command.defines = opened.pop()
                else:
                    for word in command.words:  # { {, if {, then while: each opener in front of the command.
                        if word in _OPENERS:
                            opened.append((len(pipelines), named))
                            named = ""
                        if word not in _KEYWORDS and word not in ("{", "if", "while", "until"):
                            break
                    if defines or first == "function" and len(command.words) == 2:
                        function = command.words[-1]
                command.unsure = bool(closer or parens or blocks or chained or first in _OPENERS)
                command.group = (len(parens), parens[-1] if parens else 0)
                blocks = blocks + 1 if first in _OPENERS else max(blocks - 1, 0) if first in _CLOSERS else blocks
                pipeline.append(command)
                command = None
            if end_pipeline and pipeline:
                pipelines.append(pipeline)
                pipeline = []

        while self.pos < size:
            self.steps += 1
            if not self.steps & 4095:
                self.clock.check()
            pos = self.pos
            ch = text[pos]
            blank = _BLANK.match(text, pos)
            after, closed = closed, None  # Only blanks and a redirect may stand between `)` and what takes its output.
            if blank:
                self.pos, closed = blank.end(), after
            elif ch == "\\" and text.startswith("\n", pos + 1):
                self.pos, closed = pos + 2, after
            elif ch == "\n":
                if command is not None or not pipeline:  # After `|` the pipeline goes on in the next line.
                    end_command(True)
                    chained = False
                for owner, delimiter in heredocs:
                    found = text.find("\n" + delimiter, self.pos)
                    stop = size if found == -1 else found
                    owner.heredoc = text[self.pos + 1:stop][:65536]
                    self.pos = stop if found == -1 else found + len(delimiter)
                heredocs = []
                self.pos += 1
            elif ch == "#" and (pos == 0 or text[pos - 1] in " \t\n;(|&"):
                found = text.find("\n", pos)
                self.pos = size if found == -1 else found
            elif ch == closer and (closer != ")" or not parens):
                self.pos = pos + 1
                break
            elif ch == "(" and command is not None and command.words and not command.redirects and (
                    defined := _DEFINES.match(text, pos)) and not command.subs[-1] and (
                    command.words[:-1] == ["function"]
                    or all(word == "{" or word in _KEYWORDS for word in command.words[:-1])):
                end_command(True, defines=True)  # f() and function f(): the next group or subshell is the body.
                self.pos = defined.end()
            elif ch in "()":
                if ch == "(":
                    if command is not None or not pipeline:  # After `|` the pipeline goes on into the subshell.
                        end_command(True)
                    self.groups += 1
                    parens.append(self.groups)
                    starts.append((len(pipelines), function))
                    function = ""
                else:
                    end_command(True)
                    piped = None
                    if parens:
                        parens.pop()
                        closed, name = starts.pop()
                        if name:  # The body of a function: a command without words holds where it starts.
                            command = Command(pos)
                            command.body, command.defines, closed = closed, name, None
                            end_command(True)
                self.pos = pos + 1
            elif ch == ";":
                end_command(True)
                chained, piped = False, None
                self.pos = pos + 1
            elif ch == "|":
                end_command(text.startswith("|", pos + 1))
                chained = chained or text.startswith("|", pos + 1)
                piped = after if not text.startswith("|", pos + 1) and not pipeline else None
                self.pos = pos + (2 if text[pos + 1:pos + 2] in ("|", "&") else 1)
            elif ch == "&" and not text.startswith(">", pos + 1):
                end_command(True)
                chained, piped = text.startswith("&", pos + 1), None
                self.pos = pos + (2 if text.startswith("&", pos + 1) else 1)
            elif ch in "<>&0123456789" and (operator := _REDIRECT.match(text, pos)):
                redirect, self.pos, closed = operator[0].lstrip("0123456789"), operator.end(), after
            else:
                word, subs = self.word(depth, closer)
                if self.pos == pos:
                    self.pos = pos + 1
                    continue
                if command is not None and word == "{" and command.words[:1] == ["function"] and len(
                        command.words) == 2 and not redirect:
                    end_command(True)  # function f { ...; }
                if command is None:
                    command = Command(pos)
                    # ( ... ) | sh, and ( ... ) > k: the command reads or holds the output of the subshell.
                    command.body = piped if piped is not None else after if redirect else None
                    piped = None
                if redirect:
                    command.redirects.append((redirect, word, subs))
                    if redirect.startswith("<<") and redirect != "<<<" and word:
                        heredocs.append((command, word))
                    redirect = ""
                else:
                    command.words.append(word)
                    command.subs.append(subs)
        end_command(True)
        return pipelines

    def word(self, depth: int, closer: str = "") -> tuple[str, list[Script]]:
        text, size = self.text, self.size
        parts: list[str] = []
        subs: list[Script] = []
        while self.pos < size:
            pos = self.pos
            bare = _BARE.match(text, pos)
            if bare:
                parts.append(bare[0])
                self.pos = bare.end()
                continue
            ch = text[pos]
            if ch == "\\":
                if not text.startswith("\n", pos + 1):
                    parts.append(text[pos + 1:pos + 2])
                self.pos = pos + 2
            elif ch == "'":
                end = text.find("'", pos + 1)
                end = size if end == -1 else end
                parts.append(text[pos + 1:end])
                self.pos = end + 1
            elif ch == '"':
                self.pos = pos + 1
                while self.pos < size:
                    run = _IN_QUOTES.match(text, self.pos)
                    if run:
                        parts.append(run[0])
                        self.pos = run.end()
                        continue
                    inner = text[self.pos]
                    if inner == '"':
                        self.pos += 1
                        break
                    if inner == "`" and closer == "`":
                        break
                    if inner == "\\":
                        parts.append(text[self.pos + 1:self.pos + 2])
                        self.pos += 2
                    else:
                        self.dollar(parts, subs, depth)
            elif ch == "`" and closer == "`":
                break
            elif ch in "$`":
                self.dollar(parts, subs, depth)
            elif ch in "<>" and text.startswith("(", pos + 1) and not parts and depth < _MAX_DEPTH:
                self.pos = pos + 2
                subs.append(self.script(")", depth + 1))
                parts.append("\0")
            else:
                break
        return "".join(parts), subs

    def dollar(self, parts: list[str], subs: list[Script], depth: int) -> None:
        text, pos = self.text, self.pos
        ch = text[pos]
        if ch == "`" or text.startswith("(", pos + 1):
            if depth >= _MAX_DEPTH:
                parts.append(ch)
                self.pos = pos + 1
                return
            self.pos = pos + (1 if ch == "`" else 2)
            subs.append(self.script("`" if ch == "`" else ")", depth + 1))
            parts.append("\0")
        elif text[pos + 1:pos + 2] in ("'", '"'):
            self.pos = pos + 1
        else:
            variable = _VARIABLE.match(text, pos)
            parts.append(variable[0] if variable else "$")
            self.pos = variable.end() if variable else pos + 1


def parse_shell(text: str, clock: Clock) -> Script:
    """Pipelines of simple commands. A command substitution in a word is "\\0" in its text and a script in subs."""
    return _Shell(text, clock).script("", 0)
