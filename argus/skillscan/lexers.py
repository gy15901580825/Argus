"""Single-pass lexers for JavaScript and shell text.

Each pattern is one character class or a possessive group, and each is matched once at the current position.
Nothing is rescanned after a failed match, so the cost is linear in the input."""
from __future__ import annotations

import re

from argus.skillscan.flow_common import WORK, Clock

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
    __slots__ = ("words", "subs", "redirects", "start", "heredoc", "unsure", "group", "mark", "own", "scope",
                 "function")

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
        # A `cd` in a part of a pipeline or in a list put in the background ends with that part. Shells differ
        # on the last part of a pipeline that is no subshell: some run it in the shell itself, where its `cd`
        # stays. `own`: the command is such a part by itself, 2 when it is the last part of its pipeline, else 1.
        # `scope`: None, or for parts of more than one command [how many start at this command, how many end
        # with it, whether the innermost that ends is the last part of its pipeline].
        self.own = 0
        self.scope: list | None = None
        # The name of the function whose body starts at this command, as a group or a compound command. "" for
        # the command that only names a function being defined, which is no call of it.
        self.function: str | None = None
        # None for most commands, or (body, defines, inlet, opens, feeds).
        # `body`: the command takes the output of a group, a subshell or a compound command. It is the `}`,
        # `fi`, `done` or `esac` that ends one, or it stands after `) |` or holds the redirects after `)`. The
        # value is the index, in the command's script, of the pipeline that part starts in. When the part is
        # the body of a function, `defines` is the name, and nothing is written until the function is called.
        # `inlet`: the command is the first of its pipeline inside such a part, and reads the input of the part
        # with this number. -1 is the body of a function. `opens`: the numbers of the parts that start at this
        # command, which have the input this command has. `feeds`: for the parts of the script with redirects
        # of their own, by number, the command that holds them: the `}`, `fi`, `done` or `esac`, or the
        # command without words after `)`. It is filled when the part ends, after the mark is made.
        self.mark: tuple[int | None, str, int | None, tuple[int, ...], dict[int, Command] | None] | None = None


def _scope(command: Command) -> list:
    if command.scope is None:
        command.scope = [0, 0, False]
    return command.scope


Script = list[list[Command]]  # Pipelines in order.
_BARE = re.compile(r"[^\s\"'`$\\|&;()<>]++")
_ENDS_WORD = ("", " ", "\t", "\n")
_BLANK = re.compile(r"[ \t\r]++")
_IN_QUOTES = re.compile(r"[^\"\\$`]++")
_VARIABLE = re.compile(r"\$(?:\w++|[@*#?$!-]|\{[^}\n]{0,256}\}?)")
_REDIRECT = re.compile(r"\d*(?:>>|>\||>&|&>>?|<<<|<<-?|<&|<>|>|<)(?!\()")
_MAX_DEPTH = 24
_CHARACTER_WORK, _TOKEN_WORK, _COMMAND_WORK, _EXPANSION_WORK, _SCRIPT_WORK = (
    WORK["character"], WORK["token"], WORK["command"], WORK["expansion"], WORK["script"])
_OPENERS = {"if", "while", "until", "for", "select", "case", "{"}
_CLOSERS = {"fi", "done", "esac", "}"}
_KEYWORDS = {"then", "do", "else", "elif", "!", "time"}  # Words that an opener may follow in one command.
_DEFINES = re.compile(r"\([ \t]*+\)")  # The `()` of a function definition.
# What may stand between the `)` of a subshell and the command that takes its output: a `|` and what opens
# the next command, with comments, or one redirect.
_TAKES = re.compile(r"(?:[ \t\r]|\\\n)*+(?:(\|&?+(?!\|)(?:[ \t\r\n(]|\\\n|(?<=[ \t\n(|&])#[^\n]*+)*+)|"
                    r"\d*+(?:>>|>\||>&|&>>?|<<<|<<-?|<&|<>|>|<)(?!\()(?:[ \t\r]|\\\n)*+)")
_LEADERS = _OPENERS | _KEYWORDS
_MARKED = _LEADERS | _CLOSERS | {"function"}


class _Parts:
    """The groups, subshells and compound commands that are open in one script. The lexer keeps one only
    while a part is open or a function definition waits for its body, so that most commands cost nothing.
    `nest`, `entered` and `outer` say which part's input a command reads. They are kept only from the first
    `|`, redirect, shell keyword or `(` at the start of a command on, or in a text that may read decoded data
    from the start: a `(` after a word, which is what is left of a substitution too deep to read, costs nothing."""
    __slots__ = ("opened", "bodies", "nest", "entered", "outer", "function")

    def __init__(self) -> None:
        # For each open compound command: the index of the pipeline it starts in, and the name of the function
        # it is the body of. For a subshell that is the body of a function: its depth, and the name.
        self.opened: list[tuple[int, str]] = []
        self.bodies: dict[int, str] = {}
        # The numbers of the open parts of both kinds, innermost last. The subshells opened since the last
        # command, and the part around the first of them.
        self.nest: list[int] = []
        self.entered: list[int] = []
        self.outer: int | None = None
        self.function = ""  # The name of a function definition whose body comes next.


class _Shell:
    def __init__(self, text: str, clock: Clock, fed: bool = False):
        self.text, self.size, self.pos, self.clock, self.steps = text, len(text), 0, clock, 0
        self.work = len(text) * _CHARACTER_WORK  # Steps of the file's work limit not yet counted, beyond the tokens.
        self.fed = fed  # The text may read decoded data from its start: a piped code string, a written file.
        self.feeds: dict[int, Command] = {}  # See Command.mark.
        self.groups = 0  # Subshells opened so far: each gets a number of its own.

    def script(self, closer: str, depth: int) -> Script:
        text, size = self.text, self.size
        self.work += _SCRIPT_WORK
        pipelines: Script = []
        pipeline: list[Command] = []
        command: Command | None = None
        redirect, parens, heredocs = "", [], []
        starts: list[int] = []  # For each open subshell, the index of the pipeline it starts in.
        blocks, chained = 0, False  # Open compound commands, and whether `&&` or `||` stands before the command.
        parts: _Parts | None = None
        tracking = self.fed  # A part may have piped input: see _Parts.
        closed = None  # Where the last subshell that ended starts. `ended` is then where its `)` ends.
        shut = 0  # The number of that subshell, when it has one.
        piped = False  # ( ... ) | 2>/dev/null sh: a redirect opens the command after the pipe of that subshell.
        # For the parts whose `cd` the shell undoes, see Command.scope. `head` is the first command of the
        # and-or list being read and `tail` the last command read: `&` puts that list in the background.
        # `heads` keeps the head of the list around each open subshell. `scopes` holds, for each open compound
        # command, the command it starts at, whether a `|` stands before it, and the head of the list around it.
        head: Command | None = None
        tail: Command | None = None
        heads: list[Command | None] = []
        scopes: list[tuple[Command, bool, Command]] = []
        joint = False  # `&&` or `||` was the last thing read: the list goes on in the next line.
        joined = False  # The command stands after the `|` of a subshell.
        level = 0  # How many subshells were open where the last one ended.
        inside = False  # The command is the first of a subshell that is a part of a pipeline, and no part itself.
        headed = False  # The command before named a function after a `|`: the body that starts here is that part.

        def track() -> None:
            nonlocal tracking, parts
            tracking = True  # The parts that are open now have no input the reader follows.
            if parens or parts is not None:
                parts = parts or _Parts()
                parts.nest = [-1] * (len(parts.opened) + len(parens))

        def end_command(end_pipeline: bool, defines: bool = False) -> None:
            nonlocal command, pipeline, blocks, parts, head, tail, joined, inside, headed
            if command is not None:
                first = command.words[0] if command.words else ""
                worded = first in _MARKED  # Most commands are not, and need none of the checks on the word.
                if worded and not tracking:
                    track()
                grew = len(parts.opened) if worded and parts is not None else 0
                if worded or defines or parts is not None and (tracking or parts.function):
                    parts = self.mark(command, first, defines, parts or _Parts(), len(pipelines), not pipeline,
                                      tracking)
                if worded:  # Only these open or end a compound command.
                    grew = (len(parts.opened) if parts is not None else 0) - grew
                fed = joined or bool(pipeline) and not inside or headed
                joined = inside = False
                headed = defines and fed
                tail = command
                if grew < 0 and scopes:
                    # { ...; } | P, P | { ...; }: the compound command that ends here is a part of a pipeline.
                    opener, undone, head = scopes.pop()
                    if undone or not end_pipeline:
                        _scope(opener)[0] += 1
                        _scope(command)[1] += 1
                        command.scope[2] = end_pipeline
                else:
                    if head is None:
                        head = command
                    if grew > 0:  # A list inside the compound command starts at its first command.
                        scopes.extend([(command, fed, head)] + [(command, False, command)] * (grew - 1))
                        head = command
                        fed = False
                    if not end_pipeline:  # The command itself is a part of a pipeline.
                        command.own = 1
                    elif fed:
                        command.own = 2
                command.unsure = bool(closer or parens or blocks or chained or worded and first in _OPENERS)
                command.group = (len(parens), parens[-1] if parens else 0)
                if worded:
                    blocks = blocks + 1 if first in _OPENERS else max(blocks - 1, 0) if first in _CLOSERS else blocks
                pipeline.append(command)
                command = None
            if end_pipeline and pipeline:
                pipelines.append(pipeline)
                pipeline = []

        while self.pos < size:
            self.steps += 1
            if not self.steps & 4095:
                self.clock.check(4096 * _TOKEN_WORK + self.work)
                self.work = 0
            pos = self.pos
            ch = text[pos]
            blank = _BLANK.match(text, pos)
            if blank:
                self.pos = blank.end()
            elif ch == "\\" and text.startswith("\n", pos + 1):
                self.pos = pos + 2
            elif ch == "\n":
                if command is not None or not pipeline:  # After `|` the pipeline goes on in the next line.
                    end_command(True)
                    chained = False
                    if not joint:
                        head = None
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
            elif ch in "()":
                if ch == "(" and command is not None and text[pos + 1:pos + 2] in ") \t" and command.words and (
                        defined := _DEFINES.match(text, pos)) and not command.redirects and not command.subs[-1] and (
                        command.words[:-1] == ["function"]
                        or all(word == "{" or word in _KEYWORDS for word in command.words[:-1])):
                    end_command(True, defines=True)  # f() and function f(): the next group or subshell is the body.
                    self.pos = defined.end()
                    continue
                if ch == "(":
                    if command is None and not tracking:
                        track()
                    if command is not None or not pipeline:  # After `|` the pipeline goes on into the subshell.
                        end_command(True)
                    self.groups += 1
                    parens.append(self.groups)
                    starts.append(len(pipelines))
                    heads.append(head)
                    head, joint, inside, headed = None, False, bool(pipeline), False
                    if parts is not None and parts.function:
                        parts.bodies[len(parens)] = parts.function
                        parts.function = ""
                        if tracking:
                            parts.nest.append(-1)
                    elif tracking:
                        if parts is None:
                            parts = _Parts()
                        if not parts.entered:
                            parts.outer = parts.nest[-1] if parts.nest else None
                        parts.nest.append(self.groups)
                        parts.entered.append(self.groups)
                else:
                    end_command(True)
                    closed, piped = None, False
                    head = None  # Also after the `)` of a `case` pattern.
                    if parens:
                        parens.pop()
                        closed = starts.pop()
                        head = heads.pop()
                        ended = pos + 1
                        level = len(parens)
                        shut = 0
                        if parts is not None:
                            if tracking:
                                shut = parts.nest.pop()
                                parts.entered.clear()
                            if parts.bodies and (name := parts.bodies.pop(len(parens) + 1, "")):
                                # The body of a function: a command without words holds where it starts.
                                command = Command(pos)
                                self.work += _COMMAND_WORK
                                command.mark, closed = (closed, name, None, (), None), None
                                end_command(True)
                            elif not (parts.opened or parts.nest or parts.function or parts.bodies):
                                parts = None
                self.pos = pos + 1
            elif ch == ";":
                end_command(True)
                chained = False
                head = None
                self.pos = pos + 1
            elif ch == "|":
                end_command(text.startswith("|", pos + 1))
                chained = chained or text.startswith("|", pos + 1)
                joint = text.startswith("|", pos + 1)
                if not tracking and not text.startswith("|", pos + 1):
                    track()
                self.pos = pos + (2 if text[pos + 1:pos + 2] in ("|", "&") else 1)
            elif ch == "&" and not text.startswith(">", pos + 1):
                end_command(True)
                chained = joint = text.startswith("&", pos + 1)
                if not chained:
                    if head is not None and head is tail:  # A command in the background: its `cd` ends with it.
                        head.own = 1
                    elif head is not None:  # A list in the background.
                        _scope(head)[0] += 1
                        _scope(tail)[1] += 1
                    head = None
                self.pos = pos + (2 if text.startswith("&", pos + 1) else 1)
            elif ch in "<>&0123456789" and (operator := _REDIRECT.match(text, pos)):
                if closed is not None and command is None and (taken := _TAKES.match(text, ended)):
                    piped = bool(taken[1]) and taken.end() == pos
                redirect, self.pos = operator[0].lstrip("0123456789"), operator.end()
                if not tracking:
                    track()  # A file written here may be the input of a later part.
            else:
                bare = _BARE.match(text, pos)
                if bare and text[bare.end():bare.end() + 1] in _ENDS_WORD:
                    word, subs, self.pos = bare[0], [], bare.end()  # What `word` gives for a plain word, sooner.
                else:
                    word, subs = self.word(depth, closer)
                    if self.pos == pos:
                        self.pos = pos + 1
                        continue
                if command is None:
                    command = Command(pos)
                    self.work += _COMMAND_WORK
                    joint = False
                    if closed is not None:
                        # ( ... ) | sh, and ( ... ) > k: the command reads or holds the output of the subshell.
                        if piped:
                            # ( ... ) | ( cd d; sh ): the second subshell is the part, not its first command.
                            command.mark, piped, joined = (closed, "", None, (), None), False, len(parens) == level
                        elif (taken := _TAKES.match(text, ended)) and taken.end() == pos and (taken[1] or redirect):
                            command.mark = (closed, "", None, (), None)
                            joined = bool(taken[1]) and len(parens) == level
                            if shut > 0 and redirect:  # ( ... ) < k: the redirects of the subshell.
                                self.feeds[shut] = command
                        closed = None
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

    def mark(self, command: Command, first: str, defines: bool, parts: _Parts, index: int,
             leads: bool, tracking: bool) -> _Parts | None:
        """Set the mark of a command that ends at pipeline `index`, and that `leads` its pipeline or not.
        Gives back the open parts, or None when none is left."""
        named, parts.function = parts.function, ""
        if first == "function" and command.words[2:3] == ["{"] and not command.subs[1]:
            # function f { ...; }: the command is the start of the body.
            named, first = command.words[1], "{"
            del command.words[:2], command.subs[:2]
        body, name = command.mark[:2] if command.mark else (None, "")
        inlet, opens, nest = None, [], parts.nest
        if tracking:
            if nest and leads:
                inlet = parts.outer if parts.entered else nest[-1]
            if parts.entered:
                opens = parts.entered
                parts.entered = []
        if first in _LEADERS:
            for word in command.words:  # { {, if {, then while: each opener in front of the command.
                if word in _OPENERS:
                    parts.opened.append((index, named))
                    if named:
                        command.function = named
                    if not tracking:
                        named = ""
                    elif named:  # The body of a function has the input of its caller.
                        nest.append(-1)
                        inlet, named = -1, ""
                    else:
                        self.groups += 1
                        nest.append(self.groups)
                        opens.append(self.groups)
                if word not in _KEYWORDS and word not in ("{", "if", "while", "until"):
                    break
        elif first in _CLOSERS and parts.opened:
            body, name = parts.opened.pop()
            if tracking and (ended := nest.pop()) > 0 and command.redirects:
                self.feeds[ended] = command  # { ...; } < k: the redirects of the part.
        if defines or first == "function" and len(command.words) == 2:
            parts.function = command.words[-1]
            command.function = ""
        if body is not None or inlet is not None or opens:
            command.mark = (body, name, inlet, tuple(opens), self.feeds if opens else None)
        return parts if parts.opened or nest or parts.function or parts.bodies else None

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
        self.work += _EXPANSION_WORK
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


def parse_shell(text: str, clock: Clock, fed: bool = False) -> Script:
    """Pipelines of simple commands. A command substitution in a word is "\\0" in its text and a script in subs.
    `fed` says the text is a code string whose input may be decoded data."""
    shell = _Shell(text, clock, fed)
    script = shell.script("", 0)
    # What is not counted since the last check: most texts are shorter than one. The limit shows at the
    # next step of the reader that asked.
    clock.left -= (shell.steps & 4095) * _TOKEN_WORK + shell.work
    return script
