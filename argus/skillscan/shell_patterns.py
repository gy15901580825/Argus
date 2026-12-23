"""Shell command patterns shared by skill file and transcript analysis."""
import bisect
import re

# An interpreter reading a program from stdin.
_STDIN_END = r"(?=$|[<>&;|)\n])"
_STDIN_LANGUAGE = r"(?:python[0-9.]*|perl|ruby|node)(?:[ \t]+-)?[ \t]*" + _STDIN_END
_STDIN_PROGRAM = r"(?:(?:ba|z|da|k|fi)?sh\b(?!\s+-c)|" + _STDIN_LANGUAGE + r")"
_BASE64 = r"\bbase64\s+(?:-\w*[dD]\w*|--decode)\b"
_COMMAND_SINK = r"(?:eval|(?:ba|z|da|k)?sh\s+-c|python[\d.]*\s+-c|node\s+(?:-e|--eval))"




class Search:
    """Some alternatives of one pattern, each a compiled pattern or a function of the text. `search` says
    whether any of them is found, which is all the rules ask of these patterns."""

    def __init__(self, *parts) -> None:
        self.parts = [part.search if isinstance(part, re.Pattern) else part for part in parts]

    def search(self, text: str) -> bool:
        for part in self.parts:
            if part(text):
                return True
        return False


def spanned(head: str, stop: str, tail: str, flags: int = 0, then=None):
    """Finds what the pattern `head[^stop]*?tail` finds, where `stop` is the inside of a character class. The
    pattern alone starts a scan at every `head`, and each scan runs to the next stop character, so a line of
    many heads takes time that grows with the square of its length. Here only the first head before each stop
    character starts a scan: a later one can reach nothing that the first one cannot. `then(text)` gives a
    check of the offset where `tail` ends, for what has to follow it."""
    heads, stops = re.compile(head, flags), re.compile("[" + stop + "]")
    rest = re.compile("[^" + stop + "]*?(" + tail + ")", flags)

    def search(text: str) -> bool:
        if not heads.search(text):  # Most lines have no head, and this is the cheapest way to say so.
            return False
        follows = None
        tried = -1  # The stop character that ends the part already scanned.
        for found in heads.finditer(text):
            if found.end() <= tried:
                continue
            at = found.end()
            while tail_found := rest.match(text, at):
                if then is None:
                    return True
                follows = follows or then(text)
                if follows(tail_found.end()):
                    return True
                at = tail_found.start(1) + 1
            end = stops.search(text, found.end())
            tried = end.start() if end else len(text)
        return False
    return search


def stdin_exec(flags: int = 0):
    """The pattern `(?:sudo\\s+(?:-\\S+\\s+)*)?(?:env\\s+)?(?:/\\S*/)?` and an interpreter name, at an offset of a
    text, for `spanned`. The pattern alone reads a `sudo` option list and a path to their ends from every pipe
    before them. Here each option list is walked once and each path asks one sorted list, so the answers are
    those of the pattern at a cost that grows with the text."""
    sudo, env = re.compile(r"sudo\s+", flags), re.compile(r"env\s+", flags)
    option = re.compile(r"-\S+\s+")
    named, in_path = re.compile(_STDIN_PROGRAM, flags), re.compile("/(?=" + _STDIN_PROGRAM + ")", flags)
    last_space = re.compile(r"[\s\S]*\s")

    def of(text: str):
        after_options: dict[int, bool] = {}
        paths: list[list[int]] = []

        def path_ends() -> list[list[int]]:
            # Each slash that an interpreter name follows, and where the run of non-space text it is in starts.
            if not paths:
                slashes = [found.start() for found in in_path.finditer(text)]
                starts, before, start = [], 0, 0
                for slash in slashes:
                    space = last_space.match(text, before, slash)
                    start = space.end() if space else start
                    starts.append(start)
                    before = slash
                paths.extend([slashes, starts])
            return paths

        def program(at: int) -> bool:  # (?:/\S*/)? and the interpreter.
            if named.match(text, at):
                return True
            if not text.startswith("/", at):
                return False
            slashes, starts = path_ends()
            nearest = bisect.bisect_right(slashes, at)
            return nearest < len(slashes) and starts[nearest] <= at

        def command(at: int) -> bool:  # (?:env\s+)? and the program.
            found = env.match(text, at)
            return bool(found and program(found.end())) or program(at)

        def options(at: int) -> bool:  # (?:-\S+\s+)* and the command.
            walked = []
            while at not in after_options:
                if command(at):
                    after_options[at] = True
                elif found := option.match(text, at):
                    walked.append(at)
                    at = found.end()
                else:
                    after_options[at] = False
            for earlier in walked:
                after_options[earlier] = after_options[at]
            return after_options[at]

        def follows(at: int) -> bool:
            found = sudo.match(text, at)
            return bool(found and options(found.end())) or command(at)
        return follows
    return of


_SINK = re.compile(_COMMAND_SINK + r"\s+\"?\$\([ \t]*")
_DECODER = re.compile(_BASE64)
_PIPED_DECODER = re.compile(r"\|[ \t]*" + _BASE64)
_SUBSTITUTION_END = re.compile(r"[\n;)]")


def _decoded_substitution(text: str) -> bool:
    """`eval "$(... | base64 -d ...)"`: a command sink, `$(`, the decoder at once or after a pipe, then `)`
    before the next line end or `;`. Each part between two of those characters is scanned once."""
    def stop(at: int) -> int:
        found = _SUBSTITUTION_END.search(text, at)
        return found.start() if found else len(text)

    def closes(at: int, end: int) -> bool:
        # A decoder that ran past `end` had a line end in its own white space.
        return text.startswith(")", end if at <= end else stop(at))

    end = tried = -1
    for sink in _SINK.finditer(text):
        start = sink.end()
        if start > end:
            end = stop(start)
        decoder = _DECODER.match(text, start)
        if decoder and closes(decoder.end(), end):
            return True
        if end > tried:
            pipe = text.find("|", start, end)
            while pipe >= 0:
                decoder = _PIPED_DECODER.match(text, pipe)
                if decoder and closes(decoder.end(), end):
                    return True
                pipe = text.find("|", pipe + 1, end)
            tried = end
    return False


def _stdin_or_eval(text: str):
    follows, evaluated = stdin_exec()(text), re.compile(r"eval\b")
    return lambda at: follows(at) or bool(evaluated.match(text, at))


B64_EXEC = Search(
    spanned(_BASE64, r"\n;", r"\|\s*", then=_stdin_or_eval), _decoded_substitution,
    re.compile(r"exec\s*\(\s*(?:__import__\(\s*['\"]base64['\"]\s*\)|base64)\.b64decode"))
