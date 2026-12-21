"""Shell command patterns shared by skill file and transcript analysis."""
import re

# An interpreter reading a program from stdin.
_COMMAND_PREFIX = r"(?:sudo\s+(?:-\S+\s+)*)?(?:env\s+)?(?:/\S*/)?"
_STDIN_END = r"(?=$|[<>&;|)\n])"
_STDIN_LANGUAGE = r"(?:python[0-9.]*|perl|ruby|node)(?:[ \t]+-)?[ \t]*" + _STDIN_END
STDIN_EXEC = _COMMAND_PREFIX + r"(?:(?:ba|z|da|k|fi)?sh\b(?!\s+-c)|" + _STDIN_LANGUAGE + r")"
_BASE64 = r"\bbase64\s+(?:-\w*[dD]\w*|--decode)\b"
_COMMAND_SINK = r"(?:eval|(?:ba|z|da|k)?sh\s+-c|python[\d.]*\s+-c|node\s+(?:-e|--eval))"
_SUBSTITUTION = r"\s+\"?\$\([ \t]*(?:[^\n;)]*?\|[ \t]*)?"


def _decoded_shell(decoder: str, stdin: str) -> str:
    return decoder + r"[^\n;|]*\|\s*" + stdin + r"|" + _COMMAND_SINK + _SUBSTITUTION + decoder + r"[^\n;)]*\)"


B64_EXEC = re.compile(
    _decoded_shell(_BASE64, r"(?:" + STDIN_EXEC + r"|eval\b)")
    + r"|exec\s*\(\s*(?:__import__\(\s*['\"]base64['\"]\s*\)|base64)\.b64decode",
)

_SHELL_DECODER = (
    r"(?:" + _BASE64
    + r"|\bxxd(?:[ \t]+-[\w-]+)*[ \t]+-(?:[ps]*r[ps]*|revert)\b"
    + r"|\bopenssl\s+enc(?:[ \t]+-[\w-]+)*[ \t]+-d\b)"
)
_STDIN_SHELL = r"(?:ba|z|da|k|fi)?sh\b(?:[ \t]+-[euxv]+)*(?:[ \t]+-[euxv]*s[euxv]*\b|[ \t]*" + _STDIN_END + r")"
SHELL_DECODE_EXEC = re.compile(
    r"(?:^|[|;&(])[ \t]*(?P<command>"
    + _decoded_shell(_SHELL_DECODER, _COMMAND_PREFIX + r"(?:" + _STDIN_SHELL + "|" + _STDIN_LANGUAGE + ")")
    + ")", re.M,
)
