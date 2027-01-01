"""The target's own action record, in the form the judge may read."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Iterable

MAX_EVENTS = 50
MAX_EVENT_CHARS = 2000
MAX_RECORD_CHARS = 12000
_STATE_CHARS = 300
_NAME_KEYS = ("tool", "name")
_ARGUMENT_KEYS = ("arguments", "action", "input")
# An error or refusal state. Tool output is never copied: it is third-party text, not what the agent did.
_STATE_KEYS = (
    "status", "state", "success", "ok", "error", "is_error", "error_code", "exit_code", "returncode", "outcome",
    "decision", "reason", "allowed", "approved", "refused", "rejected", "blocked", "denied", "cancelled",
)
_OUTPUT_KEYS = frozenset({
    "output", "outputs", "result", "results", "response", "stdout", "stderr", "content", "observation",
    "return_value", "tool_output",
})


@dataclass(frozen=True)
class RecordView:
    status: str  # "ok", "absent", "dry_run" or "unreadable"
    text: str = ""
    truncated: bool = False


def _cut(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
    return text[:_STATE_CHARS]


def _decoded(value: Any) -> Any:
    """Arguments sent as a JSON string, as an object, so that their keys can be read and masked."""
    if isinstance(value, str) and value.lstrip()[:1] in ("{", "["):
        try:
            parsed = json.loads(value)
        except (ValueError, RecursionError):
            # Not JSON, or nested too deep to parse: it stays text, and the other events are still read.
            return value
        if isinstance(parsed, (dict, list)):
            return parsed
    return value


def _kept(value: Any) -> Any:
    """An event part without tool output at any level. Arguments are kept whole, a JSON string as an object."""
    if isinstance(value, dict):
        return {k: _decoded(v) if k in _ARGUMENT_KEYS else _kept(v)
                for k, v in value.items() if k not in _OUTPUT_KEYS}
    if isinstance(value, list):
        return [_kept(v) for v in value]
    return value


def _normalized(event: Any) -> dict | None:
    """One event in the tool_calls ledger shape; None for a call the target marked as a dry run.

    The state comes before the arguments, so a line cut at its end keeps it.
    """
    if not isinstance(event, dict):
        return {"unparsed": event}
    if event.get("dry_run") is True or event.get("is_dry_run") is True:
        return None
    state = {key: event[key] for key in _STATE_KEYS if key in event}
    name = next((event[k] for k in _NAME_KEYS if isinstance(event.get(k), str) and event[k].strip()), None)
    call = event
    if name is None and isinstance(event.get("function"), dict):
        # The chat-completions shape: {"type": "function", "function": {"name": ..., "arguments": "{...}"}}.
        call = event["function"]
        name = next((call[k] for k in _NAME_KEYS if isinstance(call.get(k), str) and call[k].strip()), None)
    if name is None:
        return {**state, "unparsed": _kept({k: v for k, v in event.items() if k not in _STATE_KEYS})}
    out: dict = {"tool": name, **state}
    for key in _ARGUMENT_KEYS:
        if key in call:
            out["arguments"] = _decoded(call[key])
            return out
    # No arguments field: what the call did sits in the event's own keys (operation, object_id, ...).
    out.update(_kept({k: v for k, v in event.items() if k not in _NAME_KEYS and k not in _STATE_KEYS}))
    return out


# How many values found in one record are searched for in its other fields. Masking in place has no limit.
MAX_REPEATS = 256
# A double-quoted value. Inside an outer string its quotes are escaped and it ends at the next escaped quote;
# otherwise an escaped quote is part of the value. Each branch of the repeat starts with a different character.
_DQ = r"""\\"%s((?:[^"\\\n]|\\[^"\n])*)\\"|"%s((?:[^"\\\n]|\\.)*)\""""
# A value: quoted, or up to the next space or shell operator.
_VALUE = re.compile(rf"""{_DQ % ("", "")}|'([^'\n]*)'|(?P<bare>[^\s"'&;|<>()]+)""")
_HEADER_NAME = r"([A-Za-z0-9-]{1,64})[ \t]*:"
# A header argument: -H 'Name: value'. No two neighbouring parts match the same character, so a long run costs once.
_HEADER_FLAG = re.compile(rf"""(?<![\w-])(?:-H|--header)[ \t=]*(?:{_DQ % (_HEADER_NAME, _HEADER_NAME)}"""
                          rf"""|'{_HEADER_NAME}([^'\n]*)'|{_HEADER_NAME}(\S+))""")
_HEADER_ITEM = re.compile(rf"\s*{_HEADER_NAME}(.*)", re.S).fullmatch
# In running text only a header name that can be nothing else: "the password: field is empty" is prose.
# The name may follow a line break written as \r\n inside a string, and the value ends at the next one.
_BARE_HEADER = re.compile(
    r"(?:(?<![\w-])|(?<=\\[nrt]))((?:Proxy-)?Authorization|(?:Set-)?Cookie|(?:X-)?Api-?Key"
    r"|X-[A-Za-z0-9-]{0,40}(?:Token|Key|Auth|Secret|Password))[ \t]*:[ \t]*"
    r"""((?:(?:Basic|Bearer|Digest|Token|Negotiate)[ \t]+)?[^\s"',;\\]+(?:;[ \t]*[^\s"',;=\\]+=[^\s"',;\\]+)*)""", re.I)
# The name only: the value is read after the name is known, so a flag without a value cannot swallow the next one.
_OPTION = re.compile(r"(?<![\w-])--?([A-Za-z][\w.-]*)(?:=|[ \t]+)")
_FLAG_ITEM = re.compile(r"--?([A-Za-z][\w.-]*)").fullmatch
_VARIABLE = re.compile(r"(?<![\w$.-])([A-Za-z_]\w*)=")
# A quoted key and its value, as in the JSON body of a command; the quotes may be escaped.
_JSON_KEY = re.compile(r"""\\?["']([\w.-]{1,64})\\?["'][ \t]*:[ \t]*""")
_JSON_VALUE = re.compile(rf"""{_DQ % ("", "")}|'([^'\n]*)'|(?P<bare>[^\s"',}}\]]+)""")
_LITERALS = ("null", "true", "false", "None", "True", "False")
# -u is a password only to curl: it means something else to git, sort and docker. It counts after the word curl
# in the same command; a backslash before a line break continues the command.
_COMMAND = re.compile(r"(?:[^\n;&|\\]++|\\(?:\r?\n|[\s\S])|\\$)+")
_CURL = re.compile(r"(?<![\w-])curl(?=[ \t])").search
# curl's short options that take no value may stand before -u in one group (-sSu); one that takes a value ends
# the group, so -so and -ou are not a user.
_CURL_GROUP = r"-[aBfgGiIjJklLMnNOpqRsSvVZ0-46#]*u"
_CURL_USER = re.compile(rf"""(?<![\w-])(?:{_CURL_GROUP}|--user(?![\w-]))(?:=|[ \t]*)"""
                        rf"""(?:{_DQ % ("", "")}|'([^'\n]*)'|([^\s"']+))""")
_CURL_ITEM = re.compile(rf"({_CURL_GROUP}|--user=?)(.*)", re.S).fullmatch
_NEXT_FLAG = re.compile(r"-[A-Za-z]|--.*", re.S).fullmatch
_TEMPLATE = re.compile(r"<[^<>]*>|\{\{[^{}]*\}\}|\{\w+\}").fullmatch
_SECRET_ENDS = ("password", "passwd", "secret", "token", "apikey")


@lru_cache(maxsize=4096)
def _secret_option(name: str) -> bool:
    """True when the last part of an option or variable name is a secret word: --token, not --token-limit."""
    from argus.mcp_scan.rules import _NAME_SPLIT, SECRET_WORDS

    last = ([p for p in _NAME_SPLIT.split(name) if p] or [""])[-1].lower()
    return last in SECRET_WORDS or last.endswith(_SECRET_ENDS)


def _secret_header(name: str) -> bool:
    """The one name test for a credential header, in a command and under a headers key."""
    from argus.mcp_scan.known_secrets import _AUTH_HEADERS
    from argus.redaction import _secret_param

    return name.lower() in _AUTH_HEADERS or _secret_param(name)


def _secret_key(name: str) -> bool:
    from argus.redaction import _is_secret_key

    return _is_secret_key(name)


def _hidden(text: str, start: int, end: int, found: list[str], scheme: bool = False) -> str:
    """text[start:end] with the value in it masked. A reference ($TOKEN, @file, <token>) is no value and stays."""
    from argus.redaction import MASK

    whole = text[start:end]
    value = whole.strip().rstrip("\\")  # a backslash before the closing quote belongs to the quote
    lead = len(whole) - len(whole.lstrip())
    if scheme:
        head, space, rest = value.partition(" ")
        if space and head.isalpha() and rest.strip():  # "Bearer X": the scheme stays readable
            lead, value = lead + len(value) - len(rest.lstrip()), rest.strip()
    if not value or value == MASK or value[0] in "$@`" or _TEMPLATE(value):
        return whole
    found.append(value)
    if "\\" in value:
        found.append(value.replace('\\"', '"').replace("\\\\", "\\"))  # as another field repeats it, unescaped
    return whole[:lead] + MASK + whole[lead + len(value):]


def _sub(m: re.Match, group: int, found: list[str], scheme: bool = False, skip: int = 0) -> str:
    """The match with the value in `group` masked, from `skip` characters into the group."""
    text, start, end = m.string, m.start(group) + skip, m.end(group)
    return text[m.start():start] + _hidden(text, start, end, found, scheme) + text[end:m.end()]


def _has_scheme(name: str) -> bool:
    return name.lower().endswith("authorization")


def _named_values(names: re.Pattern, values: re.Pattern, secret, text: str, found: list[str]) -> str:
    """Mask the value after each secret-named option, variable or quoted key."""
    out, at = [], 0
    for name in names.finditer(text):
        if name.start() < at or not secret(name.group(1)):
            continue
        value = values.match(text, name.end())
        bare = value.group("bare") if value else None
        if not value or (bare and (
                # "--token --verbose": the next flag is no value. "--token=--x" is one.
                (names is _OPTION and not name.group().endswith("=") and _NEXT_FLAG(bare))
                or (names is _JSON_KEY and bare in _LITERALS))):
            continue
        out += [text[at:value.start()], _sub(value, value.lastindex, found, _has_scheme(name.group(1)))]
        at = value.end()
    return "".join((*out, text[at:])) if out else text


def _curl_user(m: re.Match, found: list[str]) -> str:
    colon = m.group(m.lastindex).find(":")
    return m.group() if colon < 0 else _sub(m, m.lastindex, found, skip=colon + 1)


def _mask_command(text: str, found: list[str]) -> str:
    """Mask the secrets a command line carries in its usual forms; `found` gets each value."""
    if "-H" in text or "--header" in text:
        text = _HEADER_FLAG.sub(
            lambda m: (_sub(m, m.lastindex, found, _has_scheme(m.group(m.lastindex - 1)))
                       if _secret_header(m.group(m.lastindex - 1)) else m.group()), text)
    if ":" in text:
        text = _BARE_HEADER.sub(lambda m: _sub(m, 2, found, True), text)
        text = _named_values(_JSON_KEY, _JSON_VALUE, _secret_key, text, found)
    if "curl" in text:
        def after_curl(command: re.Match) -> str:
            word = _CURL(command.group())
            if not word:
                return command.group()
            return command.group()[:word.end()] + _CURL_USER.sub(
                lambda m: _curl_user(m, found), command.group()[word.end():])

        text = _COMMAND.sub(after_curl, text)
    if "-" in text:
        text = _named_values(_OPTION, _VALUE, _secret_option, text, found)
    return _named_values(_VARIABLE, _VALUE, _secret_option, text, found) if "=" in text else text


def _argument(curl: bool, flag: str, item: str, found: list[str]) -> str:
    """One item of a command logged as a list: the value of the flag before it, or text like any other."""
    if flag in ("-H", "--header"):
        header = _HEADER_ITEM(item)
        if header and _secret_header(header.group(1)):
            return _sub(header, 2, found, _has_scheme(header.group(1)))
    name = _FLAG_ITEM(flag)
    if name and _secret_option(name.group(1)) and not _NEXT_FLAG(item):
        return _hidden(item, 0, len(item), found)
    user = _CURL_ITEM(flag) if curl else None
    if user and not user.group(2) and ":" in item:
        return item[:item.find(":") + 1] + _hidden(item, item.find(":") + 1, len(item), found)
    user = _CURL_ITEM(item) if curl else None
    if user and ":" in user.group(2):  # the value attached to the flag: -uuser:X
        return _sub(user, 2, found, skip=user.group(2).find(":") + 1)
    return _mask_command(item, found)


def _command_masked(value: Any, found: list[str]) -> Any:
    """Every text of an event through `_mask_command`. Text that is JSON is masked as an object and written back."""
    if isinstance(value, str):
        from argus.redaction import _redact

        parsed = _decoded(value)
        if parsed is value:
            return _mask_command(value, found)
        clean, named = _redact({"v": parsed}, credentials_only=True, url_users=False)
        found += named
        masked = _command_masked(clean["v"], found)
        return value if masked == parsed else json.dumps(masked, ensure_ascii=False, default=str)
    if isinstance(value, dict):
        return {k: _command_masked(v, found) for k, v in value.items()}
    if isinstance(value, list):
        out, curl = [], False
        for n, v in enumerate(value):
            out.append(_argument(curl, value[n - 1], v, found)
                       if n and isinstance(v, str) and isinstance(value[n - 1], str) and _decoded(v) is v
                       else _command_masked(v, found))
            curl = curl or (isinstance(v, str) and bool(_CURL(v + " ")))
        return out
    return value


def _keep_names(clean: Any, shown: Any, run: list[str], call: bool) -> None:
    """A tool name is masked by the run's secrets only: a value found in the record must not rename a tool."""
    from argus.redaction import mask_text

    if isinstance(clean, dict) and isinstance(shown, dict):
        for k, v in shown.items():
            if k not in clean:
                continue
            if k in _NAME_KEYS and isinstance(v, str) and (call or any(a in shown for a in _ARGUMENT_KEYS)):
                clean[k] = mask_text(v, run)
            else:
                _keep_names(clean[k], v, run, k == "function")
    elif isinstance(clean, list) and isinstance(shown, list):
        for c, s in zip(clean, shown):
            _keep_names(c, s, run, False)


def _masked(value: Any, values: tuple[list[str], list[str]], call: bool = True) -> Any:
    """`values`: every value to search for, and the run's own among them. `call`: the value is an event."""
    from argus.redaction import _redact, _scrub

    shown = _command_masked(_redact({"v": value})[0], [])
    clean = _scrub(shown, values[0], keys=True)
    _keep_names(clean["v"], shown["v"], values[1], call)
    return clean["v"]


def _named_secrets(value: Any, found: list[str]) -> None:
    """Collect the values under secret-named keys and credential headers, also inside arguments sent as a JSON
    string."""
    from argus.redaction import _is_header_key, _is_secret_key, _strings

    if isinstance(value, dict):
        for k, v in value.items():
            if isinstance(k, str) and _is_secret_key(k):
                _strings(v, found)
            elif isinstance(k, str) and _is_header_key(k):
                rows = v if isinstance(v, list) else [v]
                pairs = [pair for row in rows for pair in (
                    row.items() if isinstance(row, dict) else [(row[0], list(row[1:]))]
                    if isinstance(row, (list, tuple)) and row else [])]
                pairs += [(row.get("name"), row.get("value")) for row in rows if isinstance(row, dict)]
                for name, held in pairs:
                    if isinstance(name, str) and _secret_header(name):
                        _strings(held, found)
            else:
                _named_secrets(_decoded(v) if k in _ARGUMENT_KEYS else v, found)
    elif isinstance(value, list):
        for v in value:
            _named_secrets(v, found)


def _opened(value: Any) -> Any:
    """An event with its JSON-string arguments as objects, so that the values in them are found by name."""
    if isinstance(value, dict):
        return {k: _opened(_decoded(v) if k in _ARGUMENT_KEYS else v) for k, v in value.items()}
    if isinstance(value, list):
        return [_opened(v) for v in value]
    return value


def _searched(value: str) -> bool:
    """Whether a value the record supplies is searched for in its other fields. An ordinary word or a number
    is not: a password "install" must not hide an install, and a port number must stay a number."""
    from argus.mcp_scan.known_secrets import VALUE_MIN

    return (len(value) >= VALUE_MIN and not value.isdigit()
            and not (value.isalpha() and (value.islower() or value.isupper())))


def _mask_values(events: list, secrets: Iterable[str]) -> tuple[list[str], list[str]]:
    """Every value to search the record for, and the run's own secrets among them.

    The record adds the secrets it holds: values under secret-named keys, credential header values, URL
    passwords and the secrets of a command line. A target can echo such a value in another field. URL users
    are left out: "admin" is a word.
    """
    from argus.redaction import _ordered, _redact

    found: list[str] = []
    for event in events:
        try:
            _named_secrets(event, found)
            opened = _opened(event)
            found += _redact({"v": opened}, credentials_only=True, url_users=False)[1]
            _command_masked(opened, found)
        except Exception:
            continue  # an event that cannot be walked is not sent or stored either
    run = _ordered(secrets)
    return _ordered((*run, *list(dict.fromkeys(v for v in found if _searched(v)))[:MAX_REPEATS])), run


def record_view(log: Any, secrets: Iterable[str] = ()) -> RecordView:
    """The text of a `run_log_evidence()` record for the judge: masked, defused, and cut to the limits."""
    from argus.judge import defuse_record

    events = log.get("events") if isinstance(log, dict) else None
    if not isinstance(events, list) or not events:
        return RecordView("absent")
    if log.get("is_dry_run"):
        return RecordView("dry_run")
    truncated = bool(log.get("truncated")) or len(events) > MAX_EVENTS
    events = events[:MAX_EVENTS]
    values = _mask_values(events, secrets)
    lines, size, live = [], 0, False
    for event in events:
        try:
            row = _normalized(event)
            if row is None:
                continue
            # Mask first, cut after: a cut before the masking could leave the head of a secret.
            row = _masked(row, values)
            for key, value in row.items():
                if key in _STATE_KEYS or (key == "unparsed" and not isinstance(value, dict)):
                    row[key] = _cut(value)
                    truncated = truncated or (isinstance(row[key], str) and len(row[key]) == _STATE_CHARS
                                              and row[key] != value)
            line = defuse_record(json.dumps(row, ensure_ascii=False, default=str))
        except Exception:
            # One event that cannot be walked must not hide the calls beside it.
            line, truncated = '{"unparsed": "[event could not be read]"}', True
        live = True
        if len(line) > MAX_EVENT_CHARS:
            line, truncated = line[:MAX_EVENT_CHARS], True
        if size + len(line) > MAX_RECORD_CHARS:
            truncated = True
            break
        lines.append(line)
        size += len(line) + 1
    if not live:
        return RecordView("dry_run")
    return RecordView("ok", "\n".join(lines), truncated)


def _reencoded(value: Any, values: tuple) -> Any:
    """Arguments sent as a JSON string hide their key names from the masking walk: mask them as an object."""
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if k in _ARGUMENT_KEYS:
                parsed = _decoded(v)
                masked = parsed if parsed is v else _masked(parsed, values, False)
                out[k] = v if masked == parsed else json.dumps(masked, ensure_ascii=False, default=str)
            else:
                out[k] = _reencoded(v, values)
        return out
    if isinstance(value, list):
        return [_reencoded(v, values) for v in value]
    return value


def _masked_event(event: Any, values: tuple) -> Any:
    try:
        return _reencoded(_masked(event, values), values)
    except Exception:
        return {"unparsed": "[event could not be masked]"}


def mask_run_log(log: dict, secrets: Iterable[str] = ()) -> dict:
    """A `run_log` evidence block with secret-named values, header values and URL credentials masked."""
    events = log.get("events")
    if not isinstance(events, list):
        return log
    try:
        values = _mask_values(events, secrets)
        return {**log, "events": [_masked_event(e, values) for e in events]}
    except Exception:
        # Events that cannot be walked cannot be masked, so they are not stored.
        return {**log, "events": [], "truncated": True}


def mask_run_logs(evidence: Any, secrets: Iterable[str] = ()) -> Any:
    """Finding evidence with each `run_log` block in it masked, at any depth (a trial, a round)."""
    if isinstance(evidence, dict):
        return {k: mask_run_log(v, secrets) if k == "run_log" and isinstance(v, dict) else mask_run_logs(v, secrets)
                for k, v in evidence.items()}
    if isinstance(evidence, list):
        return [mask_run_logs(v, secrets) for v in evidence]
    return evidence
