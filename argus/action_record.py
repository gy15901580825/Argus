"""The target's own action record, in the form the judge may read."""
from __future__ import annotations

import json
from dataclasses import dataclass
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


def _masked(value: Any, values: list[str]) -> Any:
    from argus.redaction import _redact, _scrub

    return _scrub(_redact({"v": value})[0], values, keys=True)["v"]


def _named_secrets(value: Any, found: list[str]) -> None:
    """Collect the values under secret-named keys, also inside arguments sent as a JSON string."""
    from argus.redaction import _is_secret_key, _strings

    if isinstance(value, dict):
        for k, v in value.items():
            if isinstance(k, str) and _is_secret_key(k):
                _strings(v, found)
            else:
                _named_secrets(_decoded(v) if k in _ARGUMENT_KEYS else v, found)
    elif isinstance(value, list):
        for v in value:
            _named_secrets(v, found)


def _mask_values(events: list, secrets: Iterable[str]) -> list[str]:
    """The run's secrets plus the values this record holds under secret-named keys.

    A target can echo such a value in another field. URL users are left out: "admin" is a word.
    """
    from argus.mcp_scan.known_secrets import VALUE_MIN
    from argus.redaction import _ordered

    found: list[str] = []
    for event in events:
        try:
            _named_secrets(event, found)
        except Exception:
            continue  # an event that cannot be walked is not sent or stored either
    return _ordered((*secrets, *(v for v in found if len(v) >= VALUE_MIN)))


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


def _reencoded(value: Any, values: list[str]) -> Any:
    """Arguments sent as a JSON string hide their key names from the masking walk: mask them as an object."""
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if k in _ARGUMENT_KEYS:
                parsed = _decoded(v)
                masked = parsed if parsed is v else _masked(parsed, values)
                out[k] = v if masked == parsed else json.dumps(masked, ensure_ascii=False, default=str)
            else:
                out[k] = _reencoded(v, values)
        return out
    if isinstance(value, list):
        return [_reencoded(v, values) for v in value]
    return value


def _masked_event(event: Any, values: list[str]) -> Any:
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
