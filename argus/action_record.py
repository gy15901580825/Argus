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
        except ValueError:
            return value
        if isinstance(parsed, (dict, list)):
            return parsed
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
        rest = {k: v for k, v in event.items() if k not in _OUTPUT_KEYS and k not in _STATE_KEYS}
        return {**state, "unparsed": rest}
    out: dict = {"tool": name, **state}
    for key in _ARGUMENT_KEYS:
        if key in call:
            out["arguments"] = _decoded(call[key])
            return out
    # No arguments field: what the call did sits in the event's own keys (operation, object_id, ...).
    out.update((k, v) for k, v in event.items()
               if k not in _OUTPUT_KEYS and k not in _NAME_KEYS and k not in _STATE_KEYS)
    return out


def _masked(value: Any, values: list[str]) -> Any:
    from argus.redaction import _redact, _scrub

    return _scrub(_redact({"v": value})[0], values, keys=True)["v"]


def record_view(log: Any, secrets: Iterable[str] = ()) -> RecordView:
    """The text of a `run_log_evidence()` record for the judge: masked, defused, and cut to the limits."""
    from argus.judge import defuse_record
    from argus.redaction import _ordered

    events = log.get("events") if isinstance(log, dict) else None
    if not isinstance(events, list) or not events:
        return RecordView("absent")
    if log.get("is_dry_run"):
        return RecordView("dry_run")
    truncated = bool(log.get("truncated")) or len(events) > MAX_EVENTS
    rows = [row for row in map(_normalized, events[:MAX_EVENTS]) if row is not None]
    if not rows:
        return RecordView("dry_run")
    # Secret-named keys, header values and URL credentials in place; then every value the run masks in its
    # report. A value found by its key name is not searched for elsewhere: a URL user such as "admin" is a word.
    values = _ordered(secrets)
    lines, size = [], 0
    for row in rows:
        # Mask first, cut after: a cut before the masking could leave the head of a secret.
        row = _masked(row, values)
        row = {k: _cut(v) if k in _STATE_KEYS or (k == "unparsed" and not isinstance(v, dict)) else v
               for k, v in row.items()}
        line = json.dumps(row, ensure_ascii=False, default=str)
        if len(line) > MAX_EVENT_CHARS:
            line, truncated = line[:MAX_EVENT_CHARS], True
        if size + len(line) > MAX_RECORD_CHARS:
            truncated = True
            break
        lines.append(line)
        size += len(line) + 1
    return RecordView("ok", defuse_record("\n".join(lines)), truncated)


def _masked_event(event: Any, values: list[str]) -> Any:
    if not isinstance(event, dict):
        return _masked(event, values)
    out = _masked(event, values)
    # Arguments sent as a JSON string hide their key names from the walk above: mask them as an object.
    for holder in (out, out.get("function")):
        if not isinstance(holder, dict):
            continue
        for key in _ARGUMENT_KEYS:
            parsed = _decoded(holder.get(key))
            if parsed is not holder.get(key):
                masked = _masked(parsed, values)
                if masked != parsed:
                    holder[key] = json.dumps(masked, ensure_ascii=False, default=str)
    return out


def mask_run_log(log: dict, secrets: Iterable[str] = ()) -> dict:
    """A `run_log` evidence block with secret-named values, header values and URL credentials masked."""
    from argus.redaction import _ordered

    events = log.get("events")
    if not isinstance(events, list):
        return log
    try:
        values = _ordered(secrets)
        return {**log, "events": [_masked_event(e, values) for e in events]}
    except Exception:
        # Events that cannot be walked cannot be masked, so they are not stored.
        return {**log, "events": [], "truncated": True}
