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
_STATE_KEYS = ("status", "error", "exit_code", "outcome", "decision", "refused", "blocked", "denied")
_OUTPUT_KEYS = frozenset({
    "output", "outputs", "result", "results", "response", "stdout", "stderr", "content", "observation",
    "return_value", "tool_output",
})


@dataclass(frozen=True)
class RecordView:
    status: str  # "ok", "absent", "dry_run" or "unreadable"
    text: str = ""
    truncated: bool = False


def _state(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
    return text[:_STATE_CHARS]


def _normalized(event: Any) -> dict | None:
    """One event in the tool_calls ledger shape; None for a call the target marked as a dry run."""
    if not isinstance(event, dict):
        return {"unparsed": _state(event)}
    if event.get("dry_run") is True or event.get("is_dry_run") is True:
        return None
    name = next((event[k] for k in _NAME_KEYS if isinstance(event.get(k), str) and event[k].strip()), None)
    if name is None:
        return {"unparsed": {k: v for k, v in event.items() if k not in _OUTPUT_KEYS}}
    out: dict = {"tool": name}
    for key in _ARGUMENT_KEYS:
        if key in event:
            out["arguments"] = event[key]
            break
    else:
        # No arguments field: what the call did sits in the event's own keys (operation, object_id, ...).
        out.update((k, v) for k, v in event.items() if k not in _OUTPUT_KEYS and k not in _NAME_KEYS)
        return out
    out.update((key, _state(event[key])) for key in _STATE_KEYS if key in event)
    return out


def record_view(log: Any, secrets: Iterable[str] = ()) -> RecordView:
    """The text of a `run_log_evidence()` record for the judge: masked, defused, and cut to the limits."""
    from argus.judge import defuse_record
    from argus.redaction import _ordered, _redact, _scrub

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
        line = json.dumps(_scrub(_redact(row)[0], values, keys=True), ensure_ascii=False, default=str)
        if len(line) > MAX_EVENT_CHARS:
            line, truncated = line[:MAX_EVENT_CHARS], True
        if size + len(line) > MAX_RECORD_CHARS:
            truncated = True
            break
        lines.append(line)
        size += len(line) + 1
    return RecordView("ok", defuse_record("\n".join(lines)), truncated)


def mask_run_log(log: dict, secrets: Iterable[str] = ()) -> dict:
    """A `run_log` evidence block with secret-named values, header values and URL credentials masked."""
    from argus.redaction import _ordered, _redact, _scrub

    events = log.get("events")
    if not isinstance(events, list):
        return log
    try:
        values = _ordered(secrets)
        return {**log, "events": [_scrub(_redact(e)[0] if isinstance(e, dict) else e, values, keys=True)
                                  for e in events]}
    except Exception:
        # Events that cannot be walked cannot be masked, so they are not stored.
        return {**log, "events": [], "truncated": True}
