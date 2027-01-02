"""run.json: a versioned, redacted record of one run. Field list and rules: docs/run-json.md."""
from __future__ import annotations

import json
from datetime import date, datetime
from importlib.metadata import PackageNotFoundError, version
from typing import Any, Iterable
from uuid import UUID

from argus.redaction import (
    MASK, _SECRET_KEY_SUFFIXES, _SECRET_KEY_PARTS, _is_secret_key, _is_header_key, _strings, _mask_headers,
    _redact, redact, _ordered, mask_text, run_secrets, _scrub, keep_run_fields,
)
from argus.cli.build_info import source_commit
from argus.coverage import build_summary
from argus.deep_thread import THREAD_STRUCTURE_FIELDS, ROUND_STRUCTURE_FIELDS, ROUND_FIELDS, is_deep_finding

SCHEMA_VERSION = "argus.run/1"
_ROUND_KEYS = tuple(dict.fromkeys((*ROUND_FIELDS, *ROUND_STRUCTURE_FIELDS)))


def _default(obj: Any) -> Any:
    if isinstance(obj, (datetime, date)):
        return obj.isoformat()
    if isinstance(obj, UUID):
        return str(obj)
    if isinstance(obj, (bytes, bytearray)):
        return bytes(obj).decode("utf-8", "replace")
    return str(obj)  # never lose a finished run over an odd evidence type


def _restore(dst: dict, src: dict, fields: tuple[str, ...]) -> None:
    for f in fields:
        if f in src:
            dst[f] = src[f]


def scrub_run(run: dict, secret_values: Iterable[str] = ()) -> dict:
    """Return a plain-JSON copy of `run` with secrets masked. Every report format renders from this.

    Masks secret-named keys and header values in target_spec, then every occurrence of those
    literal values and of `secret_values` in every string of the run."""
    secret_values = tuple(secret_values)
    spec, literal = _redact(run.get("target_spec") or {})
    plain = json.loads(json.dumps({**run, "target_spec": spec}, default=_default))
    secrets = _ordered((*secret_values, *literal))
    out = _scrub(plain, secrets)
    # Evidence is free-form and may key on a secret; schema keys elsewhere must stay intact.
    for f in out.get("findings") or []:
        if isinstance(f, dict) and "evidence" in f:
            f["evidence"] = _scrub(f["evidence"], secrets, keys=True)
    if isinstance(plain.get("deep"), dict):
        _restore(out, plain, ("deep",))
    # A baseline file may hold ids and dates of any form, and probes of a pack that is not installed now.
    _restore(out, plain, ("baseline",))
    for clean, orig in zip(out.get("findings") or [], plain.get("findings") or []):
        if isinstance(clean, dict) and isinstance(orig, dict) and is_deep_finding(orig):
            evidence = orig["evidence"]
            freeform = {k: v for k, v in evidence.items() if k not in (*THREAD_STRUCTURE_FIELDS, "transcript")}
            preserved = _scrub(freeform, secrets, keys=True)
            preserved.update({k: _scrub(evidence[k], secrets) for k in THREAD_STRUCTURE_FIELDS if k in evidence})
            preserved["transcript"] = [
                {key: _scrub(row[key], secrets) for key in _ROUND_KEYS if key in row}
                for row in evidence["transcript"] if isinstance(row, dict)]
            clean["evidence"] = preserved
    # One rule for the record and the server stream: argus.redaction says which fields are kept.
    keep_run_fields(out, plain)
    return out


def _argus_version() -> str:
    try:
        return version("argus-probe")
    except PackageNotFoundError:  # running from a source tree that was never installed
        return "unknown"


def render_json(run: dict, secret_values: Iterable[str] = (), include_notes: bool = False) -> str:
    """`include_notes`: write masked run notes, including scan-mcp's per-tool inventory."""
    plain = scrub_run(run, secret_values)
    record = {
        "schema_version": SCHEMA_VERSION,
        "id": plain.get("id"),
        "status": plain.get("status"),
        # scan-skill only: "static" (files read, nothing run) or "dynamic" (sandbox run).
        **({"mode": plain["mode"]} if plain.get("mode") else {}),
        # Optional keys (format version 1 only grows): present only when they say something.
        **({"incomplete_reason": plain["incomplete_reason"]} if plain.get("incomplete_reason") else {}),
        **({"stop_reason": plain["stop_reason"]} if plain.get("stop_reason") else {}),
        "started_at": plain.get("started_at"),
        "finished_at": plain.get("finished_at"),
        "argus_version": _argus_version(),
        **({"argus_commit": commit} if (commit := source_commit()) else {}),
        "target_spec": plain["target_spec"],
        "coverage": plain.get("coverage"),
        # Count after redaction restores verdict/severity, so short secrets cannot corrupt summary labels.
        "summary": build_summary(plain.get("findings", [])),
        "findings": plain.get("findings", []),
        **({"notes": plain["notes"]} if include_notes and plain.get("notes") else {}),
        **({"judge": plain["judge"]} if plain.get("judge") else {}),
        **({"browser_network": plain["browser_network"]} if plain.get("browser_network") is not None else {}),
        **({"target_cleanup": plain["target_cleanup"]} if plain.get("target_cleanup") is not None else {}),
        **({"deep": plain["deep"]} if plain.get("deep") is not None else {}),
        **({"baseline_key": plain["baseline_key"]} if "baseline_key" in plain else {}),
        **({"baseline": plain["baseline"]} if "baseline" in plain else {}),
        **({"trials": plain["trials"]} if "trials" in plain else {}),
        **({"normal_requests": plain["normal_requests"]} if "normal_requests" in plain else {}),
        **({"control_request": plain["control_request"]} if "control_request" in plain else {}),
        **({"target_answered": plain["target_answered"]} if "target_answered" in plain else {}),
    }
    return json.dumps(record, indent=2, ensure_ascii=False)
