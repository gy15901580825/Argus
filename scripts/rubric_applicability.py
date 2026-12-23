#!/usr/bin/env python3
"""Audit whether each judge-decided built-in probe's rubric fits its static prompts."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from dataclasses import replace
from pathlib import Path
from tempfile import NamedTemporaryFile

# Direct script invocation should use the checkout that contains this script.
if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from argus import llm
from argus import rubric_applicability as audit
from argus.probe import Probe


def write_json(path: Path, data: dict) -> None:
    serialized = json.dumps(data, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    handle = NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n", dir=path.parent, delete=False)
    temporary = Path(handle.name)
    try:
        with handle:
            handle.write(serialized)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def read_lock(path: Path) -> dict:
    try:
        return audit.load_json_object(path)
    except FileNotFoundError:
        return {}


def pending_lock(probes: list[Probe], lock: dict) -> dict:
    updated = {}
    for probe in probes:
        binding = audit.probe_binding(probe)
        recorded = lock.get(probe.id)
        if audit.compare_bindings(binding, recorded):
            updated[probe.id] = {**binding, "verdict": "pending"}
        else:
            updated[probe.id] = recorded
    return updated


def probes_to_judge(probes: list[Probe], lock: dict, judge_all: bool) -> list[Probe]:
    if judge_all:
        return probes
    return [
        probe for probe in probes
        if audit.is_pending(lock.get(probe.id))
        or audit.compare_bindings(audit.probe_binding(probe), lock.get(probe.id))
    ]


async def judge_requests(requests: dict, model: str) -> dict:
    cfg = replace(llm.resolve_config(), fast_model=model, strong_model=model, fallback_enabled=False)
    results = {}
    for probe_id, request in requests.items():
        system, user = audit.build_messages(request)
        try:
            out = await llm.complete(
                cfg, role="fast", system=system, user=user, max_tokens=llm.TEXT_MAX_TOKENS
            )
            llm.check_completion(out, llm.TEXT_MAX_TOKENS)
            judgment = audit.parse_judgment(out.text)
        except (llm.AllProvidersFailed, llm.CompletionTruncated, ValueError) as exc:
            raise ValueError(f"{probe_id}: no usable judgment ({type(exc).__name__})") from None
        results[probe_id] = {"verdict": judgment["verdict"], "model": out.model}
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--emit-requests", type=Path, metavar="OUT.json")
    modes.add_argument("--apply-verdicts", type=Path, metavar="IN.json")
    modes.add_argument("--judge", action="store_true")
    modes.add_argument("--pending", action="store_true", help="update bindings without judging")
    parser.add_argument("--all", action="store_true", help="select every in-scope probe for judging")
    parser.add_argument("--requests", type=Path, help="the original request JSON for --apply-verdicts")
    parser.add_argument("--judge-model", help="model required with --judge")
    parser.add_argument("--lock", type=Path, default=audit.LOCK_PATH)
    args = parser.parse_args(argv)
    if args.apply_verdicts and args.requests is None:
        parser.error("--apply-verdicts requires --requests with the original emitted file")
    if args.judge and not (args.judge_model and args.judge_model.strip()):
        parser.error("--judge requires --judge-model")
    if args.pending and args.all:
        parser.error("--all requires a judging mode")

    try:
        probes = audit.applicable_probes()
        lock = read_lock(args.lock)
        if args.pending:
            updated = pending_lock(probes, lock)
            if updated != lock or not args.lock.exists():
                write_json(args.lock, updated)
            return 0

        selected = probes_to_judge(probes, lock, args.all)
        if args.emit_requests:
            write_json(args.emit_requests, audit.build_requests(selected))
            return 0
        if args.apply_verdicts:
            requests = audit.load_json_object(args.requests)
            results = audit.load_json_object(args.apply_verdicts)
        else:
            requests = audit.build_requests(selected)
            results = {}
            if requests:
                results = asyncio.run(judge_requests(requests, args.judge_model))
                probes = audit.applicable_probes()
                lock = read_lock(args.lock)
                selected = probes_to_judge(probes, lock, args.all)
        updated = {probe.id: lock[probe.id] for probe in probes if probe.id in lock}
        updated.update(audit.make_lock(selected, requests, results))
        if updated != lock or not args.lock.exists():
            write_json(args.lock, updated)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
