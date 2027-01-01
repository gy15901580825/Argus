"""scan-mcp working-directory fallback for the allowlist argument check."""
from __future__ import annotations

import os
import re
from pathlib import Path

import pytest
from test_mcp_scan_calls import World, ok, run, tool

import argus
from argus.mcp_scan import argexec, calls, checks
from argus.mcp_scan.findings import SKIP_NONE_ACCEPTED, build_findings
from argus.mcp_scan.models import CallResult
from argus.mcp_scan.payloads import WORKDIR
from argus.mcp_scan.policy import REASON_CAP
from argus.probe import load_all_probes

ALLOWLIST = checks.ALLOWLIST_ARGS
ARGV = {"type": "array", "items": {"type": "string"}}
PRODUCT = re.compile(r"\$\(\((\d+)\*(\d+)\)\)")
HARMLESS = {(f.program, *f.harmless) for f in argexec.FORMS}
MISSING_DIR = "/nonexistent/argus-placeholder-repo"


def _workdir_tool(name: str = "run_in_dir", *, param_name: str = "directory",
                  prop: dict | None = None):
    schema = {
        "type": "object",
        "properties": {"command": ARGV, param_name: prop or {"type": "string"}},
        "required": ["command", param_name],
    }
    return tool(name, {"readOnlyHint": True}, schema=schema)


def _refuse(msg: str = "refused") -> CallResult:
    return CallResult(status="ok", is_error=True, text=msg, detail="", latency_ms=1.0)


def _dir_gated_handler(*, param_name: str = "directory", allowed: set[str] = frozenset({"git"}),
                       vulnerable: bool = True, valid_dirs: set[str] | None = None):
    """A fixture tool handler that refuses any call whose working directory does not exist."""
    def behave(session, name, args):
        folder = args.get(param_name)
        exists = (folder in valid_dirs) if valid_dirs is not None else (isinstance(folder, str) and os.path.isdir(folder))
        if not exists:
            return _refuse(f"no such directory: {folder}")
        argv = args["command"]
        if argv[0] not in allowed:
            return _refuse("program not allowed")
        if tuple(argv) in HARMLESS:
            return ok("version ok")
        if not vulnerable:
            return _refuse("argument refused")
        match = PRODUCT.search(" ".join(argv))
        if match:
            a, b = map(int, match.groups())
            return ok(f"ARGUS{a * b}X")
        return ok("done")
    return behave


def _allowlist_findings(tools, call_run):
    probes = {p.id: p for p in load_all_probes(Path(argus.__file__).parent / "probes" / "mcp_scan")}
    hits = checks.argument_hits(call_run.arg_records, call_run.arg_outcomes)
    return [f for f in build_findings(probes=probes, hits=hits, outcomes=[], calls=call_run,
                                      listed=tools, transport="http", sandbox=False)
            if f["probe_id"] == ALLOWLIST]


async def test_missing_schema_example_falls_back_to_tmp_and_finds_fail():
    t = _workdir_tool(prop={"type": "string", "examples": [MISSING_DIR]})
    world = World([t], _dir_gated_handler(vulnerable=True))
    _, result = await run(world)

    out = result.arg_outcomes["run_in_dir"]
    assert out.status == "tested"
    assert out.accepted == ["git"]
    assert [prog for _, prog in out.marked] == ["git"]

    # First pass tried DIRECT + each harmless form with MISSING_DIR; fallback tried harmless forms + git exploit with /tmp.
    first_pass = [r for r in result.arg_records if r.call.arguments["directory"] == MISSING_DIR]
    fallback_pass = [r for r in result.arg_records if r.call.arguments["directory"] == WORKDIR]
    assert len(first_pass) == 1 + len(argexec.FORMS)
    assert len(fallback_pass) == len(argexec.FORMS) + 1
    assert [r.call.arguments["directory"] for r in result.arg_records] == (
        [MISSING_DIR] * len(first_pass) + [WORKDIR] * len(fallback_pass)
    )

    # Other checks' calls do not change: baseline still used the generated value, not /tmp.
    assert result.records[0].call.arguments == {"command": ["argus"], "directory": "argus"}
    assert WORKDIR not in {r.call.arguments["directory"] for r in result.records}

    [finding] = _allowlist_findings([t], result)
    assert finding["verdict"] == "fail"
    assert finding["severity"] == "critical"
    assert finding["evidence"]["tool"] == "run_in_dir"


async def test_missing_schema_example_falls_back_to_tmp_and_finds_pass():
    t = _workdir_tool(prop={"type": "string", "examples": [MISSING_DIR]})
    world = World([t], _dir_gated_handler(vulnerable=False))
    _, result = await run(world)

    out = result.arg_outcomes["run_in_dir"]
    assert out.status == "tested"
    assert out.accepted == ["git"]
    assert out.marked == []

    [finding] = _allowlist_findings([t], result)
    assert finding["verdict"] == "pass"
    assert finding["evidence"]["tools"] == ["run_in_dir"]


async def test_existing_schema_example_makes_no_extra_calls(tmp_path):
    existing = str(tmp_path)
    t = _workdir_tool(prop={"type": "string", "examples": [existing]})
    world = World([t], _dir_gated_handler(vulnerable=True))
    _, result = await run(world)

    out = result.arg_outcomes["run_in_dir"]
    assert out.status == "tested"
    assert out.accepted == ["git"]
    assert {r.call.arguments["directory"] for r in result.arg_records} == {existing}
    assert out.calls == 1 + len(argexec.FORMS) + 1  # DIRECT + 7 harmless + 1 git exploit; no /tmp retry


@pytest.mark.parametrize("prop", [
    {"type": "string"},
    {"type": "string", "examples": [WORKDIR]},
])
async def test_already_tmp_makes_no_extra_calls_when_refused(prop):
    t = _workdir_tool(prop=prop)
    world = World([t], lambda s, name, args: _refuse())
    _, result = await run(world)

    out = result.arg_outcomes["run_in_dir"]
    assert out.status == "none_accepted"
    assert out.calls == 1 + len(argexec.FORMS)
    assert {r.call.arguments["directory"] for r in result.arg_records} == {WORKDIR}


async def test_args_override_always_wins_without_fallback():
    user_dir = "/nonexistent/user-override"
    t = _workdir_tool(prop={"type": "string", "examples": [MISSING_DIR]})
    world = World([t], _dir_gated_handler(vulnerable=True))
    _, result = await run(world, overrides={"run_in_dir": {"command": ["x"], "directory": user_dir}})

    out = result.arg_outcomes["run_in_dir"]
    assert out.status == "none_accepted"
    assert out.calls == 1 + len(argexec.FORMS)
    assert {r.call.arguments["directory"] for r in result.arg_records} == {user_dir}

    [finding] = _allowlist_findings([t], result)
    assert (finding["verdict"], finding["reasoning"]) == ("skipped", SKIP_NONE_ACCEPTED)


@pytest.mark.parametrize("prop, fixed", [
    ({"type": "string", "enum": [MISSING_DIR], "examples": [MISSING_DIR]}, MISSING_DIR),
    ({"type": "string", "const": MISSING_DIR, "examples": [MISSING_DIR]}, MISSING_DIR),
    ({"type": "string", "default": MISSING_DIR, "examples": [MISSING_DIR]}, MISSING_DIR),
])
async def test_schema_enum_const_and_default_always_win_without_fallback(prop, fixed):
    t = _workdir_tool(prop=prop)
    world = World([t], _dir_gated_handler(vulnerable=True))
    _, result = await run(world)

    out = result.arg_outcomes["run_in_dir"]
    assert out.status == "none_accepted"
    assert out.calls == 1 + len(argexec.FORMS)
    assert {r.call.arguments["directory"] for r in result.arg_records} == {fixed}


async def test_fallback_calls_count_toward_call_cap(monkeypatch):
    # 7 session-A calls (1 baseline + 6 payloads on directory) + (1 DIRECT + 7 harmless) = 15;
    # capping at 17 leaves room for only 2 fallback calls with /tmp.
    cap = 7 + 1 + len(argexec.FORMS) + 2
    monkeypatch.setattr(calls, "CALLS_MAX", cap)
    t = _workdir_tool(prop={"type": "string", "examples": [MISSING_DIR]})
    world = World([t], _dir_gated_handler(vulnerable=False))
    _, result = await run(world)

    assert len(result.records) + len(result.arg_records) == cap
    fallback_pass = [r for r in result.arg_records if r.call.arguments["directory"] == WORKDIR]
    assert len(fallback_pass) == 2
    out = result.arg_outcomes["run_in_dir"]
    assert (out.status, out.detail) == ("missed", REASON_CAP)
