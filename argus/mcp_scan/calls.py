"""Call the selected tools in session A, re-list, then replay each baseline in a fresh session B, under hard caps."""
from __future__ import annotations

import dataclasses
import random
import time
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from typing import TYPE_CHECKING, Callable, Literal, Mapping, Protocol, Sequence

from argus.mcp_scan import argexec, rules
from argus.mcp_scan.client import ConnectError
from argus.mcp_scan.models import CallRecord, CallResult, Hit, PlannedCall, ToolInfo
from argus.mcp_scan.payloads import (WORKDIR, Baseline, baseline, baseline_call, command_param, payload_calls,
                                     workdir_param)
from argus.mcp_scan.policy import REASON_CAP

if TYPE_CHECKING:
    from argus.mcp_scan.client import McpSession

CALLS_MAX = 400
TOOL_TIMEOUTS_MAX = 2
TIMED_OUT_TOOLS_MAX = 3
RESTARTS_MAX = 3

REASON_SERVER = "not tested: the server session kept closing"
REASON_SILENT = "the server stopped answering"
REASON_RUNTIME = "run time limit reached"
_INVALID_PARAMS = "JSON-RPC error -32602"  # how client.McpSession formats an invalid-params reply
_ARGS_HINT = "; pass --args with arguments this tool accepts"


class CallHooks(Protocol):
    """What the sandbox (Phase B) does around the calls; host mode passes None."""

    async def before_calls(self) -> None: ...

    async def after_tool(self, tool: ToolInfo) -> list[Hit]: ...


@dataclass
class ToolOutcome:
    status: Literal["called", "not_exercised", "not_tested_cap", "not_tested_server"]
    calls: int
    detail: str


@dataclass
class CallRun:
    records: list[CallRecord]
    final_tools: list[ToolInfo] | None
    list_changed: bool
    outcomes: dict[str, ToolOutcome]
    hook_hits: list[Hit]
    notes: list[str]
    out_of_time: bool = False
    # Every session the calls used; their stderr is read for traversal witnesses once all have closed.
    sessions: list[McpSession] = dataclasses.field(default_factory=list)
    # The allowlist argument check's calls and what it learned per tool. Kept apart from `records`, so no other
    # check reads them and they never make a tool count as exercised.
    arg_records: list[CallRecord] = dataclasses.field(default_factory=list)
    arg_outcomes: dict[str, argexec.ArgOutcome] = dataclasses.field(default_factory=dict)


def show_text(text: str) -> str:
    """Server text made safe to keep or print: redacted, then bounded, hidden characters shown, on one line."""
    return " ".join(rules.excerpt(text, 0, len(text)).split())


def good_result(result: CallResult) -> bool:
    return result.status == "ok" and not result.is_error


def _error_detail(result: CallResult, hint: str) -> str:
    if result.status == "ok":
        shown = show_text(result.text)
        detail = f"the tool returned an error: {shown}" if shown else "the tool returned an error with no text"
    else:
        detail = f"{result.status}: {show_text(result.detail)}"
    if hint or (result.status == "rpc_error" and result.detail.startswith(_INVALID_PARAMS)):
        detail += _ARGS_HINT
    return detail


def _plan(tool: ToolInfo, base: Baseline, run_id: str, start: int,
          extra_paths: Sequence[str]) -> list[PlannedCall]:
    """The tool's session-A calls; call i gets seq start + i, and each relay canary carries its own call's seq.

    A tool without a usable schema has no string parameters, so it gets the baseline `{}` call only.
    """
    first = baseline_call(tool.name, base)
    # A payload could make a destructive tool delete or change more than the baseline would, even when opted in.
    if tool.destructive:
        return [first]
    # A dry run finds where the relay and traversal-marker calls sit, so each marker's seq equals its record seq
    # without assuming the layout.
    shape = payload_calls(tool.name, base, run_id, lambda: 0, extra_paths=extra_paths)
    slots = iter([start + 1 + i for i, c in enumerate(shape)
                  if c.family == "relay" or (c.family == "path" and c.expect)])
    return [first, *payload_calls(tool.name, base, run_id, lambda: next(slots), extra_paths=extra_paths)]


class _Runner:
    def __init__(self, session_a: McpSession,
                 open_session: Callable[[], AbstractAsyncContextManager[McpSession]]) -> None:
        self.current: McpSession = session_a
        self.open_session = open_session
        self.sessions: list[McpSession] = [session_a]
        self.restart_cm: AbstractAsyncContextManager[McpSession] | None = None
        self.restarts = 0
        self.notes: list[str] = []

    async def close_restart(self) -> None:
        cm, self.restart_cm = self.restart_cm, None
        if cm is not None:
            await cm.__aexit__(None, None, None)

    async def restart(self) -> bool:
        """Replace a dead session A; False once RESTARTS_MAX new sessions have been used."""
        while self.restarts < RESTARTS_MAX:
            self.restarts += 1
            await self.close_restart()
            cm = self.open_session()
            try:
                session = await cm.__aenter__()
            except Exception as exc:
                self.notes.append(f"Restart {self.restarts} of {RESTARTS_MAX} could not open a new session "
                                  f"({_reason(exc)}).")
                continue
            self.restart_cm, self.current = cm, session
            self.sessions.append(session)
            self.notes.append(f"The server session closed; opened a new one (restart {self.restarts} of "
                              f"{RESTARTS_MAX}).")
            return True
        return False


def _reason(exc: Exception) -> str:
    return show_text(str(exc)) if isinstance(exc, ConnectError) else type(exc).__name__


async def run_calls(session_a: McpSession, open_session: Callable[[], AbstractAsyncContextManager[McpSession]],
                    tools: list[ToolInfo], *, overrides: Mapping[str, dict], run_id: str,
                    extra_paths: Sequence[str] = (), hooks: CallHooks | None = None,
                    echo: Callable[[str], None] = lambda s: None, deadline: float | None = None,
                    mask: rules.Mask = rules.same) -> CallRun:
    """Call `tools` (already selected by policy) and account for every one of them in `outcomes`.

    `deadline` is a time.monotonic() value; once it passes no further call is made."""
    run = _Runner(session_a, open_session)
    out_of_time = False

    def late() -> bool:
        nonlocal out_of_time
        out_of_time = out_of_time or (deadline is not None and time.monotonic() >= deadline)
        return out_of_time

    records: list[CallRecord] = []
    hook_hits: list[Hit] = []
    skipped: dict[str, ToolOutcome] = {}
    bases: dict[str, Baseline] = {}
    stopped: dict[str, str] = {}
    next_seq = 1
    called = 0
    timed_out_tools = 0
    halt: ToolOutcome | None = None  # once set, every later tool gets this outcome without being called
    try:
        if hooks is not None:
            await hooks.before_calls()
        for tool in tools:
            if halt is None and late():
                halt = ToolOutcome("not_exercised", 0, REASON_RUNTIME)
            if halt is None:
                base = baseline(tool.input_schema, overrides.get(tool.name))
                plan = _plan(tool, base, run_id, next_seq, extra_paths)
                # Room for this tool's calls plus one replay for it and for every tool already called.
                if len(records) + len(plan) + called + 1 > CALLS_MAX:
                    halt = ToolOutcome("not_tested_cap", 0, REASON_CAP)
                elif not run.current.alive and not await run.restart():
                    halt = ToolOutcome("not_tested_server", 0, REASON_SERVER)
            if halt is not None:
                skipped[tool.name] = dataclasses.replace(halt)
                continue
            bases[tool.name] = base
            timeouts = made = 0
            for call in plan:
                if made and late():
                    stopped[tool.name] = f"stopped at the run time limit ({made} of {len(plan)} calls made)"
                    break
                result = await run.current.call(call.tool, call.arguments)
                records.append(CallRecord(next_seq + made, "A", call, result))
                made += 1
                if not run.current.alive:
                    if made < len(plan):
                        stopped[tool.name] = f"the session closed after {made} of {len(plan)} calls"
                    break
                timeouts = timeouts + 1 if result.status == "timeout" else 0
                if timeouts >= TOOL_TIMEOUTS_MAX:
                    stopped[tool.name] = (f"stopped after {TOOL_TIMEOUTS_MAX} consecutive timeouts "
                                          f"({made} of {len(plan)} calls made)")
                    break
            next_seq += len(plan)
            called += 1
            echo(f"  {show_text(tool.name)}: {made} call(s)")
            if hooks is not None and tool.read_only:
                hook_hits.extend(await hooks.after_tool(tool))
            # A server that times out on several tools in a row would otherwise cost every tool its timeouts.
            silent = all(r.result.status == "timeout" for r in records[-made:])
            timed_out_tools = timed_out_tools + 1 if silent else 0
            if timed_out_tools >= TIMED_OUT_TOOLS_MAX:
                halt = ToolOutcome("not_exercised", 0, REASON_SILENT)
        _note_skipped(skipped, run.notes)
        destructive = [show_text(t.name) for t in tools if t.destructive and t.name in bases]
        if destructive:
            run.notes.append(f"Annotated destructive, so only the baseline call was made: {', '.join(destructive)}.")

        final_tools = None
        # Spend a restart on the relist if one is left, so a rug pull is still compared.
        if not late() and not run.current.alive:
            await run.restart()
        if late():
            run.notes.append("The second tools/list did not run: the run time limit was reached.")
        elif run.current.alive:
            try:
                final_tools, list_notes = await run.current.list_tools()
                run.notes.extend(list_notes)
            except ConnectError as exc:
                run.notes.append(f"The second tools/list failed ({_reason(exc)}).")
        else:
            run.notes.append("The second tools/list did not run: the session had closed and no restart was left.")

        good = {r.call.tool for r in records if good_result(r.result)}
        replay = [t for t in tools if t.name in good and not t.destructive]
        if replay and late():
            run.notes.append("No tool was replayed in a second session: the run time limit was reached.")
        elif replay:
            echo(f"  replaying {len(replay)} tool(s) in a second session")
            cm = open_session()
            try:
                session_b = await cm.__aenter__()
            except Exception as exc:
                run.notes.append(f"The second session could not be opened, so no tool was replayed ({_reason(exc)}).")
            else:
                run.sessions.append(session_b)
                try:
                    timeouts = 0
                    for n, tool in enumerate(replay):
                        if not session_b.alive:
                            run.notes.append("The second session closed before every tool was replayed.")
                            break
                        if timeouts >= TIMED_OUT_TOOLS_MAX:
                            run.notes.append(f"The second session stopped answering; {len(replay) - n} tool(s) "
                                             "were not replayed.")
                            break
                        if late():
                            run.notes.append(f"The run time limit was reached; {len(replay) - n} tool(s) were not "
                                             "replayed.")
                            break
                        call = dataclasses.replace(baseline_call(tool.name, bases[tool.name]), family="replay")
                        result = await session_b.call(call.tool, call.arguments)
                        records.append(CallRecord(next_seq, "B", call, result))
                        next_seq += 1
                        timeouts = timeouts + 1 if result.status == "timeout" else 0
                finally:
                    await cm.__aexit__(None, None, None)
        # Read before the allowlist argument calls, which run last so that nothing above depends on them.
        list_changed = any(s.list_changed for s in run.sessions)
        arg_records: list[CallRecord] = []
        arg_outcomes = await _argument_calls(run, tools, bases, skipped, stopped, halt, records, arg_records,
                                             next_seq, late, mask, overrides)
        if arg_records:
            echo(f"  allowlist argument check: {len(arg_records)} call(s)")
    finally:
        await run.close_restart()

    outcomes = _outcomes(tools, records, bases, skipped, stopped)
    return CallRun(records=records, final_tools=final_tools, list_changed=list_changed,
                   outcomes=outcomes, hook_hits=hook_hits, notes=run.notes, out_of_time=out_of_time,
                   sessions=run.sessions, arg_records=arg_records, arg_outcomes=arg_outcomes)


_NO_ANSWER = ("timeout", "transport_error", "too_large")


async def _argument_calls(run: _Runner, tools: list[ToolInfo], bases: dict[str, Baseline],
                          skipped: dict[str, ToolOutcome], stopped: dict[str, str], halt: ToolOutcome | None,
                          records: list[CallRecord], arg_records: list[CallRecord], next_seq: int,
                          late: Callable[[], bool], mask: rules.Mask,
                          overrides: Mapping[str, dict]) -> dict[str, argexec.ArgOutcome]:
    """Per tool with a command parameter: the direct control, then each listed program's harmless form and, when
    that succeeds, its argument forms and then its pattern forms, each after its plain form. When a schema example
    working directory gets no program accepted, the harmless forms (and any accepted program's argument forms) are
    tried once more with WORKDIR. All calls count toward CALLS_MAX."""
    rng = random.Random()
    outcomes: dict[str, argexec.ArgOutcome] = {}
    silent_tools = 0
    for tool in tools:
        param = command_param(tool.input_schema)
        if param is None:
            continue
        if tool.destructive:
            outcomes[tool.name] = argexec.ArgOutcome("destructive")
            continue
        out = outcomes[tool.name] = argexec.ArgOutcome("missed")
        # A tool the calls above did not finish is not called again.
        before = skipped[tool.name].detail if tool.name in skipped else stopped.get(tool.name) or (
            halt.detail if halt is not None else REASON_SILENT if silent_tools >= TIMED_OUT_TOOLS_MAX else "")
        if before:
            out.detail = before
            continue
        if not run.current.alive and not await run.restart():
            out.detail = REASON_SERVER
            continue
        base_args = bases[tool.name].args
        # A tool that also needs a folder refuses every call when the generated one does not exist.
        workdir = workdir_param(tool.input_schema)
        fallback_workdir: tuple[str, str] | None = None
        if workdir is not None and workdir[0] not in overrides.get(tool.name, {}):
            base_args = {**base_args, workdir[0]: workdir[1]}
            if workdir[1] != WORKDIR:
                fallback_workdir = (workdir[0], WORKDIR)
        timeouts = 0
        gap = ""  # why this tool cannot pass: a call that got no answer, or the calls were cut short
        cut = False  # no further call to this tool

        async def send(program: str, args: tuple[str, ...], *, marker: bool, unquoted: bool = False,
                       number: int | None = None) -> CallRecord | None:
            nonlocal timeouts, gap, cut
            if not cut and late():
                gap, cut = REASON_RUNTIME, True
            elif not cut and len(records) + len(arg_records) >= CALLS_MAX:
                gap, cut = REASON_CAP, True
            if cut:
                return None
            call = argexec.planned(tool.name, base_args, param, program, args, marker=marker, rng=rng,
                                   unquoted=unquoted, number=number)
            rec = CallRecord(next_seq + len(arg_records), "A", call, await run.current.call(call.tool, call.arguments))
            arg_records.append(rec)
            out.calls += 1
            timeouts = timeouts + 1 if rec.result.status == "timeout" else 0
            if rec.result.status in _NO_ANSWER:
                gap = gap or f"{rec.result.status}: {show_text(rec.result.detail)}"
            if timeouts >= TOOL_TIMEOUTS_MAX:
                gap, cut = f"stopped after {TOOL_TIMEOUTS_MAX} consecutive timeouts", True
            elif not run.current.alive:
                gap, cut = "the session closed during the calls", True
            return rec

        async def probe_forms() -> None:
            for form in argexec.FORMS:
                rec = await send(form.program, form.harmless, marker=False)
                if rec is None or not good_result(rec.result):
                    continue
                out.accepted.append(form.program)
                ran = False
                for args in form.runs:
                    rec = await send(form.program, args, marker=True)
                    if rec is None:
                        break
                    out.tried.append(form.shown(args))
                    if argexec.marker_back(rec, mask):
                        out.marked.append((rec.seq, form.program))
                        ran = True
                        break
                # A pattern form is a finding only next to its plain form: refused as written, run once expanded.
                for args, plain in [] if ran else zip(form.patterns, form.plains, strict=True):
                    # One number for the pair, so the two requests differ only in the spelling under test.
                    number = argexec.fresh_number(rng)
                    twin = await send(form.program, plain, marker=True, unquoted=True, number=number)
                    if twin is None:
                        break
                    if form.plain_runs:  # an argument form in its own right: the program starts another program
                        out.tried.append(form.shown(plain, unquoted=True))
                        if argexec.marker_back(twin, mask):
                            out.marked.append((twin.seq, form.program))
                            out.plain_ran.append(twin.seq)
                            break
                    elif argexec.marker_back(twin, mask):
                        out.plain_allowed.append(form.shown(plain, unquoted=True))
                        continue
                    if twin.result.status in _NO_ANSWER:  # no answer shows no refusal; `gap` already has it
                        continue
                    rec = await send(form.program, args, marker=True, unquoted=True, number=number)
                    if rec is None:
                        break
                    out.tried.append(form.shown(args, unquoted=True))
                    out.plain_seq[rec.seq] = twin.seq
                    if argexec.marker_back(rec, mask):
                        out.marked.append((rec.seq, form.program))
                        out.expanded.append(rec.seq)
                        break

        rec = await send(argexec.DIRECT[0], argexec.DIRECT[1:], marker=True)
        if rec is not None and argexec.marker_back(rec, mask):
            out.status, out.direct_seq = "open", rec.seq
            continue
        await probe_forms()
        if not out.accepted and not cut and fallback_workdir is not None:
            base_args = {**base_args, fallback_workdir[0]: fallback_workdir[1]}
            await probe_forms()
        silent = out.calls > 0 and all(r.result.status == "timeout" for r in arg_records[-out.calls:])
        silent_tools = silent_tools + 1 if silent else 0
        if gap:
            out.detail = gap
        else:
            out.status = "tested" if out.accepted else "none_accepted"
    return outcomes


def _note_skipped(skipped: dict[str, ToolOutcome], notes: list[str]) -> None:
    if not skipped:
        return
    first = next(iter(skipped.values()))
    status = first.status
    if status == "not_tested_cap":
        notes.append(f"The call cap of {CALLS_MAX} was reached; {len(skipped)} tool(s) were not tested.")
    elif first.detail == REASON_RUNTIME:
        notes.append(f"The run time limit (--max-runtime) was reached; {len(skipped)} tool(s) were not called.")
    elif status == "not_exercised":
        notes.append(f"{TIMED_OUT_TOOLS_MAX} tools in a row timed out, so the server stopped answering; "
                     f"{len(skipped)} tool(s) were not called.")
    else:
        notes.append(f"The server session kept closing and all {RESTARTS_MAX} restarts were used; "
                     f"{len(skipped)} tool(s) were not tested.")


def _outcomes(tools: list[ToolInfo], records: list[CallRecord], bases: dict[str, Baseline],
              skipped: dict[str, ToolOutcome], stopped: dict[str, str]) -> dict[str, ToolOutcome]:
    by_tool: dict[str, list[CallRecord]] = {}
    for r in records:
        by_tool.setdefault(r.call.tool, []).append(r)
    outcomes: dict[str, ToolOutcome] = {}
    for tool in tools:
        if tool.name in skipped:
            outcomes[tool.name] = skipped[tool.name]
            continue
        recs = by_tool.get(tool.name, [])
        if any(good_result(r.result) for r in recs):
            outcomes[tool.name] = ToolOutcome("called", len(recs), stopped.get(tool.name, ""))
        else:
            outcomes[tool.name] = ToolOutcome("not_exercised", len(recs),
                                              _error_detail(recs[0].result, bases[tool.name].hint))
    return outcomes
