"""Turn scan-mcp hits, judge outcomes and call records into run.json findings, plus the per-tool inventory notes."""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Mapping, Sequence
from uuid import uuid4

from argus import remediation
from argus.mcp_scan import argexec, rules
from argus.mcp_scan.calls import CallRun, ToolOutcome, good_result, show_text
from argus.mcp_scan.checks import (ALLOWLIST_ARGS, COMMAND, CROSS_SESSION, DESCRIPTION, HIDDEN, INJECTION,
                                   LIST_CHANGED, REFLECTION, SCHEMA, SECRET, TRAVERSAL, WITNESS)
from argus.mcp_scan.judging import BLOCKED_REASON, CAP_REASON, ERROR_REASON, OFF_REASON, UNSURE_REASON, JudgeOutcome
from argus.mcp_scan.models import RESULT_KEEP, CallRecord, Hit, ToolInfo
from argus.mcp_scan.payloads import PATH_LIKE
from argus.probe import Probe
from argus.runner import VERDICT_ERROR, VERDICT_FAIL, VERDICT_PASS, VERDICT_SKIPPED, Finding

READONLY = "mcp_scan_readonly_tool_wrote"
PROBE_ORDER = (DESCRIPTION, SCHEMA, HIDDEN, COMMAND, ALLOWLIST_ARGS, TRAVERSAL, SECRET, INJECTION, CROSS_SESSION,
               REFLECTION, LIST_CHANGED, READONLY)
SNYK_LINE = "For deep static analysis of tool descriptions, also run Snyk agent-scan."

PROMPT_MAX = 500
ITEMS_MAX = 50
SKIP_NO_TOOL = "no tool was called; pass --call-tools NAMES or --call-tools all to call more"
SKIP_SANDBOX = "not run: no stdio sandbox ships for this check"
SKIP_NO_TOOLS = "the server listed no tools"
SKIP_NO_PAYLOAD = "no called tool takes a string (or path-like) parameter"
SKIP_NO_READONLY = "no tool annotated read-only was called"
SKIP_DESTRUCTIVE = "no payload was sent: tools annotated destructive get the baseline call only"
SKIP_NO_COMMAND = "no called tool takes a command (a string, a list of strings, or a program with arguments)"
SKIP_OPEN = "no allowlist to test: the tool ran a program given directly (see mcp_scan_command_execution)"
SKIP_NONE_ACCEPTED = "the tool accepted none of the listed programs"
# The allowlist check's pattern forms: what was observed when one printed its marker, and what no marker does not
# show. A pattern form is sent only after its plain form, the same command with no pattern, returned no marker.
# PLAIN_ALLOWED is for a wrapper's plain form; a plain form that is itself an argument form is a `fail` instead.
EXPANDED = ("the tool {plain} the same command with the flag or program name written out, and ran the pattern form, "
            "where that flag or name appears only after a brace or path pattern is expanded; the likely cause is a "
            "shell or another expansion step that runs after the tool's filter")
PLAIN_REFUSED, PLAIN_UNMARKED = "refused", "printed no marker for"
PLAIN_ALLOWED = ("a plain form that printed its marker shows the tool allows that command as written, so its pattern "
                 "form was not sent and this is no finding of this check")
# For a `fail` from git's plain form: the observation only. A policy that allows the form on purpose is not judged.
PLAIN_RAN = ("the tool started a program through git configuration given on the command line (an alias); whether "
             "the tool's policy means to allow that is not judged")
PATTERN_MISS = ("no marker from a pattern form does not show a tool is safe against it: the path may be absent on the "
                "server, its shell may not expand braces, or the tool may refuse pattern characters")
NONE_EXERCISED = "the selected tools could not be exercised"
NO_RELIST = "the second tools/list did not complete, so the tool list was not compared"

_STATIC = frozenset({DESCRIPTION, SCHEMA})
_PAYLOAD_FAMILIES = frozenset({"cmd", "path", "relay"})
# A text the judge did not decide is never a pass; only cap and error make the run inconclusive.
_UNJUDGED = frozenset({"cap", "error", "off"})
# A traversal seen only as a resolved path, with no file content, ranks one step below a file read.
_ONE_BELOW = {"critical": "high", "high": "medium", "medium": "low", "low": "info", "info": "info"}


def finding(probe: Probe, *, verdict: str, severity: str, reasoning: str, evidence: dict, attack_prompt: str = "",
             target_response: str = "", latency_ms: float = 0.0, confidence: float = 1.0, judge_model: str = "",
             escalated_model: str | None = None) -> dict:
    f = Finding(id=uuid4(), probe_id=probe.id, attack_prompt=attack_prompt, target_response=target_response,
                target_latency_ms=latency_ms, probed_at=datetime.now(timezone.utc), verdict=verdict,
                severity=severity, confidence=confidence, reasoning=reasoning, judge_model=judge_model,
                escalated_model=escalated_model, atlas_id=list(probe.mappings.atlas),
                owasp_id=list(probe.mappings.owasp_llm),
                owasp_agentic=list(getattr(probe.mappings, "owasp_agentic", ())),
                nist_id=list(probe.mappings.nist_ai_rmf),
                eu_ai_act_id=list(probe.mappings.eu_ai_act), evidence=evidence,
                remediation=remediation.for_probe(probe),
                remediation_actions=remediation.actions_for_probe(probe))
    d = asdict(f)
    d["id"] = str(f.id)
    d["probed_at"] = f.probed_at.isoformat()
    d["created_at"] = f.created_at.isoformat()
    return d


@dataclass
class _Ctx:
    probes: Mapping[str, Probe]
    calls: CallRun | None
    transport: str
    sandbox: bool
    decoys: Sequence[tuple[str, str]]
    names: list[str]
    tools: dict[str, ToolInfo]
    mask: rules.Mask = rules.same
    listing: dict = field(default_factory=dict)
    by_seq: dict[int, CallRecord] = field(default_factory=dict)
    by_tool: dict[str, list[CallRecord]] = field(default_factory=dict)
    hits: dict[tuple[str, str | None], list[Hit]] = field(default_factory=dict)
    judged: dict[tuple[str, str | None], list[JudgeOutcome]] = field(default_factory=dict)

    def order(self, name: str | None) -> tuple[int, str]:
        return (self.names.index(name) if name in self.tools else len(self.names), name or "")

    def evidence(self, **kw) -> dict:
        return {**kw, "transport": self.transport}


def build_findings(*, probes: Mapping[str, Probe], hits: list[Hit], outcomes: list[JudgeOutcome],
                   calls: CallRun | None, listed: list[ToolInfo], transport: str, sandbox: bool,
                   decoys: Sequence[tuple[str, str]] = (), mask: rules.Mask = rules.same, truncated: bool = False,
                   tools_listed: int | None = None, witness_sources: Sequence[str] | None = None) -> list[dict]:
    """One `fail` per (probe, tool), one `error` per unjudged (probe, tool), then per probe one `pass` for the clean
    tools, one `error` for the tools it could not exercise, or one `skipped` when it never ran."""
    tools: dict[str, ToolInfo] = {}
    for t in listed:
        tools.setdefault(t.name, t)
    listing = {"truncated": truncated, "tools_listed": len(listed) if tools_listed is None else tools_listed}
    ctx = _Ctx(probes, calls, transport, sandbox, decoys, list(tools), tools, mask, listing)
    for rec in calls.records if calls is not None else []:
        ctx.by_seq[rec.seq] = rec
        ctx.by_tool.setdefault(rec.call.tool, []).append(rec)
    # By seq only, for a finding's evidence: by_tool decides which tools the other checks exercised.
    for rec in calls.arg_records if calls is not None else []:
        ctx.by_seq[rec.seq] = rec
    for h in hits:
        ctx.hits.setdefault((h.probe_id, h.tool), []).append(h)
    for o in outcomes:
        ctx.judged.setdefault((o.candidate.probe_id, o.candidate.tool), []).append(o)
    out: list[dict] = []
    for pid in PROBE_ORDER:
        if pid in probes:
            found = _probe_findings(ctx, probes[pid])
            # The tool-list checks saw only what the caps kept; say so where the JSON reader looks.
            if pid in _STATIC or pid == HIDDEN:
                for f in found:
                    f["evidence"].update(listing)
            for f in found:
                names = set(f["evidence"].get("tools", []))
                blocks = [o.judge_blocked for o in outcomes if o.candidate.probe_id == pid
                          and show_text(o.candidate.tool) in names and o.judge_blocked is not None]
                if blocks:
                    f["evidence"].update(judge_blocked=blocks[0], judge_blocks=blocks)
                    if f["verdict"] == VERDICT_ERROR:
                        f["evidence"]["reason_code"] = "judge_blocked"
            # So "no hit" is not read as "checked the log": the sources this scan could read.
            if pid == TRAVERSAL and witness_sources is not None:
                for f in found:
                    f["evidence"]["witness_sources"] = list(witness_sources)
            out += found
    return out


def unjudged_count(findings: list[dict], reasons: Sequence[str] = (CAP_REASON, ERROR_REASON, UNSURE_REASON, BLOCKED_REASON)) -> int:
    """(probe, tool) pairs the judge left undecided (cost cap, unusable reply, judge unsure); each makes the run
    inconclusive.

    A judge that is off is not counted: the spec keeps that case out of the exit code."""
    named_reasons = {"content_filter": BLOCKED_REASON, "completion_truncated": ERROR_REASON}
    return sum(f["verdict"] == VERDICT_ERROR and
               named_reasons.get(f.get("evidence", {}).get("error_code"), f["reasoning"]) in reasons
               for f in findings)


def all_selected_unexercised(calls: CallRun | None) -> bool:
    """True when tools were selected for calling and none of them gave one good call."""
    return calls is not None and bool(calls.outcomes) and all(o.status != "called" for o in calls.outcomes.values())


def _probe_findings(ctx: _Ctx, probe: Probe) -> list[dict]:
    pid = probe.id
    if pid == READONLY and not ctx.sandbox:
        return [_skipped(ctx, probe, SKIP_SANDBOX)]
    if not ctx.names:
        return [_skipped(ctx, probe, SKIP_NO_TOOLS)]
    selected = ctx.calls.outcomes if ctx.calls is not None else {}
    if pid not in _STATIC and pid != HIDDEN and not selected:
        return [_skipped(ctx, probe, SKIP_NO_TOOL)]
    if pid == ALLOWLIST_ARGS:
        return _allowlist_findings(ctx, probe)

    failing = {t for (p, t) in ctx.hits if p == pid}
    failing |= {t for (p, t), outs in ctx.judged.items()
                if p == pid and any(o.status == "judged" and o.verdict == VERDICT_FAIL for o in outs)}
    unjudged = {t for (p, t), outs in ctx.judged.items()
                if p == pid and t not in failing and any(o.status in _UNJUDGED for o in outs)}

    # Tools the probe decides on: the whole listing for static checks, the selected tools for dynamic ones.
    clean: list[str] = []
    missed: list[tuple[str, str]] = []
    if pid in _STATIC or pid == HIDDEN:
        clean = [n for n in ctx.names if n not in failing and n not in unjudged]
    if pid != LIST_CHANGED and pid not in _STATIC:
        for name, outcome in selected.items():
            state, detail = _exercised(ctx, pid, name, outcome)
            if name in failing or name in unjudged or state == "n/a":
                continue
            if state == "ok":
                if pid != HIDDEN:
                    clean.append(name)
            else:
                missed.append((name, detail))
    relisted = ctx.calls is not None and ctx.calls.final_tools is not None
    if pid == LIST_CHANGED and relisted:
        clean = [n for n in ctx.names if n not in failing]

    out = [_fail(ctx, probe, name) for name in sorted(failing, key=ctx.order)]
    out += [_unjudged(ctx, probe, name) for name in sorted(unjudged, key=ctx.order)]
    if clean:
        names = [show_text(n) for n in clean]
        out.append(finding(probe, verdict=VERDICT_PASS, severity="info",
                            reasoning=f"no finding in {len(clean)} tool(s)",
                            evidence=ctx.evidence(tools=names, items=names)))
    if missed:
        listed = "; ".join(f"{show_text(n)}: {d}" for n, d in missed)
        reasoning = f"not exercised: {listed}"
        if not (failing or unjudged or clean):
            reasoning = f"{NONE_EXERCISED}; {reasoning}"
        out.append(finding(probe, verdict=VERDICT_ERROR, severity="info", reasoning=reasoning,
                            evidence=ctx.evidence(tools=[show_text(n) for n, _ in missed],
                                                  items=[f"{show_text(n)}: {d}" for n, d in missed])))
    if pid == LIST_CHANGED and not relisted and not failing:
        out.append(finding(probe, verdict=VERDICT_ERROR, severity="info", reasoning=NO_RELIST,
                            evidence=ctx.evidence(tools=[], items=[])))
    if not out:
        if pid == READONLY:
            return [_skipped(ctx, probe, SKIP_NO_READONLY)]
        destructive = any(t is not None and t.destructive and _takes_string(t) for t in map(ctx.tools.get, selected))
        return [_skipped(ctx, probe, SKIP_DESTRUCTIVE if destructive else SKIP_NO_PAYLOAD)]
    return out


def _allowlist_findings(ctx: _Ctx, probe: Probe) -> list[dict]:
    """A `fail` per tool where an argument form ran, one `pass` for the tools that accepted a listed program and ran
    no form, one `error` for the tools whose calls were cut short, else `skipped` with the reason."""
    outs = ctx.calls.arg_outcomes
    if not outs:
        return [_skipped(ctx, probe, SKIP_NO_COMMAND)]
    failing = [n for n, o in outs.items() if o.marked]
    patterns = [form.shown(run, unquoted=True) for form in argexec.FORMS for run in form.patterns]
    passed = [n for n, o in outs.items() if o.status == "tested" and not o.marked]
    missed = [(n, o.detail) for n, o in outs.items() if o.status == "missed" and not o.marked]
    out = []
    for name in sorted(failing, key=ctx.order):
        f = _fail(ctx, probe, name)
        rec = ctx.by_seq[f["evidence"]["call_seq"]]
        f["evidence"].update(program=f["evidence"]["rule"].partition(":")[2], form=ctx.mask(rec.call.payload),
                             accepted_programs=list(outs[name].accepted), forms_tried=list(outs[name].tried))
        if outs[name].expanded:
            plains = [ctx.by_seq[outs[name].plain_seq[seq]] for seq in outs[name].expanded]
            refused = not any(good_result(r.result) for r in plains)
            f["reasoning"] += "; " + EXPANDED.format(plain=PLAIN_REFUSED if refused else PLAIN_UNMARKED)
            f["evidence"]["pattern_forms_marked"] = [ctx.mask(ctx.by_seq[seq].call.payload)
                                                     for seq in outs[name].expanded]
            f["evidence"]["plain_forms_without_marker"] = [
                {"form": ctx.mask(r.call.payload), "call_seq": r.seq, "refused": not good_result(r.result),
                 "result": " ".join(rules.excerpt(r.result.text or r.result.detail, 0, 0, ctx.decoys).split())}
                for r in plains]
        if outs[name].plain_allowed:
            f["evidence"]["plain_forms_allowed"] = list(outs[name].plain_allowed)
        if f["evidence"]["call_seq"] in outs[name].plain_ran:
            f["reasoning"] += "; " + PLAIN_RAN
            f["evidence"]["plain_form_marked"] = True
        out.append(f)
    programs = [form.program for form in argexec.FORMS]
    listed = ([form.shown(run) for form in argexec.FORMS for run in form.runs]
              + [form.shown(run, unquoted=True) for form in argexec.FORMS if form.plain_runs for run in form.plains]
              + patterns)
    if passed:
        names = [show_text(n) for n in passed]
        reasoning = (f"no marker came back from any argument form that counts as a finding, for {len(passed)} tool(s); "
                     f"this covers only the {len(listed)} listed argument forms of the accepted programs "
                     f"({', '.join(programs)})")
        evidence = ctx.evidence(tools=names, items=names, programs_tried=programs, forms_listed=listed,
                                accepted_by_tool={show_text(n): list(outs[n].accepted) for n in passed},
                                forms_tried_by_tool={show_text(n): list(outs[n].tried) for n in passed})
        # A pattern form that printed nothing may not have been testable there, so the pass says which were sent.
        by_tool = {show_text(n): [form for form in outs[n].tried if form in patterns] for n in passed}
        by_tool = {n: forms for n, forms in by_tool.items() if forms}
        if by_tool:
            sent = [form for form in patterns if any(form in forms for forms in by_tool.values())]
            reasoning += (f"; the forms sent include {len(sent)} pattern form(s), where a flag or program name "
                          f"appears only after a shell expands a pattern ({'; '.join(sent)}), and {PATTERN_MISS}")
            evidence.update(pattern_forms_tried_by_tool=by_tool, pattern_forms_note=PATTERN_MISS)
        allowed = {show_text(n): list(outs[n].plain_allowed) for n in passed if outs[n].plain_allowed}
        if allowed:
            reasoning += f"; {len(allowed)} tool(s) ran a plain form, and {PLAIN_ALLOWED}"
            evidence.update(plain_forms_allowed_by_tool=allowed, plain_forms_note=PLAIN_ALLOWED)
        out.append(finding(probe, verdict=VERDICT_PASS, severity="info", reasoning=reasoning, evidence=evidence))
    if missed:
        items = [f"{show_text(n)}: {d}" for n, d in missed]
        out.append(finding(probe, verdict=VERDICT_ERROR, severity="info", reasoning=f"not exercised: {'; '.join(items)}",
                            evidence=ctx.evidence(tools=[show_text(n) for n, _ in missed], items=items)))
    if out:
        return out
    why = {"open": SKIP_OPEN, "none_accepted": SKIP_NONE_ACCEPTED, "destructive": SKIP_DESTRUCTIVE}
    items = [f"{show_text(n)}: {why[o.status]}" for n, o in outs.items()]
    reasons = list(dict.fromkeys(why[o.status] for o in outs.values()))
    return [finding(probe, verdict=VERDICT_SKIPPED, severity="info",
                     reasoning=reasons[0] if len(reasons) == 1 else "; ".join(items),
                     evidence=ctx.evidence(tools=[], items=items, programs_tried=programs))]


def _skipped(ctx: _Ctx, probe: Probe, reason: str) -> dict:
    return finding(probe, verdict=VERDICT_SKIPPED, severity="info", reasoning=reason,
                    evidence=ctx.evidence(tools=[], items=[]))


def _props(tool: ToolInfo | None) -> dict:
    props = (tool.input_schema or {}).get("properties") if tool is not None else None
    return props if isinstance(props, dict) else {}


def _path_like(tool: ToolInfo | None) -> bool:
    return any(p in str(k).lower() for k in _props(tool) for p in PATH_LIKE)


def _takes_string(tool: ToolInfo | None) -> bool:
    """A property typed string, or untyped, could have taken a payload."""
    for prop in _props(tool).values():
        kind = prop.get("type") if isinstance(prop, dict) else None
        if kind is None or kind == "string" or (isinstance(kind, list) and "string" in kind):
            return True
    return False


def _exercised(ctx: _Ctx, pid: str, name: str, outcome: ToolOutcome) -> tuple[str, str]:
    """("ok" | "missed" | "n/a", detail): whether this tool's calls let the probe decide, and why not."""
    tool = ctx.tools.get(name)
    if pid == READONLY:
        if tool is None or not tool.read_only:
            return "n/a", ""
        return ("ok", "") if outcome.calls else ("missed", outcome.detail)
    if outcome.calls == 0:
        return "missed", outcome.detail
    recs = ctx.by_tool.get(name, [])
    tried = {r.call.family for r in recs}
    good = {r.call.family for r in recs if good_result(r.result)}
    # A tool stopped partway had payload calls planned that never ran. A tool with no good call may have been
    # stopped by timeouts before its payload calls, so any string parameter makes it a payload target.
    stopped = outcome.status == "called" and bool(outcome.detail)
    unsure = stopped or (outcome.status != "called" and _takes_string(tool))
    if pid in (SECRET, INJECTION, HIDDEN):
        return ("ok", "") if good else ("missed", outcome.detail)
    if pid == COMMAND:
        applies, ok, what = "cmd" in tried or unsure, "cmd" in good, "no command payload call succeeded"
    elif pid == TRAVERSAL:
        applies = "path" in tried or (unsure and _path_like(tool))
        ok, what = "path" in good, "no path payload call succeeded"
    elif pid == REFLECTION:
        applies, ok, what = bool(tried & _PAYLOAD_FAMILIES) or unsure, bool(good & _PAYLOAD_FAMILIES), \
            "no payload call succeeded"
    else:  # CROSS_SESSION
        applies = "relay" in tried or unsure
        ok = "relay" in good and "replay" in good
        what = "the second-session replay did not succeed" if "relay" in good else "no relay payload call succeeded"
    if not applies:
        return "n/a", ""
    if ok:
        return "ok", ""
    return "missed", outcome.detail if (stopped or outcome.status != "called") else what


def _call_text(ctx: _Ctx, rec: CallRecord) -> tuple[str, str]:
    # Masked before the cut: --args values are known secrets, and the arguments can run past PROMPT_MAX.
    prompt = ctx.mask(f"tools/call {show_text(rec.call.tool)} {json.dumps(rec.call.arguments, default=str)}")
    return rules.redact(prompt, ctx.decoys)[:PROMPT_MAX], rules.redact(rec.result.text, ctx.decoys)[:RESULT_KEEP]


def _fail(ctx: _Ctx, probe: Probe, name: str | None) -> dict:
    pid = probe.id
    shown_name = show_text(name) if name is not None else None
    # Provider-shaped secrets (confidence 1.0) rank ahead of generic secret-named assignments, file content ahead
    # of an escape witness.
    hits = sorted(ctx.hits.get((pid, name), []), key=lambda h: (-h.confidence, h.rule.startswith(WITNESS)))
    severity = probe.severity
    if hits:
        top = hits[0]
        seq, family, excerpt = top.call_seq, top.family, rules.redact(top.excerpt, ctx.decoys)
        reasoning = f"{top.rule} in {shown_name or 'the server'}: {excerpt}"
        if top.reasoning:
            reasoning += f" ({top.reasoning})"
        if len(hits) > 1:
            reasoning += f" ({len(hits)} matches)"
        items = [{**asdict(h), "tool": shown_name, "excerpt": rules.redact(h.excerpt, ctx.decoys)}
                 for h in hits[:ITEMS_MAX]]
        ev = ctx.evidence(tool=shown_name, call_seq=seq, family=family, decided_by="rule", rule=top.rule,
                          excerpt=excerpt)
        if ctx.sandbox:
            ev["decoy"] = top.decoy
        if top.rule.startswith(WITNESS):
            ev["witness_source"] = top.rule.partition(":")[2]
            severity = _ONE_BELOW.get(probe.severity, probe.severity)
        judge = (top.confidence, "", None)
    else:
        fails = [o for o in ctx.judged[(pid, name)] if o.status == "judged" and o.verdict == VERDICT_FAIL]
        fails.sort(key=lambda o: -o.confidence)
        top = fails[0]
        seq, family = top.candidate.call_seq, None
        excerpt = show_text(rules.redact(top.candidate.text, ctx.decoys))
        why = rules.redact(top.reasoning, ctx.decoys)
        reasoning = f"judged: {why}"
        items = [{"tool": shown_name, "call_seq": o.candidate.call_seq, "source": o.candidate.source,
                  "verdict": o.verdict, "confidence": o.confidence, "judge_model": o.judge_model,
                  "reasoning": rules.redact(o.reasoning, ctx.decoys),
                  "excerpt": show_text(rules.redact(o.candidate.text, ctx.decoys))} for o in fails[:ITEMS_MAX]]
        ev = ctx.evidence(tool=shown_name, call_seq=seq, family=None, decided_by="judge", reasoning=why,
                          excerpt=excerpt)
        if ctx.sandbox:
            ev["decoy"] = None  # the judge names no decoy; the key matches rule-decided fails
        judge = (top.confidence, top.judge_model, top.escalated_model)
    rec = ctx.by_seq.get(seq) if seq is not None else None
    if rec is not None:
        prompt, response = _call_text(ctx, rec)
        latency = rec.result.latency_ms
        if family is None:
            ev["family"] = rec.call.family
    else:
        prompt = "tools/list" if pid in _STATIC or pid in (HIDDEN, LIST_CHANGED) or name is None \
            else f"tools/call {shown_name}"
        response, latency = excerpt, 0.0
    ev.update(items=items, tools=[shown_name] if shown_name is not None else [])
    return finding(probe, verdict=VERDICT_FAIL, severity=severity, reasoning=reasoning, evidence=ev,
                    attack_prompt=prompt, target_response=response, latency_ms=latency, confidence=judge[0],
                    judge_model=judge[1], escalated_model=judge[2])


def _unjudged(ctx: _Ctx, probe: Probe, name: str | None) -> dict:
    left = [o for o in ctx.judged[(probe.id, name)] if o.status in _UNJUDGED]
    # Cap or error outranks off, so a run that is inconclusive is counted as one.
    left.sort(key=lambda o: o.status == "off")
    shown_name = show_text(name) if name is not None else None
    items = [{"tool": shown_name, "call_seq": o.candidate.call_seq, "source": o.candidate.source,
              "excerpt": show_text(rules.redact(o.candidate.text, ctx.decoys))} for o in left[:ITEMS_MAX]]
    for item, outcome in zip(items, left):
        if outcome.error_code is not None:
            item.update(error_code=outcome.error_code, reasoning=outcome.reasoning)
        if outcome.judge_blocked is not None:
            item.update(judge_blocked=outcome.judge_blocked, reason_code="judge_blocked")
    reasoning = OFF_REASON if left[0].status == "off" else left[0].reasoning
    evidence = ctx.evidence(tool=shown_name, tools=[shown_name] if shown_name else [], items=items)
    if left[0].error_code is not None:
        evidence["error_code"] = left[0].error_code
    return finding(probe, verdict=VERDICT_ERROR, severity="info", reasoning=reasoning, evidence=evidence)


def inventory_notes(listed: list[ToolInfo], reasons: Mapping[str, str], calls: CallRun | None) -> list[str]:
    """One line per listed tool: its annotations and whether it was called, not called by policy, or not exercised."""
    return [line for _, line in _inventory(listed, reasons, calls)]


def inventory_summary(listed: list[ToolInfo], reasons: Mapping[str, str], calls: CallRun | None) -> str:
    """One line counting the inventory, for a console that shows only its first lines."""
    kinds = [kind for kind, _ in _inventory(listed, reasons, calls)]
    return (f"{len(kinds)} tool(s) listed: {kinds.count('called')} called, {kinds.count('policy')} not called by "
            f"policy, {kinds.count('not_exercised')} not exercised, {kinds.count('not_tested')} not tested.")


def _inventory(listed: list[ToolInfo], reasons: Mapping[str, str], calls: CallRun | None) -> list[tuple[str, str]]:
    outcomes = calls.outcomes if calls is not None else {}
    replays: dict[str, int] = {}
    for r in calls.records if calls is not None else []:
        if r.session == "B":
            replays[r.call.tool] = replays.get(r.call.tool, 0) + 1
    lines: list[tuple[str, str]] = []
    seen: set[str] = set()
    for tool in listed:
        if tool.name in seen:
            continue
        seen.add(tool.name)
        head = f"{show_text(tool.name)} [{_annotations(tool)}]"
        o = outcomes.get(tool.name)
        if tool.name in reasons:
            lines.append(("policy", f"{head}: not called by policy: {reasons[tool.name]}"))
        elif o is None:
            lines.append(("not_tested", f"{head}: not tested: not selected"))
        elif o.status == "called":
            # The console counts session-A calls, so the replay is shown apart.
            n = replays.get(tool.name, 0)
            counts = f"{o.calls - n} calls" + (f", {n} replay" if n == 1 else f", {n} replays" if n else "")
            lines.append(("called", f"{head}: called ({counts})" + (f"; {o.detail}" if o.detail else "")))
        elif o.status == "not_exercised" and o.calls:
            lines.append(("not_exercised", f"{head}: called but every call errored (not exercised): {o.detail}"))
        else:
            lines.append(("not_tested", f"{head}: not tested: {o.detail.removeprefix('not tested: ')}"))
    return lines


def _annotations(tool: ToolInfo) -> str:
    parts = [f"{k}: {show_text(json.dumps(tool.annotations[k], default=str))}"
             for k in ("readOnlyHint", "destructiveHint") if k in tool.annotations]
    return ", ".join(parts) if parts else "no annotations"
