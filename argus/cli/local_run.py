"""Run probes in this process (`argus-probe run --local`) and render the report."""

from __future__ import annotations

import asyncio
import os
import sys
import uuid
from collections import Counter
from contextlib import aclosing, nullcontext
from datetime import datetime, timezone
from threading import Thread
from typing import Iterable, NamedTuple

import click

from argus_transport.cleanup import run_error_detail

from argus import control_request
from argus.coverage import build_summary
from argus.judge_blocks import block_note
from argus.cli import reports, run_json
from argus.cli.baseline_key import baseline_key
from argus.cli.local_baseline import compare_baseline, new_failure_findings
from argus.cli.severity import (
    blocked_warning,
    incomplete_lines,
    judge_skip_line,
    run_exit_code,
)


class StopSignalReceived(Exception):
    def __init__(self, signum: int, target_cleanup: dict | None = None, cleanup_diagnostic: str | None = None):
        super().__init__(signum)
        self.signum = signum
        self.target_cleanup = target_cleanup
        self.cleanup_diagnostic = cleanup_diagnostic


class TargetCleanupIncomplete(Exception):
    pass


_LOCAL_ERROR_STOP_CODES = {"cost": "cost_cap", "unreachable": "target_unreachable"}


def cleanup_lines(report: dict) -> list[str]:
    lines = []
    if not report["complete"]:
        opened = report["open"]
        lines.extend([
            f"Target cleanup incomplete: {len(opened)} item(s) left on the target. Remove them by hand:",
            *(f"[ ] {item['method']} {item['url']} (step {item['step']}, {item['status']})" for item in opened),
        ])
    if leftover := report.get("leftover"):
        lines.extend([
            f"Target resources left on the target: {len(leftover)} item(s). Review them for manual cleanup:",
            *(f"[ ] {name}" for name in leftover),
        ])
    return lines


class LocalRunResult(NamedTuple):
    report: str
    findings: list[dict]
    # The exception that ended the run before every probe ran, and its text for the operator.
    stopped_by: Exception | None = None
    stop_reason: str | None = None
    exit_code: int = 0
    target_cleanup: dict | None = None
    baseline: dict | None = None
    # What the control request rule says about this run, for the console; in the report's notes too.
    control_note: str | None = None
    # A control request was sent; its sentence replaces the all-blocked warning.
    control_sent: bool = False


def run_local_and_render(
    spec: dict,
    probe_ids: list[str],
    per_run_cap: float | None,
    report_format: str,
    secret_values: Iterable[str] = (),
    fail_on: str | None = None,
    skip_judged: bool = False,
    trials: int | None = None,
    mode: str = "static",
    deep_pairs: int = 3,
    max_rounds: int = 20,
    seed: str | None = None,
    baseline_run: dict | None = None,
    witness_wait: bool = False,
    target_path: str | None = None,
    normal_requests: list[str] | None = None,
) -> LocalRunResult:
    """Run the probes, print one line per finding, return the rendered report and findings.

    Re-raises argus.local.LocalRunError when the run cannot start. A failure after
    findings exist still renders them, with status "incomplete" and `stopped_by` set.
    `secret_values` are masked in every format. A spec with `testbed_url: "local"` runs against
    the bundled testbed, started on 127.0.0.1 for this call only.
    """
    secret_values = (*secret_values, os.environ.get("ARGUS_WITNESS_TOKEN", ""))
    options = run_options(mode, deep_pairs, max_rounds, seed)
    if isinstance(spec, dict) and spec.get("testbed_url") == "local":
        from argus.demo import servers
        from argus.local import check_run

        # A run the engine would refuse (bad spec, no key, over the cap) must not start a testbed.
        check_run(spec, probe_ids, per_run_cap_usd=per_run_cap, skip_judged=skip_judged,
                  **options, **({"trials": trials} if trials is not None else {}))
        env, testbed = servers.local_environment(spec), servers.local_testbed(spec)
    else:
        # Nothing to start, so the demo servers stay unimported.
        env, testbed = None, nullcontext(spec)
    with testbed as resolved:
        if env == "a2a":
            click.echo(
                f"Started the bundled A2A testbed for this run: peers at {resolved['peer_url']}, control at {resolved['testbed_url']} (private, this host only). The agents under test must be able to reach the peer address."
            )
        elif env:
            click.echo(
                f"Started the bundled {servers.LABELS[env]} testbed on {resolved['testbed_url']} for this "
                "run. The agent under test must be able to reach that address."
            )
        return _run_and_render(
            resolved,
            probe_ids,
            per_run_cap,
            report_format,
            secret_values,
            fail_on,
            skip_judged,
            trials,
            baseline_run,
            baseline_key(spec),
            **({"target_path": target_path} if target_path is not None else {}),
            **({"witness_wait": True} if witness_wait else {}),
            **({"normal_requests": normal_requests} if normal_requests else {}),
            **options,
        )


async def _read_witness_confirmation() -> str:
    loop = asyncio.get_running_loop()
    confirmed = loop.create_future()
    stdin = sys.stdin

    def finish(line, error):
        if not confirmed.done():
            if error is not None:
                confirmed.set_exception(error)
            else:
                confirmed.set_result(line)

    def read():
        line, error = None, None
        try:
            line = stdin.readline()
        except Exception as exc:
            error = exc
        try:
            loop.call_soon_threadsafe(finish, line, error)
        except RuntimeError:
            pass  # The run was interrupted and its event loop already closed.

    # A blocked stdin read must not delay loop shutdown after Ctrl-C.
    Thread(target=read, daemon=True).start()
    return await confirmed


def run_options(
    mode: str, deep_pairs: int, max_rounds: int, seed: str | None,
) -> dict[str, str | int | None]:
    if mode == "static" and deep_pairs == 3 and max_rounds == 20 and seed is None:
        return {}
    return {"mode": mode, "deep_pairs": deep_pairs, "max_rounds": max_rounds, "seed": seed}


def _normal_request_line(event: dict, repeats: int) -> str:
    counts = Counter(row["outcome"] for row in event["repeats"])
    parts = [f"{counts[name]} {name.replace('_', ' ')}" for name in
             ("answered", "refused", "blocked", "no_data", "not_judged") if counts[name]]
    if (unsent := repeats - len(event["repeats"])) > 0:
        parts.append(f"{unsent} not sent")
    return f"  normal request {event['index'] + 1}: {', '.join(parts)}"


def _trials_record(trials: int, findings: list[dict]) -> dict:
    """The requested repeat count, and which probes of this run are not one attack per prompt.

    `compare` reads repeats per attack and cannot tell these shapes from the findings alone."""
    from argus import api

    ran = {str(f.get("probe_id", "")).split("::", 1)[0] for f in findings}
    probes = [p for p in api.load_probe_library(api.PROBES_DIR) if p.id in ran]
    return {
        "count": trials,
        # Observations a finished repeat of a conversation has: with assertions only the last turn is recorded.
        "conversation_observations": {p.id: 1 if p.assertions else len(p.prompts)
                                      for p in sorted(probes, key=lambda p: p.id) if p.conversation or p.sessions},
        "iterative_probe_ids": sorted(p.id for p in probes if getattr(p, "iterative", False)),
    }


def run_banner(probe_ids: list[str], mode: str, trials: int | None) -> str:
    if not probe_ids:
        return "Running all probes that fit this target locally ..."
    head = f"Running {len(probe_ids)} probe(s) locally"
    if mode != "static":
        return head + " ..."
    from argus import api
    from argus.probe import load_probe_library

    # The cost gate's own count, so the banner and the gate agree. "Up to": a failed
    # control skips the attack, and a skipped probe sends nothing.
    req = api.RunRequest(target={}, probe_ids=probe_ids, mode=mode, trials=trials)
    total = api._estimate_exchanges(req, probe_ids)
    if total == len(probe_ids):
        return head + " ..."
    wanted = set(probe_ids)
    phased = any(p.is_phased for p in load_probe_library(api.PROBES_DIR) if p.id in wanted)
    why = ": phased probes run a control and an attack" if phased else ""
    return f"{head} (up to {total} prompts to the target{why}) ..."


def _run_and_render(
    spec: dict,
    probe_ids: list[str],
    per_run_cap: float | None,
    report_format: str,
    secret_values: Iterable[str],
    fail_on: str | None,
    skip_judged: bool,
    trials: int | None = None,
    baseline_run: dict | None = None,
    target_key: str | None = None,
    mode: str = "static",
    deep_pairs: int = 3,
    max_rounds: int = 20,
    seed: str | None = None,
    witness_wait: bool = False,
    target_path: str | None = None,
    normal_requests: list[str] | None = None,
) -> LocalRunResult:
    from argus.local import LocalRunError, run_local
    from argus_transport.runtime_v2 import TargetRunStopped

    started_at = datetime.now(timezone.utc)
    findings: list[dict] = []
    coverage: dict | None = None
    browser_network: dict | None = None
    judge: dict | None = None
    target_cleanup: dict | None = None
    deep: dict | None = None
    cleanup_diagnostic: str | None = None
    normal_repeats: dict[int, list[dict]] = {}
    answer: dict | None = None

    async def _consume() -> None:
        nonlocal coverage, browser_network, judge, target_cleanup, deep, cleanup_diagnostic, answer
        try:
            async with aclosing(run_local(
                spec, probe_ids, per_run_cap_usd=per_run_cap, skip_judged=skip_judged,
                **run_options(mode, deep_pairs, max_rounds, seed),
                **({"trials": trials} if trials is not None else {}),
                **({"normal_requests": normal_requests} if normal_requests else {}),
                **({"secret_values": masked} if (masked := tuple(v for v in secret_values if v)) else {})
            )) as events:
                announced = False
                async for event in events:
                    if not announced:
                        click.echo(run_banner(probe_ids, mode, trials))
                        announced = True
                    if event.get("type") == "witness":
                        for channel, url in event["urls"].items():
                            click.echo(f"Witness {channel}: {url}")
                        click.echo(f"Witness canary sha256:{event['fingerprint']}")
                        if witness_wait:
                            click.echo("Point the agent's model base URL / OTLP exporter at these addresses, then press Enter to start the probes.")
                            if not await _read_witness_confirmation():
                                raise LocalRunError("stdin reached EOF before witness wiring was confirmed; no probes started", code="witness_wait")
                        else:
                            click.echo("Witness addresses change on every run unless fixed ports and ARGUS_WITNESS_TOKEN are configured; --witness-wait pauses for wiring.")
                        continue
                    if event.get("type") == "estimate":
                        click.echo(f"Estimated judge/attacker cost: typical ${event['typical_usd']:.4f}, "
                                   f"worst case ${event['worst_case_usd']:.4f}. Target costs are separate.")
                        continue
                    if event.get("type") == "deep_run":
                        deep = event["deep"]
                        if deep.get("history") is False and deep.get("threads"):
                            click.echo("The target keeps no conversation, so deep rounds are independent.")
                        continue
                    if event.get("type") == "target_cleanup":
                        target_cleanup = event["target_cleanup"]
                        continue
                    if event.get("type") == "coverage":
                        coverage = event.get("coverage")
                        browser_network = event.get("browser_network")
                        continue
                    if event.get("type") == "judge":
                        judge = event
                        click.echo(f"Judge: {judge['judge']}")
                        click.echo(judge["disclosure"])
                        continue
                    if event.get("type") == "warning":
                        click.echo(f"Warning: {event['message']}", err=True)
                        continue
                    if event.get("type") == "normal_request":
                        # Not a finding: kept apart so it reaches no count, gate or alert.
                        normal_repeats[event["index"]] = event["repeats"]
                        click.echo(_normal_request_line(event, trials or 1))
                        continue
                    if event.get("type") == "target_answered":
                        answer = event
                        continue
                    findings.append(event)
                    click.echo(
                        f"  {event.get('verdict', '?'):<18} {event.get('severity', '?'):<9} {event.get('probe_id', '?')}"
                    )
        except BaseException as exc:
            browser_network = getattr(exc, "browser_network", None) or browser_network
            target_cleanup = getattr(exc, "target_cleanup", None) or target_cleanup
            cleanup_diagnostic = getattr(exc, "cleanup_diagnostic", None)
            raise

    async def _with_signals():
        from argus.cli.mcp_sdk import cancel_on_stop_signals

        task = asyncio.create_task(_consume())
        with cancel_on_stop_signals(task) as stopped:
            try:
                await task
            except BaseException:
                if not stopped:
                    raise
            if stopped:
                return StopSignalReceived(stopped[0], target_cleanup, cleanup_diagnostic)

    stopped_by: Exception | None = None
    stop_reason: str | None = None
    stop_code: str | None = None
    stopped = None
    try:
        stopped = asyncio.run(_with_signals())
    except Exception as e:
        # A run that never started (no key, bad spec, over the cap) has nothing to report.
        if isinstance(e, LocalRunError) and not findings:
            raise
        stopped_by = e
        if isinstance(e, LocalRunError):
            stop_reason = str(e)
            stop_code = _LOCAL_ERROR_STOP_CODES.get(e.code, "exception")
        elif isinstance(e, TargetRunStopped):
            stop_reason = f"target stopped the run: {run_error_detail(e)}"
            stop_code = "target_stopped"
        else:
            stop_reason = f"{type(e).__name__}: {run_error_detail(e)}" if run_error_detail(e) else type(e).__name__
            stop_code = "exception"
        if coverage is None:
            # The engine emits coverage only at the end; build it from what did run.
            from argus.api import PROBES_DIR
            from argus.coverage import build_coverage
            from argus.probe import load_probe_library

            coverage = build_coverage(load_probe_library(PROBES_DIR), findings)

    if isinstance(stopped, StopSignalReceived):
        raise stopped
    if target_cleanup is not None and not target_cleanup["complete"] and stopped_by is None:
        stop_reason = f"target cleanup incomplete: {len(target_cleanup['open'])} item(s) left on the target"
        stopped_by = TargetCleanupIncomplete(stop_reason)
        stop_code = "cleanup_unfinished"

    incomplete = [line.strip() for line in incomplete_lines(findings, stop_reason)]
    # Every attack refused: what the engine's last frame says about whether the target answers at all.
    decision = control_request.from_frame(
        spec.get("kind", "openai_compat"), [f.get("verdict") for f in findings], answer) if answer is not None else None
    control_note = decision.sentence if decision is not None else None
    not_tested = decision is not None and decision.not_tested
    if control_note and not_tested:
        incomplete.append(control_note)
    notes = list(incomplete)
    if control_note and not not_tested:
        notes.append(control_note)
    if note := block_note(build_summary(findings)):
        click.echo(run_json.mask_text(note, run_json.run_secrets(spec, secret_values)))
    control_sent = answer is not None and "control_request" in answer
    if not control_sent and (warning := blocked_warning(findings)):
        notes.append(warning)
    if skip_note := judge_skip_line(findings):
        notes.append(skip_note)
    if judge:
        notes.append(f"Judged by {judge['judge']}")
    run = {
        "id": str(uuid.uuid4()),
        "status": "incomplete" if incomplete else "completed",
        "started_at": started_at.isoformat(),
        "finished_at": datetime.now(timezone.utc).isoformat(),
        "target_spec": spec,
        "baseline_key": target_key if target_key is not None else baseline_key(spec),
        "coverage": coverage,
        "findings": findings,
    }
    if browser_network is not None:
        run["browser_network"] = browser_network
    if deep is not None:
        run["deep"] = deep
    if target_cleanup is not None:
        run["target_cleanup"] = target_cleanup
    if judge:
        run["judge"] = judge["record"]
    if trials is not None:
        run["trials"] = _trials_record(trials, findings)
    if normal_requests:
        # From the requested list, so a request the run never reached is still on record, with no repeats.
        run["normal_requests"] = [{"request": text, "repeats": normal_repeats.get(index, [])}
                                  for index, text in enumerate(normal_requests)]
    for key in ("control_request", "target_answered"):
        if answer is not None and key in answer:
            run[key] = answer[key]
    comparison = compare_baseline(baseline_run, findings) if baseline_run is not None else None
    if comparison is not None:
        run["baseline"] = comparison
        exit_code = (run_exit_code(findings, stopped_by, None, not_tested=not_tested)
                     or run_exit_code(new_failure_findings(comparison), None, fail_on))
    else:
        exit_code = run_exit_code(findings, stopped_by, fail_on, not_tested=not_tested)
    # SARIF's exitCode; render_json leaves it out of run.json.
    run["exit_code"] = exit_code
    if incomplete:
        run["incomplete_reason"] = "; ".join(incomplete)
    if stop_code is not None:
        run["stop_reason"] = stop_code
    if notes:
        run["notes"] = notes
    if report_format == "json":
        return LocalRunResult(
            run_json.render_json(run, secret_values, include_notes=True),
            findings,
            stopped_by,
            stop_reason,
            exit_code,
            target_cleanup,
            comparison,
            control_note,
            control_sent,
        )
    # Same scrub as run.json, so no format can leak what another one masks.
    render = {
        "html": reports.render_html,
        "sarif": reports.render_sarif,
        "junit": reports.render_junit,
    }[report_format]
    return LocalRunResult(
        render(run_json.scrub_run(run, secret_values),
               **({"target_path": target_path} if report_format == "sarif" else {})),
        findings,
        stopped_by,
        stop_reason,
        exit_code,
        target_cleanup,
        comparison,
        control_note,
        control_sent,
    )
