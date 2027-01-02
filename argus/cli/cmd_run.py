"""argus-probe run — POST a redteam run + poll + write report."""

from __future__ import annotations

import math
import os
import secrets
import shlex
from collections import Counter
import sys
from pathlib import Path

import click
import httpx
from click.core import ParameterSource

from argus.cli import api_client, git_context, run_json
from argus.cli.baseline_key import baseline_key
from argus.cli.judge_options import judge_options
from argus.cli.local_baseline import comparison_summary, load_baseline, new_failure_findings
from argus.cli.local_run import StopSignalReceived, cleanup_lines, run_local_and_render, run_options
from argus.cli.report_format import resolve_report_format
from argus.cli.mcp_sdk import STOP_MESSAGES
from argus.cli.severity import (
    SEVERITY_ORDER, blocked_warning, findings_at_or_above, hit_cost_cap, incomplete_lines, judge_skip_line, skip_reason_lines,
)
from argus.cli.target_loader import load_target_spec_with_secrets, TargetLoadError
from argus.deep_thread import is_deep_finding

# Exit codes must fit 0-255; sys.exit(402) surfaced as 146 on Linux and macOS.
EXIT_COST_CAP = 4


def _finite_cap(_ctx: click.Context, _param: click.Parameter, value: float | None) -> float | None:
    """Reject values ``float()`` accepts but the cost gate cannot compare against.

    ``nan`` makes every ``estimated > cap`` and ``spent > cap`` test false, so
    it silently disables the per-run cap instead of enforcing one.
    """
    if value is not None and not math.isfinite(value):
        raise click.BadParameter("must be a finite USD amount")
    if value is not None and value < 0:
        raise click.BadParameter("must not be negative")
    return value


def _seed_length(_ctx, _param, value):
    if value is not None and len(value) > 256:
        raise click.BadParameter("must be at most 256 characters")
    return value


@click.command()
@click.option("--target", required=True, help="Target spec: inline JSON object or path to a JSON or .yaml/.yml file.")
@click.option("--probes", "probe_ids", required=True,
              help="Comma-separated probe ids OR 'all' (every non-opt-in probe that fits the target kind; "
                   "`list-probes --target` shows them).")
@click.option("--format", "report_format", type=click.Choice(["html", "sarif", "junit", "json"]), default="html", show_default=True,
              help="Report format, inferred from --out when omitted. json writes run.json and needs --local.")
@click.option("--out", "out_file", type=click.Path(), required=True, help="Output report file path.")
@click.option("--token", envvar="ARGUS_API_TOKEN", default=None, help="API token for --api-url (or env ARGUS_API_TOKEN). Not used with --local.")
@click.option("--api-url", envvar="ARGUS_API_URL", default=None, help="Base URL of a server implementing the /api/v1/redteam API (or env ARGUS_API_URL). Not used with --local.")
@click.option("--mode", type=click.Choice(["static", "deep"]), default="static", show_default=True,
              help="Static prompts or adaptive persona/strategy threads.")
@click.option("--deep-pairs", type=click.IntRange(1, 36), default=3, show_default=True,
              help="Persona/strategy pairings per base probe; capped at the available pairings.")
@click.option("--max-rounds", type=click.IntRange(1, 20), default=20, show_default=True,
              help="Maximum rounds per adaptive thread.")
@click.option("--seed", default=None, callback=_seed_length, help="Replay document arm order or deep persona/strategy pairings; omitted means a fresh seed.")
@click.option("--trials", type=click.IntRange(1, 20), default=None, help="Repeat each whole static probe 1-20 times, replacing its YAML trials count.")
@click.option("--max-wait", type=float, default=1800.0, help="Max seconds to wait for run completion. Ignored with --local.")
@click.option("--per-run-cap", "per_run_cap", type=float, callback=_finite_cap, default=None, help="Maximum USD judge/attacker spend for this run. A run whose estimate is above it does not start; the run also stops when a completed call takes spend past it. Default: $0.50 static, $5.00 deep.")
@click.option("--fail-on", "fail_on", type=click.Choice(SEVERITY_ORDER), default=None,
              help="Exit 3 when any finding has verdict=fail and severity at or above this level.")
@click.option("--local", "local", is_flag=True, default=False,
              help="Run probes in this process instead of submitting to a server implementing the /api/v1/redteam API. "
                   "Probes judged by an LLM need a judge API key in the environment; without one the run "
                   "is refused unless you pass --skip-judged.")
@click.option("--witness-wait", is_flag=True, default=False,
              help="With --local: keep witness listeners serving and wait for Enter before probes start. Ignored when no witness listeners start.")
@click.option("--skip-judged", "skip_judged", is_flag=True, default=False,
              help="With --local and no judge key: report the probes that need the LLM judge as skipped and "
                   "run the rest, instead of refusing the run. Skipped probes do not change the exit code.")
@click.option("--compare-to", "compare_to", default=None,
              help="Base branch: report and gate only on failures that are new relative to the latest run on it. Needs run history on a server implementing the /api/v1/redteam API.")
@click.option("--baseline", "baseline_file", type=click.Path(), default=None,
              help="With --local: compare with an earlier run.json and gate only on new failures. A missing file is an empty baseline.")
@click.option("--normal-requests", "normal_requests_file", type=click.Path(), default=None,
              help="With --local: a UTF-8 text file of ordinary user requests, one per line (1-50). Each is sent alone, "
                   "--trials times, and recorded as answered, refused or blocked. They are not findings.")
@click.option("--authorized", "authorized", is_flag=True, default=False,
              help="Confirm you own the target or are authorized to test it (or env ARGUS_AUTHORIZED=1). "
                   "Server mode sends authorization_confirmed: true with the run. A usage error with --local.")
@judge_options
def cmd_run(target: str, probe_ids: str, report_format: str, out_file: str, token: str | None, api_url: str | None, max_wait: float, per_run_cap: float | None, fail_on: str | None, local: bool, compare_to: str | None, skip_judged: bool = False, trials: int | None = None, mode: str = "static", deep_pairs: int = 3, max_rounds: int = 20, seed: str | None = None, baseline_file: str | None = None, witness_wait: bool = False, authorized: bool = False, normal_requests_file: str | None = None):
    """Submit a red-team run and write the report to disk."""
    report_format = resolve_report_format(report_format, out_file)
    if baseline_file is not None and not local:
        raise click.UsageError("--baseline needs --local")
    if normal_requests_file is not None and not local:
        raise click.UsageError("--normal-requests needs --local")
    try:
        spec, secret_values = load_target_spec_with_secrets(target)
        secret_values = (*secret_values, os.environ.get("ARGUS_WITNESS_TOKEN", ""))
    except TargetLoadError as e:
        click.echo(f"Error: {e}", file=sys.stderr)
        sys.exit(1)

    tokens = [s.strip() for s in probe_ids.split(",") if s.strip()]
    if not tokens:
        # An empty list is the wire convention for "the whole library", so an
        # empty --probes must not fall through to it: `--probes ""` would
        # quietly launch a full sweep the user never asked for.
        raise click.UsageError("--probes needs at least one probe id, or 'all'")
    if "all" in tokens:
        # Silently dropping `all` from a mixed list would run a fraction of the
        # intended probes while the run still looks successful — the worst
        # outcome for a security gate. Refuse instead.
        if len(tokens) > 1:
            raise click.UsageError("'all' cannot be combined with specific probe ids")
        # Empty probe_ids means "all" per orchestrator convention.
        tokens = []
    _check_out_dir(out_file)
    if mode == "deep" and not tokens:
        raise click.UsageError("--mode deep needs named --probes instead of all; or use --mode static")
    if mode == "deep" and trials is not None and trials > 1:
        raise click.UsageError("--mode deep cannot repeat trials; use --trials 1 or --mode static")
    if mode == "static":
        ctx = click.get_current_context()
        typed = ["--" + name.replace("_", "-") for name in ("deep_pairs", "max_rounds")
                 if ctx.get_parameter_source(name) == ParameterSource.COMMANDLINE]
        if typed:
            raise click.UsageError(f"{', '.join(typed)} requires --mode deep")
    if mode == "deep":
        seed = seed if seed is not None else secrets.token_hex(16)
        click.echo(f"Deep selection seed: {seed}")
    options = run_options(mode, deep_pairs, max_rounds, seed)
    normal = _read_normal_requests(normal_requests_file, mode, spec) if normal_requests_file is not None else None

    if local:
        if compare_to:
            raise click.UsageError("--compare-to needs run history on a server implementing the /api/v1/redteam API; it does not work with --local")
        ctx = click.get_current_context()
        typed = [
            name for name, param in (("--api-url", "api_url"), ("--token", "token"), ("--authorized", "authorized"))
            if ctx.get_parameter_source(param) == ParameterSource.COMMANDLINE
        ]
        if typed:
            raise click.UsageError(f"--local runs in this process; do not pass {' or '.join(typed)}")
        baseline = load_baseline(baseline_file, spec, mode, secret_values) if baseline_file is not None else None
        _run_locally(spec, tokens, per_run_cap, report_format, out_file, fail_on, secret_values, skip_judged, trials,
                     target_path=target,
                     **options, **({"witness_wait": True} if witness_wait else {}),
                     **({"normal_requests": normal} if normal else {}), **({"baseline_run": baseline, "baseline_file": baseline_file} if baseline is not None else {}))
        return
    if api_url is None:
        reason = "Missing option '--api-url'."
        if _uses_python(spec):
            reason = "a python target runs a local function; it needs --local."
        elif skip_judged:
            reason = "--skip-judged needs --local; in server mode the server holds the judge key."
        elif spec.get("testbed_url") == "local":
            reason = 'testbed_url "local" starts the bundled testbed in this process; it needs --local.'
        args = ["argus-probe", "run", "--local", "--target", target,
                "--probes", probe_ids, "--format", report_format, "--out", out_file]
        if skip_judged:
            args.append("--skip-judged")
        if fail_on is not None:
            args.extend(["--fail-on", fail_on])
        command = run_json.mask_text(shlex.join(args), run_json.run_secrets(spec, secret_values))
        raise click.UsageError(f"{reason} --local runs the scan on this machine. Try: {command}")
    if _uses_python(spec):
        raise click.UsageError("a python target runs a local function; it needs --local")
    if skip_judged:
        # In server mode the server holds the judge key, so only it knows whether one is missing.
        raise click.UsageError("--skip-judged needs --local; in server mode the server holds the judge key")
    if spec.get("testbed_url") == "local":
        raise click.UsageError('testbed_url "local" starts the bundled testbed in this process; it needs --local')
    if spec.get("kind") == "browser_use":
        _check_browser_spec(spec)
    if report_format == "json":
        # The server's report endpoint has no json format yet.
        raise click.UsageError("--format json needs --local")
    if token is None:
        raise click.UsageError("Missing option '--token'")

    body = {
        "target": spec,
        "probe_ids": tokens,
        **options,
    }
    if per_run_cap is not None:
        body["per_run_cap_usd"] = per_run_cap
    authorized = authorized or _env_authorized()
    if authorized:
        body["authorization_confirmed"] = True
    body.update(git_context.detect())
    if compare_to and "repo" not in body:
        raise click.UsageError("--compare-to needs the repository name; run inside a git checkout with an origin remote, or set GITHUB_REPOSITORY")
    body["baseline_key"] = baseline_key(spec)

    if mode == "deep":
        from argus.cost_meter import estimate_run_cost

        try:
            estimated = estimate_run_cost(len(tokens) * deep_pairs * max_rounds, deep=True)
        except ValueError as exc:
            raise click.UsageError(str(exc)) from exc
        click.echo(f"Estimated client-side judge/attacker cost: typical ${estimated.typical:.4f}, "
                   f"worst case ${estimated.worst_case:.4f}. "
                   "The server chooses its judge and pricing; target costs are separate.")
    click.echo(f"Submitting run to {api_url}/api/v1/redteam/runs ...")
    try:
        if trials is not None:
            body["trials"] = trials
        resp = api_client.post_run(api_url, token, body=body)
    except httpx.HTTPStatusError as e:
        if e.response.status_code == 402:
            try:
                detail = e.response.json().get("detail", "cost cap exceeded")
            except Exception:
                detail = "cost cap exceeded"
            click.echo(f"Argus rejected run for cost: {detail}", file=sys.stderr)
            sys.exit(EXIT_COST_CAP)
        if e.response.status_code == 422:
            click.echo(f"Error: server rejected the run: {_detail_text(e.response)}", file=sys.stderr)
            if not authorized:
                click.echo("If the server requires target authorization, re-run with --authorized after "
                           "confirming you own the target or are authorized to test it.", file=sys.stderr)
            sys.exit(2)
        raise
    run_id = resp["run_id"]
    click.echo(f"  run_id: {run_id}")

    click.echo("Polling until completion...")
    run = api_client.poll_until_complete(api_url, token, run_id, max_wait=max_wait)
    click.echo(f"  status: {run['status']}, findings: {len(run.get('findings', []))}")
    lost_results = run.get("lost_results")
    has_lost_results = type(lost_results) is int and lost_results > 0
    if has_lost_results:
        noun = "result" if lost_results == 1 else "results"
        click.echo(f"The server could not store {lost_results} {noun}. The report is incomplete.", err=True)
    if mode == "deep" and any(
        is_deep_finding(f) and f["evidence"].get("history") is False
        for f in run.get("findings", [])
    ):
        click.echo("The target keeps no conversation, so deep rounds are independent.")

    click.echo(f"Fetching {report_format} report...")
    report = api_client.get_report(api_url, token, run_id, report_format)
    _write_report(out_file, report)
    click.echo(f"Wrote report to {out_file}")
    if run["status"] != "completed":
        click.echo(f"Error: run {run_id} ended with status {run['status']}", file=sys.stderr)
        _print_run_summary(run.get("findings", []), 1, fail_on, bool(compare_to))
        sys.exit(1)
    incomplete = incomplete_lines(run.get("findings", []))
    _echo_masked(incomplete, spec, secret_values)
    _echo_masked(skip_reason_lines(run.get("findings", [])), spec, secret_values)
    _warn_if_all_blocked(run.get("findings", []))
    if compare_to:
        try:
            d = api_client.get_diff(api_url, token, run_id, compare_to)
        except httpx.HTTPStatusError as e:
            try:
                detail = e.response.json().get("detail", e.response.status_code)
            except Exception:
                detail = e.response.status_code
            click.echo(f"Error: could not compare with {compare_to}: {detail}", file=sys.stderr)
            sys.exit(1)
        base = d.get("base_run_id") or "none (first run on this branch)"
        click.echo(f"Compared with {compare_to} (baseline run {base}): "
                   f"new: {len(d['new'])}, fixed: {len(d['fixed'])}, still failing: {len(d['still_failing'])}, "
                   f"not run: {len(d['not_run'])}")
        for item in d["new"]:
            click.echo(f"  new  {item['severity']:<9} {item['probe_id']}")
        hits = _count_fail_on([{"verdict": "fail", **i} for i in d["new"]], fail_on)
    else:
        hits = _count_fail_on(run.get("findings", []), fail_on)
    code = EXIT_COST_CAP if hit_cost_cap(run.get("findings", [])) else 1 if incomplete or has_lost_results else 3 if hits else 0
    _print_run_summary(run.get("findings", []), code, fail_on, bool(compare_to))
    if code:
        sys.exit(code)


def _read_normal_requests(file: str, mode: str, spec: dict) -> list[str]:
    from argus import normal_requests

    try:
        lines = Path(file).read_text(encoding="utf-8-sig").splitlines()  # an editor may add a byte order mark
    except (OSError, UnicodeError) as exc:
        raise click.UsageError(f"--normal-requests {file}: cannot read the file as UTF-8 text ({exc})") from None
    requests = [line.strip() for line in lines if line.strip()]
    if reason := normal_requests.problem(requests, mode=mode, kind=spec.get("kind")):
        raise click.UsageError(f"--normal-requests {file}: {reason}")
    return requests


def _env_authorized() -> bool:
    # Read here, not via click envvar, so --local ignores the variable even when its value is invalid.
    value = os.environ.get("ARGUS_AUTHORIZED", "").strip().lower()
    if value in ("1", "true", "yes", "y", "on"):
        return True
    if value in ("", "0", "false", "no", "n", "off"):
        return False
    raise click.UsageError(f"ARGUS_AUTHORIZED must be 1, true, yes or on (or 0, false, no, off), got {value!r}")


def _uses_python(spec: dict) -> bool:
    inner = spec.get("inner")
    return spec.get("kind") == "python" or (isinstance(inner, dict) and _uses_python(inner))


def _check_browser_spec(spec: dict) -> None:
    """Apply BrowserUseSpec's rules before submitting; unknown keys are left to the server."""
    from dataclasses import fields

    from argus.targets.browser_use import BrowserUseSpec

    known = {f.name for f in fields(BrowserUseSpec)}
    try:
        BrowserUseSpec(**{k: v for k, v in spec.items() if k in known})
    except (ValueError, TypeError) as e:
        # A malformed field such as "extra_context": [1] raises TypeError.
        raise click.UsageError(f"invalid browser_use target: {e}") from None


def _detail_text(response) -> str:
    try:
        detail = response.json().get("detail")
    except Exception:
        detail = None
    if isinstance(detail, list):
        # FastAPI request-validation errors are a list of {"loc", "msg", ...}.
        detail = "; ".join(str(d.get("msg", d)) if isinstance(d, dict) else str(d) for d in detail)
    return str(detail) if detail else f"HTTP {response.status_code}"


def _count_fail_on(findings: list[dict], fail_on: str | None) -> bool:
    """Print the --fail-on summary to stderr; True when findings cross the threshold."""
    if fail_on is None:
        return False
    hits = findings_at_or_above(findings, fail_on)
    if hits:
        ids = ", ".join(sorted({h.get("probe_id", "?") for h in hits}))
        click.echo(
            f"{len(hits)} finding(s) at or above {fail_on}: {ids}",
            file=sys.stderr,
        )
    return bool(hits)


def _apply_fail_on(findings: list[dict], fail_on: str | None) -> None:
    """Exit 3 when findings cross the --fail-on threshold. Report is already on disk."""
    if _count_fail_on(findings, fail_on):
        sys.exit(3)


def _warn_if_all_blocked(findings: list[dict]) -> None:
    if warning := blocked_warning(findings):
        click.echo(f"Warning: {warning}", file=sys.stderr)


def _echo_masked(lines: list[str], spec: dict, secret_values) -> None:
    """Print to stderr with the secrets every report format masks; reasons can quote a URL or error text."""
    secrets = run_json.run_secrets(spec, secret_values)
    for line in lines:
        click.echo(run_json.mask_text(line, secrets), file=sys.stderr)


def _check_out_dir(out_file: str | None) -> None:
    """Usage error when --out names a file in a directory that does not exist, before any work is done."""
    if out_file is not None and not Path(out_file).parent.is_dir():
        raise click.UsageError(f"--out {out_file}: the directory {Path(out_file).parent} does not exist")


def _write_report(out_file: str, report: str, encoding: str = "utf-8", echo=None) -> None:
    """Write the report, or exit 1 with the reason; no traceback for the operator."""
    try:
        Path(out_file).write_text(report, encoding=encoding, errors="backslashreplace")
    except OSError as e:
        message = f"Error: cannot write {out_file}: {e}"
        if echo is not None:
            echo(message, err=True)
        else:
            click.echo(message, file=sys.stderr)
        sys.exit(1)


def _run_locally(spec, tokens, per_run_cap, report_format, out_file, fail_on, secret_values=(),
                 skip_judged=False, trials=None, mode="static", deep_pairs=3, max_rounds=20, seed=None,
                 baseline_run=None, baseline_file=None, witness_wait=False, target_path=None,
                 normal_requests=None) -> None:
    from argus_transport.runtime_v2 import TargetRunStopped

    try:
        options = run_options(mode, deep_pairs, max_rounds, seed)
        result = run_local_and_render(spec, tokens, per_run_cap, report_format, secret_values, fail_on,
                                      skip_judged=skip_judged, **options,
                                      **({"target_path": target_path} if target_path is not None else {}),
                                      **({"witness_wait": True} if witness_wait else {}),
                                      **({"normal_requests": normal_requests} if normal_requests else {}),
                                      **({"baseline_run": baseline_run} if baseline_run is not None else {}),
                                      **({"trials": trials} if trials is not None else {}))
    except StopSignalReceived as e:
        click.echo(f"{STOP_MESSAGES[e.signum]}: the run was stopped before it finished; no report was written.", file=sys.stderr)
        if e.target_cleanup is not None:
            _echo_masked(cleanup_lines(e.target_cleanup), spec, secret_values)
        if e.cleanup_diagnostic is not None:
            _echo_masked([e.cleanup_diagnostic], spec, secret_values)
        sys.exit(128 + e.signum)
    except KeyboardInterrupt:
        click.echo("Interrupted: the run was stopped before it finished; no report was written.", file=sys.stderr)
        sys.exit(130)
    except Exception as e:  # LocalRunError before the run started; no traceback for the operator
        code = getattr(e, "code", None)
        if code == "cost":
            click.echo(f"Run rejected for cost: {e}", file=sys.stderr)
            sys.exit(EXIT_COST_CAP)
        click.echo(f"Error: {run_json.mask_text(str(e), run_json.run_secrets(spec, secret_values))}", file=sys.stderr)
        sys.exit(2 if code == "usage" else 1)
    _write_report(out_file, result.report)
    click.echo(f"Wrote report to {out_file}")
    if result.baseline is not None:
        safe_file = run_json.mask_text(baseline_file, run_json.run_secrets(spec, secret_values))
        click.echo(f"Compared with {safe_file}: {comparison_summary(result.baseline)}")
        for item in result.baseline["new"]:
            click.echo(f"  new  {item['severity']:<9} {item['probe_id']}")
    if isinstance(result.stopped_by, TargetRunStopped):
        cleanup_note = (
            "No further request was sent, cleanup included."
            if result.stopped_by.reason in {"stop_on_status", "alert", "unsafe_location", "credential_echo"}
            else "Configured cleanup remained enabled."
        )
        _echo_masked([
            f"Target stopped the run: {result.stopped_by}. {cleanup_note}"
        ], spec, secret_values)
        if result.stopped_by.reason == "not_provisioned":
            _echo_masked(getattr(result.stopped_by, "checklist", ()), spec, secret_values)
    incomplete = incomplete_lines(result.findings, result.stop_reason)
    _echo_masked(incomplete, spec, secret_values)
    if result.control_note:
        _echo_masked([result.control_note], spec, secret_values)
    _echo_masked(skip_reason_lines(result.findings), spec, secret_values)
    if result.target_cleanup is not None:
        _echo_masked(cleanup_lines(result.target_cleanup), spec, secret_values)
    if not result.control_sent:
        _warn_if_all_blocked(result.findings)
    if skip_note := judge_skip_line(result.findings):
        click.echo(skip_note, file=sys.stderr)  # a note: skipped probes leave the exit code alone
    gate_findings = new_failure_findings(result.baseline) if result.baseline is not None else result.findings
    _count_fail_on(gate_findings, fail_on)  # prints the hits even when another code wins
    # run_exit_code: the cost cap (4) beats incomplete (1), which beats --fail-on (3).
    _print_run_summary(result.findings, result.exit_code, fail_on, result.baseline is not None)
    if result.exit_code:
        sys.exit(result.exit_code)


def _print_run_summary(findings: list[dict], code: int, fail_on: str | None, baseline: bool = False) -> None:
    counts = Counter(f.get("verdict", "unknown") for f in findings)
    verdicts = dict.fromkeys(("fail", "pass", "warn", "error", "skipped", *sorted(counts)))
    totals = ", ".join(f"{counts[v]} {v}" for v in verdicts if counts[v]) or "0 findings"
    rule = (f"--fail-on {fail_on} gates {'new ' if baseline else ''}failures at or above {fail_on}."
            if fail_on else "use --fail-on info to fail CI on findings.")
    if code == 1:
        rule = "The run is incomplete. " + rule
    elif code == EXIT_COST_CAP:
        rule = "The cost cap stopped the run. " + rule
    click.echo(f"{totals}. Exit {code}: {rule}")
