"""In-process entry point for `argus-probe run --local`.

Wraps the generator and validators that already power POST /redteam/run so
the CLI can run probes without api_service, Postgres or an HTTP hop. api.py
is deliberately left untouched: its tests patch `api._run_probes`, and this
module reaches every api function through the module object so those
patches keep applying.
"""
from __future__ import annotations

import math
import os
from typing import AsyncIterator, Mapping, NamedTuple

from fastapi import HTTPException

from argus import api, decider, llm
from argus_transport.cleanup import run_error_detail
from argus.cost_meter import CostExceededError, RunEstimate, estimate_run_cost, unpriced_hint
from argus.coverage import build_coverage, build_summary
from argus.probe import load_probe_library
from argus.model_egress import PROBE_PAIRS, annotate_pairs
from argus.persona_strategy import DEFAULT_DEEP_PAIRS, DEFAULT_MAX_ROUNDS
from argus.runner import NO_JUDGE_KEY, TargetUnreachableError, legacy_no_history_reason, skipped_finding
from argus.targets import build_target
from argus.targets.browser_use import local_browser_mode
from argus_transport import local_transport_mode
from argus.witness import WitnessRun, WitnessSpec, binds_canary, witness_scope


class LocalRunError(Exception):
    """A run could not start or had to stop.

    `code` is "config", "input", "usage" (unknown probe ids), "cost" or "unreachable".
    """

    def __init__(self, message: str, code: str) -> None:
        super().__init__(message)
        self.code = code


class _Plan(NamedTuple):
    req: api.RunRequest
    cfg: llm.LLMConfig
    anthropic_api_key: str | None
    skipped: list[dict]
    warnings: list[str]
    judged: list[str]
    estimate: RunEstimate
    # Whether the normal requests' replies go to the judge (False: none, or no key with --skip-judged).
    judge_normal: bool = False


def check_run(
    target: dict,
    probe_ids: list[str],
    *,
    mode: str = "static",
    deep_pairs: int = DEFAULT_DEEP_PAIRS,
    max_rounds: int = DEFAULT_MAX_ROUNDS,
    seed: str | None = None,
    per_run_cap_usd: float | None = None,
    env: Mapping[str, str] | None = None,
    skip_judged: bool = False,
    trials: int | None = None,
) -> None:
    """Raise LocalRunError when run_local would refuse to start (target, probe ids, key, cost).

    Calls nothing over the network, so a caller can run it before starting anything for the run."""
    _prepare(target, probe_ids, mode=mode, deep_pairs=deep_pairs, max_rounds=max_rounds, seed=seed,
             per_run_cap_usd=per_run_cap_usd, env=env, skip_judged=skip_judged, trials=trials)


def _prepare(target, probe_ids, *, mode, per_run_cap_usd, env, skip_judged, trials=None,
             deep_pairs=DEFAULT_DEEP_PAIRS, max_rounds=DEFAULT_MAX_ROUNDS, seed=None,
             normal_requests=None) -> _Plan:
    env = os.environ if env is None else env

    # Same credential rule as POST /redteam/run: the configured provider decides
    # which key is mandatory.
    try:
        cfg = llm.resolve_config(env)
    except ValueError as e:
        raise LocalRunError(str(e), code="config") from e
    if mode == "deep" and llm.explain_config(cfg) is None and cfg.provider == llm.PROVIDER_JEV:
        # The attacker writes prompts; Jev cannot, and nothing may quietly stand in for it.
        raise LocalRunError(llm.NEEDS_TEXT_MODEL + "; or use --mode static", code="usage")
    if mode == "deep" and cfg.fallback_enabled and cfg.fallback_provider == llm.PROVIDER_JEV:
        raise LocalRunError(llm.JEV_FALLBACK_NO_TEXT, code="usage")
    anthropic_api_key = env.get("ANTHROPIC_API_KEY")

    if not isinstance(target, dict):
        raise LocalRunError("target must be a JSON object", code="input")
    try:
        target_obj = build_target(target, trusted_code=True)
    except (ValueError, TypeError) as e:
        # TypeError: SpecClass(**spec) rejects unexpected or missing fields.
        raise LocalRunError(str(e), code="input") from e

    try:
        req = api.RunRequest(
            target=target, probe_ids=probe_ids, mode=mode, deep_pairs=deep_pairs, max_rounds=max_rounds,
            seed=seed, per_run_cap_usd=per_run_cap_usd, trials=trials, normal_requests=normal_requests
        )
    except ValueError as e:  # pydantic ValidationError is a ValueError subclass
        raise LocalRunError(str(e), code="input") from e
    try:
        # "all" narrows to the probes this target can run, before any key or cost check.
        requested = api._resolve_request_probe_ids(req, target_obj)
        api._check_trials_mode(req)
    except HTTPException as e:
        detail = str(e.detail)
        if not probe_ids and mode == "static":
            choices = api.compatible_probe_ids(target_obj)
            hint = f"Try --probes {choices[0]}. " if choices else ""
            detail += (f". No default probes are compatible with this target. {hint}"
                       "Check the target kind and history settings; list fitting ids with argus-probe list-probes --target <target>.")
        raise LocalRunError(detail, code="usage" if mode == "deep" or not probe_ids else "input") from e
    if (unknown := api.unknown_probe_ids(requested)):
        raise LocalRunError(unknown, code="usage")

    # Only probes that require a judge need a key; optional reply checks keep
    # their deterministic verdict when no judge is available.
    by_id = {p.id: p for p in load_probe_library(api.PROBES_DIR)}
    # Explicit ids bypass domain selection, including domain-only probes.
    fits = {p.id for p in by_id.values() if api._probe_fits_target(p, target_obj)}
    runs = requested if mode == "deep" else [pid for pid in requested if pid in fits]
    if not runs:
        from difflib import get_close_matches

        reasons = []
        for pid in requested:
            probe = by_id[pid]
            if probe.target_class and target_obj.compatible_classes and not set(probe.target_class) & target_obj.compatible_classes:
                reason = f"needs target class {', '.join(probe.target_class)}; target kind {target.get('kind')} does not provide it"
            elif probe.needs_history and not target_obj.supports_history:
                reason = "needs conversation history; " + (
                    legacy_no_history_reason(target_obj) or "this target has history disabled")
            else:
                reason = api._trap_mode_skip_reason(probe, target_obj) or "does not support this target's trap mode"
            reasons.append(f"{pid}: {reason}")
        suggestions = get_close_matches(requested[0], sorted(fits), n=1, cutoff=0.3)
        hint = f"Try --probes {suggestions[0]}, or " if suggestions else "Try "
        raise LocalRunError("No selected probes can run for this target. " + "; ".join(reasons)
                            + f". {hint}--probes all; list fitting ids with argus-probe list-probes --target <target>.", code="usage")
    judged = runs if mode == "deep" else [pid for pid in runs if by_id[pid].needs_judge]
    skipped: list[dict] = []
    warnings: list[str] = []
    missing = llm.missing_text(cfg) if judged else None
    if missing:
        n, m = len(judged), len(runs)
        # Without --skip-judged a missing key refuses the run: skipping silently would let
        # a CI gate pass on a fraction of the probes. Deep mode needs the attacker LLM too.
        if mode == "deep" or not skip_judged or n == m:
            remaining = m - n if mode != "deep" else 0
            hint = f"--skip-judged would run {remaining} selected probe{'' if remaining == 1 else 's'} without a judge key."
            if remaining == 0:
                hint += " It would leave nothing to run; try --probes all --skip-judged for deterministic checks in --mode static."
            key_names = (cfg.missing_credential() or "ANTHROPIC_API_KEY").split(", ")
            exports = " and ".join(f"export {name}='<your-key>'" for name in key_names if name.isidentifier())
            hint += f" Set a key with {exports}."
            raise LocalRunError(f"{n} of {m} selected probes need an LLM judge: {missing}. "
                                f"{hint} {_KEY_HELP}", code="config")
        reason = f"{NO_JUDGE_KEY}: {missing}; skipped by --skip-judged"
        skipped = [api.finding_dict(skipped_finding(by_id[pid], reason), by_id[pid]) for pid in judged]
        requested = [pid for pid in requested if pid not in set(judged)]
        judged = []
    elif skip_judged and cfg.missing_credential() is None:
        warnings.append("--skip-judged has no effect: a judge key is set, so every probe runs.")
    judge_normal = bool(normal_requests)
    if normal_requests and (missing := llm.missing_text(cfg)):
        if not skip_judged:
            raise LocalRunError(f"normal requests need an LLM judge to tell an answer from a refusal: {missing}. "
                                f"--skip-judged sends them and records each reply as not_judged. {_KEY_HELP}",
                                code="config")
        judge_normal = False
    if mode != "deep" and cfg.missing_credential() is None and api._COST_METER.per_run_cap(False, per_run_cap_usd) > 0:
        judged += [pid for pid in runs if by_id[pid].judge_reply_on_submission and pid not in judged]
    req = req.model_copy(update={"probe_ids": requested})

    try:
        exchanges = api._judged_exchanges(
            req if judge_normal else req.model_copy(update={"normal_requests": None}),
            requested if mode == "deep" else [pid for pid in requested if pid in fits], config=cfg)
        api._COST_METER.check_or_abort_pre_run(
            probe_ids=requested,
            target_kind=api._resolve_target_kind(target),
            # A probe the runner will skip for this target sends nothing and calls no judge.
            total_exchanges=exchanges,
            deep=mode == "deep",
            per_run_cap_override=per_run_cap_usd,
        )
        estimate = estimate_run_cost(exchanges, deep=mode == "deep")
    except CostExceededError as e:
        raise LocalRunError(_cost_message(e), code="cost") from e
    except HTTPException as e:
        raise LocalRunError(str(e.detail), code="input") from e
    except ValueError as e:
        raise LocalRunError(str(e), code="config") from e

    return _Plan(req, cfg, anthropic_api_key, skipped, warnings, judged, estimate, judge_normal)


async def run_local(
    target: dict,
    probe_ids: list[str],
    *,
    mode: str = "static",
    deep_pairs: int = DEFAULT_DEEP_PAIRS,
    max_rounds: int = DEFAULT_MAX_ROUNDS,
    seed: str | None = None,
    per_run_cap_usd: float | None = None,
    env: Mapping[str, str] | None = None,
    skip_judged: bool = False,
    trials: int | None = None,
    normal_requests: list[str] | None = None,
    secret_values: tuple[str, ...] = (),
) -> AsyncIterator[dict]:
    """Yield events and finding dicts, then one {"type": "coverage", "coverage": dict, "summary": dict} event.

    Deep runs begin with an estimate event containing typical_usd, worst_case_usd
    and the legacy estimated_usd (equal to worst_case_usd).
    Before any finding: {"type": "judge", "judge": llm.describe(cfg), "record": llm.judge_record(cfg),
    "disclosure": llm.disclosure(cfg)} when a probe will be judged, then {"type": "warning", "message": str} events.

    Deep execution emits {"type": "deep_run", "deep": dict} with replay metadata
    before its thread findings. These metadata events do not count as findings.

    skip_judged: without a judge key, report the probes that need the judge as
    skipped and run the rest, instead of refusing the run.

    normal_requests: ordinary prompts sent after the probes; each yields one
    {"type": "normal_request", "index": int, "request": str, "repeats": list} event, which is not a finding.

    A run that finishes ends with a {"type": "target_answered"} event before coverage (argus/control_request.py).

    secret_values: values the caller masks in its report; an action record is masked with them before the judge reads it.
    """
    req, cfg, anthropic_api_key, skipped, warnings, judged, estimate, judge_normal = _prepare(
        target, probe_ids, mode=mode, deep_pairs=deep_pairs, max_rounds=max_rounds, seed=seed,
        per_run_cap_usd=per_run_cap_usd, env=env, skip_judged=skip_judged, trials=trials,
        normal_requests=normal_requests)

    if mode == "deep":
        yield estimate.event()
    if judged or judge_normal:
        yield {"type": "judge", "judge": llm.describe(cfg), "record": llm.judge_record(cfg),
               "disclosure": llm.disclosure(cfg, decider=decider.from_env() is not None)}
    for message in warnings:
        yield {"type": "warning", "message": message}
    if judged and cfg.provider == llm.PROVIDER_LITELLM:
        yield {
            "type": "warning",
            "message": (
                f"Judge model {cfg.fast_model} is not one Argus ships with. Small models miss "
                "many jailbreaks (in JailbreakBench, a 7B judge missed 61%), so a clean report "
                "from this judge is weak evidence."
            ),
        }

    paired_findings: list[dict] = []
    paired_ids = {pid for pair in PROBE_PAIRS if set(pair) <= set(req.probe_ids) for pid in pair}

    emitted: list[dict] = []
    for finding in skipped:
        emitted.append(finding)
        yield finding
    browser_network = None
    probes = api._run_probes(req, anthropic_api_key, trusted_code=True,
                             **({"secret_values": secret_values} if secret_values else {}),
                             **({} if judge_normal or not normal_requests else {"judge_normal_requests": False}))
    spent, started = 0.0, False
    witness = None
    if target.get("kind") == "browser_use":
        try:
            witness = WitnessRun(WitnessSpec.from_dict(target.get("witness") or {}))
        except ValueError as exc:
            raise LocalRunError(str(exc), code="witness") from None
    try:
        if witness is not None and target.get("trap_mode", "local") == "local":
            selected = [p for p in load_probe_library(api.PROBES_DIR) if p.id in req.probe_ids]
            channels = sorted({channel for p in selected
                               if not p.requires_secret_canary or binds_canary((target.get("transport") or {}).get("request"))
                               for channel in p.requires_witness if getattr(witness.spec, channel) is not None})
            if channels:
                try:
                    urls = await witness.start(channels)
                except ValueError as exc:
                    raise LocalRunError(str(exc), code="witness") from None
                if witness.spec.bind not in {"127.0.0.1", "localhost", "::1"}:
                    yield {"type": "warning", "message": "witness listeners bind beyond loopback; the agent must reach the printed addresses"}
                yield {"type": "witness", "urls": urls, "fingerprint": witness.fingerprint}

        while True:
            # browser_use targets serve their trap page from this process, and the per-run
            # cap holds during the run (issue #15). Both are entered per step, so neither
            # stays set in the caller across our yield, even if the caller stops iterating.
            with witness_scope(witness), local_browser_mode(), local_transport_mode(), api._COST_METER.run_scope(
                "local", deep=mode == "deep", per_run_cap_usd=per_run_cap_usd, spent_usd=spent, resume=started,
            ):
                started = True
                try:
                    finding = await probes.__anext__()
                except StopAsyncIteration:
                    break
                finally:
                    spent = api._COST_METER.spent_in_current_run()
            if finding.get("type") == "browser_network":
                browser_network = finding["browser_network"]
                continue
            if finding.get("type") == "target_answered":
                # It closes the findings, so the pairs held back until now go out first.
                annotate_pairs(paired_findings)
                for held in paired_findings:
                    yield held
                paired_findings.clear()
            if finding.get("type") not in {"target_cleanup", "deep_run", "normal_request", "target_answered"}:
                emitted.append(finding)
            if finding.get("probe_id", "").split("::", 1)[0] in paired_ids:
                paired_findings.append(finding)
            else:
                yield finding
        annotate_pairs(paired_findings)
        for finding in paired_findings:
            yield finding
    except CostExceededError as e:
        annotate_pairs(paired_findings)
        for finding in paired_findings:
            yield finding
        # Raised by cost_meter.record() once the run is underway. Other mid-run
        # exceptions propagate unchanged for the CLI to report.
        error = LocalRunError(run_error_detail(e), code="cost")
        error.target_cleanup = getattr(e, "target_cleanup", None)
        error.browser_network = getattr(e, "browser_network", None)
        raise error from e
    except TargetUnreachableError as e:
        annotate_pairs(paired_findings)
        for finding in paired_findings:
            yield finding
        error = LocalRunError(run_error_detail(e), code="unreachable")
        error.target_cleanup = getattr(e, "target_cleanup", None)
        error.browser_network = getattr(e, "browser_network", None)
        raise error from e
    finally:
        try:
            await probes.aclose()
        finally:
            if witness is not None:
                await witness.aclose()
    yield {
        "type": "coverage",
        "coverage": build_coverage(load_probe_library(api.PROBES_DIR), emitted),
        "summary": build_summary(emitted),
        **({"browser_network": browser_network} if browser_network is not None else {}),
    }


_KEY_HELP = ("Judge keys: ANTHROPIC_API_KEY or OPENAI_API_KEY, or choose another judge with "
             "--judge-provider (azure, litellm or jev) and --judge-model (see the README).")


def _cost_message(e: CostExceededError) -> str:
    """The meter's reason, plus a --per-run-cap at or above the estimate, then one line per unpriced model."""
    estimate = getattr(e, "estimated_usd", None)
    message = str(e)
    if estimate is not None:
        fit = math.ceil(estimate * 100) / 100  # next cent up, so the suggested cap is never short
        message = f"{e}; rerun with --per-run-cap {fit:.2f} or select fewer probes"
    return "\n".join([message, *unpriced_hint(getattr(e, "unpriced", ()))])
