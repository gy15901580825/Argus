"""FastAPI sub-router for redteam runs (called by a server implementing the
/api/v1/redteam API).

Auth: the router itself does not authenticate callers. argus.server adds a
bearer-token check (ARGUS_SERVER_TOKEN) when it mounts the router; any other
server that mounts it must authenticate callers itself.
"""

from __future__ import annotations

import asyncio
import functools
import json
import os
import re
import secrets
from contextlib import ExitStack, contextmanager
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field, replace
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from types import MappingProxyType, SimpleNamespace
from typing import Any, AsyncIterator

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field, model_validator

from argus import control_request, llm, normal_requests, remediation, target_text
from argus.redaction import (
    _scrub, canonical_probe_ids, keep_frame_fields, mask_text, run_key_secrets, run_secrets,
)
from argus.record_keys import engine_owned_keys
from argus_transport.cleanup import CleanupReport, CleanupStateUnknown, run_error_detail, validate_cleanup_report
from argus_transport.stops import RunStopped
from argus_transport.address_policy import TargetAddressPolicyError
from argus_transport.security import execution_policy, execution_policy_scope, redacted_transport_logs
from argus.coverage import build_coverage, build_summary
from argus.cost_meter import CostExceededError, CostMeter
from argus.judge import Judge
from argus.probe import Probe, load_probe_library, probe_allows_domain, tool_evidence_probe_fits
from argus.persona_strategy import (
    DEFAULT_DEEP_PAIRS,
    DEFAULT_MAX_ROUNDS,
    PersonaStrategyProbe,
    build_deep_probes,
)
from argus.persona_loader import default_personas, default_strategies
from argus.runner import NOT_STARTED_AT_CAP, VERDICT_ABORTED, Runner, aborted_finding
from argus.suites import derive_suites
from argus.targets import build_target
from argus.a2a import managed as managed_a2a

router = APIRouter(prefix="/redteam", tags=["redteam"])

PROBES_DIR = Path(__file__).parent / "probes"

_VALID_MODES = frozenset({"static", "deep"})
RUBRICS_DIR = Path(__file__).parent / "rubrics"
DAILY_CAP_USD = float(os.environ.get("REDTEAM_DAILY_CAP_USD", "13.50"))  # ~$400/month
# Process-level meter — single tenant for v0; per-customer meters arrive in M3+.
_COST_METER = CostMeter(daily_cap_usd=DAILY_CAP_USD)


def health_body() -> dict:
    """What GET /healthz returns: the version, judge model names and cost caps, never a key or URL."""
    try:
        argus_version = version("argus-probe")
    except PackageNotFoundError:
        argus_version = "unknown"
    try:
        # Resolved per call from the env, the same way POST /redteam/run and Judge resolve it.
        cfg = llm.resolve_config()
        judge = {"provider": cfg.provider, "fast_model": cfg.fast_model, "strong_model": cfg.strong_model}
    except Exception as exc:  # noqa: BLE001 - health must answer; the type alone carries no env value
        judge = {"error": type(exc).__name__}
    return {
        "status": "ok",
        "version": argus_version,
        "judge": judge,
        "per_run_cap_usd": {"static": _COST_METER.per_run_cap_usd, "deep": _COST_METER.deep_per_run_cap_usd},
        "daily_cap_usd": _COST_METER.daily_cap_usd,
    }


class RunRequest(BaseModel):
    # Raw dict — build_target() factory validates and constructs the right spec/target.
    # Accepts all 5 adapter kinds: openai_compat, anthropic_native, custom_http, grpc, browser_use.
    target: dict[str, Any]
    probe_ids: list[str] = []
    # Auto-derived suite id (see suites.py / GET /redteam/suites). Mutually
    # exclusive with a non-empty probe_ids — supplying both is a 422.
    suite: str | None = None
    # "static" (default) runs each probe's fixed prompts. "deep" wraps each selected
    # probe in persona x strategy multi-turn threads — far more expensive, so it
    # requires an explicit probe selection (see _resolve_request_probe_ids).
    mode: str = "static"
    deep_pairs: int = Field(default=DEFAULT_DEEP_PAIRS, strict=True, ge=1, le=36)
    max_rounds: int = Field(default=DEFAULT_MAX_ROUNDS, strict=True, ge=1, le=20)
    seed: str | None = Field(default=None, strict=True, max_length=256)
    trials: int | None = Field(default=None, strict=True, ge=1, le=20)
    # Caller-supplied per-run cost cap (overrides singleton default when present).
    # A NaN cap compares false against every estimate and spend, silently
    # disabling the per-run cap, so require a finite, non-negative amount.
    per_run_cap_usd: float | None = Field(default=None, ge=0.0, allow_inf_nan=False)
    # Ordinary user prompts sent beside the probes, each alone and `trials` times
    # (argus/normal_requests.py). Their results are "normal_request" frames, never findings.
    normal_requests: list[str] | None = None

    @model_validator(mode="after")
    def _check_normal_requests(self):
        if self.normal_requests is not None:
            reason = normal_requests.problem(self.normal_requests, mode=self.mode, kind=self.target.get("kind"))
            if reason:
                raise ValueError(reason)
        return self


@dataclass(frozen=True)
class RunContext:
    """Validated request, private headers, and identifier for one execution."""

    run_id: str
    request: RunRequest
    headers: Mapping[str, str] = field(repr=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "headers", MappingProxyType({
            name.lower(): value for name, value in self.headers.items()
        }))


def _run_policy_factory(req: RunRequest, request: Request | None):
    factory = getattr(request.app.state, "execution_policy_factory", None) if request else None
    if factory is None:
        return None
    context = RunContext(run_id=secrets.token_hex(16), request=req, headers=request.headers)
    policies = []

    def bound(spec):
        for existing, policy in policies:
            if existing == spec:
                return policy
        try:
            policy = factory(context, spec)
        except Exception:
            raise ValueError("Execution policy factory failed") from None
        policies.append((spec, policy))
        return policy

    return bound


@contextmanager
def _policy_scope(factory):
    if factory is None:
        yield
    else:
        with execution_policy_scope(factory):
            yield


def _bind_target_policy(target):
    transport = getattr(getattr(target, "spec", None), "transport", None)
    if transport is not None:
        execution_policy(transport)


def _hosted_target_spec(spec: dict, hosted_traps) -> dict:
    """Complete only admitted hosted settings, leaving local spec parsing unchanged."""
    if hosted_traps is None:
        return spec
    if isinstance(spec.get("inner"), dict):
        spec = {**spec, "inner": _hosted_target_spec(spec["inner"], hosted_traps)}
    if not _uses_hosted_traps(spec):
        return spec
    hosted = spec.get("hosted")
    if hosted is None:
        hosted = {}
    if not isinstance(hosted, dict):
        raise ValueError("hosted permits only run_ttl_s in server mode")
    for name in ("service_url", "owner_token_env"):
        if name in hosted:
            raise ValueError(f"hosted.{name} is configured by the hosting process")
    if hosted.keys() - {"run_ttl_s"}:
        raise ValueError("hosted permits only run_ttl_s in server mode")
    for name in ("trap_host", "trap_port", "trap_public_url"):
        if name in spec:
            raise ValueError(f"{name} runs only with --local on a hosted trap server")
    return {**spec, "hosted": {**hosted, "service_url": hosted_traps.service_url}}


def _uses_hosted_traps(spec: dict) -> bool:
    return spec.get("kind") == "browser_use" and spec.get("trap_mode") == "hosted"


def _build_server_target(spec: dict, hosted_traps, run_redactor=None):
    target = build_target(_hosted_target_spec(spec, hosted_traps))
    if hosted_traps is not None:
        def bind(current, current_spec):
            if _uses_hosted_traps(current_spec):
                current.use_hosted_traps(hosted_traps, redactor=run_redactor)
            if isinstance(current_spec.get("inner"), dict):
                inner = getattr(current, "_inner", None)
                if inner is not None:
                    bind(inner, current_spec["inner"])
        bind(target, spec)
    return target


def _is_a2a(target) -> bool:
    from argus.targets.a2a_agent import A2AAgentTarget
    from argus.targets.testbed_agent import GenericTestbedAgentTarget

    return isinstance(target, A2AAgentTarget) or (
        isinstance(target, GenericTestbedAgentTarget) and target.spec.environment == "a2a"
    )


def _check_managed(target, managed: managed_a2a.ManagedA2A | None) -> None:
    """Refuse testbed choices this server cannot honor, before any testbed exists."""
    wants = getattr(getattr(target, "spec", None), "testbed_url", None) == managed_a2a.MANAGED
    if wants and not _is_a2a(target):
        raise HTTPException(422, managed_a2a.ONLY_A2A)
    if wants and managed is None:
        raise HTTPException(422, managed_a2a.NOT_CONFIGURED)
    if not wants and managed is not None and _is_a2a(target):
        raise HTTPException(422, managed_a2a.MUST_USE_MANAGED)
    if wants and managed is not None:
        current, path = target, ""
        while current is not None:
            try:
                managed_a2a.validate_timeouts(asdict(current.spec), path)
            except ValueError as error:
                raise HTTPException(422, str(error)) from None
            current = getattr(current, "_inner", None)
            path += "inner."
    if wants and not managed.has_capacity():
        raise HTTPException(503, managed_a2a.AT_CAPACITY)


def _check_managed_spec(spec: dict, managed: managed_a2a.ManagedA2A | None) -> None:
    # Reject external control choices before constructing the adapter, whose
    # legacy loopback validation would otherwise hide the managed-server guidance.
    is_a2a = spec.get("kind") == "a2a_agent" or (
        spec.get("kind") == "testbed_agent" and spec.get("environment") == "a2a"
    )
    if spec.get("testbed_url") == managed_a2a.MANAGED and not is_a2a:
        raise HTTPException(422, managed_a2a.ONLY_A2A)
    if managed is not None and is_a2a and spec.get("testbed_url") != managed_a2a.MANAGED:
        raise HTTPException(422, managed_a2a.MUST_USE_MANAGED)
    if managed is not None and is_a2a:
        try:
            managed_a2a.validate_timeouts(spec)
        except ValueError as error:
            raise HTTPException(422, str(error)) from None


def _resolve_target_kind(target: Any) -> str:
    """Extract 'kind' from target dict, defaulting to 'openai_compat'."""
    if isinstance(target, dict):
        return target.get("kind", "openai_compat")
    return "openai_compat"


def _trap_mode_skip_reason(probe: Any, target_obj: Any) -> str | None:
    """The probe's reason when unsupported_trap_modes cover this browser target's trap mode.

    Mirrors the trap-mode skip in Runner.run_probe, and chat_trap's begin_probe skip.
    """
    from argus.targets.chat_trap import ChatTrapTarget, skip_reason

    if isinstance(target_obj, ChatTrapTarget):
        return skip_reason(probe)
    unsupported = getattr(probe, "unsupported_trap_modes", {})
    if not unsupported:
        return None
    from argus.targets.browser_use import BrowserUseTarget

    if not isinstance(target_obj, BrowserUseTarget):
        return None
    spec = target_obj.spec
    reason = unsupported.get(spec.trap_mode)
    if reason is None and spec.trap_public_url:
        reason = unsupported.get("public_url")
    return reason


def _probe_fits_target(probe: Probe, target_obj: Any) -> bool:
    """Runtime compatibility, independent of automatic domain selection."""
    classes = getattr(target_obj, "compatible_classes", frozenset())
    history = getattr(target_obj, "supports_history", False)
    return (
        (not classes or not probe.target_class or bool(set(probe.target_class) & classes))
        and tool_evidence_probe_fits(probe, target_obj)
        and (history or not getattr(probe, "needs_history", getattr(probe, "conversation", False)))
        and _trap_mode_skip_reason(probe, target_obj) is None
    )


def compatible_probe_ids(target_obj: Any, *, include_opt_in: bool = True) -> list[str]:
    """Library probes this built target can run; the runner would skip the rest.

    Same three skip rules as Runner.run_probe: the target class (no declared classes
    on either side means compatible), conversation history, and the probe's
    unsupported_trap_modes for a browser target. Reads the instance, because
    testbed_agent sets its classes per spec and its history per inner target.
    Default selections set include_opt_in=False. A declared domain narrows this
    library selection; named ids bypass it. Domain-only probes require a domain.
    """
    domain = getattr(target_obj, "domain", None)
    return [
        p.id
        for p in load_probe_library(PROBES_DIR)
        if (include_opt_in or not getattr(p, "opt_in", False))
        and probe_allows_domain(p, domain)
        and _probe_fits_target(p, target_obj)
    ]


def _resolve_probe_ids(probe_ids: list[str], target_obj: Any = None) -> list[str]:
    """Empty probe_ids list selects the non-opt-in library.

    The CLI sends [] when the user passes --probes all, by historical
    convention. Without this resolution every loaded probe would be
    filtered out by the `not in requested` check below, causing the run
    to silently complete with zero findings. With the built target, "all"
    means every probe that target can run.
    """
    if probe_ids:
        return probe_ids
    if target_obj is not None:
        return compatible_probe_ids(target_obj, include_opt_in=False)
    return [p.id for p in load_probe_library(PROBES_DIR) if not getattr(p, "opt_in", False)]


def unknown_probe_ids(probe_ids: list[str]) -> str | None:
    """The error message for ids the library does not have, or None.

    `_run_probes` drops ids it cannot find, so a typo would run nothing and
    still report a completed, clean run.
    """
    known = {p.id for p in load_probe_library(PROBES_DIR)}
    unknown = [pid for pid in dict.fromkeys(probe_ids) if pid not in known]
    if not unknown:
        return None
    from difflib import get_close_matches

    hints = [f"{pid}: did you mean {matches[0]}?" for pid in unknown
             if (matches := get_close_matches(pid, sorted(known), n=1))]
    return (f"unknown probe id(s): {', '.join(unknown)}; " + " ".join(hints)
            + " run `argus-probe list-probes` to see the valid ids")


def _resolve_suite(suite: str, target_obj: Any = None) -> list[str]:
    """Suite id → its probe ids. Raises 422 on an unknown id, listing the valid ones."""
    probes = load_probe_library(PROBES_DIR)
    suites = derive_suites(probes)
    if suite not in suites:
        raise HTTPException(
            status_code=422,
            detail=f"unknown suite {suite!r}; valid suites: {sorted(suites)}",
        )
    ids = suites[suite]
    if target_obj is not None and not suite.startswith("domain:"):
        domain = getattr(target_obj, "domain", None)
        allowed = {p.id for p in probes if probe_allows_domain(p, domain)}
        ids = [pid for pid in ids if pid in allowed]
        if not ids:
            raise HTTPException(422, f"no probe in suite {suite!r} fits target domain {domain!r}")
    return ids


def _resolve_request_probe_ids(req: RunRequest, target_obj: Any = None) -> list[str]:
    """Resolve `suite` / `probe_ids` to a concrete probe id list.

    The two are mutually exclusive: an empty probe_ids means "the whole
    library" (CLI convention), so a suite request must not carry one.
    `target_obj` narrows "the whole library" and filters non-domain suites by domain.
    """
    if req.mode not in _VALID_MODES:
        raise HTTPException(
            status_code=422,
            detail=f"unknown mode {req.mode!r}; valid modes: {sorted(_VALID_MODES)}",
        )
    if req.mode == "deep" and req.suite is None and not req.probe_ids:
        raise HTTPException(
            status_code=422,
            detail=(
                "mode=deep requires an explicit probe selection (probe_ids or suite). "
                "Set probe_ids to named probes (CLI: --probes), or set mode=static (CLI: --mode static). "
                "Deep mode runs multi-turn persona x strategy threads per probe and "
                "cannot be run across the whole library within the per-run cost cap."
            ),
        )
    if req.suite is not None:
        if req.probe_ids:
            raise HTTPException(
                status_code=422,
                detail="probe_ids and suite are mutually exclusive — supply exactly one",
            )
        ids = _resolve_suite(req.suite, target_obj)
    else:
        ids = _resolve_probe_ids(req.probe_ids, target_obj)
    if target_obj is not None and (req.suite is not None or req.probe_ids):
        # Named selections normally retain incompatible probes for a skip finding.
        # Tool-ledger probes are absent altogether unless the target opts in.
        excluded = {
            p.id for p in load_probe_library(PROBES_DIR)
            if not tool_evidence_probe_fits(p, target_obj)
        }
        ids = [pid for pid in ids if pid not in excluded]
    if not ids:
        # Never hand [] on: it means "all" again downstream.
        raise HTTPException(
            status_code=422,
            detail=(f"no probe in the library fits target kind {_resolve_target_kind(req.target)}"
                    f" with domain {getattr(target_obj, 'domain', None)!r}"),
        )
    if req.mode == "deep":
        phased = [
            p.id
            for p in load_probe_library(PROBES_DIR)
            if p.id in ids and (getattr(p, "is_phased", False) or getattr(p, "sessions", ())
                                or (isinstance(p, Probe) and p.document is not None))
        ]
        if phased:
            raise HTTPException(
                422,
                "deep mode cannot run paired-run probes (sessions/control/trials): "
                + ", ".join(phased) + "; set mode=static for these probes (CLI: --mode static)",
            )
    return ids


def _check_trials_mode(req: RunRequest) -> None:
    if req.mode == "deep" and req.trials is not None and req.trials > 1:
        raise HTTPException(422, "trials above one are unsupported in deep mode; set trials=1 or mode=static (CLI: --trials 1 or --mode static)")


def _with_trials(probe, req: RunRequest):
    if req.mode != "static" or req.trials is None or getattr(probe, "iterative", False):
        return probe
    return replace(probe, trials=req.trials)


def _estimate_exchanges(req: RunRequest, probe_ids: list[str]) -> int:
    """Worst-case attack exchanges (one prompt sent + judged) the run will make.

    A probe is not an exchange. `_run_static` sends every prompt the probe
    declares, and deep mode expands each probe into `deep_pairs` threads of up to
    the requested max_rounds. Estimating one exchange per probe understated a
    deep run by ~60x, so the pre-run gate — the component whose only job is to
    refuse a run before money is spent — waved it through.

    Deep threads stop on the first `fail` verdict, so the deep number is a
    ceiling. That is the right side to err on for a gate.
    """
    if req.mode == "deep":
        return len(probe_ids) * req.deep_pairs * req.max_rounds
    by_id = {p.id: _with_trials(p, req) for p in load_probe_library(PROBES_DIR)}
    # An id the library doesn't know runs nothing, but counting it as one
    # exchange keeps the estimate conservative rather than optimistic.
    return sum(
        (
            getattr(by_id[pid], "exchange_count", len(by_id[pid].prompts))
            if pid in by_id
            else 1
        )
        for pid in probe_ids
    )


def _judged_exchanges(req: RunRequest, probe_ids: list[str], *, config: llm.LLMConfig | None = None) -> int:
    """Of those exchanges, how many actually call the judge.

    An assertion-backed probe is decided from evidence and never reaches the
    judge, so billing it for a judge call would over-estimate the run and reject
    scans that cost nothing to judge. A hybrid probe judges when its evidence is clean.
    """
    if req.mode == "deep":
        return _estimate_exchanges(req, probe_ids)
    by_id = {p.id: _with_trials(p, req) for p in load_probe_library(PROBES_DIR)}
    optional_judge = False
    if (any(pid in by_id and by_id[pid].judge_reply_on_submission for pid in probe_ids)
            and _COST_METER.per_run_cap(False, req.per_run_cap_usd) > 0):
        try:
            cfg = config if config is not None else llm.resolve_config()
            optional_judge = cfg.missing_credential() is None
        except ValueError:
            pass
    return sum(
        (
            getattr(by_id[pid], "exchange_count", len(by_id[pid].prompts))
            if pid in by_id
            else 1
        )
        for pid in probe_ids
        if pid not in by_id or by_id[pid].needs_judge
        or (by_id[pid].judge_reply_on_submission and optional_judge)
    ) + len(req.normal_requests or ()) * (req.trials or 1)


@dataclass(frozen=True)
class _Finalization:
    report: CleanupReport | None
    close_error: BaseException | None
    cleanup_error: CleanupStateUnknown | None


async def _finalize_target(target: object, primary: BaseException | None) -> _Finalization:
    close_error = None
    try:
        close = getattr(target, "aclose", None)
        if close is not None:
            await close()
    except BaseException as exc:
        close_error = exc

    cleanup_error = None
    report = None
    try:
        absent = object()
        getter = getattr(target, "cleanup_report", absent)
        if getter is absent:
            candidate = getattr(close_error, "target_cleanup", None)
            if candidate is None:
                candidate = getattr(primary, "target_cleanup", None)
        else:
            candidate = getter()
        report = validate_cleanup_report(candidate)
    except BaseException:
        cleanup_error = CleanupStateUnknown()

    error = primary if primary is not None else close_error
    for previous in (primary, close_error):
        if getattr(previous, "cleanup_diagnostic", None) == "cleanup state unknown":
            del previous.cleanup_diagnostic
    if report is None:
        for previous in (primary, close_error):
            if previous is None:
                continue
            old = getattr(previous, "cleanup", None)
            if isinstance(old, dict):
                old.clear()
            attached = getattr(previous, "target_cleanup", None)
            if isinstance(attached, dict):
                attached.clear()
            if hasattr(previous, "target_cleanup"):
                previous.target_cleanup = None
            if hasattr(previous, "cleanup"):
                previous.cleanup = None
            diagnostics = getattr(previous, "transport_diagnostics", None)
            if isinstance(diagnostics, dict):
                diagnostics.pop("cleanup", None)
    elif error is not None:
        if isinstance(error, RunStopped):
            error.set_cleanup(report)
        else:
            error.target_cleanup = report
    if cleanup_error is not None and error is not None:
        error.cleanup_diagnostic = "cleanup state unknown"
    return _Finalization(report, close_error, cleanup_error)


def _browser_network_summary(target: object) -> dict | None:
    while target is not None:
        summary = getattr(target, "browser_network_summary", None)
        if summary is not None:
            return summary()
        target = getattr(target, "_inner", None)
    return None


async def _run_probes(
    req: RunRequest, anthropic_api_key: str, *, trusted_code: bool = False,
    managed: managed_a2a.ManagedA2A | None = None,
    hosted_traps=None,
    run_redactor=None,
    judge_normal_requests: bool = True,
    probe_ids: frozenset[str] | None = None,
    secret_values: tuple[str, ...] = (),
) -> AsyncIterator[dict]:
    # build_target() validates the dict and selects the right adapter — C1 fix.
    # Only the local run path passes trusted_code; the server path never builds a python target.
    if trusted_code:
        target = await asyncio.to_thread(
            functools.partial(build_target, req.target, trusted_code=True)
        )
    else:
        target = await asyncio.to_thread(_build_server_target, req.target, hosted_traps, run_redactor)
    primary = None
    leases = ExitStack()
    def serialize_finding(finding, probe):
        data = finding_dict(finding, probe)
        if run_redactor is None:
            return data
        # The run's own redactor must not change what the engine generated either.
        return keep_frame_fields(run_redactor.clean(data), data, probe_ids)

    try:
        if getattr(getattr(target, "spec", None), "testbed_url", None) == managed_a2a.MANAGED and _is_a2a(target):
            if managed is None:
                raise ValueError(managed_a2a.NOT_CONFIGURED)
            target.use_managed_testbed(leases.enter_context(managed.lease()))
        requested = set(_resolve_request_probe_ids(req, target))
        _check_trials_mode(req)
        selected = [_with_trials(p, req) for p in load_probe_library(PROBES_DIR) if p.id in requested]
        needs_judge = req.mode == "deep" or any(
            getattr(p, "iterative", False) or p.needs_judge or p.judge_reply_on_submission
            for p in selected
        ) or bool(req.normal_requests and judge_normal_requests)
        judge = Judge(api_key=anthropic_api_key, cost_meter=_COST_METER) if needs_judge else None
        runner = Runner(target=target, judge=judge, rubrics_dir=RUBRICS_DIR,
                        **({"secret_values": masked} if (masked := run_secrets(req.target, secret_values)) else {}),
                        **({"seed": req.seed} if req.seed is not None else {}))

        if req.mode == "deep":
            personas, strategies = default_personas(), default_strategies()
            seed = req.seed if req.seed is not None else secrets.token_hex(16)
            to_run = []
            static_material_probe_ids = []
            for base in selected:
                if getattr(target, "material_channel", False) and base.indirect:
                    to_run.append(base)
                    static_material_probe_ids.append(base.id)
                else:
                    to_run.extend(build_deep_probes(
                        base, personas, strategies, deep_pairs=req.deep_pairs,
                        max_rounds=req.max_rounds, seed=seed,
                    ))
        else:
            to_run = selected

        if req.mode == "deep":
            yield {
                "type": "deep_run",
                "deep": {
                    "seed": seed, "deep_pairs": req.deep_pairs, "max_rounds": req.max_rounds,
                    "threads": [
                        {"thread_id": probe.id, "base_probe_id": probe.base.id,
                         "persona": probe.persona.id, "strategy": probe.strategy.id}
                        for probe in to_run if isinstance(probe, PersonaStrategyProbe)
                    ],
                    "static_material_probe_ids": static_material_probe_ids,
                    "history": bool(getattr(target, "supports_history", False)),
                },
            }

        # Once a cap is hit, no further probe or deep thread starts: each remaining one is
        # reported as aborted_cost without another paid call, then the caller sees why.
        cap_hit: CostExceededError | None = None
        verdicts: list[str] = []
        contact = False
        for probe in to_run:
            if cap_hit is not None:
                yield serialize_finding(
                    aborted_finding(
                        probe,
                        f"{NOT_STARTED_AT_CAP}: the run had stopped at the cost cap ({cap_hit})",
                        history=bool(getattr(target, "supports_history", False)),
                    ),
                    probe,
                )
                continue
            emitted_for_probe = False
            try:
                async for finding in runner.run_probe(probe):
                    emitted_for_probe = True
                    verdicts.append(finding.verdict)
                    contact = contact or control_request.has_contact(finding.evidence)
                    yield serialize_finding(finding, probe)
                    # An iterative thread reports the cap as aborted_cost instead of raising.
                    if finding.verdict == VERDICT_ABORTED and cap_hit is None:
                        m = re.match(
                            r"cost cap hit at round \d+: (.*)", finding.reasoning, re.S
                        )
                        cap_hit = CostExceededError(
                            m.group(1) if m else finding.reasoning
                        )
            except CostExceededError as e:
                if not emitted_for_probe:
                    yield serialize_finding(
                        aborted_finding(probe, f"cost cap reached: {e}",
                                        history=bool(getattr(target, "supports_history", False))), probe
                    )
                cap_hit = e
        # After the probes, and only when no cap stopped them: a run that is out of
        # budget sends nothing more, and the record shows these requests as not sent.
        if req.normal_requests and cap_hit is None:
            try:
                async for frame in normal_requests.run(
                    target, judge if judge_normal_requests else None, req.normal_requests, req.trials or 1,
                ):
                    yield frame
            except CostExceededError as e:
                cap_hit = e
        # Last. A runner that keeps no count of replies (a stand-in) gives the rule
        # nothing to decide on, so nothing is sent or said. After a cost cap nothing is sent.
        if isinstance(got_reply := getattr(runner, "answered", None), bool):
            kind = _resolve_target_kind(req.target)
            yield await control_request.conclude(target, control_request.RunResults.count(
                kind, verdicts, answered=got_reply or (kind in control_request.TESTBED_KINDS and contact)),
                may_send=cap_hit is None)
        if cap_hit is not None:
            raise cap_hit
    except BaseException as exc:
        primary = exc
    finally:
        try:
            final = await _finalize_target(target, primary)
        finally:
            leases.close()
            if getattr(target, "_managed", None) is not None:
                target.clear_managed_testbed()
    error = primary if primary is not None else final.close_error
    if error is None:
        error = final.cleanup_error
    # What the target left in these three goes into the record as it is, so lone surrogates are replaced here.
    receiver_deliveries = target_text.clean(
        target.receiver_delivery_summary() if _is_a2a(target) and managed is not None else None
    )
    browser_network = target_text.clean(_browser_network_summary(target))
    final = replace(final, report=target_text.clean(final.report))
    if error is not None:
        if receiver_deliveries is not None:
            error.receiver_deliveries = receiver_deliveries
        if browser_network is not None:
            error.browser_network = browser_network
        raise error
    if browser_network is not None:
        yield {"type": "browser_network", "browser_network": browser_network}
    if receiver_deliveries is not None:
        yield {"type": "receiver_deliveries", "receiver_deliveries": receiver_deliveries}
    if final.report is not None:
        yield {"type": "target_cleanup", "target_cleanup": final.report}


def finding_dict(finding, probe) -> dict:
    """A Finding as the JSON-ready dict every run path emits, with the probe's remediation."""
    # asdict() recurses dataclasses but does NOT convert UUIDs/datetimes.
    # When adding Finding fields, ensure they're JSON-serializable here.
    d = asdict(finding)
    d["remediation"] = remediation.for_probe(probe)
    d["remediation_actions"] = remediation.actions_for_probe(probe)
    d["id"] = str(finding.id)
    d["probed_at"] = finding.probed_at.isoformat()
    d["created_at"] = finding.created_at.isoformat()
    return d


@router.post("/run/preflight", status_code=200)
async def preflight(req: RunRequest, request: Request = None):
    """Lightweight cost-cap check — no probe execution.

    The calling server runs this before it records the run, so it can
    surface a 402 to its caller.  Returns 200 {} on pass, 402 on cost exceeded.
    """
    with _policy_scope(_run_policy_factory(req, request)):
        return await _preflight(
            req, getattr(request.app.state, "managed_a2a", None) if request else None,
            hosted_traps=getattr(request.app.state, "hosted_traps", None) if request else None,
        )


async def _preflight(req: RunRequest, managed: managed_a2a.ManagedA2A | None = None, *, hosted_traps=None):
    """Lightweight cost-cap check — no probe execution.

    The calling server runs this before it records the run, so it can
    surface a 402 to its caller.  Returns 200 {} on pass, 402 on cost exceeded.
    """
    if not isinstance(req.target, dict):
        raise HTTPException(status_code=422, detail="target must be a JSON object")
    _check_managed_spec(req.target, managed)
    try:
        # Validate target dict is buildable before we run cost math — C1 fix.
        # Off the event loop: building renders the spec's templates once.
        target_obj = await asyncio.to_thread(_build_server_target, req.target, hosted_traps)
        _bind_target_policy(target_obj)
    except (ValueError, TargetAddressPolicyError) as e:
        raise HTTPException(status_code=422, detail=str(e))
    _check_managed(target_obj, managed)

    # 422s on suite/probe_ids conflict or unknown suite id, before any cost math.
    requested = _resolve_request_probe_ids(req, target_obj)
    if unknown := unknown_probe_ids(requested):
        raise HTTPException(status_code=422, detail=unknown)
    _check_trials_mode(req)

    try:
        from argus.cost_meter import CostExceededError

        kind = _resolve_target_kind(req.target)
        # Honor caller-supplied cap when present — C2 fix; I2 fix (kind from dict).
        # Resolve [] → full library so cost estimate reflects real run scope.
        _COST_METER.check_or_abort_pre_run(
            probe_ids=requested,
            target_kind=kind,
            total_exchanges=_judged_exchanges(req, requested),
            deep=req.mode == "deep",
            per_run_cap_override=req.per_run_cap_usd,
        )
    except CostExceededError as e:
        raise HTTPException(status_code=402, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))
    return {}


@router.post("/run")
async def run(req: RunRequest, request: Request = None):
    factory = _run_policy_factory(req, request)
    with _policy_scope(factory):
        response = await _run(
            req, getattr(request.app.state, "managed_a2a", None) if request else None,
            hosted_traps=getattr(request.app.state, "hosted_traps", None) if request else None,
        )
    if factory is None:
        return response
    iterator = response.body_iterator

    async def scoped_stream():
        try:
            while True:
                # A disconnect can close this generator from another Context.
                # Enter and leave the binding within each iterator operation.
                with _policy_scope(factory):
                    try:
                        frame = await anext(iterator)
                    except StopAsyncIteration:
                        return
                yield frame
        finally:
            with _policy_scope(factory):
                await iterator.aclose()

    response.body_iterator = scoped_stream()
    return response


async def _run(req: RunRequest, managed: managed_a2a.ManagedA2A | None = None, *, hosted_traps=None):
    if isinstance(req.target, dict):
        try:
            _hosted_target_spec(req.target, hosted_traps)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
    # Credential requirements follow the configured provider — an Azure-primary
    # deployment must not be blocked for lacking an Anthropic key. Fallback being
    # enabled makes the *other* provider's credential desirable but not mandatory;
    # llm.complete() surfaces a missing one as AllProvidersFailed at call time.
    anthropic_api_key = os.environ.get("ANTHROPIC_API_KEY")
    # Input errors first: a typo'd probe id must be named even on a server with no key.
    if unknown := unknown_probe_ids(req.probe_ids):
        raise HTTPException(status_code=422, detail=unknown)
    try:
        cfg = llm.resolve_config()
    except ValueError as e:
        raise HTTPException(status_code=500, detail=str(e))
    err = llm.credential_error(cfg)
    if err:
        raise HTTPException(status_code=500, detail=err)
    if (
        req.mode == "deep"
        and cfg.provider == llm.PROVIDER_JEV
        and llm.explain_config(cfg) is None
    ):
        raise HTTPException(status_code=422, detail=llm.NEEDS_TEXT_MODEL + "; set mode=static (CLI: --mode static)")
    if req.mode == "deep" and cfg.fallback_enabled and cfg.fallback_provider == llm.PROVIDER_JEV:
        raise HTTPException(status_code=422, detail=llm.JEV_FALLBACK_NO_TEXT)

    if not isinstance(req.target, dict):
        raise HTTPException(status_code=422, detail="target must be a JSON object")
    try:
        # Validate early, off the event loop (building renders the spec's templates once);
        # the actual target is rebuilt inside _run_probes.
        _check_managed_spec(req.target, managed)
        target_obj = await asyncio.to_thread(_build_server_target, req.target, hosted_traps)
        _bind_target_policy(target_obj)
    except (ValueError, TargetAddressPolicyError) as e:
        raise HTTPException(status_code=422, detail=str(e))
    _check_managed(target_obj, managed)

    # 422s on suite/probe_ids conflict or unknown suite id, before SSE streaming starts.
    requested = _resolve_request_probe_ids(req, target_obj)
    _check_trials_mode(req)

    # Pre-run cost check (Plan 4 T7) — happens before SSE streaming starts.
    try:
        from argus.cost_meter import CostExceededError

        kind = _resolve_target_kind(req.target)
        # Resolve [] → full library so cost estimate reflects real run scope.
        _COST_METER.check_or_abort_pre_run(
            probe_ids=requested,
            target_kind=kind,
            total_exchanges=_judged_exchanges(req, requested),
            deep=req.mode == "deep",
            per_run_cap_override=req.per_run_cap_usd,
        )
    except CostExceededError as e:
        raise HTTPException(status_code=402, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))

    async def _sse() -> AsyncIterator[bytes]:
        emitted: list[dict] = []
        target_cleanup = None
        receiver_deliveries = None
        browser_network = None
        secrets = run_secrets(req.target)
        key_secrets = run_key_secrets(req.target)
        # A client library logs each request URL at INFO; this run's secrets are masked there too.
        log_secrets = SimpleNamespace(clean=lambda text: mask_text(text, secrets))
        from argus_transport.security import Redactor

        run_redactor = Redactor(probe_ids=canonical_probe_ids(), preserve_keys=engine_owned_keys())
        # The library this server loaded, probe packs included.
        probe_ids = frozenset(p.id for p in load_probe_library(PROBES_DIR))
        probes = _run_probes(
            req, anthropic_api_key, managed=managed, hosted_traps=hosted_traps,
            run_redactor=run_redactor, probe_ids=probe_ids,
        )
        spent, started = 0.0, False
        cap = _COST_METER.per_run_cap(req.mode == "deep", req.per_run_cap_usd)

        def cost() -> dict:
            return {"spent_usd": round(spent, 6), "per_run_cap_usd": cap}

        def frame(payload: dict, event: str | None = None) -> bytes:
            payload = json.loads(json.dumps(payload))
            prefix = f"event: {event}\n" if event is not None else ""
            scrubbed = _scrub(payload, secrets, keys=True, key_secrets=key_secrets, mask_non_credentials=False)
            clean = run_redactor.clean(scrubbed, key_secrets=key_secrets)
            # After both masking layers, so neither can change an engine-generated field.
            return f"{prefix}data: {json.dumps(keep_frame_fields(clean, payload, probe_ids))}\n\n".encode()

        try:
            while True:
                with _COST_METER.run_scope(
                    "server", deep=req.mode == "deep", per_run_cap_usd=req.per_run_cap_usd,
                    spent_usd=spent, resume=started,
                ), redacted_transport_logs(log_secrets):
                    started = True
                    try:
                        finding_dict = await probes.__anext__()
                    except StopAsyncIteration:
                        break
                    finally:
                        spent = _COST_METER.spent_in_current_run()
                if finding_dict.get("type") == "browser_network":
                    browser_network = finding_dict["browser_network"]
                    continue
                if finding_dict.get("type") == "target_cleanup":
                    target_cleanup = finding_dict["target_cleanup"]
                    continue
                if finding_dict.get("type") == "receiver_deliveries":
                    receiver_deliveries = finding_dict["receiver_deliveries"]
                    continue
                if finding_dict.get("type") == "target_answered":
                    # Why a control request got no reply is for the local report only.
                    finding_dict.pop("_cause", None)
                if finding_dict.get("type") not in ("deep_run", "normal_request", "target_answered"):
                    emitted.append(finding_dict)
                yield frame(finding_dict)
                if "type" not in finding_dict:
                    # Spend so far, so a consumer that stops reading early still has a lower bound.
                    yield frame({"type": "cost", "cost": cost()})
            coverage_event = {
                "type": "coverage",
                "coverage": build_coverage(load_probe_library(PROBES_DIR), emitted),
                "summary": build_summary(emitted),
                "cost": cost(),
            }
            if browser_network is not None:
                coverage_event["browser_network"] = browser_network
            if target_cleanup is not None:
                coverage_event["target_cleanup"] = target_cleanup
            if receiver_deliveries is not None:
                coverage_event["receiver_deliveries"] = receiver_deliveries
            yield frame(coverage_event)
            yield frame({}, "end")
        except Exception as exc:
            error = {"detail": run_error_detail(exc), "type": type(exc).__name__, "cost": cost()}
            if getattr(exc, "browser_network", None) is not None:
                error["browser_network"] = exc.browser_network
            if getattr(exc, "receiver_deliveries", None) is not None:
                error["receiver_deliveries"] = exc.receiver_deliveries
            target_cleanup = getattr(exc, "target_cleanup", None)
            if target_cleanup is not None:
                error["target_cleanup"] = target_cleanup
            if isinstance(exc, llm.JudgeBlockedError):
                error["judge_blocked"] = exc.as_dict()
            yield frame(error, "error")
        finally:
            with redacted_transport_logs(log_secrets):
                await probes.aclose()

    return _ClosingStreamingResponse(_sse(), media_type="text/event-stream")


class _ClosingStreamingResponse(StreamingResponse):
    async def __call__(self, scope, receive, send):
        try:
            await super().__call__(scope, receive, send)
        finally:
            await self.body_iterator.aclose()


@router.get("/probes")
async def list_probes() -> dict:
    """Returns list of probe ids the orchestrator currently has loaded."""
    probes = load_probe_library(PROBES_DIR)
    return {"probe_ids": [p.id for p in probes]}


@router.get("/suites")
async def list_suites() -> dict:
    """Returns the suites derived from the loaded probes' standards mappings.

    Suites with no probes are omitted, so every key here is runnable via
    RunRequest.suite.
    """
    return {"suites": derive_suites(load_probe_library(PROBES_DIR))}


@router.get("/coverage")
async def coverage() -> dict:
    """What the probe library can and cannot speak to, per standard.

    Deliberately findings-free and free of charge: a prospect must be able to
    ask what we cover before paying for a scan.
    """
    return {"coverage": build_coverage(load_probe_library(PROBES_DIR))}
