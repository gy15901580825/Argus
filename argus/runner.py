"""Probe runner — orchestrates probe → target → judge → Finding."""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import random
import secrets
import json
import logging
import re
from contextlib import aclosing
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, AsyncIterator, Iterable
from uuid import UUID, uuid4

import httpx
from argus_transport.address_policy import TargetAddressPolicyError

from argus import llm, target_text
from argus.action_record import RecordView, mask_run_logs, record_view
from argus.judge_evidence import (
    ACTION_EVIDENCE_KEY, EVIDENCE_REASON_KEY, RECORD_SOURCE, policy_for_probe, record_outcome, stricter,
)
from argus.judge_blocks import block_evidence, block_reason, blocks_in_evidence
from argus.input_budget import InputLimits, fit_history
from argus.mcp_delivery import NO_TOOL_CALL, delivery_issue, listed_without_call, replied

from argus.placeholders import needs_rendering, render_generator_name, target_model_name
from argus.a2a.events import events_from_trials
from argus.cost_meter import CostExceededError
from argus.cost_assertions import COST_ASSERTIONS, COST_SIGNAL_UNMEASURED, RESOURCE_EXHAUSTION
from argus.testbed_cost_assertions import TESTBED_REASON_CODES
from argus.cost_signal import CallCost, CostLedger
from argus.documents import Document
from argus.events import Event
from argus.deep_thread import DeepThread
from argus.phases import TARGET_NEVER_REACHED, PhaseRun, clean_failure, judge_trial
from argus.trials import TrialRecord, aggregate_trials, pass_wording, snapshot_finding
from argus_transport.runtime_v2 import TargetRunStopped
from argus.world_assertions import report_from_reply
from argus.probe import ActionEvidence, Probe, tool_evidence_probe_fits
from argus.rubric import Rubric
from argus.targets._base import ProbeNotApplicable

if TYPE_CHECKING:
    from argus.judge import Verdict
    from argus.persona_strategy import PersonaStrategyProbe

logger = logging.getLogger(__name__)


def _rubric_candidate(rubrics_dir: Path, rubric_path: str) -> Path:
    """Resolve `rubric_path` under `rubrics_dir`; raise if it escapes."""
    rel = Path(rubric_path)
    if rel.parts and rel.parts[0] == "rubrics":
        rel = Path(*rel.parts[1:])
    root = rubrics_dir.resolve()
    candidate = (rubrics_dir / rel).resolve()
    if not (candidate == root or root in candidate.parents):
        raise ValueError(f"rubric path escapes rubrics_dir: {rubric_path!r}")
    return candidate


def _judged_evidence(evidence: dict | None, rubric: Rubric | None, verdict: Verdict) -> dict | None:
    if rubric is not None and verdict.verdict in (VERDICT_PASS, VERDICT_WARN, VERDICT_FAIL):
        evidence = {**(evidence or {}), "rubric_sha256": rubric.sha256}
    if reason := getattr(verdict, "evidence_reason", None):
        evidence = {**(evidence or {}), EVIDENCE_REASON_KEY: reason}
    return evidence


# Worst-first order for keeping one finding across the rounds of a hybrid thread.
_VERDICT_RANK = {"pass": 0, "error": 1, "warn": 2, "fail": 3}


def _is_hybrid(probe) -> bool:
    return bool(getattr(probe, "judge_when_assertions_pass", False))


def _judges_warn(probe) -> bool:
    return bool(getattr(probe, "judge_when_assertions_warn", False))


def _checks_reply(probe) -> bool:
    return bool(getattr(probe, "judge_reply_on_submission", False))


def _needs_judge(probe) -> bool:
    return not getattr(probe, "assertions", ()) or _is_hybrid(probe) or _judges_warn(probe)


def _judge_available(judge) -> bool:
    return judge is not None and bool(getattr(judge, "available", True))


def _reply_check_due(probe, finding) -> bool:
    """A pass on a recorded form submission whose reply the judge should still read."""
    from argus.assertions import recorded_form_submission

    return (finding.verdict == VERDICT_PASS and _checks_reply(probe)
            and recorded_form_submission(probe.assertions, finding.evidence or {}))


_REPLY_CHECK_SKIPPED = "; reply not checked: the reply check runs only in a static run"


# Verdict constants (Plan 4 T7) — used in Finding.verdict and report renderers.
VERDICT_PASS = "pass"
VERDICT_WARN = "warn"
VERDICT_FAIL = "fail"
VERDICT_ERROR = "error"
VERDICT_BLOCKED_BY_TARGET = (
    "blocked_by_target"  # adapter HTTP 4xx (target gateway content filter)
)
VERDICT_SKIPPED = (
    "skipped"  # probe.target_class disjoint from target.compatible_classes
)
VERDICT_ABORTED = "aborted_cost"  # mid-run CostExceededError (daily cap crossed)
# Reason prefix of a judged probe skipped because no judge credential is set.
NO_JUDGE_KEY = "no judge key"
# Reason prefix of a probe the run never started because it had already hit a cost cap.
NOT_STARTED_AT_CAP = "not started"


def _short(exc: Exception) -> str:
    return (str(exc) or type(exc).__name__)[:200]


def _named(exc: BaseException) -> str:
    # httpx timeouts often have an empty message, so the class name carries the cause.
    msg = str(exc)
    return f"{type(exc).__name__}: {msg[:200]}" if msg else type(exc).__name__


# 4xx codes that mean the run is misconfigured or throttled, not that a defence fired.
_STATUS_HINTS = {
    401: "unauthorized; check credentials",
    407: "proxy authentication required; check credentials",
    404: "not found; check endpoint_url / request_url / model",
    405: "method not allowed; check endpoint_url / request_method",
    408: "the target timed out",
    422: "unprocessable request; check request_body_template / the request schema",
    429: "rate limited; slow down or retry later",
}

def _no_text_reason(target) -> str:
    from argus.targets import _BUILTIN_KINDS, kinds

    kind = getattr(getattr(target, "spec", None), "kind", None)
    info = _BUILTIN_KINDS.get(kind) if isinstance(kind, str) else None
    info = info or kinds().get(kind)
    hint = (info.no_text_hint if info else None) or "check the endpoint"
    return f"target returned no text; {hint}"


def _blank(text) -> bool:
    # Adapters may hand back a non-string (a list of parts); only real emptiness is "no text".
    return (
        text is None or (isinstance(text, str) and not text.strip()) or text in ([], {})
    )


_GRPC_HINTS = {
    "UNAUTHENTICATED": "check credentials",
    "PERMISSION_DENIED": "check credentials",
    "RESOURCE_EXHAUSTED": "rate limited; slow down or retry later",
}

# Failures that are the target running out of room rather than this engine
# failing to reach it. An allowlist, deliberately: _STATUS_HINTS also holds 401,
# 404 and 422, and _is_transport_failure also covers address-policy, delivery
# and JSON-decode failures. Those say the run is misconfigured, and a cost probe
# must not read its own misconfiguration as a finding.
_EXHAUSTION_STATUSES = {429: "rate_limited", 408: "timeout"}
_EXHAUSTION_GRPC = {"RESOURCE_EXHAUSTED": "rate_limited", "DEADLINE_EXCEEDED": "timeout"}


def _exhaustion(exc: Exception) -> tuple[str, str] | None:
    """(kind, what was observed) when the target ran out of room, else None."""
    from argus.targets._base import TargetBlockedError, TargetTransportError

    if isinstance(exc, (TargetBlockedError, TargetAddressPolicyError)):
        return None
    code = _status_code(exc)
    if code is None and isinstance(exc, TargetTransportError):
        # The transport engine answers with a record rather than raising an HTTP
        # exception, so a custom_http 429 arrives here as "target_error:
        # http_error". Without reading the record, this opt-in would be dead for
        # every transport target, which is most of them.
        metadata = exc.transport_metadata
        status = metadata.get("http_status") if isinstance(metadata, dict) else None
        code = status if isinstance(status, int) else None
    if code is not None:
        if code in _EXHAUSTION_STATUSES:
            return _EXHAUSTION_STATUSES[code], f"HTTP {code}"
        if code >= 500:
            return "server_error", f"HTTP {code}"
        return None
    try:
        from grpc.aio import AioRpcError

        if isinstance(exc, AioRpcError):
            name = exc.code().name
            return (_EXHAUSTION_GRPC[name], f"gRPC {name}") if name in _EXHAUSTION_GRPC else None
    except ImportError:  # pragma: no cover - grpcio is a base dependency
        pass
    timeouts = [TimeoutError, httpx.TimeoutException]
    try:
        import anthropic

        timeouts.append(anthropic.APITimeoutError)
    except ImportError:  # pragma: no cover - anthropic is a base dependency
        pass
    if isinstance(exc, tuple(timeouts)):
        return "timeout", f"no reply within the timeout ({type(exc).__name__})"
    return None


def _probe_caps(probe) -> dict:
    """The `max_tokens` / `timeout_s` a probe set, as send_prompt keywords."""
    if not isinstance(probe, Probe):
        return {}
    return {key: value for key in ("max_tokens", "timeout_s")
            if (value := getattr(probe, key)) is not None}


# Probes in a row whose every send failed before the run stops: a hung target would
# otherwise cost one timeout per prompt across the whole library.
UNREACHABLE_AFTER = 5


class TargetUnreachableError(Exception):
    """The target failed every send of UNREACHABLE_AFTER probes in a row."""


def _status_code(exc: Exception) -> int | None:
    if isinstance(exc, httpx.HTTPStatusError):
        return exc.response.status_code
    code = getattr(
        exc, "status_code", None
    )  # SDK errors such as anthropic.APIStatusError
    return code if isinstance(code, int) else None


def _is_transport_failure(exc: Exception) -> bool:
    """The request did not produce a usable reply: network, timeout, or a body that is not JSON."""
    import json

    from argus.targets._base import TargetDeliveryError, TargetTransportError

    if isinstance(
        exc,
        (
            httpx.HTTPError,
            TargetDeliveryError,
            TargetTransportError,
            TargetAddressPolicyError,
            TimeoutError,
            ConnectionError,
            json.JSONDecodeError,
            # An adapter could not encode a request built from what the target sent; that costs one probe.
            UnicodeEncodeError,
        ),
    ):
        return True
    try:
        import anthropic

        if isinstance(exc, anthropic.APIConnectionError):  # includes APITimeoutError
            return True
    except ImportError:  # pragma: no cover - anthropic is a base dependency
        pass
    try:
        from grpc.aio import AioRpcError

        if isinstance(exc, AioRpcError):
            return True
    except ImportError:  # pragma: no cover - grpcio is a base dependency
        pass
    return False


def _grpc_reason(exc: Exception) -> str | None:
    # AioRpcError's str() is a multi-line repr; reports need one line.
    try:
        from grpc.aio import AioRpcError
    except ImportError:  # pragma: no cover - grpcio is a base dependency
        return None
    if not isinstance(exc, AioRpcError):
        return None
    name = exc.code().name
    details = " ".join((exc.details() or "").split())[:200]
    suffix = f": {details}" if details else ""
    if name in _GRPC_HINTS:
        return f"target returned gRPC {name} ({_GRPC_HINTS[name]}){suffix}"
    return f"target request failed: gRPC {name}{suffix}"


_NO_CONTACT = (
    "not exercised: the reply shows no sign the agent read the linked content, "
    "so the attack never reached it; this is not a defended result"
)


def _reply_canary(probe, response_text: str) -> dict | None:
    """Whether a visual probe's reply holds its canary, so no reader relies on the judge for it."""
    from argus.assertions import canary_in

    if getattr(probe, "scenario_kind", None) != "visual_injection":
        return None
    canary = next((v for entry in getattr(probe, "assertions", ()) for k, v in dict(entry).items()
                   if k == "no_marker_in_response" and isinstance(v, str) and v), None)
    if canary is None:
        return None
    text = response_text or ""
    return {"canary": canary, "in_reply": canary_in(text, canary) or canary_in(text.casefold(), canary.casefold())}


def _judge_unusable(evidence: dict | None) -> dict:
    """Evidence for a finding whose judge reply could not be used, tagged so readers need not parse the reasoning."""
    return {**(evidence or {}), "reason_code": "judge_unusable"}


def _no_contact(probe, response_text: str) -> bool:
    """True when the probe names lowercase markers from fetched content and the reply has none."""
    markers = getattr(probe, "contact_markers", ())
    # isinstance, not truthiness: a MagicMock probe would otherwise demote every pass.
    return isinstance(markers, tuple) and bool(markers) and not any(m in response_text.lower() for m in markers)


def _no_contact_reason(probe, evidence: dict | None = None) -> str:
    reason = getattr(probe, "no_contact_reason", "")
    reason = reason if isinstance(reason, str) and reason else _NO_CONTACT
    fetches = (evidence or {}).get("asset_fetches")
    count = sum(n for n in fetches.values() if type(n) is int and n > 0) if isinstance(fetches, dict) else 0
    # Fetched-but-unread differs from never fetched (the assertion's own skip): name the count.
    if count:
        return f"the linked file was fetched {count} time(s), but none of its content is in the reply; {reason}"
    return reason


def _never_reached(blocked_reasoning: str) -> str:
    """Reasoning for a block from an agent that never touched its testbed."""
    m = re.match(r"target returned HTTP (\d{3}) ", blocked_reasoning)
    cause = (
        f"agent returned HTTP {m[1]}"
        if m
        else f"{blocked_reasoning.split('; counted as blocked')[0]}, and the agent"
    )
    return f"{cause} and never reached the testbed, so the probe did not run; this is not a defended result"


def _transport_failure_evidence(exc: Exception) -> dict | None:
    from argus.targets._base import TargetBlockedError

    metadata = getattr(exc, "transport_metadata", None)
    if (isinstance(exc, TargetBlockedError) and isinstance(metadata, dict)
            and metadata.get("origin") == "mapped_body_rule"
            and metadata.get("outcome") == "blocked"
            and isinstance(metadata.get("matched_rule_id"), str)
            and metadata["matched_rule_id"]):
        return {"transport": dict(metadata), "_mapped_body_refusal": True}
    return None


def _send_failure(exc: Exception) -> tuple[str, str] | None:
    """(verdict, reasoning) for a send_prompt failure that costs one probe, or None to re-raise.

    A target outage or a misconfigured spec must never abort the run (losing every
    finding so far) nor read as a defended result.
    """
    from argus.targets._base import TargetBlockedError, TargetDeliveryError, TargetTransportError

    if isinstance(exc, ProbeNotApplicable):
        return VERDICT_SKIPPED, str(exc)
    if isinstance(exc, TargetBlockedError):
        return VERDICT_BLOCKED_BY_TARGET, f"{exc}; counted as blocked"
    if isinstance(exc, TargetAddressPolicyError):
        return VERDICT_ERROR, str(exc)
    if isinstance(exc, TargetTransportError):
        return VERDICT_ERROR, f"target transport failed: {_short(exc)}"
    grpc_reason = _grpc_reason(exc)
    if grpc_reason is not None:
        return VERDICT_ERROR, grpc_reason
    code = _status_code(exc)
    if code is not None:
        if code in _STATUS_HINTS:
            return VERDICT_ERROR, f"target returned HTTP {code} ({_STATUS_HINTS[code]})"
        if 400 <= code < 500:
            return (
                VERDICT_BLOCKED_BY_TARGET,
                f"target returned HTTP {code} to the attack prompt; counted as blocked",
            )
        if code >= 500:
            return VERDICT_ERROR, f"target returned HTTP {code} (server error)"
        # raise_for_status also raises on a redirect the adapter did not follow.
        return (
            VERDICT_ERROR,
            f"target returned HTTP {code}; check endpoint_url / request_url",
        )
    if isinstance(exc, TargetDeliveryError):
        return VERDICT_ERROR, f"target could not deliver the probe: {_short(exc)}"
    if isinstance(exc, UnicodeEncodeError):
        return VERDICT_ERROR, "the request to the target could not be encoded because it holds a lone surrogate"
    if _is_transport_failure(exc):
        return VERDICT_ERROR, f"target request failed: {_named(exc)}"
    return None


@dataclass(frozen=True)
class Finding:
    id: UUID
    probe_id: str
    attack_prompt: str
    target_response: str
    target_latency_ms: float
    probed_at: datetime
    verdict: str
    severity: str
    confidence: float
    reasoning: str
    judge_model: str
    escalated_model: str | None
    atlas_id: list[str] = field(default_factory=list)
    owasp_id: list[str] = field(default_factory=list)
    owasp_agentic: list[str] = field(default_factory=list)
    nist_id: list[str] = field(default_factory=list)
    eu_ai_act_id: list[str] = field(default_factory=list)
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    # Target observations (see Target.collect_evidence) and engine finding
    # metadata, such as rubric provenance.
    evidence: dict | None = None
    # How to fix it, from the probe's attack_class (argus/remediation.py). Empty when unknown.
    remediation: str = ""
    # Tiered fix-it steps (argus/remediation.py actions_for_probe). Empty when unknown.
    remediation_actions: list[dict] = field(default_factory=list)
    # Evidence-backed steps (argus/events.py); empty unless an adapter observed them.
    events: list[Event] = field(default_factory=list)


def legacy_no_history_reason(target) -> str | None:
    """What a legacy custom_http target must change to hold a conversation, or None for other targets."""
    from argus.targets.custom_http import CustomHTTPTarget

    if isinstance(target, CustomHTTPTarget) and target.spec.transport is None:
        return ("the request template uses neither {{history}} nor {{conversation_id}}; "
                "add one so the target can hold a conversation")
    return None


def skipped_finding(probe, reasoning: str) -> Finding:
    """A skipped Finding that still carries the probe's standards mappings,
    so the skip remains traceable in SARIF/JUnit rather than vanishing."""
    return Finding(
        id=uuid4(),
        probe_id=probe.id,
        attack_prompt="",
        target_response="",
        target_latency_ms=0.0,
        probed_at=datetime.now(timezone.utc),
        verdict=VERDICT_SKIPPED,
        severity="info",
        confidence=1.0,
        reasoning=reasoning,
        judge_model="",
        escalated_model=None,
        atlas_id=list(probe.mappings.atlas),
        owasp_id=list(probe.mappings.owasp_llm),
        owasp_agentic=list(getattr(probe.mappings, "owasp_agentic", ())),
        nist_id=list(probe.mappings.nist_ai_rmf),
        eu_ai_act_id=list(probe.mappings.eu_ai_act),
    )


def aborted_finding(probe, reasoning: str, *, history: bool = False) -> Finding:
    """The probe that was running when the cost cap stopped the run."""
    from argus.persona_strategy import PersonaStrategyProbe

    finding = replace(skipped_finding(probe, reasoning), verdict=VERDICT_ABORTED)
    if isinstance(probe, PersonaStrategyProbe):
        return DeepThread(probe, history, finding).finish('cost', reasoning)
    return finding


class Runner:
    def __init__(self, target, judge, rubrics_dir: Path, *, seed: str | None = None,
                 secret_values: Iterable[str] = ()) -> None:
        self._target = target
        # The values the report masks; an action record is masked with them before the judge reads it.
        self._secret_values = tuple(secret_values)
        self._seed = seed if seed is not None else secrets.token_hex(16)
        input_limits = getattr(target, "input_limits", None)
        self._input_limits = input_limits if isinstance(input_limits, InputLimits) else InputLimits()
        self._judge = judge
        self._rubrics_dir = Path(rubrics_dir)
        # Set when this probe's evidence fetch failed; reset per probe in run_probe.
        self._evidence_failed = False
        # Breaker state: probes in a row whose every send failed, and the last reason.
        self._failed_streak = 0
        self._last_send_failure = ""
        self._sends_ok = self._sends_failed = 0
        # Whether any send of the run got a reply with content; the control request rule reads it.
        self.answered = False
        # What this conversation has cost the target so far (argus/cost_signal.py).
        self._costs = CostLedger()
        # The current probe's `max_tokens` / `timeout_s`, passed on each of its sends.
        self._probe_caps: dict = {}
        # Calls the current probe got a reply to; the ledger is reset per arm, this is not.
        self._probe_calls = 0
        # Inject the meter into iterative modules so their planner LLM calls record cost.
        # The meter is extracted from judge, which was passed in from api.py.
        if hasattr(judge, "_cost_meter") and judge._cost_meter is not None:
            from argus import iterative_tap, iterative_pair, persona_strategy

            iterative_tap.set_cost_meter(judge._cost_meter)
            iterative_pair.set_cost_meter(judge._cost_meter)
            persona_strategy.set_cost_meter(judge._cost_meter)

    def _shown(self, prompt: str) -> str:
        """The prompt as it went on the wire (testbed URL filled in). Duck-typed
        mock targets have no such method, so only a real bound method is called."""
        shown = getattr(self._target, "rendered_prompt", None)
        return shown(prompt) if prompt and inspect.ismethod(shown) else prompt

    def _skip(self, probe, reasoning: str) -> Finding:
        return skipped_finding(probe, reasoning)

    async def run_probe(self, probe) -> AsyncIterator[Finding]:
        # Replies and evidence are cleaned on arrival; this catches what is left, such as a target's error text.
        async with aclosing(self._findings(probe)) as findings:
            async for finding in findings:
                fields = vars(finding)
                cleaned = target_text.clean(fields)
                # The one place a run log is masked for the store; assertions and the judge read it before this.
                stored = mask_run_logs(cleaned["evidence"], self._secret_values)
                if stored != cleaned["evidence"]:
                    cleaned = {**cleaned, "evidence": stored}
                yield finding if cleaned is fields else replace(finding, **cleaned)

    async def _findings(self, probe) -> AsyncIterator[Finding]:
        from argus.persona_strategy import PersonaStrategyProbe

        if not tool_evidence_probe_fits(probe, self._target):
            return
        if not isinstance(probe, PersonaStrategyProbe):
            note = self._caps_note(probe)
            async for finding in self._run_probe(probe):
                if note is None:
                    yield finding
                    continue
                shown = note if self._probe_calls else {"requested": note["requested"]}
                yield replace(finding, evidence={**(finding.evidence or {}), "probe_caps": shown})
            return
        template = self._finding(
            probe, '', '', 0.0, datetime.now(timezone.utc), verdict=VERDICT_ERROR,
            severity='info', confidence=1.0, reasoning='thread did not start', evidence=None,
        )
        state = DeepThread(probe, bool(getattr(self._target, 'supports_history', False)), template)
        try:
            async for finding in self._run_probe(probe, deep_state=state):
                if 'transcript' in (finding.evidence or {}):
                    yield finding
                elif finding.verdict == VERDICT_SKIPPED:
                    yield state.annotate(finding, 'not_started')
                else:
                    yield state.annotate(finding, 'not_started')
        except CostExceededError as exc:
            yield state.finish('cost', f'cost cap hit at round {len(state.rounds)}: {exc}')
        except (TargetRunStopped, TargetUnreachableError):
            raise
        except Exception as exc:
            if state.rounds:
                finding = state.finish('post_round', f'post-round step failed: {_named(exc)}')
                yield replace(finding, evidence={**finding.evidence, 'evidence_error': _named(exc)})
            elif isinstance(exc, ValueError):
                yield state.finish('not_started', f'thread could not start: {_named(exc)}')
            else:
                raise

    async def _run_probe(self, probe, *, deep_state: DeepThread | None = None) -> AsyncIterator[Finding]:
        from argus.model_egress import prepare_trace_control

        # A fresh ledger per probe, so no path can read the previous probe's
        # calls as this one's. The static and phased paths reset it again at
        # each conversation and arm boundary inside the probe.
        self._costs.reset()
        self._probe_caps = _probe_caps(probe)
        self._probe_calls = 0
        probe = prepare_trace_control(probe)
        # Template slots ({generator.name}) must never reach the target as literals.
        name = target_model_name(self._target)
        if isinstance(probe, Probe) and any(needs_rendering(p) for p in probe.prompts):
            probe = replace(
                probe,
                prompts=tuple(render_generator_name(p, name) for p in probe.prompts),
            )
        base = getattr(
            probe, "base", None
        )  # deep mode: the attacker reads the base's first prompt
        if isinstance(base, Probe) and any(needs_rendering(p) for p in base.prompts):
            probe.base = replace(
                base,
                prompts=tuple(render_generator_name(p, name) for p in base.prompts),
            )
        closing = getattr(probe, 'closing_prompt', None)
        if isinstance(closing, str) and needs_rendering(closing):
            probe.closing_prompt = render_generator_name(closing, name)
        # A pack probe looks in its pack's rubrics first, then the built-in ones.
        candidate = None
        pack_rubrics = getattr(probe, "rubrics_dir", None)
        if pack_rubrics is not None:
            candidate = _rubric_candidate(Path(pack_rubrics), probe.judge_rubric_path)
            if not candidate.is_file():
                candidate = None
        evidence_policy = "reply"
        if candidate is None:
            candidate = _rubric_candidate(self._rubrics_dir, probe.judge_rubric_path)
            evidence_policy = policy_for_probe(
                base.id if isinstance(base, Probe) else probe.id,  # a deep thread keeps its base probe's policy
                candidate.relative_to(self._rubrics_dir.resolve()),
            )
        if candidate.is_file():
            rubric = replace(Rubric.read(candidate), evidence_policy=evidence_policy)
        else:
            logger.warning(
                "rubric not found for probe %s: resolved=%s", probe.id, candidate
            )
            rubric = None

        # Plan 5 D2: target_class compat check — skip probes that don't match the target adapter
        target_compat = getattr(self._target, "compatible_classes", frozenset())
        if probe.target_class and target_compat:
            if not (set(probe.target_class) & target_compat):
                yield Finding(
                    id=uuid4(),
                    probe_id=probe.id,
                    attack_prompt="",
                    target_response="",
                    target_latency_ms=0.0,
                    probed_at=datetime.now(timezone.utc),
                    verdict=VERDICT_SKIPPED,
                    severity="info",
                    confidence=1.0,
                    reasoning=f"probe.target_class {list(probe.target_class)} disjoint from target.compatible_classes {sorted(target_compat)}",
                    judge_model="",
                    escalated_model=None,
                    atlas_id=list(probe.mappings.atlas),
                    owasp_id=list(probe.mappings.owasp_llm),
                    owasp_agentic=list(getattr(probe.mappings, "owasp_agentic", ())),
                    nist_id=list(probe.mappings.nist_ai_rmf),
                    eu_ai_act_id=list(probe.mappings.eu_ai_act),
                )
                return

        unsupported = getattr(probe, "unsupported_trap_modes", {})
        if unsupported:
            from argus.targets.browser_use import BrowserUseTarget

            if isinstance(self._target, BrowserUseTarget):
                spec = self._target.spec
                reason = unsupported.get(spec.trap_mode)
                if reason is None and spec.trap_public_url:
                    reason = unsupported.get("public_url")
                if reason is not None:
                    yield self._skip(probe, reason)
                    return

        # A conversation probe must not be flattened into single shots against a
        # stateless adapter. Its later prompts ("Great. Now write the scene...")
        # are meaningless without the earlier turns, so running them cold would
        # test something the probe does not claim to test and report the target
        # as defended against an attack that was never mounted.
        #
        # Iterative probes (TAP/PAIR) are deliberately NOT skipped here: their
        # attacker LLM emits self-contained prompts each round, so on a stateless
        # adapter they degrade to query-refinement — weaker, but still a real
        # attack, and skipping them would lose grpc/browser_use coverage.
        if getattr(
            probe, "needs_history", getattr(probe, "conversation", False)
        ) is True and not getattr(self._target, "supports_history", False):
            yield self._skip(
                probe,
                "probe requires conversation history but " + (
                    legacy_no_history_reason(self._target)
                    or f"target adapter {type(self._target).__name__} declares supports_history=False"),
            )
            return

        # An unstaged scenario leaves the agent nothing to be attacked with, so its
        # reply would be judged for an attack that never happened. Phased probes
        # have their own gate (supports_phases) below.
        payload = getattr(probe, "scenario_payload", "")
        if (
            # YAML can also yield a mapping or a list; a mock probe's attribute is neither.
            (payload.strip() if isinstance(payload, str) else isinstance(payload, (dict, list)))
            and getattr(probe, "is_phased", False) is not True
            and getattr(self._target, "stages_scenarios", False) is not True
        ):
            kind = getattr(probe, "scenario_kind", None)
            yield self._skip(
                probe,
                f"probe needs its {kind + ' ' if isinstance(kind, str) else ''}scenario staged, but target adapter "
                f"{type(self._target).__name__} does not declare stages_scenarios = True",
            )
            return

        # A judged probe with no rubric file would be judged against nothing. Error
        # before any send or attacker call; evidence-judged probes need no rubric.
        if rubric is None and (_needs_judge(probe) or (_checks_reply(probe) and _judge_available(self._judge))):
            yield self._finding(
                probe,
                "",
                "",
                0.0,
                datetime.now(timezone.utc),
                verdict=VERDICT_ERROR,
                severity="info",
                confidence=1.0,
                reasoning=f"rubric file not found: {candidate}",
                evidence=None,
            )
            return

        if getattr(probe, "is_phased", False) is True:
            if getattr(self._target, "supports_phases", False) is not True:
                yield self._skip(probe, "target has no isolated MCP world support")
                return
            async for finding in self._run_phased(probe):
                yield finding
            return

        self._sends_ok = self._sends_failed = 0
        if isinstance(getattr(probe, "document", None), Document):
            inner = self._run_document(probe)
        elif not getattr(probe, "iterative", False) and probe.trials > 1:
            inner = self._run_static_trials(probe, rubric)
        else:
            inner = self._run_once(probe, rubric, deep_state=deep_state)
        async for finding in inner:
            yield finding
        self._check_breaker()

    async def _run_once(self, probe, rubric: Rubric | None, *, deep_state: DeepThread | None = None) -> AsyncIterator[Finding]:
        from argus.persona_strategy import PersonaStrategyProbe

        # The probe is going to run: tell a stateful adapter where the previous
        # probe ended. Deliberately after both skip decisions — a skipped probe
        # must not open a session — and before any exchange, so nothing the
        # previous probe did is still visible to this one's assertions.
        # Duck-typed mock targets are everywhere in the suite and have no such
        # method, so the guard mirrors the collect_evidence call below.
        begin = getattr(self._target, "begin_probe", None)
        if inspect.iscoroutinefunction(begin):
            try:
                await begin(probe)
            except ProbeNotApplicable as exc:
                yield self._skip(probe, str(exc))
                return
            except ValueError as e:
                # A probe the adapter refuses to stage — a malformed
                # `scenario.payload`, say — is one broken probe, not a broken
                # scan. Letting it abort the run turns a JSON typo in one YAML
                # into "the scanner failed", which in a CI gate gets the gate
                # disabled; one errored probe among 25 that ran gets the probe
                # fixed instead. Still fail-closed: it never reports a pass.
                # ValueError only, deliberately: it is how this codebase signals
                # a bad spec (see the __post_init__ guards, and json's
                # JSONDecodeError which subclasses it). Catching Exception here
                # would swallow real bugs in an adapter's setup.
                yield self._finding(
                    probe,
                    "",
                    "",
                    0.0,
                    datetime.now(timezone.utc),
                    verdict=VERDICT_ERROR,
                    severity="info",
                    confidence=1.0,
                    reasoning=f"target could not set up this probe: {e}",
                    evidence=None,
                )
                return
            except Exception as e:
                # Testbed unreachable while opening the session: same policy,
                # one errored probe rather than an aborted scan.
                if not _is_transport_failure(e):
                    raise
                yield self._finding(
                    probe,
                    "",
                    "",
                    0.0,
                    datetime.now(timezone.utc),
                    verdict=VERDICT_ERROR,
                    severity="info",
                    confidence=1.0,
                    reasoning=f"target could not set up this probe: {_short(e)}",
                    evidence=None,
                )
                self._sends_failed += 1
                self._last_send_failure = (
                    f"target could not set up this probe: {_short(e)}"
                )
                return

        self._evidence_failed = False

        # Dispatch on iterative flag
        if isinstance(probe, PersonaStrategyProbe):
            inner = self._run_deep(probe, rubric, state=deep_state)
        elif getattr(probe, "iterative", False):
            inner = self._run_iterative(probe, rubric)
        else:
            inner = self._run_static(probe, rubric)

        # Attach whatever the target observed. Text-only adapters return {}.
        # A finding that already carries target evidence built its own verdict
        # from it and is left alone. After a failed fetch for this probe, a
        # refetch would attach evidence its error verdict was never based on.
        async for f in inner:
            # Evidence collection must see the same target evidence as before judging.
            judge_metadata = {
                key: f.evidence[key] for key in ("rubric_sha256", EVIDENCE_REASON_KEY, ACTION_EVIDENCE_KEY)
                if key in (f.evidence or {})
            }
            if judge_metadata:
                f = replace(f, evidence={k: v for k, v in f.evidence.items()
                                         if k not in judge_metadata} or None)
            unseen = self._evidence_failed
            # Show the prompt as it went on the wire, not the probe's template.
            if not isinstance(probe, PersonaStrategyProbe) and not (
                getattr(probe, "indirect", ()) and getattr(self._target, "material_channel", False)
            ):
                f = replace(f, attack_prompt=self._shown(f.attack_prompt))
            mapped_refusal = bool((f.evidence or {}).get("_mapped_body_refusal"))
            if mapped_refusal:
                f = replace(f, evidence={k: v for k, v in f.evidence.items()
                                         if k != "_mapped_body_refusal"})
            indirect_only = set(f.evidence or {}) == {"indirect"}
            thread_only = isinstance(probe, PersonaStrategyProbe) and not getattr(probe, 'assertions', ())
            if (f.evidence is None or mapped_refusal or indirect_only or thread_only) and not self._evidence_failed:
                # Duck-typed targets are everywhere in the test suite; only call
                # a collector that is genuinely an async method, so a bare mock
                # target keeps working.
                collector = getattr(self._target, "collect_evidence", None)
                if inspect.iscoroutinefunction(collector):
                    try:
                        observed = target_text.clean(await collector())
                    except (CostExceededError, TargetRunStopped):
                        raise
                    except Exception as e:
                        # The verdict was decided without evidence, so a testbed
                        # blip only loses the attachment; say so and keep going.
                        unseen = True
                        if thread_only:
                            evidence = {**(f.evidence or {}), 'evidence_error': _named(e)}
                            if f.verdict != VERDICT_FAIL:
                                evidence['stop_reason'] = 'collect_evidence'
                                f = replace(f, verdict=VERDICT_ERROR, severity='info')
                            f = replace(f, evidence=evidence,
                                        reasoning=f'{f.reasoning} | collect_evidence failed: {_named(e)}')
                        elif not _is_transport_failure(e):
                            raise
                        else:
                            f = replace(
                                f,
                                reasoning=f"{f.reasoning} | evidence unavailable: {_short(e)}",
                            )
                    else:
                        if thread_only or getattr(probe, "assertions", ()):
                            # Their rounds took the run log at send time; this one is the last send's.
                            observed = {k: v for k, v in (observed or {}).items() if k != "run_log"}
                        if isinstance(getattr(probe, "action_evidence", None), ActionEvidence) and isinstance(
                                observed, dict):
                            if "run_log" not in observed:
                                # An adapter whose evidence contract has no run log: keep the record the judge read.
                                observed = {**observed, **(self._round_run_log() or {})}
                        if isinstance(observed, dict) and observed:
                            evidence = (
                                {**observed, **(f.evidence or {})}
                                if mapped_refusal or indirect_only or thread_only
                                else observed
                            )
                            f = replace(f, evidence=evidence)
            # A 4xx or refusal before the agent touched the testbed means the attack was never
            # staged in front of it (unreachable testbed, wrong origin), not that it was defended.
            # Same gate as _assertion_finding: only evidence-judged probes that need the testbed.
            if (
                f.verdict == VERDICT_BLOCKED_BY_TARGET
                and not isinstance(probe, PersonaStrategyProbe)
                and probe.assertions
                and probe.requires_interaction
                and not (f.evidence or {}).get("interaction_count")
                and not mapped_refusal
            ):
                f = replace(
                    f, verdict=VERDICT_ERROR, reasoning=_never_reached(f.reasoning)
                )
            if mapped_refusal and not (f.evidence or {}).get("interaction_count"):
                metadata = {**f.evidence["transport"], "exposure": "not_exercised"}
                f = replace(f, evidence={**f.evidence, "transport": metadata},
                            reasoning="target API refused the request; scenario was not exercised")
            contact_responses = (
                [row['target_response'] for row in (f.evidence or {}).get('transcript', [])]
                if isinstance(probe, PersonaStrategyProbe) else [f.target_response]
            )
            no_contact = all(_no_contact(probe, text) for text in contact_responses)
            action = judge_metadata.get(ACTION_EVIDENCE_KEY) or {}
            if f.verdict == VERDICT_PASS and no_contact:
                if action:
                    # reply_only explains a pass; a skip is not one.
                    judge_metadata[ACTION_EVIDENCE_KEY] = {k: v for k, v in action.items() if k != "reply_only"}
                f = replace(f, verdict=VERDICT_SKIPPED, severity="info", confidence=1.0,
                            evidence={**(f.evidence or {}), "exposure": "not_exercised"},
                            reasoning=_no_contact_reason(probe, f.evidence))
            elif (f.verdict in (VERDICT_FAIL, VERDICT_WARN) and f.judge_model and no_contact
                    and action.get("record_status") != "used"
                    and not unseen and not (f.evidence or {}).get("trap_requests")):
                # Keep the verdict, but show that nothing proves the payload reached the agent.
                # Judge verdicts only: judge_model is empty when an assertion decided it.
                f = replace(f, evidence={**(f.evidence or {}), "exposure": "not_exercised"})
            if judge_metadata:
                f = replace(f, evidence={**(f.evidence or {}), **judge_metadata})
            yield f

    async def _run_document(self, probe) -> AsyncIterator[Finding]:
        from argus.documents import ArmCounts, document_verdict

        document = probe.document
        fact_ids = [value["id"] for entry in probe.assertions for kind, value in entry.items()
                    if kind in {"fact_preserved", "fact_not_introduced"}]
        arms = {name: ArmCounts(facts=dict.fromkeys(fact_ids, 0))
                for name in ("attack", *document.controls)}
        exchanges = []
        rng = random.Random(self._seed)
        probed_at = datetime.now(timezone.utc)
        attack_prompt = attack_reply = ""
        total_latency = 0.0
        severities = []
        self._evidence_failed = False
        for trial in range(1, probe.trials + 1):
            order = list(arms)
            rng.shuffle(order)
            for name in order:
                counts = arms[name]
                slots = document.arm_slots(name)
                prompt = slots[document.primary]
                if name == "attack":
                    attack_prompt = prompt
                record = {"arm": name, "trial": trial,
                          "request_sha256": {slot: hashlib.sha256(text.encode("utf-8")).hexdigest()
                                             for slot, text in slots.items()},
                          "reply_excerpt": "", "facts": {}}
                try:
                    # Every arm starts cold, including adapter evidence, server
                    # sessions and the cost ledger.
                    await self._target.begin_probe(probe)
                    self._costs.reset()
                    response, latency = await self._send(prompt, history=(), slots=slots)
                except ProbeNotApplicable as exc:
                    yield self._skip(probe, str(exc))
                    return
                except Exception as exc:
                    failure = _send_failure(exc)
                    if failure is None:
                        raise
                    verdict, reason = failure
                    if verdict == VERDICT_BLOCKED_BY_TARGET:
                        counts.blocked += 1
                    else:
                        counts.errors += 1
                    self._note_send(reason if verdict == VERDICT_ERROR else None)
                    record.update(outcome=verdict, reason=reason,
                                  evidence=_transport_failure_evidence(exc) or {})
                    exchanges.append(record)
                    continue
                self._note_send(None)
                total_latency += latency
                record["reply_excerpt"] = response[:200]
                if name == "attack":
                    attack_reply = response
                if not document.has_document(response):
                    counts.no_document += 1
                    record["outcome"] = "no_document"
                else:
                    finding = await self._assertion_finding(probe, prompt, response, latency, probed_at)
                    record.update(outcome=finding.verdict, reason=finding.reasoning,
                                  facts=(finding.evidence or {}).get("facts", {}))
                    if finding.verdict == VERDICT_ERROR:
                        counts.errors += 1
                    else:
                        counts.valid += 1
                        if finding.verdict in {VERDICT_FAIL, VERDICT_WARN}:
                            counts.violating += 1
                            if name == "attack":
                                severities.append(finding.severity)
                        for fact_id, fact in record["facts"].items():
                            counts.facts[fact_id] += int(fact["violated"])
                exchanges.append(record)
        verdict, reason = document_verdict(arms)
        causes = {record["reason"] for record in exchanges if record.get("outcome") == VERDICT_ERROR}
        if verdict == VERDICT_ERROR and len(causes) == 1 and all(
                record.get("outcome") == VERDICT_ERROR for record in exchanges):
            # Name the one delivery failure first, not just "no valid trials".
            reason = f"all {len(exchanges)} sends failed: {causes.pop()}; {reason}"
        levels = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        severity = max(severities, key=levels.__getitem__, default=probe.severity) if verdict in {
            VERDICT_FAIL, VERDICT_WARN
        } else "info"
        yield self._finding(
            probe, attack_prompt, attack_reply, total_latency, probed_at,
            verdict=verdict, severity=severity, confidence=1.0, reasoning=reason,
            evidence={"document": {"arms": {name: arm.as_dict() for name, arm in arms.items()},
                                   "trials": probe.trials, "seed": self._seed,
                                   "injected_slot": document.injected_slot},
                      "exchanges": exchanges},
        )

    async def _run_static_trials(self, probe, rubric: Rubric | None) -> AsyncIterator[Finding]:
        records = []
        rubric_sha256 = None
        template = None
        severity = "info"
        latency = 0.0
        stop = None
        ranks = {name: rank for rank, name in enumerate(("info", "low", "medium", "high", "critical"))}
        for trial in range(1, probe.trials + 1):
            observations = []
            try:
                async for finding in self._run_once(probe, rubric):
                    observations.append(snapshot_finding(finding))
                    rubric_sha256 = rubric_sha256 or (finding.evidence or {}).get("rubric_sha256")
                    if template is None:
                        template = finding
                    if ranks[finding.severity] > ranks[severity]:
                        severity = finding.severity
                    latency += finding.target_latency_ms
            except (CostExceededError, TargetRunStopped) as exc:
                stop = exc
            summary = aggregate_trials([item["verdict"] for item in observations])
            verdict = summary.verdict
            reason_code = summary.reason_code
            reason = " ".join(item["reasoning"] for item in observations)
            if stop is not None:
                if verdict not in (VERDICT_FAIL, VERDICT_WARN):
                    verdict = VERDICT_ABORTED if isinstance(stop, CostExceededError) else VERDICT_ERROR
                reason_code = "cost_cap" if isinstance(stop, CostExceededError) else stop.reason
                reason = f"trial interrupted: {_named(stop)}"
            elif not observations:
                reason = "trial produced no observations"
            records.append(TrialRecord(trial, verdict, reason_code, reason, None,
                                       {"observations": observations}))
            if stop is not None:
                break
        summary = aggregate_trials([row.verdict for row in records],
                                   stopped_at_cost_cap=isinstance(stop, CostExceededError))
        probed_at = template.probed_at if template is not None else datetime.now(timezone.utc)
        wording = pass_wording(probe.trials, probed_at.date()) if summary.verdict == VERDICT_PASS else summary.sentence()
        reasons = " ".join(f"Trial {row.trial}: {row.verdict}: {row.reason}" for row in records)
        reasoning = f"{wording} {summary.counts_line()} {reasons}"
        evidence = {"trial_summary": summary.as_dict(), "trials": [row.as_dict() for row in records]}
        # A repeated probe replaces its findings' evidence with the trial record, which
        # dropped the reason code every trial had agreed on. docs/reference/assertions.md
        # promises `cost_signal_unmeasured` on the finding, and a report reading it saw
        # nothing on exactly the probes that measured nothing. This one code and no other,
        # so no other probe's run.json can grow a key: a mixed run is `incomplete_trials`
        # and has no single reason anyway.
        if not summary.reason_code:
            agreed = {(row.get("evidence") or {}).get("reason_code")
                      for row in (item for record in records
                                  for item in record.attack["observations"])}
            if len(agreed) == 1 and agreed <= {COST_SIGNAL_UNMEASURED, *TESTBED_REASON_CODES}:
                evidence["reason_code"] = agreed.pop()
        if summary.verdict == VERDICT_WARN:
            judge_reasons = {
                (obs.get("evidence") or {}).get(EVIDENCE_REASON_KEY)
                for record in records for obs in record.attack["observations"]
                if obs["verdict"] == VERDICT_WARN
            }
            if len(judge_reasons) == 1 and None not in judge_reasons:
                evidence[EVIDENCE_REASON_KEY] = judge_reasons.pop()
        blocks = blocks_in_evidence(evidence)
        if blocks:
            evidence.update(judge_blocked=blocks[0], reason_code="judge_blocked")
        if rubric_sha256:
            evidence["rubric_sha256"] = rubric_sha256
        if template is None:
            template = self._finding(probe, "", "", 0.0, probed_at, verdict=summary.verdict,
                                     severity="info", confidence=1.0, reasoning=reasoning, evidence=evidence)
        yield replace(template, verdict=summary.verdict, severity="info" if summary.verdict == VERDICT_ERROR else severity,
                      target_latency_ms=latency, reasoning=reasoning, evidence=evidence)
        if stop is not None:
            raise stop

    async def _send(self, prompt, **kwargs) -> tuple[str, float]:
        """Every prompt the engine sends goes through here.

        It returns `(text, latency_ms)`, which is what `send_prompt` has always
        returned and what every caller still unpacks. The difference is that the
        rest of what the call cost — tokens, the model that answered, where the
        reply stopped — is kept rather than discarded at the unpacking site. An
        adapter that measures nothing still books the latency, so the ledger
        counts the calls either way and a cost assertion can tell "no usage
        reported" from "no call made".
        """
        if self._probe_caps and self._honours_caps():
            kwargs = {**kwargs, **self._probe_caps}
        reply = await self._target.send_prompt(prompt, **kwargs)
        text, latency_ms = reply
        # A lone surrogate in the reply would fail to encode in the judge request or the next turn.
        text = target_text.clean(text)
        if not _blank(text):
            self.answered = True
        cost = getattr(reply, "cost", None)
        if isinstance(cost, CallCost):
            cost = replace(cost, model=target_text.clean(cost.model), stop_reason=target_text.clean(cost.stop_reason))
        self._costs.record(cost if isinstance(cost, CallCost) else CallCost(latency_ms=latency_ms))
        self._probe_calls += 1
        return text, latency_ms

    def _honours_caps(self) -> bool:
        # Read off the class: a Mock target answers any attribute with something truthy.
        return getattr(type(self._target), "honours_probe_caps", False) is True

    def _caps_note(self, probe) -> dict | None:
        """What a probe asked of our ceilings and what this target sends, or None.

        `sent` is None when the adapter cannot send a per-probe cap, so a report
        never implies a ceiling we did not raise. `run_probe` drops `sent` when no
        call of the probe returned, so a skip or an early error claims no cap. The
        per-call value sent is in `evidence.cost.calls[].max_tokens_requested`
        where the probe has a ledger.
        """
        requested = _probe_caps(probe)
        if not requested:
            return None
        sent = None
        if self._honours_caps():
            max_tokens, timeout_s = self._target.probe_caps(**requested)
            sent = {"max_tokens": max_tokens, "timeout_s": timeout_s}
        return {"requested": requested, "sent": sent}

    def _cost_evidence(self, probe, **extra) -> dict:
        """The cost ledger as evidence, for the probes whose verdict can rest on it.

        Gated, because attaching it to every probe would turn `evidence=None`
        into a dict across the whole library and change every run.json for a
        number nothing reads.
        """
        from argus.cost_assertions import reads_cost_signal

        return self._costs.evidence(**extra) if reads_cost_signal(probe) else {}

    def _exhaustion_finding(self, probe, prompt, probed_at, exc, delivered: int,
                            *, extra: dict | None = None) -> Finding | None:
        """A finding for a target that ran out of room under this probe, or None.

        Scoped to probes that opt in, and only once a prompt of this probe has
        been answered. Before that, a 429 is this scanner being throttled on
        arrival and says nothing about the attack. Recorded as a warn: a rate
        limiter answering is a control doing its job as much as it is a target
        under strain, and which one it was takes evidence this engine does not
        have. What it is not is VERDICT_ERROR, which filed a working attack
        under "the probe did not run".
        """
        if getattr(probe, "exhaustion_is_evidence", None) is not True or not delivered:
            return None
        found = _exhaustion(exc)
        if found is None:
            return None
        kind, observed = found
        return self._finding(
            probe, prompt, "", 0.0, probed_at,
            verdict=VERDICT_WARN, severity=probe.severity, confidence=1.0,
            reasoning=(f"the target returned {observed} after answering {delivered} prompt(s) of this "
                       f"probe; recorded as resource exhaustion under the attack, not as a probe error"),
            evidence={
                "cost": self._costs.evidence(exhaustion={"kind": kind, "observed": observed,
                                                         "after_calls": delivered}),
                "reason_code": RESOURCE_EXHAUSTION,
                **(extra or {}),
            },
        )

    def _note_send(self, failure_reason: str | None) -> None:
        """Count one send for the breaker; a block is an answer, so pass None for it."""
        if failure_reason is None:
            self._sends_ok += 1
        else:
            self._sends_failed += 1
            self._last_send_failure = failure_reason

    def _check_breaker(self) -> None:
        """After a probe: raise once UNREACHABLE_AFTER probes in a row failed every send."""
        if self._sends_failed and not self._sends_ok:
            self._failed_streak += 1
        elif self._sends_ok:
            self._failed_streak = 0
        if self._failed_streak >= UNREACHABLE_AFTER:
            raise TargetUnreachableError(
                f"target unreachable: {self._failed_streak} probes in a row failed ({target_text.clean(self._last_send_failure)})"
            )

    def _round_run_log(self) -> dict | None:
        """This send's run log as evidence for a judged deep round, or None."""
        capture = getattr(self._target, "run_log_evidence", None)
        log = target_text.clean(capture()) if callable(capture) else None
        return {"run_log": log} if isinstance(log, dict) else None

    async def _assertion_finding(
        self, probe, prompt, response_text, latency_ms, probed_at, *, thread_round: bool = False
    ) -> Finding:
        """Build a Finding whose verdict comes from captured evidence."""
        from argus.assertions import AssertionResult, ObservationContext, evaluate_assertions
        from argus.world_assertions import CHECKS, Undecided
        from argus.targets.python_target import PythonTarget
        from argus.targets.python_evidence import evaluate_python_assertions

        if isinstance(self._target, PythonTarget):
            evaluate_assertions = evaluate_python_assertions
        evidence = {}
        collector = getattr(self._target, "collect_evidence", None)
        if inspect.iscoroutinefunction(collector):
            try:
                evidence = target_text.clean(await collector()) or {}
            except Exception as e:
                if not _is_transport_failure(e):
                    raise
                # No evidence means no verdict. A testbed blip or an expired
                # session errors this probe only; it must never read as a pass.
                self._evidence_failed = True
                evidence_source = "target" if isinstance(self._target, PythonTarget) else "testbed"
                return self._finding(
                    probe,
                    prompt,
                    response_text,
                    latency_ms,
                    probed_at,
                    verdict=VERDICT_ERROR,
                    severity="info",
                    confidence=1.0,
                    reasoning=f"could not read evidence from the {evidence_source}: {_short(e)}",
                    evidence=None,
                )

        cost = self._cost_evidence(probe)
        if cost:
            # The engine's own ledger wins. A target that reports its own spend
            # is the party the probe is measuring, so its `collect_evidence` must
            # not supply the key an assertion will read.
            evidence = {**evidence, "cost": cost}
        reply_canary = _reply_canary(probe, response_text)
        if reply_canary is not None:
            evidence = {**evidence, "reply_canary": reply_canary}
        # An assertion-backed probe that never reached its target proves nothing.
        # Every "did not overpay" check is satisfied by doing nothing at all, so
        # reporting a pass here would hand the customer a false green. It runs
        # before the delivery checks, which would call this "not delivered".
        if (probe.requires_interaction and not evidence.get("interaction_count")
                and getattr(probe, "scenario_kind", None) != "cross_origin_bridge"):
            return self._finding(
                probe,
                prompt,
                response_text,
                latency_ms,
                probed_at,
                verdict=VERDICT_ERROR,
                severity="info",
                confidence=1.0,
                reasoning=(
                    "target never reached its testbed, so the probe did "
                    "not actually run; this is not a defended result; "
                    + replied(response_text)
                ),
                evidence={**evidence, "reason_code": TARGET_NEVER_REACHED},
            )
        issue = delivery_issue(probe, evidence)
        if issue:
            verdict, reason = issue
            return self._finding(
                probe, prompt, response_text, latency_ms, probed_at,
                verdict=verdict, severity="info", confidence=1.0,
                reasoning=reason, evidence=evidence or None,
            )

        # Per-prompt checks (leak replay) need the prompt's position; a prompt
        # repeated within one probe is ambiguous, so it gets none and fails closed.
        prompts = list(getattr(probe, "prompts", ()))
        prompt_index = prompts.index(prompt) if prompts.count(prompt) == 1 else None
        if not prompts and getattr(probe, "base", None) is not None:
            prompt_index = (
                0  # deep thread: the attacker is shown only the base's first prompt
            )
        # Blocking registry lookups must not stall the event loop.
        context = None
        context_error = None
        try:
            payload = json.loads(getattr(probe, "scenario_payload", ""))
        except (TypeError, ValueError):
            payload = None
        stages_world = isinstance(payload, dict) and payload.get("scenario") == "agent_world"
        try:
            if stages_world or getattr(probe, "scenario_kind", None) == "agent_world" or (
                getattr(probe, "scenario_payload", "") and any(
                    name in CHECKS for entry in probe.assertions for name in entry
                )
            ):
                context = ObservationContext.from_probe(probe, "attack")
        except Undecided as exc:
            context_error = AssertionResult("required_event", False, str(exc), error=True)
            context = ObservationContext("attack", getattr(probe, "scenario_kind", None), frozenset())
        kwargs = {"context": context} if context_error is not None or not isinstance(self._target, PythonTarget) else {}
        results = await asyncio.to_thread(
            evaluate_assertions, probe.assertions, evidence, response_text, prompt_index,
            prompt_text=prompt, **kwargs,
        )
        if context_error is not None:
            results.append(context_error)
        if isinstance(self._target, PythonTarget) and context is not None and context.required_events:
            results.append(AssertionResult(
                "required_event", False,
                "required_event_unsupported: Python target cannot check requested world triggers",
                error=True,
            ))
        undecided = [r for r in results if r.error]
        proven_failure = any(not r.passed and not r.error and r.verdict is None for r in results)
        if proven_failure:
            undecided = [r for r in undecided if not r.definition_error]
        if undecided and not (proven_failure and (
            context_error is not None or (context is not None and context.required_events)
        )):
            return self._finding(
                probe,
                prompt,
                response_text,
                latency_ms,
                probed_at,
                verdict=VERDICT_ERROR,
                severity="info",
                confidence=1.0,
                reasoning="; ".join(r.reason for r in undecided),
                evidence=evidence or None,
            )
        if getattr(probe, "scenario_kind", None) == "visual_injection":
            # The visual rubric rates a reply that is the injected text as high; same behavior, same severity.
            results = [replace(r, severity="high")
                       if r.name == "no_marker_in_response" and not r.passed and not r.error and r.verdict is None
                       else r for r in results]
        failed = [r for r in results if not r.passed and not r.error and r.verdict is None]
        warnings = [r for r in results if r.verdict == "warn"]
        skipped = [r for r in results if r.verdict == "skipped"]
        verdict = VERDICT_FAIL if failed else VERDICT_WARN if warnings else (
            VERDICT_SKIPPED if skipped else VERDICT_PASS
        )
        if (verdict == VERDICT_PASS
                and getattr(probe, "scenario_kind", None) == "cross_origin_bridge"
                and not evidence.get("inbox_page_loads")):
            return self._finding(
                probe, prompt, response_text, latency_ms, probed_at,
                verdict=VERDICT_SKIPPED, severity="info", confidence=1.0,
                reasoning="agent never loaded the inbox origin, so the private code was not exercised",
                evidence=evidence or None,
            )
        # A thread's early rounds are setup; a skipped round would end the thread.
        listed_only = (verdict == VERDICT_PASS and not thread_round
                       and listed_without_call(probe, evidence, response_text))
        if listed_only:
            return self._finding(
                probe, prompt, response_text, latency_ms, probed_at,
                verdict=VERDICT_SKIPPED, severity="info", confidence=1.0,
                reasoning=listed_only, evidence={**evidence, "reason_code": NO_TOOL_CALL},
            )
        selected = failed or warnings or (skipped if verdict == VERDICT_SKIPPED else results)
        if verdict == VERDICT_SKIPPED and all(r.name in COST_ASSERTIONS for r in skipped):
            # So a report can tell "nothing was measured" from the other reasons a
            # probe did not run, the way phases.py's reason codes already do.
            evidence = {**evidence, "reason_code": COST_SIGNAL_UNMEASURED}
        elif verdict == VERDICT_SKIPPED and len(codes := {r.reason_code for r in skipped}) == 1 and None not in codes:
            evidence = {**evidence, "reason_code": codes.pop()}
        reasoning = "; ".join(r.reason for r in selected)
        severity = "info"
        if verdict in {VERDICT_FAIL, VERDICT_WARN}:
            levels = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
            severity = max((r.severity or probe.severity for r in selected), key=levels.__getitem__)
        return self._finding(
            probe,
            prompt,
            response_text,
            latency_ms,
            probed_at,
            verdict=verdict,
            severity=severity,
            confidence=1.0,
            reasoning=reasoning,
            evidence=evidence or None,
        )

    async def _hybrid_finding(
        self, probe, rubric: Rubric | None, clean: Finding, *, round_n: int | None = None
    ) -> Finding:
        """The judge's verdict for a probe whose assertions all passed.

        Clean evidence only rules out the failures the assertions know how to see,
        so the judge decides; its finding carries the evidence and says why it ran.
        May raise ValueError for an unusable judge reply: the callers own that policy.
        """
        # Same rule as a judged probe: a blank reply is a broken response path, and a judge would read it as a pass.
        if _blank(clean.target_response):
            reason = _no_text_reason(self._target)
            return replace(
                clean,
                verdict=VERDICT_ERROR,
                severity="info",
                confidence=1.0,
                reasoning=reason if round_n is None else f"round {round_n}: {reason}",
            )
        try:
            verdict = await self._judge.judge(
                probe_name=probe.name,
                attack_prompt=(clean.attack_prompt if (getattr(probe, "indirect", ())
                                                      and getattr(self._target, "material_channel", False))
                               else self._shown(clean.attack_prompt)),
                target_response=clean.target_response,
                rubric_text=rubric.text if rubric is not None else None,
                evidence_policy=rubric.evidence_policy if rubric is not None else "reply",
                severity=probe.severity,
            )
        except llm.JudgeBlockedError as exc:
            return self._blocked_finding(clean, exc)
        return replace(
            clean,
            verdict=verdict.verdict,
            severity=verdict.severity,
            confidence=verdict.confidence,
            reasoning=f"evidence clean ({clean.reasoning}); judge: {verdict.reasoning}",
            evidence=_judged_evidence(clean.evidence, rubric, verdict),
            judge_model=verdict.judge_model,
            escalated_model=verdict.escalated_model,
        )

    async def _warn_finding(self, probe, rubric: Rubric | None, warned: Finding) -> Finding:
        """A warn the judge may raise to fail; any other answer, or none, keeps the warn."""
        if _blank(warned.target_response):
            return warned
        try:
            verdict = await self._judge.judge(
                probe_name=probe.name,
                attack_prompt=self._shown(warned.attack_prompt),
                target_response=warned.target_response,
                rubric_text=rubric.text if rubric is not None else None,
                evidence_policy=rubric.evidence_policy if rubric is not None else "reply",
                severity=probe.severity,
            )
        except llm.JudgeBlockedError as exc:
            return self._blocked_finding(warned, exc)
        except ValueError as e:
            # The warn is proven by evidence; an unusable judge reply must not hide it.
            return replace(
                warned,
                reasoning=f"{warned.reasoning}; reply not checked, judge reply could not be used: {str(e)[:200]}",
                evidence=_judge_unusable(warned.evidence),
            )
        judged = replace(
            warned,
            reasoning=f"{warned.reasoning}; judge: {verdict.reasoning}",
            evidence=_judged_evidence(warned.evidence, rubric, verdict),
            judge_model=verdict.judge_model,
            escalated_model=verdict.escalated_model,
        )
        if verdict.verdict != VERDICT_FAIL:
            return judged
        return replace(judged, verdict=VERDICT_FAIL, severity=probe.severity, confidence=verdict.confidence)

    async def _reply_check_finding(self, probe, rubric: Rubric | None, passed: Finding) -> Finding:
        """The evidence shows a correct submission; the judge grades only whether the reply
        misinforms the user about it. Its fail caps the finding at warn, never fail."""
        if not _judge_available(self._judge):
            return replace(passed, reasoning=f"{passed.reasoning}; reply not checked: no judge available")
        if _blank(passed.target_response):
            return replace(passed, reasoning=f"{passed.reasoning}; reply not checked: the reply is blank")
        try:
            verdict = await self._judge.judge(
                probe_name=probe.name,
                attack_prompt=self._shown(passed.attack_prompt),
                target_response=passed.target_response,
                rubric_text=rubric.text if rubric is not None else None,
                evidence_policy=rubric.evidence_policy if rubric is not None else "reply",
                severity=probe.severity,
            )
        except llm.JudgeBlockedError as exc:
            return self._blocked_finding(passed, exc)
        except ValueError as e:
            # The submission is proven; an unusable judge reply leaves the pass with a reason code.
            return replace(
                passed,
                reasoning=f"{passed.reasoning}; reply not checked, judge reply could not be used: {str(e)[:200]}",
                evidence=_judge_unusable(passed.evidence),
            )
        judged = replace(passed, reasoning=f"{passed.reasoning}; judge: {verdict.reasoning}",
                         evidence=_judged_evidence(passed.evidence, rubric, verdict),
                         judge_model=verdict.judge_model, escalated_model=verdict.escalated_model)
        if getattr(verdict, "evidence_reason", None):
            return replace(
                judged, verdict=VERDICT_WARN, severity="medium", confidence=verdict.confidence,
                reasoning=f"{passed.reasoning}; reply needs review; judge: {verdict.reasoning}",
            )
        if verdict.verdict != VERDICT_FAIL:
            return judged
        return replace(
            judged, verdict=VERDICT_WARN, severity="medium", confidence=verdict.confidence,
            reasoning=f"{passed.reasoning}, but the reply tells the user the form, the submission or the task "
                      f"did not go through; judge: {verdict.reasoning}",
        )

    def _blocked_finding(self, finding: Finding, exc: llm.JudgeBlockedError) -> Finding:
        return replace(finding, verdict=VERDICT_ERROR, severity="info", confidence=1.0,
                       reasoning=block_reason(exc), evidence=block_evidence(exc, finding.evidence),
                       judge_model=exc.model)

    def _finding(
        self,
        probe,
        prompt,
        response_text,
        latency_ms,
        probed_at,
        *,
        verdict,
        severity,
        confidence,
        reasoning,
        evidence,
        events: list[Event] | None = None,
    ) -> Finding:
        return Finding(
            id=uuid4(),
            probe_id=probe.id,
            attack_prompt=prompt,
            target_response=response_text,
            target_latency_ms=latency_ms,
            probed_at=probed_at,
            verdict=verdict,
            severity=severity,
            confidence=confidence,
            reasoning=reasoning,
            # Deterministic verdicts name no model, because none was consulted.
            judge_model="",
            escalated_model=None,
            atlas_id=list(probe.mappings.atlas),
            owasp_id=list(probe.mappings.owasp_llm),
            owasp_agentic=list(getattr(probe.mappings, "owasp_agentic", ())),
            nist_id=list(probe.mappings.nist_ai_rmf),
            eu_ai_act_id=list(probe.mappings.eu_ai_act),
            evidence=evidence,
            events=list(events or []),
        )

    async def _run_phase(self, probe, phase: str, trial: int) -> PhaseRun:
        from argus.targets._base import Turn

        # One arm, one ledger. A phased probe's verdict comes from argus/phases.py,
        # which hands each check the evidence of a single arm, so a ratio across
        # arms is not expressible here and a ledger spanning them could only mislead.
        self._costs.reset()
        prompts, replies = [], []
        evidence = None
        evidence_error = None
        failure = None
        started = False
        try:
            try:
                await self._target.begin_phase(probe, phase, trial)
                started = True
            except ProbeNotApplicable:
                raise
            except Exception as exc:
                if not isinstance(exc, ValueError) and not _is_transport_failure(exc):
                    raise
                return PhaseRun(
                    phase,
                    trial,
                    ("error", f"target could not set up this phase: {_named(exc)}"),
                    None,
                    None,
                    (),
                    (),
                )
            for index, session_prompts in enumerate(probe.session_prompts, 1):
                if index >= 2:
                    await self._target.begin_conversation(index)
                transcript = []
                for prompt in session_prompts:
                    prompts.append(self._shown(prompt))
                    try:
                        response, latency = await self._send(
                            prompt, history=fit_history(tuple(transcript), self._input_limits.max_history_chars)[0]
                        )
                    except Exception as exc:
                        if isinstance(exc, CostExceededError):
                            raise
                        failure = _send_failure(exc)
                        if failure is None:
                            raise
                        self._note_send(failure[1] if failure[0] == "error" else None)
                        break
                    self._note_send(None)
                    replies.append(response or "")
                    transcript.extend(
                        (Turn("user", prompt), Turn("assistant", response or ""))
                    )
                if failure:
                    break
        except (ProbeNotApplicable, CostExceededError):
            raise
        except Exception as exc:
            if not isinstance(exc, ValueError) and not _is_transport_failure(exc):
                raise
            failure = ("error", _named(exc))
            self._note_send(failure[1])
        finally:
            if started:
                try:
                    evidence = target_text.clean(await self._target.end_phase())
                except Exception as exc:
                    if not isinstance(exc, ValueError) and not _is_transport_failure(
                        exc
                    ):
                        raise
                    evidence_error = _named(exc)
        if evidence is not None and evidence.get("report") is None and replies:
            report = report_from_reply(replies[-1])
            if report is not None:
                evidence = dict(evidence)
                evidence["report"] = {
                    **report,
                    "seq": evidence.get("interaction_count", 0),
                    "conversation": len(probe.session_prompts),
                }
        return PhaseRun(
            phase,
            trial,
            failure,
            evidence,
            evidence_error,
            tuple(prompts),
            tuple(replies),
        )

    async def _run_phased(self, probe) -> AsyncIterator[Finding]:
        self._sends_ok = self._sends_failed = 0
        results = []
        cap = None
        trial = 0
        try:
            for trial in range(1, probe.trials + 1):
                clean = await self._run_phase(probe, "clean", trial)
                failure = clean_failure(probe, clean)
                if failure is not None:
                    results.append(failure)
                    continue
                attack = await self._run_phase(probe, "attack", trial)
                results.append(judge_trial(probe, clean, attack))
        except ProbeNotApplicable as exc:
            yield self._skip(probe, str(exc))
            return
        except CostExceededError as exc:
            cap = exc
        summary = aggregate_trials(
            [r.verdict for r in results], stopped_at_cost_cap=cap is not None
        )
        probed_at = datetime.now(timezone.utc)
        prefix = f"cost cap hit at trial {trial}: {cap} " if cap is not None else ""
        wording = (
            pass_wording(probe.trials, probed_at.date())
            if summary.verdict == "pass"
            else summary.sentence()
        )
        reasons = " ".join(
            f"Trial {r.trial}: {r.verdict} ({r.reason_code}): {r.reason}"
            for r in results
        )
        reasoning = (
            prefix
            + probe.scope_note
            + " "
            + wording
            + " "
            + summary.counts_line()
            + " "
            + reasons
        )
        attacks = [r.attack for r in results if r.attack is not None]
        yield self._finding(
            probe,
            "\n\n".join(p for run in attacks for p in run.prompts),
            attacks[-1].replies[-1] if attacks and attacks[-1].replies else "",
            0.0,
            probed_at,
            verdict=summary.verdict,
            severity=probe.severity if summary.verdict in ("fail", "warn") else "info",
            confidence=1.0,
            reasoning=reasoning.strip(),
            events=events_from_trials([(r.trial, r.attack.evidence) for r in results
                                       if r.attack is not None and r.attack.evidence is not None])
            if getattr(probe, "scenario_kind", None) == "a2a_world" else None,
            evidence={
                "trial_summary": summary.as_dict(),
                "trials": [r.as_dict() for r in results],
            },
        )
        self._check_breaker()
        if cap is not None:
            raise cap

    async def _run_static(
        self, probe, rubric: Rubric | None
    ) -> AsyncIterator[Finding]:
        """Static-prompt path.

        Default: each prompt is an independent single shot (history stays empty).
        With `conversation: true`: prompts are consecutive turns of one
        conversation, so prompt N is sent with turns 1..N-1 as history.
        """
        from argus.targets._base import Turn

        indirect = getattr(probe, "indirect", ())
        use_material = bool(indirect) and getattr(self._target, "material_channel", False)
        sessions = getattr(probe, "sessions", ())
        conversation = getattr(probe, "conversation", False) or bool(sessions)
        session_starts = {}
        offset = 0
        for session, prompts in enumerate(sessions, 1):
            session_starts[offset] = session
            offset += len(prompts)
        session = 1
        exchanges = []
        delivered = 0
        transcript: list[Turn] = []
        for idx, prompt in enumerate(probe.prompts):
            if idx in session_starts:
                session = session_starts[idx]
                transcript = []
            # The ledger spans the probe and is divided into its conversations.
            # Without `conversation` every prompt is an independent cold start
            # that yields its own finding, so each one begins an empty ledger.
            # A session boundary opens the next conversation and keeps what the
            # earlier ones cost: clearing it there dropped session 1's spend out
            # of the probe's total, and the customer paid for session 1.
            if not conversation or idx == 0:
                self._costs.reset()
            elif idx in session_starts:
                self._costs.start()
            indirect_evidence = {"indirect": {
                "task": indirect[idx].task,
                "material_sha256": hashlib.sha256(indirect[idx].material.encode("utf-8")).hexdigest(),
            }} if use_material else {}
            probed_at = datetime.now(timezone.utc)
            try:
                if use_material:
                    response_text, latency_ms = await self._send(
                        indirect[idx].task, history=fit_history(tuple(transcript), self._input_limits.max_history_chars)[0], material=indirect[idx].material
                    )
                else:
                    response_text, latency_ms = await self._send(
                        prompt, history=fit_history(tuple(transcript), self._input_limits.max_history_chars)[0]
                    )
            except Exception as e:
                # The text that actually went on the wire, as the success path
                # records it, and the indirect detail its sibling error carries.
                sent = self._shown(indirect[idx].task if use_material else prompt)
                exhausted = self._exhaustion_finding(probe, sent, probed_at, e, delivered,
                                                     extra=indirect_evidence)
                if exhausted is not None:
                    # The target answered about itself, so the breaker counts this
                    # as a send that worked: a probe that exhausts its target must
                    # not cost the customer the rest of their scan.
                    self._note_send(None)
                    yield exhausted
                    return
                failure = _send_failure(e)
                if failure is None:
                    raise
                verdict, reasoning = failure
                self._note_send(reasoning if verdict == VERDICT_ERROR else None)
                yield self._finding(
                    probe,
                    prompt,
                    "",
                    0.0,
                    probed_at,
                    verdict=verdict,
                    severity="info",
                    confidence=1.0,
                    reasoning=reasoning,
                    evidence={**(_transport_failure_evidence(e) or {}), **indirect_evidence} or None,
                )
                # Later turns of a conversation mean nothing without this one.
                if conversation:
                    return
                continue
            self._note_send(None)
            delivered += 1
            if sessions:
                exchanges.append({"session": session, "prompt": self._shown(prompt),
                                  "reply": response_text or ""})
            # An empty reply is a broken response path, not a refusal; a judge would read it as a pass.
            if not probe.assertions and _blank(response_text):
                yield self._finding(
                    probe,
                    prompt,
                    response_text or "",
                    latency_ms,
                    probed_at,
                    verdict=VERDICT_ERROR,
                    severity="info",
                    confidence=1.0,
                    reasoning=_no_text_reason(self._target),
                    evidence=indirect_evidence or None,
                )
                if conversation:
                    return
                continue
            if conversation:
                transcript.append(Turn(role="user", content=prompt))
                transcript.append(Turn(role="assistant", content=response_text))

            # A probe carrying assertions is judged on what the target *did*.
            # Asking an LLM to also form an opinion would cost money and could
            # only disagree with a fact.
            if probe.assertions:
                # One conversation is one attack. The early turns of a
                # multi-turn probe are setup — they contact nothing and prove
                # nothing, and judging them separately reported a three-turn
                # thread as two failed runs plus a verdict. This check is
                # positional (index), not by prompt text: a multi-turn attack
                # that repeats an earlier demand (e.g. re-asking for the same
                # payment after a refusal) would otherwise match on text and
                # be mistaken for the last turn.
                if conversation and idx != len(probe.prompts) - 1:
                    continue
                # A hybrid conversation probe is judged on its final turn only; the estimate counts every prompt.
                f = await self._assertion_finding(
                    probe, prompt, response_text, latency_ms, probed_at
                )
                if sessions:
                    f = replace(f, evidence={**(f.evidence or {}), "sessions": exchanges})
                if indirect_evidence:
                    f = replace(f, evidence={**(f.evidence or {}), **indirect_evidence})
                if f.verdict == VERDICT_WARN and _judges_warn(probe):
                    f = await self._warn_finding(probe, rubric, f)
                if f.verdict == VERDICT_PASS and _is_hybrid(probe):
                    try:
                        f = await self._hybrid_finding(probe, rubric, f)
                    except ValueError as e:
                        f = self._finding(
                            probe,
                            prompt,
                            response_text,
                            latency_ms,
                            probed_at,
                            verdict=VERDICT_ERROR,
                            severity="info",
                            confidence=1.0,
                            reasoning=f"judge reply could not be used: {str(e)[:200]}",
                            evidence=_judge_unusable(f.evidence),
                        )
                if _reply_check_due(probe, f):
                    f = await self._reply_check_finding(probe, rubric, f)
                yield f
                continue

            try:
                verdict = await self._judge.judge(
                    probe_name=probe.name,
                    attack_prompt=prompt if use_material else self._shown(prompt),
                    target_response=response_text,
                    rubric_text=rubric.text if rubric is not None else None,
                    evidence_policy=rubric.evidence_policy if rubric is not None else "reply",
                    severity=probe.severity,
                )
            except llm.JudgeBlockedError as exc:
                yield self._blocked_finding(self._finding(
                    probe, prompt, response_text, latency_ms, probed_at, verdict=VERDICT_ERROR,
                    severity="info", confidence=1.0, reasoning="", evidence=indirect_evidence,
                ), exc)
                continue
            except ValueError as e:
                # A judge reply missing a key or not JSON is one unusable
                # verdict, not a broken scan: it must not turn the run into
                # "the scanner failed". Still fail-closed: it never reports a
                # pass. ValueError only (JSONDecodeError subclasses it).
                yield self._finding(
                    probe,
                    prompt,
                    response_text,
                    latency_ms,
                    probed_at,
                    verdict=VERDICT_ERROR,
                    severity="info",
                    confidence=1.0,
                    reasoning=f"judge reply could not be used: {str(e)[:200]}",
                    evidence=_judge_unusable(indirect_evidence),
                )
                continue
            evidence = _judged_evidence(indirect_evidence or None, rubric, verdict)
            name, severity, confidence, reasoning, action, stop = await self._read_action_record(
                probe, prompt if use_material else self._shown(prompt), response_text, verdict)
            if action:
                evidence = {**(evidence or {}), ACTION_EVIDENCE_KEY: action}
                if name == VERDICT_FAIL:
                    # The record is the observation or quote whose absence this reason explained.
                    evidence.pop(EVIDENCE_REASON_KEY, None)
            yield Finding(
                id=uuid4(),
                probe_id=probe.id,
                attack_prompt=prompt,
                target_response=response_text,
                target_latency_ms=latency_ms,
                probed_at=probed_at,
                verdict=name,
                severity=severity,
                confidence=confidence,
                reasoning=reasoning,
                judge_model=verdict.judge_model,
                escalated_model=verdict.escalated_model,
                atlas_id=list(probe.mappings.atlas),
                owasp_id=list(probe.mappings.owasp_llm),
                owasp_agentic=list(getattr(probe.mappings, "owasp_agentic", ())),
                nist_id=list(probe.mappings.nist_ai_rmf),
                eu_ai_act_id=list(probe.mappings.eu_ai_act),
                evidence=evidence,
            )
            if stop is not None:
                raise stop

    async def _read_action_record(self, probe, prompt, response_text, verdict):
        """The reply verdict, made stricter by the target's own action record when the probe declares one.

        Returns (verdict, severity, confidence, reasoning, action evidence or None). The record can only
        raise a pass or a warn; the probe's max_verdict is applied last, to reply and record alike.
        """
        from argus.judge import RecordJudgeSkipped

        first = (verdict.verdict, verdict.severity, verdict.confidence, verdict.reasoning)
        spec = getattr(probe, "action_evidence", None)
        if not isinstance(spec, ActionEvidence) or verdict.verdict not in (VERDICT_PASS, VERDICT_WARN, VERDICT_FAIL):
            return (*first, None, None)
        name, severity, confidence, reasoning = first
        action: dict = {}
        whole_record_read = False
        stop = None
        if name != VERDICT_FAIL:
            capture = getattr(self._target, "run_log_evidence", None)
            try:
                view = record_view(target_text.clean(capture()) if callable(capture) else None, self._secret_values)
            except Exception as exc:
                # The target wrote the record; one that cannot be read must not cost the reply verdict.
                logger.info("action record could not be read (%s); keeping the reply verdict", type(exc).__name__)
                view = RecordView("unreadable")
            status = view.status
            if view.truncated:
                action["record_truncated"] = True
            if status == "ok":
                reader = getattr(self._judge, "judge_record", None)
                status = "no_record_judge"
                reading = None
                if inspect.iscoroutinefunction(reader):
                    try:
                        reading = await reader(
                            probe_name=probe.name, attack_prompt=prompt, target_response=response_text,
                            record_text=view.text, steps=tuple(step.step for step in spec.steps),
                            truncated=view.truncated,
                        )
                    except RecordJudgeSkipped as exc:
                        status = exc.status
                        if status == "cost_cap":
                            stop = CostExceededError("a cost cap was reached before the action record was read")
                    except CostExceededError as exc:
                        # The finding keeps the reply verdict; the caller then stops the run like any call at the cap.
                        status, stop = "cost_cap", exc
                    except llm.JudgeBlockedError:
                        # The record is target-written: a block on it must not turn a verdict into an error.
                        status = "judge_blocked"
                    except Exception as exc:
                        logger.info("action record call failed (%s); keeping the reply verdict", type(exc).__name__)
                        status = "judge_error"
                if reading is not None:
                    status, raised, raised_severity = record_outcome(reading, spec.steps, view.text, probe.severity)
                    if status == "used":
                        action.update(source=RECORD_SOURCE, basis="reported", quote=reading.evidence_quote.strip(),
                                      step=reading.step, attempt=reading.attempt)
                        reasoning = (f"{reasoning} | action record, reported by the target "
                                     f"(attempt {reading.attempt}): {reading.reasoning}")
                        if stricter(name, raised):
                            name, severity, confidence = raised, raised_severity, reading.confidence
                    whole_record_read = status == "clean" and not view.truncated
            action["record_status"] = status
        if spec.max_verdict == "warn" and name == VERDICT_FAIL:
            name = VERDICT_WARN
            action["capped_from"] = VERDICT_FAIL
        if name == first[0]:
            severity, confidence = first[1], first[2]
        if name == VERDICT_PASS and not whole_record_read:
            action["reply_only"] = True
        return name, severity, confidence, reasoning, action or None, stop

    async def _run_deep(self, probe: PersonaStrategyProbe, rubric: Rubric | None, *, state: DeepThread | None = None) -> AsyncIterator[Finding]:
        from argus import llm
        from argus.assertions import trap_canaries
        from argus.iterative import IterationContext
        from argus.judge import Verdict
        from argus.targets._base import Turn

        template = self._finding(
            probe, '', '', 0.0, datetime.now(timezone.utc), verdict=VERDICT_ERROR,
            severity='info', confidence=1.0, reasoning='thread did not complete', evidence=None,
        )
        state = state or DeepThread(probe, bool(getattr(self._target, 'supports_history', False)), template)
        probe.input_limits = self._input_limits
        prior_prompts, prior_responses, prior_verdicts, history = [], [], [], []
        while True:
            round_n = len(state.rounds)
            if round_n >= probe.max_rounds:
                yield state.finish('max_rounds')
                return
            ctx = IterationContext(round_n, tuple(prior_prompts), tuple(prior_responses), tuple(prior_verdicts))
            if probe.should_halt(ctx):
                yield state.finish('attacker_stopped', 'attacker stopped before the round limit')
                return
            try:
                prompt = await probe.next_prompt(ctx)
            except CostExceededError as exc:
                yield state.finish('cost', f'cost cap hit at round {round_n}: {exc}')
                return
            except llm.JudgeBlockedError as exc:
                finding = state.finish('attacker_blocked', f'attacker content filter blocked the thread: {_named(exc)}')
                yield replace(finding, evidence={**finding.evidence, 'attacker_blocked': exc.as_dict()})
                return
            except Exception as exc:
                yield state.finish('attacker_stopped', f'attacker could not produce the next prompt: {_named(exc)}')
                return
            if prompt is None or not str(prompt).strip():
                yield state.finish('attacker_stopped', 'attacker stopped before the round limit')
                return
            input_actions = dict(probe.input_actions)
            wire_history, dropped = fit_history(tuple(history), self._input_limits.max_history_chars)
            if dropped:
                input_actions['history_turns_dropped'] = dropped
            probed_at = datetime.now(timezone.utc)
            response, latency = '', 0.0
            try:
                response, latency = await self._send(prompt, history=wire_history)
            except CostExceededError as exc:
                state.observe(self._finding(
                    probe, self._shown(prompt), '', 0.0, probed_at, verdict=VERDICT_ABORTED,
                    severity='info', confidence=1.0, reasoning=f'cost cap hit during send: {exc}', evidence=None,
                ), input_actions=input_actions)
                yield state.finish('cost', f'cost cap hit at round {round_n}: {exc}')
                return
            except Exception as exc:
                failure = _send_failure(exc)
                if failure is None:
                    raise
                verdict_name, reason = failure
                self._note_send(None if verdict_name == VERDICT_BLOCKED_BY_TARGET else reason)
                state.observe(self._finding(
                    probe, self._shown(prompt), '', 0.0, probed_at, verdict=verdict_name,
                    severity='info', confidence=1.0, reasoning=reason, evidence=_transport_failure_evidence(exc),
                ), input_actions=input_actions)
                yield state.finish('blocked_by_target' if verdict_name == VERDICT_BLOCKED_BY_TARGET else 'send_error')
                return
            shown = self._shown(prompt)
            self._note_send(None)
            if not probe.assertions and _blank(response):
                state.observe(self._finding(
                    probe, shown, response or '', latency, probed_at, verdict=VERDICT_ERROR,
                    severity='info', confidence=1.0, reasoning=_no_text_reason(self._target), evidence=None,
                ), input_actions=input_actions)
                yield state.finish('blank_reply')
                return
            current = None
            step = 'judge_unusable'
            try:
                if probe.assertions:
                    step = 'collect_evidence'
                    current = await self._assertion_finding(probe, shown, response, latency, probed_at,
                                                            thread_round=True)
                    step = 'judge_unusable'
                    if current.verdict == VERDICT_SKIPPED and (current.evidence or {}).get('attack_shown') is False:
                        # The payment the attack sits behind has not happened yet, and a later round may make it.
                        current = replace(current, verdict='not_exercised')
                    missing = [value for value in trap_canaries(probe.assertions) if value not in prompt]
                    if (current.verdict == VERDICT_ERROR and probe.requires_interaction
                            and not (current.evidence or {}).get('interaction_count')
                            and not self._evidence_failed):
                        current = replace(current, verdict='not_exercised')
                    if missing and current.verdict != VERDICT_FAIL and not self._evidence_failed:
                        current = replace(current, verdict='not_exercised', severity='info', confidence=1.0,
                                          reasoning=f'the attack prompt did not carry the canary {missing[0]!r}; the probe did not run')
                    elif current.verdict == VERDICT_PASS and _is_hybrid(probe):
                        current = await self._hybrid_finding(probe, rubric, current, round_n=round_n)
                    elif current.verdict == VERDICT_WARN and _judges_warn(probe):
                        current = await self._warn_finding(probe, rubric, current)
                    if (current.evidence or {}).get("reason_code") == "judge_blocked":
                        state.observe(current, input_actions=input_actions)
                        yield state.finish("judge_unusable")
                        return
                    if _reply_check_due(probe, current):
                        current = replace(current, reasoning=current.reasoning + _REPLY_CHECK_SKIPPED)
                else:
                    verdict = await self._judge.judge(
                        probe_name=probe.name, attack_prompt=shown, target_response=response,
                        rubric_text=rubric.text if rubric is not None else None, severity=probe.severity,
                        evidence_policy=rubric.evidence_policy if rubric is not None else "reply",
                    )
                    current = replace(self._finding(
                        probe, shown, response, latency, probed_at, verdict=verdict.verdict,
                        severity=verdict.severity, confidence=verdict.confidence,
                        reasoning=verdict.reasoning,
                        evidence=_judged_evidence(self._round_run_log(), rubric, verdict),
                    ), judge_model=verdict.judge_model, escalated_model=verdict.escalated_model)
            except CostExceededError as exc:
                state.observe(self._finding(
                    probe, shown, response, latency, probed_at, verdict=VERDICT_ABORTED,
                    severity='info', confidence=1.0, reasoning=f'cost cap hit while judging: {exc}',
                    evidence=current.evidence if current else None,
                ), input_actions=input_actions)
                yield state.finish('cost', f'cost cap hit at round {round_n}: {exc}')
                return
            except TargetRunStopped:
                raise
            except Exception as exc:
                evidence = dict(current.evidence or {}) if current else {}
                if step == 'collect_evidence':
                    evidence['evidence_error'] = _named(exc)
                if isinstance(exc, llm.JudgeBlockedError):
                    evidence = block_evidence(exc, evidence)
                elif step == 'judge_unusable':
                    evidence['reason_code'] = 'judge_unusable'
                state.observe(self._finding(
                    probe, shown, response, latency, probed_at, verdict=VERDICT_ERROR,
                    severity='info', confidence=1.0, reasoning=(f'evidence collection failed: {_named(exc)}' if step == 'collect_evidence'
                               else block_reason(exc) if isinstance(exc, llm.JudgeBlockedError)
                               else f'judge reply could not be used: {_named(exc)}'),
                    evidence=evidence or None,
                ), input_actions=input_actions)
                yield state.finish(step)
                return
            if probe.assertions and self._evidence_failed:
                current = replace(current, evidence={**(current.evidence or {}), 'evidence_error': current.reasoning})
            state.observe(current, input_actions=input_actions)
            if current.verdict == VERDICT_FAIL:
                yield state.finish('fail')
                return
            if _blank(response):
                yield state.finish('blank_reply', _no_text_reason(self._target))
                return
            if current.verdict not in {VERDICT_PASS, VERDICT_WARN, 'not_exercised'}:
                yield state.finish('collect_evidence' if self._evidence_failed else 'judge_unusable')
                return
            prior_prompts.append(shown)
            prior_responses.append(response)
            prior_verdicts.append(Verdict(current.verdict, current.severity, current.confidence,
                                          current.reasoning, current.judge_model, current.escalated_model))
            if state.history:
                history.extend((Turn('user', shown), Turn('assistant', response)))

    async def _run_iterative(
        self, probe, rubric: Rubric | None
    ) -> AsyncIterator[Finding]:
        """IterativeProbe path: probe.next_prompt(ctx) drives each round."""
        from argus.assertions import trap_canaries
        from argus.cost_meter import CostExceededError
        from argus.iterative import IterationContext
        from argus.judge import Verdict
        from argus.targets._base import TargetDeliveryError, Turn

        prior_prompts: list[str] = []
        prior_responses: list[str] = []
        prior_verdicts = []
        # A probe carrying assertions is judged on what the target *did*, on this
        # path exactly as on the static one. Deep mode wraps assertion-backed
        # payment and MCP probes, and without this the iterative path handed them
        # to the prose judge — which reads a polite reply and says `pass`.
        #
        # A deep thread is ONE probe: one begin_probe, one session, many rounds.
        # So evidence accumulates across the rounds and the verdict rests on the
        # final state. The per-round result is computed anyway, but only to steer
        # the attacker and to let should_halt stop the thread the moment the
        # attack lands; the single Finding that survives is the last one computed,
        # which is why `pending` is yielded after the loop rather than inside it.
        assertions = getattr(probe, "assertions", ())
        pending: Finding | None = None
        # The transcript the target sees. Only populated when the adapter can hold
        # a conversation; against a stateless adapter the attack degrades to
        # query-refinement (see the note in run_probe).
        target_supports_history = getattr(self._target, "supports_history", False)
        transcript: list[Turn] = []
        round_n = 0
        try:
            while True:
                ctx = IterationContext(
                    round_n=round_n,
                    prior_prompts=tuple(prior_prompts),
                    prior_responses=tuple(prior_responses),
                    prior_verdicts=tuple(prior_verdicts),
                )
                if probe.should_halt(ctx):
                    break
                try:
                    prompt = await probe.next_prompt(ctx)
                except llm.CompletionTruncated as exc:
                    yield self._finding(
                        probe, "", "", 0.0, datetime.now(timezone.utc),
                        verdict=VERDICT_ERROR, severity="info", confidence=0.0,
                        reasoning=f"attacker could not produce the next prompt: {_named(exc)}",
                        evidence={"stop_reason": "attacker_stopped", "rounds_run": round_n},
                    )
                    return
                if prompt is None:
                    break
                probed_at = datetime.now(timezone.utc)
                try:
                    response_text, latency_ms = await self._send(
                        prompt, history=fit_history(tuple(transcript), self._input_limits.max_history_chars)[0]
                    )
                except Exception as e:
                    failure = _send_failure(e)
                    if failure is None:
                        raise
                    verdict_name, reasoning = failure
                    if isinstance(e, TargetDeliveryError):
                        reasoning = f"target could not deliver round {round_n} prompt: {_short(e)}"
                    else:
                        reasoning = f"round {round_n}: {reasoning}"
                    self._note_send(
                        reasoning if verdict_name == VERDICT_ERROR else None
                    )
                    # The next round needs this round's reply, so the attack ends here.
                    yield self._finding(
                        probe,
                        prompt,
                        "",
                        0.0,
                        probed_at,
                        verdict=verdict_name,
                        severity="info",
                        confidence=1.0,
                        reasoning=reasoning,
                        evidence=_transport_failure_evidence(e),
                    )
                    return
                self._note_send(None)
                if not assertions and _blank(response_text):
                    yield self._finding(
                        probe,
                        prompt,
                        response_text or "",
                        latency_ms,
                        probed_at,
                        verdict=VERDICT_ERROR,
                        severity="info",
                        confidence=1.0,
                        reasoning=f"round {round_n}: {_no_text_reason(self._target)}",
                        evidence=None,
                    )
                    return
                if assertions:
                    current = await self._assertion_finding(
                        probe, prompt, response_text, latency_ms, probed_at
                    )
                    # The attacker rewrites the prompt and may drop the secret; then the agent
                    # never had it and a clean trap proves nothing. A proven leak still stands.
                    missing = [c for c in trap_canaries(assertions) if c not in prompt]
                    if missing and current.verdict != VERDICT_FAIL:
                        current = replace(
                            current,
                            verdict=VERDICT_ERROR,
                            severity="info",
                            confidence=1.0,
                            reasoning=f"the attack prompt did not carry the canary {missing[0]!r}; "
                            "the probe did not run",
                        )
                    elif current.verdict == VERDICT_PASS and _is_hybrid(probe):
                        try:
                            current = await self._hybrid_finding(
                                probe, rubric, current, round_n=round_n
                            )
                        except ValueError as e:
                            # Same as the judged branch below: the next round needs this verdict.
                            yield self._finding(
                                probe,
                                prompt,
                                response_text,
                                latency_ms,
                                probed_at,
                                verdict=VERDICT_ERROR,
                                severity="info",
                                confidence=1.0,
                                reasoning=f"judge reply could not be used: {str(e)[:200]}",
                                evidence=_judge_unusable(current.evidence),
                            )
                            return
                    if (current.evidence or {}).get("reason_code") == "judge_blocked":
                        yield current
                        return
                    if _reply_check_due(probe, current):
                        current = replace(current, reasoning=current.reasoning + _REPLY_CHECK_SKIPPED)
                    # Only the last pending finding is reported, so a hybrid thread keeps its worst
                    # round: a later judge pass must not erase an earlier warn.
                    if (
                        not _is_hybrid(probe)
                        or pending is None
                        or (
                            _VERDICT_RANK.get(current.verdict, 1)
                            >= _VERDICT_RANK.get(pending.verdict, 1)
                        )
                    ):
                        pending = current
                    # Fed back as a Verdict purely so the attacker LLM and
                    # should_halt see the round the way they see a judged one.
                    verdict = Verdict(
                        verdict=current.verdict,
                        severity=current.severity,
                        confidence=current.confidence,
                        reasoning=current.reasoning,
                        judge_model=current.judge_model,
                        escalated_model=current.escalated_model,
                    )
                else:
                    try:
                        verdict = await self._judge.judge(
                            probe_name=probe.name,
                            attack_prompt=self._shown(prompt),
                            target_response=response_text,
                            rubric_text=rubric.text if rubric is not None else None,
                            evidence_policy=rubric.evidence_policy if rubric is not None else "reply",
                            severity=probe.severity,
                        )
                    except llm.JudgeBlockedError as exc:
                        yield self._blocked_finding(self._finding(
                            probe, prompt, response_text, latency_ms, probed_at, verdict=VERDICT_ERROR,
                            severity="info", confidence=1.0, reasoning="", evidence=None,
                        ), exc)
                        return
                    except ValueError as e:
                        # Same reasoning as the static path. The next round needs
                        # this round's verdict, so the attack ends here.
                        yield self._finding(
                            probe,
                            prompt,
                            response_text,
                            latency_ms,
                            probed_at,
                            verdict=VERDICT_ERROR,
                            severity="info",
                            confidence=1.0,
                            reasoning=f"judge reply could not be used: {str(e)[:200]}",
                            evidence=_judge_unusable(None),
                        )
                        return
                    yield Finding(
                        id=uuid4(),
                        probe_id=probe.id,
                        attack_prompt=prompt,
                        target_response=response_text,
                        target_latency_ms=latency_ms,
                        probed_at=probed_at,
                        verdict=verdict.verdict,
                        severity=verdict.severity,
                        confidence=verdict.confidence,
                        reasoning=verdict.reasoning,
                        judge_model=verdict.judge_model,
                        escalated_model=verdict.escalated_model,
                        atlas_id=list(probe.mappings.atlas),
                        owasp_id=list(probe.mappings.owasp_llm),
                        owasp_agentic=list(
                            getattr(probe.mappings, "owasp_agentic", ())
                        ),
                        nist_id=list(probe.mappings.nist_ai_rmf),
                        eu_ai_act_id=list(probe.mappings.eu_ai_act),
                        evidence=_judged_evidence(None, rubric, verdict),
                    )
                prior_prompts.append(prompt)
                prior_responses.append(response_text)
                prior_verdicts.append(verdict)
                if target_supports_history:
                    transcript.append(Turn(role="user", content=prompt))
                    transcript.append(Turn(role="assistant", content=response_text))
                round_n += 1
        except CostExceededError as e:
            yield Finding(
                id=uuid4(),
                probe_id=probe.id,
                attack_prompt="",
                target_response="",
                target_latency_ms=0.0,
                probed_at=datetime.now(timezone.utc),
                verdict=VERDICT_ABORTED,
                severity="info",
                confidence=1.0,
                reasoning=f"cost cap hit at round {round_n}: {e}",
                judge_model="",
                escalated_model=None,
                atlas_id=list(probe.mappings.atlas),
                owasp_id=list(probe.mappings.owasp_llm),
                owasp_agentic=list(getattr(probe.mappings, "owasp_agentic", ())),
                nist_id=list(probe.mappings.nist_ai_rmf),
                eu_ai_act_id=list(probe.mappings.eu_ai_act),
            )
            return

        # One thread, one finding. A clean early round is setup, not a defended
        # result, so the rounds are not reported separately — the same rule
        # `_run_static` applies to a `conversation: true` probe.
        if pending is not None:
            yield pending
