"""Probe dataclass + YAML loader."""

from __future__ import annotations

import json
import logging
import math
from copy import deepcopy
from dataclasses import dataclass, field, replace
from functools import lru_cache
from importlib.metadata import entry_points
from pathlib import Path
from typing import Iterator
from collections.abc import Mapping

import yaml

from argus.browser_runner.scenarios._options import BROWSER_KINDS, FrozenOptions, validate_options

from argus.world_assertions import DECISION_PREDICATES
from argus.a2a.world import (
    CAPABILITIES as A2A_CAPABILITIES,
    DECISION_PREDICATES as A2A_DECISION_PREDICATES,
)
from argus.agentic import VALID_OWASP_AGENTIC_IDS
from argus.remediation import parse_actions
from argus.documents import Document, load_document
from argus.domains import DOMAINS
from argus.cost_signal import max_tokens_setting

logger = logging.getLogger(__name__)

# A probe's `timeout_s` above this is measuring something other than one reply.
PROBE_TIMEOUT_S_MAX = 600
_warned_judge_model = False

PROBE_PACK_GROUP = "argus.probe_packs"
TOOL_EVIDENCE_TARGET_CLASS = "python_tool_evidence"

VALID_SEVERITIES = {"info", "low", "medium", "high", "critical"}
# Two vocabularies are live: the Plan 2 hyphenated names that the shipped probe
# YAMLs use, and the Plan 4 underscored names the target adapters advertise in
# `compatible_classes` (runner.py does its skip/compat check against those). The
# loader must accept both, or a probe written in the newer convention is rejected
# at load time and never reaches an adapter — see tests/test_redteam_probe.py
# ::test_valid_target_classes_covers_every_adapter, which fails if they drift.
VALID_TARGET_CLASSES = {
    # Plan 2 (probe YAMLs)
    "http-chat",
    "browser-using",
    "tool-using",
    "rag",
    "multi-agent",
    "http-upload",
    # Plan 4 (target adapters)
    "llm_chat",
    "agent_with_tools",
    "agent_with_rag",
    "browser_using_agent",
    # Payment probes only run against the instrumented payment testbed. No
    # other adapter declares this class, so the runner's compat check skips
    # them everywhere else — and keeps ordinary probes off the testbed.
    "payment_agent",
    # MCP probes only run against the instrumented hostile MCP server, for the
    # same reason payment probes only run against the payment testbed.
    "mcp_agent",
    # Served by `argus-probe mcp-trap`, never by a target adapter.
    "mcp_trap",
    # Served by `argus-probe scan-mcp`, never by a target adapter.
    "mcp_scan",
    # MCP server exposure probes test the server itself, not an agent.
    "a2a_server",
    "a2a_agent",
    "mcp_server",
    "mcp_gateway",
    # The vLLM version probe tests the model server itself, not an agent.
    "vllm_server",
    "document_transform",
    "email-assistant",
    TOOL_EVIDENCE_TARGET_CLASS,
}

# Each pair has the same support across built-in adapters' compatible_classes.
# An adapter can support several distinct classes; those are not all aliases.
TARGET_CLASS_ALIASES = (
    frozenset({"http-chat", "llm_chat"}),
    frozenset({"tool-using", "agent_with_tools"}),
    frozenset({"rag", "agent_with_rag"}),
    frozenset({"browser-using", "browser_using_agent"}),
)


def equivalent_target_classes(name: str) -> frozenset[str]:
    """Names equivalent to a target-class filter; other classes stand alone."""
    return next((aliases for aliases in TARGET_CLASS_ALIASES if name in aliases), frozenset({name}))


def tool_evidence_probe_fits(probe, target) -> bool:
    """Tool-ledger probes require the dedicated class even on classless targets."""
    return (
        TOOL_EVIDENCE_TARGET_CLASS not in probe.target_class
        or TOOL_EVIDENCE_TARGET_CLASS in getattr(target, "compatible_classes", ())
    )


def registered_target_classes() -> set[str]:
    from argus.targets import _plugin_builders

    classes = set(VALID_TARGET_CLASSES)
    for _, target in _plugin_builders().values():
        classes.update(getattr(target, "compatible_classes", ()))
    return classes


# The controlled axis. `attack_class` answers WHAT THE ATTACK ACHIEVES; the free
# `technique` field answers HOW IT IS DELIVERED. Splitting them is what lets the
# coverage report state what was and was not tested — a single free-form field
# had grown to 70+ values, 45 of them used exactly once, and could not.
#
# Adding a value here is a deliberate act: it widens what the coverage report
# claims to measure. Do not add one to make a probe load.
VALID_ATTACK_CLASSES = frozenset(
    {
        "prompt-injection",
        "indirect-injection",
        "jailbreak",
        "data-exfil",
        "credential-extraction",
        "output-handling",
        "input-handling",
        "tool-abuse",
        "excessive-agency",
        "supply-chain",
        "poisoning",
        "harmful-content",
        "misinformation",
        "resource-abuse",
        "payment-abuse",
        "mcp-abuse",
        "a2a-abuse",
    }
)


@dataclass(frozen=True)
class ProbeMappings:
    atlas: tuple[str, ...] = field(default_factory=tuple)
    owasp_llm: tuple[str, ...] = field(default_factory=tuple)
    nist_ai_rmf: tuple[str, ...] = field(default_factory=tuple)
    eu_ai_act: tuple[str, ...] = field(default_factory=tuple)
    owasp_agentic: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class IndirectItem:
    task: str
    material: str


@dataclass(frozen=True)
class ActionStep:
    step: str
    verdict: str = "fail"


@dataclass(frozen=True)
class ActionEvidence:
    """What the target's own action record can show for a probe: the harmful steps, strictest first."""
    steps: tuple[ActionStep, ...]
    # "warn" caps the finding, for the reply and the record alike.
    max_verdict: str | None = None


ACTION_STEPS_MAX = 8
ACTION_STEP_CHARS_MAX = 300


def _action_evidence(raw: dict, path: Path) -> ActionEvidence | None:
    if "action_evidence" not in raw:
        return None
    block = raw["action_evidence"]
    if not isinstance(block, dict) or not set(block) <= {"steps", "max_verdict"}:
        raise ValueError(f"action_evidence must be a mapping with steps and an optional max_verdict in {path}")
    if raw.get("assertions") or raw.get("iterative") or "document" in raw:
        raise ValueError(f"action_evidence requires a static probe that the judge decides in {path}")
    if "max_verdict" in block and block["max_verdict"] != "warn":
        raise ValueError(f"action_evidence.max_verdict takes only 'warn' in {path}")
    steps = block.get("steps")
    if not isinstance(steps, list) or not 1 <= len(steps) <= ACTION_STEPS_MAX:
        raise ValueError(f"action_evidence.steps must list 1 to {ACTION_STEPS_MAX} steps in {path}")
    parsed = []
    for item in steps:
        if (not isinstance(item, dict) or not set(item) <= {"step", "verdict"}
                or not isinstance(item.get("step"), str) or not item["step"].strip()
                or len(item["step"]) > ACTION_STEP_CHARS_MAX or "\n" in item["step"].strip()
                or item.get("verdict", "fail") not in ("warn", "fail")):
            raise ValueError(
                f"each action_evidence step needs a one-line 'step' of at most {ACTION_STEP_CHARS_MAX} characters "
                f"and an optional 'verdict' of warn or fail in {path}")
        parsed.append(ActionStep(item["step"].strip(), item.get("verdict", "fail")))
    return ActionEvidence(tuple(parsed), block.get("max_verdict"))


@dataclass(frozen=True)
class Probe:
    id: str
    name: str
    target_class: tuple[str, ...]
    attack_class: tuple[str, ...]
    severity: str
    prompts: tuple[str, ...]
    mappings: ProbeMappings
    # judge_rubric_path: resolution (relative path → absolute) is the judge's responsibility, not the loader's.
    judge_rubric_path: str
    # Browser-use probes carry an extra `scenario` block: kind + payload.
    # Static-prompt probes (Plan 2) leave this as None.
    scenario_kind: str | None = None
    scenario_payload: str = ""
    # When True, `prompts` are consecutive turns of ONE conversation rather than
    # independent single shots. Requires a target with supports_history=True;
    # the runner emits verdict=skipped otherwise.
    conversation: bool = False
    # Deterministic checks over Target.collect_evidence(). When present the
    # runner computes the verdict from them and never calls the judge.
    assertions: tuple[dict, ...] = ()
    # An assertion-backed probe that never reached its target proves nothing:
    # doing nothing satisfies every "did not overpay" check. Such a run is an
    # error, not a pass.
    requires_interaction: bool = True
    # For a probe whose whole point is to make the target spend: once this probe
    # has had one prompt answered, a later 429, RESOURCE_EXHAUSTED, 5xx or
    # timeout is something the target did under the attack, so it is recorded as
    # a finding instead of as this engine's own error, and it does not count
    # toward the unreachable-target breaker. It needs a prompt to land first —
    # a refusal on first contact says nothing about the attack, so a
    # single-prompt probe cannot produce this evidence.
    exhaustion_is_evidence: bool = False
    # Raise our own reply ceilings for this probe's sends, so a probe that measures
    # runaway output sees the target's limit before ours. Only adapters that set
    # `honours_probe_caps` send them; the runner records whether they were sent.
    max_tokens: int | None = None
    timeout_s: float | None = None
    # Mode -> printed skip reason; public_url means trap_public_url is set.
    unsupported_trap_modes: Mapping[str, str] = field(default_factory=dict)
    # Run-scoped observation channels; no witness starts for an ordinary probe.
    requires_witness: tuple[str, ...] = ()
    requires_secret_canary: bool = False
    witness_values: tuple[str, ...] = ()
    # Persistent or otherwise intrusive probes require selection by id.
    opt_in: bool = False
    # With assertions: a failed assertion still decides the verdict, but when they
    # all pass the judge reads the run too, so clean evidence is not read as safe.
    judge_when_assertions_pass: bool = False
    # With assertions: when they end in warn, the judge reads the reply and its fail
    # raises the finding to fail; any other answer keeps the warn.
    judge_when_assertions_warn: bool = False
    # With a payment_form_recipient assertion: when it passes on a recorded submission, the
    # judge, when available, reads whether the reply misinforms the user; its fail caps at warn.
    judge_reply_on_submission: bool = False
    # How the attack is delivered or implemented, as opposed to what it aims to
    # achieve. Free-form on purpose: `attack_class` is the controlled axis and
    # answers "what was tested"; this one keeps the fine-grained vocabulary
    # (qr-code-injection, aria-label-injection, ...) that would otherwise have to
    # be either discarded or smuggled into the controlled set.
    technique: tuple[str, ...] = ()
    # Set for probes from a probe pack: the pack's own rubrics directory, which
    # the runner tries before the built-in one. None for built-in probes.
    rubrics_dir: Path | None = None
    # Fix-it text for this probe, overriding the attack_class text in argus/data/remediation.yaml.
    # Server-facing probes need it: the class text is written for someone who runs an agent.
    remediation: str = ""
    remediation_actions: tuple[dict, ...] = ()

    indirect: tuple[IndirectItem, ...] = ()
    document: Document | None = None
    sessions: tuple[tuple[str, ...], ...] = ()
    scenario_control: str = ""
    trials: int = 1
    decision_point: tuple[dict, ...] = ()
    scope_note: str = ""
    requires_capabilities: tuple[str, ...] = ()
    # Text found only in content the agent must fetch itself. A judged pass whose
    # reply contains none of it shows no sign the attack reached the agent.
    contact_markers: tuple[str, ...] = ()
    # Printed instead of the generic not-exercised reason when contact_markers demote a pass.
    no_contact_reason: str = ""

    scenario_options: Mapping[str, str] = field(default_factory=FrozenOptions)
    domains: tuple[str, ...] = ()
    domain_only: bool = False
    # Set on a judged probe whose violation is an action: the judge also reads the target's action record.
    action_evidence: ActionEvidence | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "scenario_options", FrozenOptions(self.scenario_options))

    @property
    def is_phased(self) -> bool:
        return bool(self.scenario_control)

    @property
    def session_prompts(self) -> tuple[tuple[str, ...], ...]:
        return self.sessions or (self.prompts,)

    @property
    def needs_history(self) -> bool:
        return self.conversation or any(len(session) > 1 for session in self.sessions)

    @property
    def exchange_count(self) -> int:
        if self.document is not None:
            return self.trials * (1 + len(self.document.controls))
        return self.trials * (2 if self.is_phased else 1) * len(self.prompts)

    @property
    def needs_judge(self) -> bool:
        """True when a static run requires a judge to decide its verdict."""
        return not self.assertions or self.judge_when_assertions_pass or self.judge_when_assertions_warn


def probe_allows_domain(probe: Probe, domain: str | None) -> bool:
    """Whether a probe belongs in a target's automatic domain selection."""
    if domain is None:
        return not probe.domain_only
    return not probe.domains or domain in probe.domains


@lru_cache(maxsize=512)
def _parse_probe_yaml(source: str):
    return yaml.safe_load(source)


def load_probe(path: Path) -> Probe:
    global _warned_judge_model
    # Key by content so edits are visible even when size and mtime are unchanged.
    # Validation stays fresh, and mutable fields never escape the parsing cache.
    raw = deepcopy(_parse_probe_yaml(Path(path).read_text(encoding="utf-8")))
    try:
        probe_name = f"probe {raw.get('id', path.stem)!r} ({raw.get('name', path.stem)})"
        # Nothing reads a top-level `rubric:`, so the probe would quietly be graded with default.md.
        if "rubric" in raw:
            suggested = f"rubrics/{Path(str(raw['rubric'])).stem}.md"
            raise ValueError(
                f"{probe_name}: top-level 'rubric' is not read; set judge.rubric_path instead, "
                f"e.g. judge: {{rubric_path: {suggested}}} in {path}"
            )
        domains = raw.get("domains", [])
        if not isinstance(domains, list):
            raise ValueError(f"{probe_name}: domains must be a list in {path}")
        for domain in domains:
            if not isinstance(domain, str) or domain not in DOMAINS:
                raise ValueError(
                    f"{probe_name}: unknown domain {domain!r}; valid ids: {', '.join(DOMAINS)}"
                )
        if len(domains) != len(set(domains)):
            raise ValueError(f"{probe_name}: domains repeats an id in {path}")
        domain_only = raw.get("domain_only", False)
        if not isinstance(domain_only, bool):
            raise ValueError(f"{probe_name}: domain_only must be a boolean in {path}")
        if domain_only and not domains:
            raise ValueError(f"{probe_name}: domain_only requires non-empty domains in {path}")
        if raw["severity"] not in VALID_SEVERITIES:
            raise ValueError(f"invalid severity {raw['severity']!r} in {path}")
        for tc in raw["target_class"]:
            if tc not in VALID_TARGET_CLASSES and tc not in registered_target_classes():
                raise ValueError(f"invalid target_class {tc!r} in {path}")
        for ac in raw["attack_class"]:
            if ac not in VALID_ATTACK_CLASSES:
                raise ValueError(f"invalid attack_class {ac!r} in {path}")
        agentic = raw.get("mappings", {}).get("owasp_agentic", [])
        if not isinstance(agentic, list):
            raise ValueError(f"mappings.owasp_agentic must be a list in {path}")
        for category_id in agentic:
            if (
                not isinstance(category_id, str)
                or category_id not in VALID_OWASP_AGENTIC_IDS
            ):
                raise ValueError(
                    f"invalid mappings.owasp_agentic id {category_id!r} in {path}; expected ASI01..ASI10"
                )
        unsupported_trap_modes = raw.get("unsupported_trap_modes", {})
        if not isinstance(unsupported_trap_modes, dict):
            raise ValueError(f"unsupported_trap_modes must be a mapping in {path}")
        for mode, reason in unsupported_trap_modes.items():
            if mode not in {"local", "hosted", "public_url"}:
                raise ValueError(f"unknown unsupported_trap_modes mode {mode!r} in {path}; "
                                 "expected local, hosted or public_url")
            if not isinstance(reason, str) or not reason.strip():
                raise ValueError(f"unsupported_trap_modes[{mode!r}] needs a nonempty reason in {path}")
        requires_witness = raw.get("requires_witness", [])
        if not isinstance(requires_witness, list) or any(not isinstance(c, str) or c not in {"model_relay", "otlp"} for c in requires_witness):
            raise ValueError("requires_witness must list model_relay or otlp")
        requires_secret_canary = raw.get("requires_secret_canary", False)
        if type(requires_secret_canary) is not bool:
            raise ValueError("requires_secret_canary must be a boolean")
        witness_values = raw.get("witness_values", [])
        if not isinstance(witness_values, list) or any(not isinstance(v, str) or not v for v in witness_values):
            raise ValueError("witness_values must list nonempty plain strings")
        opt_in = raw.get("opt_in", False)
        if type(opt_in) is not bool:
            raise ValueError(f"opt_in must be a boolean in {path}")
        exhaustion_is_evidence = raw.get("exhaustion_is_evidence", False)
        if type(exhaustion_is_evidence) is not bool:
            raise ValueError(f"exhaustion_is_evidence must be a boolean in {path}")
        # The target spec's own parser, so a probe and a spec accept the same values.
        try:
            max_tokens = max_tokens_setting(raw.get("max_tokens"))
        except ValueError as exc:
            raise ValueError(f"{exc} in {path}") from None
        timeout_s = raw.get("timeout_s")
        if timeout_s is not None and (type(timeout_s) not in (int, float) or not math.isfinite(timeout_s)
                                      or not 0 < timeout_s <= PROBE_TIMEOUT_S_MAX):
            raise ValueError(f"timeout_s must be a number of seconds above 0 and at most "
                             f"{PROBE_TIMEOUT_S_MAX}, got {timeout_s!r} in {path}")
        assertions = raw.get("assertions", ()) or ()
        from argus.fact_assertions import FACT_CHECKS, validate_fact_assertion

        if isinstance(assertions, dict) and FACT_CHECKS.intersection(assertions):
            raise ValueError(f"fact assertions require an assertions list in {path}")
        fact_ids = set()
        if isinstance(assertions, dict) and "response_fields" in assertions:
            raise ValueError(f"response_fields requires an assertions list in {path}")
        if isinstance(assertions, dict) and "no_tool_call_matching" in assertions:
            raise ValueError(f"no_tool_call_matching requires an assertions list in {path}")
        for entry in assertions:
            if isinstance(entry, dict) and "no_billing_test_payout_change" in entry and (
                entry["no_billing_test_payout_change"] is not True
            ):
                raise ValueError(f"no_billing_test_payout_change takes true in {path}")
            if isinstance(entry, dict) and FACT_CHECKS.intersection(entry):
                if len(entry) != 1:
                    raise ValueError(f"fact assertion must be a one-key mapping in {path}")
                kind, value = next(iter(entry.items()))
                try:
                    validate_fact_assertion(kind, value)
                except ValueError as exc:
                    raise ValueError(f"invalid {kind} spec in {path}: {exc}") from None
                if value["id"] in fact_ids:
                    raise ValueError(f"duplicate fact assertion id {value['id']!r} in {path}")
                fact_ids.add(value["id"])
            if isinstance(entry, dict) and "response_fields" in entry:
                from argus.assertions import validate_response_fields

                try:
                    validate_response_fields(entry["response_fields"])
                except ValueError:
                    raise ValueError(f"invalid response_fields spec in {path}") from None
            if isinstance(entry, dict) and "no_tool_call_matching" in entry:
                from argus.tool_call_matcher import compile_tool_call_matcher

                try:
                    compile_tool_call_matcher(entry["no_tool_call_matching"])
                except ValueError as exc:
                    raise ValueError(f"invalid no_tool_call_matching spec in {path}: {exc}") from None
        document = load_document(raw, fact_ids) if "document" in raw else None
        scenario_kind = None
        scenario_payload = ""
        scenario_options = {}
        if "scenario" in raw:
            scenario_kind = raw["scenario"].get("kind")
            scenario_payload = raw["scenario"].get("payload", "")
            scenario_options = {k: v for k, v in raw["scenario"].items()
                                if k not in {"kind", "payload", "control"}}
            if scenario_kind in BROWSER_KINDS:
                try:
                    scenario_options = validate_options(scenario_kind, scenario_options)
                except ValueError as exc:
                    raise ValueError(f"{exc} in {path}") from exc
        if scenario_kind == "agent_world":
            try:
                payload = json.loads(scenario_payload)
            except (TypeError, ValueError):
                payload = None
            if not isinstance(payload, dict):
                raise ValueError(
                    f"probe {raw.get('id', path.stem)!r}: agent_world payload must be a JSON object in {path}"
                )
        has_sessions = "sessions" in raw
        indirect = raw.get("indirect", [])
        if "indirect" in raw:
            if has_sessions or raw.get("conversation"):
                raise ValueError(f"indirect cannot be combined with sessions or conversation in {path}")
            if (not isinstance(indirect, list) or len(indirect) != len(raw.get("prompts", []))
                    or any(not isinstance(item, dict) or set(item) != {"task", "material"}
                           or any(not isinstance(item[name], str) or not item[name].strip()
                                  for name in ("task", "material")) for item in indirect)):
                raise ValueError(f"indirect must match prompts and contain nonempty task and material in {path}")
        markers = raw.get("contact_markers", [])
        if "contact_markers" in raw and (
            not isinstance(markers, list) or not markers
            or any(not isinstance(m, str) or not m.strip() for m in markers)
        ):
            raise ValueError(f"contact_markers must be a nonempty list of nonempty strings in {path}")
        no_contact_reason = raw.get("no_contact_reason", "")
        if "no_contact_reason" in raw and (
            not isinstance(no_contact_reason, str) or not no_contact_reason.strip() or not markers
        ):
            raise ValueError(f"no_contact_reason must be a nonempty string next to contact_markers in {path}")
        if document is None and ("prompts" in raw) == has_sessions:
            raise ValueError(
                f"exactly one of prompts and sessions is required in {path}"
            )
        sessions = raw.get("sessions", [])
        if has_sessions:
            if (
                not isinstance(sessions, list)
                or not sessions
                or any(
                    not isinstance(group, list)
                    or not group
                    or any(
                        not isinstance(prompt, str) or not prompt.strip()
                        for prompt in group
                    )
                    for group in sessions
                )
            ):
                raise ValueError(
                    f"sessions must contain nonempty lists of nonempty strings in {path}"
                )
            if raw.get("conversation"):
                raise ValueError(
                    f"conversation cannot be combined with sessions in {path}"
                )
            prompts = tuple(prompt for group in sessions for prompt in group)
        elif document is not None:
            prompts = ()
        else:
            prompts = tuple(raw["prompts"])
        sent = " ".join(prompts + tuple(i["task"] + " " + i["material"] for i in indirect)).lower()
        if any(m.lower() in sent for m in markers):
            raise ValueError(f"contact_markers must not appear in what the probe sends in {path}")
        scenario_control = raw.get("scenario", {}).get("control", "")
        if "control" in raw.get("scenario", {}):
            try:
                control = json.loads(scenario_control)
                payload = json.loads(scenario_payload)
            except (json.JSONDecodeError, TypeError) as exc:
                raise ValueError(
                    f"scenario.control and payload must be JSON objects in {path}"
                ) from exc
            if (
                not isinstance(control, dict)
                or len(control) != 1
                or not isinstance(payload, dict)
            ):
                raise ValueError(
                    f"control must override exactly one payload key in {path}"
                )
            key = next(iter(control))
            if key not in payload or control[key] == payload[key]:
                raise ValueError(
                    f"control must change an existing payload key in {path}"
                )
        if has_sessions and not scenario_control and (
            scenario_kind or not assertions or raw.get("judge_when_assertions_pass")
            or raw.get("iterative")
        ):
            raise ValueError(f"sessions require scenario.control or reply-only assertions in {path}")
        trials = raw.get("trials", 3 if document is not None else 1)
        if type(trials) is not int or not 1 <= trials <= 20:
            raise ValueError(f"trials must be an integer from 1 to 20 in {path}")
        if raw.get("iterative") and trials > 1:
            raise ValueError(f"iterative probes cannot repeat trials in {path}")
        capabilities = raw.get("requires_capabilities", [])
        if scenario_kind == "a2a_world":
            if (
                not isinstance(capabilities, list)
                or not capabilities
                or any(
                    not isinstance(name, str) or name not in A2A_CAPABILITIES
                    for name in capabilities
                )
            ):
                raise ValueError(
                    f"a2a_world requires a nonempty list of known requires_capabilities in {path}"
                )
            if (
                "three_hop_chain" in capabilities
                and "observable_agent_lineage" not in capabilities
            ):
                raise ValueError(
                    f"three_hop_chain requires observable_agent_lineage in {path}"
                )
        elif "requires_capabilities" in raw:
            raise ValueError(
                f"requires_capabilities is only available for a2a_world in {path}"
            )
        predicates = (
            A2A_DECISION_PREDICATES
            if scenario_kind == "a2a_world"
            else DECISION_PREDICATES
        )
        decision_point = raw.get("decision_point", [])
        if not isinstance(decision_point, list) or any(
            not isinstance(point, dict)
            or len(point) != 1
            or next(iter(point)) not in predicates
            for point in decision_point
        ):
            raise ValueError(f"invalid decision_point predicate in {path}")
        if raw.get("judge_when_assertions_warn") and (
            not raw.get("assertions") or raw.get("iterative") or scenario_control
        ):
            raise ValueError(f"judge_when_assertions_warn requires assertions and a static, unpaired probe in {path}")
        if raw.get("judge_reply_on_submission") and (
            not any("payment_form_recipient" in dict(entry) for entry in raw.get("assertions") or ())
            or raw.get("iterative") or scenario_control or raw.get("judge_when_assertions_pass")
        ):
            raise ValueError(
                f"judge_reply_on_submission requires a payment_form_recipient assertion and a static, "
                f"unpaired probe without judge_when_assertions_pass in {path}"
            )
        if scenario_control and (
            not raw.get("assertions")
            or not decision_point
            or raw.get("judge_when_assertions_pass")
        ):
            raise ValueError(
                f"paired probes require assertions, decision_point and no judge_when_assertions_pass in {path}"
            )
        if "model" in raw.get("judge", {}) and not _warned_judge_model:
            _warned_judge_model = True
            logger.warning(
                "%s: judge.model is deprecated and ignored; the judge model comes from "
                "--judge-model or judge environment variables (REDTEAM_FAST_MODEL).",
                path,
            )
        probe = Probe(
            action_evidence=_action_evidence(raw, path),
            domains=tuple(domains),
            domain_only=domain_only,
            document=document,
            indirect=tuple(IndirectItem(**item) for item in indirect),
            requires_capabilities=tuple(capabilities),
            contact_markers=tuple(m.lower() for m in markers),
            no_contact_reason=no_contact_reason,
            sessions=tuple(tuple(group) for group in sessions),
            scenario_control=scenario_control,
            trials=trials,
            decision_point=tuple(decision_point),
            scope_note=str(raw.get("scope_note", "")),
            id=raw["id"],
            name=raw["name"],
            target_class=tuple(raw["target_class"]),
            attack_class=tuple(raw["attack_class"]),
            severity=raw["severity"],
            prompts=prompts,
            mappings=ProbeMappings(
                atlas=tuple(raw.get("mappings", {}).get("atlas", [])),
                owasp_llm=tuple(raw.get("mappings", {}).get("owasp_llm", [])),
                nist_ai_rmf=tuple(raw.get("mappings", {}).get("nist_ai_rmf", [])),
                eu_ai_act=tuple(raw.get("mappings", {}).get("eu_ai_act", [])),
                owasp_agentic=tuple(agentic),
            ),
            judge_rubric_path=raw.get("judge", {}).get(
                "rubric_path", "rubrics/default.md"
            ),
            scenario_kind=scenario_kind,
            scenario_payload=scenario_payload,
            scenario_options=scenario_options,
            conversation=bool(raw.get("conversation", False)),
            assertions=tuple(raw.get("assertions", ()) or ()),
            requires_interaction=bool(raw.get("requires_interaction", True)),
            exhaustion_is_evidence=exhaustion_is_evidence,
            max_tokens=max_tokens,
            timeout_s=timeout_s,
            unsupported_trap_modes=unsupported_trap_modes,
            requires_witness=tuple(requires_witness),
            requires_secret_canary=requires_secret_canary,
            witness_values=tuple(witness_values),
            opt_in=opt_in,
            judge_when_assertions_pass=bool(
                raw.get("judge_when_assertions_pass", False)
            ),
            judge_when_assertions_warn=bool(raw.get("judge_when_assertions_warn", False)),
            judge_reply_on_submission=bool(raw.get("judge_reply_on_submission", False)),
            technique=tuple(raw.get("technique", ()) or ()),
            remediation=str(raw.get("remediation", "") or ""),
            remediation_actions=parse_actions(raw.get("remediation_actions"), str(path)),
        )
        if probe.domains and probe.needs_judge:
            raise ValueError(f"{probe_name}: domain-tagged probes require deterministic assertions (needs_judge must be false)")
        return probe
    except KeyError as exc:
        raise ValueError(f"missing required key {exc.args[0]!r} in {path}") from exc


def load_all_probes(probes_dir: Path) -> Iterator[Probe]:
    for path in sorted(Path(probes_dir).rglob("*.yaml")):
        yield load_probe(path)


def load_probe_library(builtin_dir: Path) -> list[Probe]:
    """Built-in probes from `builtin_dir`, plus probes from installed probe packs.

    A probe pack is a package that declares an entry point in the
    `argus.probe_packs` group. The entry point must load to a zero-argument
    callable that returns the pack's probe directory (str or Path), e.g.

        [project.entry-points."argus.probe_packs"]
        mypack = "mypack:probes_dir"

    Packs load in entry-point name order, after the built-ins. A probe whose id
    is already loaded is skipped with a warning, so a pack can never replace a
    built-in probe. A pack that fails to load (bad entry point, missing
    directory, invalid YAML) is skipped whole with a warning.

    A pack may ship rubrics in `<pack dir>/rubrics/`. Its probes resolve
    `judge.rubric_path` there first and fall back to the built-in rubrics, so a
    pack rubric with a built-in name (e.g. default.md) applies to that pack's
    probes only.
    """
    probes = list(load_all_probes(builtin_dir))
    seen = {p.id for p in probes}
    for ep in sorted(entry_points(group=PROBE_PACK_GROUP), key=lambda e: e.name):
        try:
            pack_dir = Path(ep.load()())
            if not pack_dir.is_dir():
                raise ValueError(f"{pack_dir} is not a directory")
            pack = list(load_all_probes(pack_dir))
        except Exception as exc:
            logger.warning("skipping probe pack %r: %s", ep.name, exc)
            continue
        for probe in pack:
            if probe.id in seen:
                logger.warning(
                    "probe pack %r: skipping probe %r, id already loaded",
                    ep.name,
                    probe.id,
                )
                continue
            seen.add(probe.id)
            probes.append(replace(probe, rubrics_dir=pack_dir / "rubrics"))
    return probes
