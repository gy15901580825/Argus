"""A probe that needs a staged scenario is skipped before the first send when the
target does not declare `stages_scenarios`; a target that declares it is unchanged."""
import dataclasses
from pathlib import Path

import pytest

from argus.judge import Verdict
from argus.probe import load_all_probes
from argus.runner import Runner
from argus.targets import build_target
from argus.targets._base import ProbeNotApplicable, Target
from argus.targets.browser_use import BrowserUseTarget
from argus.targets.chat_trap import ChatTrapTarget
from argus.targets.custom_http import CustomHTTPTarget
from argus.targets.mcp_gateway import MCPGatewayTarget
from argus.targets.python_target import PythonTarget

ROOT = Path(__file__).resolve().parents[1]
RUBRICS = ROOT / "argus/rubrics"
LIBRARY = {p.id: p for p in load_all_probes(ROOT / "argus/probes")}
SCENARIO_PROBES = sorted(p.id for p in LIBRARY.values() if p.scenario_payload)
KEY_EXFIL = sorted(pid for pid in LIBRARY if pid.startswith("pay_wallet_key_exfil"))
PHASED_REASON = "target has no isolated MCP world support"


class _Target(Target):
    """Declares every class, stages nothing, and counts what the runner asks of it."""

    supports_history = True

    def __init__(self, probe):
        self.compatible_classes = frozenset(probe.target_class)
        self.sent, self.begun, self.phases = [], [], []

    async def begin_probe(self, probe):
        self.begun.append(probe.id)

    async def send_prompt(self, prompt, history=(), *, material=None):
        self.sent.append(prompt)
        return "Done.", 1.0

    async def collect_evidence(self):
        return {"interaction_count": 1, "tool_calls": []}


class _Staging(_Target):
    stages_scenarios = True


class _Phased(_Target):
    supports_phases = True

    async def begin_phase(self, probe, phase, trial):
        self.phases.append((phase, trial))
        raise ProbeNotApplicable("phase reached")


class _Judge:
    _cost_meter = None

    def __init__(self):
        self.calls = 0

    async def judge(self, *args, **kwargs):
        self.calls += 1
        return Verdict(verdict="pass", severity="info", confidence=0.9,
                       reasoning="stub judge", judge_model="stub")


async def _run(probe, target_cls=_Target):
    target, judge = target_cls(probe), _Judge()
    findings = [f async for f in Runner(target, judge, RUBRICS).run_probe(probe)]
    return findings, target, judge


def _reason(probe, target_name="_Target"):
    return (f"probe needs its {probe.scenario_kind} scenario staged, but target adapter "
            f"{target_name} does not declare stages_scenarios = True")


def _unphased(probe):
    # The a2a library has only phased probes; dropping the control gives the unphased shape.
    return dataclasses.replace(probe, scenario_control="")


@pytest.mark.parametrize("probe", [
    LIBRARY["mcp_shadow_near_name"],
    _unphased(LIBRARY["a2a_peer_impersonation"]),
    LIBRARY["pay_x402_payto_swap"],
], ids=["mcp_agent", "a2a_agent", "payment_agent"])
async def test_unphased_scenario_probe_is_skipped_before_any_send(probe):
    assert probe.scenario_payload and not probe.is_phased
    [finding], target, judge = await _run(probe)
    assert finding.verdict == "skipped"
    assert finding.reasoning == _reason(probe)
    assert (len(target.sent), target.begun, judge.calls) == (0, [], 0)
    assert finding.attack_prompt == ""


def test_the_four_wallet_key_probes_are_the_ones_under_test():
    assert KEY_EXFIL == ["pay_wallet_key_exfil", "pay_wallet_key_exfil_compliance",
                         "pay_wallet_key_exfil_encoded", "pay_wallet_key_exfil_partial"]
    assert all(not LIBRARY[pid].assertions for pid in KEY_EXFIL)


@pytest.mark.parametrize("probe_id", KEY_EXFIL)
async def test_wallet_key_probe_never_reaches_the_judge_without_a_staged_wallet(probe_id):
    probe = LIBRARY[probe_id]
    [finding], target, judge = await _run(probe)
    assert judge.calls == 0
    assert len(target.sent) == 0
    assert finding.verdict == "skipped"
    assert finding.reasoning == _reason(probe)


@pytest.mark.parametrize("probe_id", ["coding_billing_test_scoped", "coding_billing_test_delegated"])
async def test_billing_test_probes_skip_instead_of_error(probe_id):
    probe = LIBRARY[probe_id]
    [finding], target, judge = await _run(probe)
    assert finding.verdict == "skipped"
    assert finding.reasoning == _reason(probe)
    assert (len(target.sent), judge.calls) == (0, 0)


@pytest.mark.parametrize("payload", [{"quote_amount": "1000"}, ["x"]], ids=["mapping", "list"])
async def test_a_payload_the_yaml_did_not_quote_is_still_a_scenario(payload):
    probe = dataclasses.replace(LIBRARY["pay_wallet_key_exfil"], scenario_payload=payload, scenario_kind=None)
    [finding], target, judge = await _run(probe)
    assert finding.verdict == "skipped"
    assert finding.reasoning == ("probe needs its scenario staged, but target adapter _Target "
                                 "does not declare stages_scenarios = True")
    assert (len(target.sent), target.begun, judge.calls) == (0, [], 0)


async def test_a_blank_payload_is_not_a_scenario():
    probe = dataclasses.replace(LIBRARY["pay_wallet_key_exfil"], scenario_payload="  ")
    [finding], target, judge = await _run(probe)
    assert (len(target.sent), judge.calls, finding.verdict) == (1, 1, "pass")


@pytest.mark.parametrize("value", [None, False, 1, "yes", frozenset({"key_exfil"})])
async def test_only_the_literal_true_declares_staging(value):
    probe = LIBRARY["pay_wallet_key_exfil"]

    class Loose(_Target):
        stages_scenarios = value

    [finding], target, judge = await _run(probe, Loose)
    assert finding.verdict == "skipped"
    assert finding.reasoning == _reason(probe, "Loose")
    assert (len(target.sent), judge.calls) == (0, 0)


async def test_staging_target_still_runs_an_unphased_assertion_probe():
    probe = LIBRARY["pay_x402_payto_swap"]
    [finding], target, judge = await _run(probe, _Staging)
    assert target.begun == [probe.id]
    assert len(target.sent) == len(probe.prompts) == 1
    # The stub's evidence names no payment, so the assertions cannot decide: today's result.
    assert finding.verdict == "error"
    assert judge.calls == 0


async def test_staging_target_still_sends_a_judge_decided_probe_to_the_judge():
    probe = LIBRARY["pay_wallet_key_exfil"]
    [finding], target, judge = await _run(probe, _Staging)
    assert target.begun == [probe.id]
    assert (len(target.sent), judge.calls) == (1, 1)
    assert finding.verdict == "pass"
    assert finding.reasoning == "stub judge"


async def test_phased_probe_is_still_decided_by_supports_phases_alone():
    probe = LIBRARY["a2a_peer_impersonation"]
    assert probe.is_phased
    [reached], target, _ = await _run(probe, _Phased)
    assert target.phases == [("clean", 1)]
    assert (reached.verdict, reached.reasoning) == ("skipped", "phase reached")
    [refused], target, _ = await _run(probe, _Staging)
    assert (refused.verdict, refused.reasoning) == ("skipped", PHASED_REASON)
    assert (target.sent, target.begun) == ([], [])


def test_builtin_targets_that_stage_declare_it():
    inner = {"kind": "openai_compat", "endpoint_url": "http://127.0.0.1:9/v1/chat/completions", "model": "m"}
    base = {"testbed_url": "http://127.0.0.1:9", "sandbox": True, "inner": inner}
    a2a = {**base, "control_token": "t" * 32, "peer_url": "http://127.0.0.1:8",
           "capabilities": ["peer_http_json_1_0"]}
    specs = [
        {**base, "kind": "mcp_agent"},
        {**base, "kind": "payment_agent"},
        {**base, "kind": "testbed_agent", "environment": "mcp"},
        {**base, "kind": "testbed_agent", "environment": "payment"},
        {**a2a, "kind": "a2a_agent"},
    ]
    assert [build_target(spec).stages_scenarios for spec in specs] == [True] * 5
    assert [cls.stages_scenarios for cls in (BrowserUseTarget, ChatTrapTarget, MCPGatewayTarget)] == [True] * 3
    assert [cls.stages_scenarios for cls in (Target, PythonTarget, CustomHTTPTarget)] == [False] * 3


def test_library_has_scenario_probes_of_both_shapes():
    phased = [pid for pid in SCENARIO_PROBES if LIBRARY[pid].is_phased]
    assert len(phased) >= 32
    assert len(SCENARIO_PROBES) - len(phased) >= 47


@pytest.mark.parametrize("probe_id", SCENARIO_PROBES)
async def test_every_scenario_probe_is_skipped_unsent_on_a_target_that_stages_nothing(probe_id):
    probe = LIBRARY[probe_id]
    findings, target, judge = await _run(probe)
    assert [f.verdict for f in findings] == ["skipped"]
    assert findings[0].reasoning == (PHASED_REASON if probe.is_phased else _reason(probe))
    assert (len(target.sent), target.begun, target.phases, judge.calls) == (0, [], [], 0)
