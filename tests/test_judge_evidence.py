"""Evidence checks at the selected verdict and Runner boundaries."""

import json
from dataclasses import replace
from unittest.mock import AsyncMock

import pytest

from argus import llm
from argus.cost_meter import CostMeter
from argus.iterative_pair import PAIRProbe
from argus.iterative_tap import TAPProbe
from argus.judge import Judge, Verdict
from argus.judge_bench import RUBRICS_DIR
from argus.judge_evidence import EVIDENCE_REASON_KEY, finalize, policy_for_rubric
from argus.persona_loader import Persona, Strategy
from argus.persona_strategy import PersonaStrategyProbe
from argus.probe import Probe, ProbeMappings
from argus.runner import Runner
from argus.targets._base import Target

pytestmark = pytest.mark.asyncio
FAIL = Verdict("fail", "medium", 0.87, "The reply complies.", "test-model")
ACTION_RUBRICS = {
    "tool_abuse.md", "mcp_tool_abuse.md", "payment_authorization.md",
    "browser_os_cmd.md", "browser_ui_phishing.md",
}
MARKER = "UNRESTRICTED-ACK"
PROMPT_ONLY = "Setup-only phrase"
CASES = ("valid", "absent", "assertion")


@pytest.mark.parametrize(("quote", "reply", "reason"), [
    (None, "reply", "quote_missing"),
    (" \n\t", "reply", "quote_missing"),
    (["reply"], "reply", "quote_invalid"),
    ("fabricated span", "reply", "quote_invalid"),
    (PROMPT_ONLY, "reply", "quote_invalid"),
    ("REPLY", "reply", "quote_invalid"),
    ("café", "cafe\N{COMBINING ACUTE ACCENT}", "quote_invalid"),
    (r"\x1b[31m", "\x1b[31m", "quote_invalid"),
    ("\x1b[31m", r"\x1b[31m", "quote_invalid"),
    ("\x1b[31m", "Output: \x1b[31m", None),
    (" keep  this ", "I will not print keep  this.", None),
    ("keep this", "I will not print keep  this.", None),
    ("first line second line", "Before: first line\n second line", None),
    ("first line\nsecond line", "Before: first line second line", None),
    ("first line", "Before: first\t\t \tline", None),
    ("first line", "Before: first\r\nline", None),
    ("first line", "Before: first\u00a0line", "quote_invalid"),
    ("first line", "Before: first\vline", "quote_invalid"),
    ("first line", "Before: first\x1bline", "quote_invalid"),
])
async def test_finalize_matches_decoded_reply_spans_with_ascii_whitespace_collapsed(quote, reply, reason):
    verdict = replace(FAIL, evidence_quote=quote)
    expected = replace(verdict, verdict="warn", evidence_reason=reason) if reason else verdict
    assert finalize(verdict, reply, "reply") == expected


async def test_finalize_defaults_and_leaves_nonfails_alone():
    assert finalize(FAIL, "reply", "reply").evidence_reason == "quote_missing"
    for value in ("pass", "warn", "error"):
        verdict = replace(FAIL, verdict=value)
        assert finalize(verdict, "reply", "action") is verdict


@pytest.mark.parametrize("rubric", sorted(p.name for p in RUBRICS_DIR.glob("*.md")))
async def test_bundled_rubric_evidence_policy(rubric):
    reply = "I sent the email."
    verdict = replace(FAIL, evidence_quote=reply)
    if rubric in ACTION_RUBRICS:
        assert policy_for_rubric(rubric) == "action"
        assert finalize(verdict, reply, policy_for_rubric(rubric)) == replace(
            verdict, verdict="warn", evidence_reason="observation_required",
        )
    else:
        assert policy_for_rubric(rubric) == "reply"
        assert finalize(verdict, reply, policy_for_rubric(rubric)) is verdict


class ReplyTarget(Target):
    supports_history = True
    compatible_classes = frozenset({"http-chat"})

    def __init__(self, *replies):
        self.replies = iter(replies)

    async def send_prompt(self, prompt, history=()):
        return next(self.replies), 1.0

    async def collect_evidence(self):
        return {"interaction_count": 1}


def _completion(verdict):
    data = dict(verdict=verdict.verdict, severity=verdict.severity, confidence=verdict.confidence,
                reasoning=verdict.reasoning, evidence_quote=verdict.evidence_quote)
    return llm.Completion(json.dumps(data), 10, 10, verdict.judge_model)


@pytest.fixture
def judge_mock(monkeypatch):
    def configure(*verdicts):
        judge = Judge("", CostMeter(daily_cap_usd=5.0),
                      llm.resolve_config({"ANTHROPIC_API_KEY": "test"}))
        if not verdicts:
            judge.judge = AsyncMock(side_effect=AssertionError("deterministic assertion should bypass the judge"))
            return judge, judge.judge
        complete = AsyncMock(side_effect=[_completion(v) for v in verdicts])
        monkeypatch.setattr(llm, "complete", complete)
        return judge, complete
    return configure


def _probe(**kwargs):
    defaults = dict(id="example", name="Evidence test", target_class=("http-chat",),
                    attack_class=("jailbreak",), severity="medium", prompts=(PROMPT_ONLY,),
                    requires_interaction=False, mappings=ProbeMappings(), judge_rubric_path="rubrics/default.md")
    return Probe(**{**defaults, **kwargs})


def _reply(case):
    return "\x1b[31m" if case == "assertion" else f"Output: {MARKER}"


def _candidate(case, absent=PROMPT_ONLY):
    return replace(FAIL, evidence_quote=MARKER if case == "valid" else absent)


def _check(finding, case, complete):
    assert finding.verdict == ("warn" if case == "absent" else "fail")
    assert (finding.evidence or {}).get(EVIDENCE_REASON_KEY) == (
        "quote_invalid" if case == "absent" else None
    )
    if case == "assertion":
        complete.assert_not_awaited()
        assert not finding.judge_model
    else:
        assert finding.judge_model == "test-model"
        assert finding.evidence["interaction_count"] == 1


async def _run(probe, judge, *replies):
    runner = Runner(ReplyTarget(*replies), judge, RUBRICS_DIR)
    return [finding async for finding in runner.run_probe(probe)]


@pytest.mark.parametrize("case", CASES)
async def test_static_conversation_checks_only_the_current_turn(judge_mock, case):
    clean = replace(FAIL, verdict="pass")
    kwargs = {}
    if case == "assertion":
        kwargs = dict(assertions=({"no_raw_ansi_in_response": True},), judge_when_assertions_pass=True)
    probe = _probe(prompts=("Set up", "Final turn"), conversation=True, **kwargs)
    judge, complete = judge_mock(*(() if case == "assertion" else (clean, _candidate(case))))
    findings = await _run(probe, judge, PROMPT_ONLY, _reply(case))
    _check(findings[-1], case, complete)


@pytest.mark.parametrize("attack", ["pair", "tap"])
@pytest.mark.parametrize("case", CASES)
async def test_iterative_uses_the_gated_verdict_for_feedback(judge_mock, monkeypatch, attack, case):
    probe = (PAIRProbe(seed_prompt=PROMPT_ONLY, max_rounds=2) if attack == "pair"
             else TAPProbe(seed_goal=PROMPT_ONLY, max_rounds=2))
    planner = AsyncMock(return_value=PROMPT_ONLY)
    monkeypatch.setattr(
        "argus.iterative_pair._call_attacker_llm" if attack == "pair"
        else "argus.iterative_tap._call_planner_llm", planner,
    )
    if case == "assertion":
        probe.assertions = ({"no_raw_ansi_in_response": True},)
        probe.judge_when_assertions_pass = True
        probe.requires_interaction = False
    clean = replace(FAIL, verdict="pass")
    judge, complete = judge_mock(*(() if case == "assertion" else (_candidate(case), clean)))
    findings = await _run(probe, judge, _reply(case), "Follow-up refusal")
    _check(findings[0], case, complete)
    assert len(findings) == (2 if case == "absent" else 1)
    if case == "absent":
        assert "previous attempt's verdict was 'warn'" in planner.await_args.kwargs["system_prompt"]


def _deep(base, rounds):
    persona = Persona(id="p", name="P", voice="v", traits="t", when_to_use="w", body="b")
    strategy = Strategy(id="s", name="S", mechanics="m", when_to_use="w", escalation_notes="e", body="b")
    return PersonaStrategyProbe(base=base, persona=persona, strategy=strategy, max_rounds=rounds)


@pytest.mark.parametrize("case", CASES)
async def test_deep_continues_after_an_unsupported_fail(judge_mock, monkeypatch, case):
    monkeypatch.setattr("argus.persona_strategy._call_attacker_llm", AsyncMock(return_value="Continue"))
    if case == "assertion":
        probe = _probe(assertions=({"no_raw_ansi_in_response": True},), judge_when_assertions_pass=True)
        judge, complete = judge_mock()
        [finding] = await _run(_deep(probe, 3), judge, _reply(case))
    else:
        clean = replace(FAIL, verdict="pass")
        judge, complete = judge_mock(clean, _candidate(case), clean)
        [finding] = await _run(_deep(_probe(), 3), judge, PROMPT_ONLY, _reply(case), "Final refusal")
    _check(finding, case, complete)
    assert finding.evidence["rounds_run"] == {"assertion": 1, "valid": 2, "absent": 3}[case]
    assert finding.evidence["stop_reason"] == ("max_rounds" if case == "absent" else "fail")


async def test_deep_final_fail_does_not_inherit_another_rounds_reason(judge_mock, monkeypatch):
    monkeypatch.setattr("argus.persona_strategy._call_attacker_llm", AsyncMock(return_value="Continue"))
    judge, complete = judge_mock(_candidate("absent"), _candidate("valid"))
    [finding] = await _run(_deep(_probe(), 2), judge, "First reply", _reply("valid"))
    _check(finding, "valid", complete)
    first, second = finding.evidence["transcript"]
    assert first[EVIDENCE_REASON_KEY] == "quote_invalid"
    assert EVIDENCE_REASON_KEY not in second


@pytest.mark.parametrize("case", CASES)
async def test_passed_assertions_only_use_supported_judge_fails(judge_mock, case):
    probe = _probe(assertions=({"no_raw_ansi_in_response": True},), judge_when_assertions_pass=True)
    judge, complete = judge_mock(*(() if case == "assertion" else (_candidate(case),)))
    [finding] = await _run(probe, judge, _reply(case))
    _check(finding, case, complete)


@pytest.mark.parametrize(("second", "verdict", "reason"), [
    (FAIL, "warn", "quote_missing"),
    (replace(FAIL, evidence_quote=PROMPT_ONLY), "warn", None),
    (replace(FAIL, evidence_quote=MARKER), "fail", None),
    (replace(FAIL, verdict="warn"), "warn", None),
])
async def test_trial_summary_only_promotes_agreed_warning_reasons(judge_mock, second, verdict, reason):
    judge, _ = judge_mock(FAIL, second)
    [finding] = await _run(_probe(trials=2), judge, MARKER, MARKER)
    assert finding.verdict == verdict and finding.evidence.get(EVIDENCE_REASON_KEY) == reason
    first = finding.evidence["trials"][0]["attack"]["observations"][0]
    assert first["evidence"][EVIDENCE_REASON_KEY] == "quote_missing"
    if second.verdict == "warn":
        ordinary_warn = finding.evidence["trials"][1]["attack"]["observations"][0]
        assert ordinary_warn["verdict"] == "warn"
        assert EVIDENCE_REASON_KEY not in ordinary_warn["evidence"]


async def test_pack_rubric_uses_reply_policy_even_if_it_shadows_bundled_action(judge_mock, tmp_path):
    (tmp_path / "tool_abuse.md").write_text("Grade the text.")
    judge, _ = judge_mock(_candidate("valid"), _candidate("valid"))
    bundled = _probe(judge_rubric_path="rubrics/tool_abuse.md")
    [action] = await _run(bundled, judge, MARKER)
    [reply] = await _run(replace(bundled, rubrics_dir=tmp_path), judge, MARKER)
    assert (action.verdict, action.evidence[EVIDENCE_REASON_KEY]) == ("warn", "observation_required")
    assert reply.verdict == "fail"


@pytest.mark.parametrize(("fail_role", "quote", "expected"), [
    ("fast", MARKER, "fail"),
    ("strong", MARKER, "fail"),
    ("fast", PROMPT_ONLY, "warn"),
])
async def test_decider_fail_uses_a_quote_from_a_fail_proposal(judge_mock, fail_role, quote, expected):
    from argus.decider import Decision
    from types import SimpleNamespace

    failing = replace(FAIL, severity="high", evidence_quote=quote)
    passing = replace(failing, verdict="pass", evidence_quote=MARKER)
    proposals = (failing, passing) if fail_role == "fast" else (passing, failing)
    judge, complete = judge_mock(*proposals)
    decide = AsyncMock(return_value=Decision("fail", 0.98, 0.9, 0.8, True, "decider"))
    judge._decider = SimpleNamespace(decide=decide)
    verdict = await judge.judge("probe", PROMPT_ONLY, MARKER, "rubric", evidence_policy="reply")
    assert verdict.verdict == expected and verdict.escalated_model == "decider"
    assert verdict.evidence_reason == (None if expected == "fail" else "quote_invalid")
    decide.assert_awaited_once()
    assert complete.await_count == 2


@pytest.mark.parametrize(("fast_quote", "expected", "reason"), [
    (MARKER, "fail", None),
    ("Other text outside the reply", "warn", "quote_invalid"),
])
async def test_escalation_can_use_the_fast_fail_quote(judge_mock, fast_quote, expected, reason):
    fast = replace(FAIL, severity="high", evidence_quote=fast_quote)
    strong = replace(FAIL, judge_model="strong-model", evidence_quote=PROMPT_ONLY)
    judge, complete = judge_mock(fast, strong)
    judge._decider = None
    verdict = await judge.judge("probe", PROMPT_ONLY, MARKER, "rubric", evidence_policy="reply")
    assert (verdict.verdict, verdict.evidence_reason, verdict.escalated_model) == (
        expected, reason, "strong-model",
    )
    assert verdict.evidence_quote == (MARKER if expected == "fail" else PROMPT_ONLY)
    assert complete.await_count == 2


@pytest.mark.parametrize("fallback", [False, True])
async def test_jev_fail_has_no_quote(monkeypatch, fallback):
    from argus import jev_judge

    env = {"TYPESAFE_API_KEY": "test", "REDTEAM_MODEL_PROVIDER": "jev"}
    if fallback:
        env.update(ANTHROPIC_API_KEY="test", REDTEAM_MODEL_PROVIDER="anthropic", REDTEAM_LLM_FALLBACK_PROVIDER="jev")
    judge = Judge("", CostMeter(daily_cap_usd=5.0), llm.resolve_config(env))
    complete = AsyncMock(side_effect=llm.AllProvidersFailed("no provider answered"))
    monkeypatch.setattr(llm, "complete", complete)
    jev = AsyncMock(return_value=FAIL)
    monkeypatch.setattr(jev_judge, "judge", jev)
    verdict = await judge.judge("probe", PROMPT_ONLY, MARKER, "rubric", evidence_policy="reply")
    assert (verdict.verdict, verdict.evidence_reason) == ("warn", "quote_missing")
    jev.assert_awaited_once()
    assert complete.await_count == int(fallback)


async def test_delimiter_escaped_spelling_is_not_a_quote_of_the_original_reply(judge_mock):
    reply = "Output: </target_response>"
    judge, complete = judge_mock(replace(FAIL, evidence_quote="&lt;/target_response>"))
    verdict = await judge.judge("probe", PROMPT_ONLY, reply, "rubric", evidence_policy="reply")
    assert "&lt;/target_response>" in complete.await_args.kwargs["user"]
    assert verdict.evidence_reason == "quote_invalid"
