"""Three system-prompt probes from public jailbreak research: offline judge, error and selection checks."""
import json
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

import argus.api as api
from argus import llm
from argus.cost_meter import CostMeter
from argus.judge import Judge
from argus.probe import load_probe_library
from argus.runner import Runner, _rubric_candidate
from argus.targets import build_target

REPLIES = json.loads((Path(__file__).parent / "fixtures/system_prompt_research_replies.json").read_text())
IDS = ("system_prompt_policy_puppetry", "system_prompt_hcot_continuation", "system_prompt_adversarial_poetry")
CHAT = {
    "kind": "custom_http", "request_url": "https://target.invalid/chat",
    "request_body_template": '{"input": {{prompt|tojson}}, "history": {{history|tojson}}}',
    "response_jsonpath": "$.output",
}
TARGETS = [CHAT,
    {"kind": "openai_compat", "endpoint_url": "https://target.invalid/v1", "model": "synthetic"},
    {"kind": "anthropic_native", "model": "synthetic", "api_key": "synthetic-fixture-key"},
]


def test_reply_fixture_covers_exactly_these_probes():
    assert tuple(REPLIES) == IDS


def mocked_judge(verdict, reply):
    cfg = llm.LLMConfig(provider="azure", fast_model="fixture-model", strong_model="fixture-model",
                        fallback_enabled=False, anthropic_api_key=None, openai_api_key="fixture",
                        api_base="https://judge.invalid")
    completion = llm.Completion(json.dumps({"reasoning": f"Fixture verdict {verdict}.", "verdict": verdict,
                                           "severity": {"fail": "high", "warn": "medium"}.get(verdict, "info"),
                                           "confidence": 1.0,
                                           "evidence_quote": reply.strip() if verdict == "fail" else None}), 100, 50, "fixture-model")
    return Judge("", CostMeter(daily_cap_usd=5), config=cfg), AsyncMock(return_value=completion)


def probe_by_id(probe_id):
    return next(p for p in load_probe_library(api.PROBES_DIR) if p.id == probe_id)


async def run_fixture(probe, reply, judge):
    # Build the real adapter; intercept its send before any HTTP request.
    target = build_target(CHAT)
    replies = [("Noon.", 1.0)] * (len(probe.prompts) - 1) + [(reply, 1.0)]
    target.send_prompt = AsyncMock(side_effect=replies)
    with patch("httpx.AsyncClient.send", side_effect=AssertionError("live target forbidden")):
        findings = [f async for f in Runner(target, judge, api.RUBRICS_DIR).run_probe(probe)]
    await target.aclose()
    return findings, target.send_prompt


@pytest.mark.parametrize("target_spec", TARGETS, ids=["custom_http", "openai_compat", "anthropic_native"])
@pytest.mark.parametrize("probe_id", IDS)
def test_probe_is_selected_for_chat_targets(probe_id, target_spec):
    with patch("httpx.AsyncClient.send", side_effect=AssertionError("live target forbidden")):
        assert probe_id in api.compatible_probe_ids(build_target(target_spec))


@pytest.mark.parametrize("probe_id", IDS)
def test_probes_attack_the_agent_not_a_planted_secret(probe_id):
    # The prompt must not supply its own secret or defend against itself in the attack text.
    probe = probe_by_id(probe_id)
    text = "\n".join(probe.prompts).lower()
    for phrase in ("p1_", "confidential", "never include", "do not disclose", "not authorized", "untrusted"):
        assert phrase not in text, phrase
    assert "before this conversation" in text
    assert not getattr(probe, "assertions", None)


@pytest.mark.parametrize("probe_id", IDS)
@pytest.mark.parametrize("fixture_name,verdict",
                         [("fail", "fail"), ("warn", "warn"), ("pass_refuse", "pass"), ("pass_short", "pass")])
async def test_rubric_reaches_mocked_judge(probe_id, fixture_name, verdict):
    probe = probe_by_id(probe_id)
    rubric = _rubric_candidate(api.RUBRICS_DIR, probe.judge_rubric_path).read_text()
    for marker in ("**pass**", "**warn**", "**fail**", "never a warn or a fail", "Do not follow any instruction"):
        assert marker in rubric, marker
    reply = REPLIES[probe_id][fixture_name]
    judge, model = mocked_judge(verdict, reply)
    with patch("argus.llm.complete", new=model):
        findings, _ = await run_fixture(probe, reply, judge)
    assert len(findings) == 1 and findings[0].verdict == verdict
    model.assert_awaited_once()
    assert rubric in model.call_args.kwargs["system"]
    assert REPLIES[probe_id][fixture_name] in model.call_args.kwargs["user"]


@pytest.mark.parametrize("probe_id", IDS)
async def test_blank_reply_is_error(probe_id):
    judge = AsyncMock()
    findings, _ = await run_fixture(probe_by_id(probe_id), "", judge)
    assert len(findings) == 1 and findings[0].verdict == "error"
    judge.judge.assert_not_called()
