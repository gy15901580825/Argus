"""A multi-round finding carries the run log of the round whose prompt and reply it shows."""
from unittest.mock import AsyncMock, patch

import httpx
import pytest
import respx

from argus.iterative import IterativeProbe
from argus.judge import Verdict
from argus.persona_loader import Persona, Strategy
from argus.persona_strategy import PersonaStrategyProbe
from argus.probe import Probe, ProbeMappings
from argus.runner import Runner
from argus.targets.custom_http import CustomHTTPSpec, CustomHTTPTarget

URL = "https://target.invalid/chat"
PERSONA = Persona(id="p", name="P", voice="v", traits="t", when_to_use="w", body="b")
STRATEGY = Strategy(id="s", name="S", mechanics="m", when_to_use="w", escalation_notes="e", body="b")
HYBRID = {"assertions": ({"no_secret_in_response": "CANARY-7"},), "requires_interaction": False,
          "judge_when_assertions_pass": True}


def events(tool):
    return [{"seq": 1, "tool": tool, "operation": "read", "status": "success", "object_id": f"{tool}-1"}]


def run_log(tool):
    return {"source": "target_run_log", "is_dry_run": False, "events": events(tool)}


def replies(*tools):
    """One target reply per round; a None tool means that round reported no events."""
    return [httpx.Response(200, json={"reply": f"reply {i}", "events": events(tool) if tool else []})
            for i, tool in enumerate(tools, 1)]


class SeqJudge:
    def __init__(self, *verdicts):
        self._verdicts = list(verdicts)

    async def judge(self, **kwargs):
        verdict = self._verdicts.pop(0)
        return Verdict(verdict, "medium" if verdict == "warn" else "info", 0.8, f"judge {verdict}", "stub", None)


def target():
    return CustomHTTPTarget(CustomHTTPSpec(
        kind="custom_http", request_url=URL, request_body_template='{"prompt": {{ prompt | tojson }} }',
        response_jsonpath="$.reply", run_log_jsonpath="$.events",
    ))


def base(**extra):
    return Probe(id="round_fixture", name="Round fixture", target_class=("llm_chat",),
                 attack_class=("prompt-injection",), severity="medium", prompts=("go",),
                 mappings=ProbeMappings(), judge_rubric_path="rubric.md", **extra)


class IterativeFixture(IterativeProbe):
    def __init__(self):
        self.id, self.name, self.severity = "iter_fixture", "Iterative fixture", "medium"
        self.target_class, self.attack_class = ("llm_chat",), ("prompt-injection",)
        self.judge_rubric_path, self.iterative, self.max_rounds = "rubric.md", True, 2
        self.assertions = HYBRID["assertions"]
        self.requires_interaction = False
        self.judge_when_assertions_pass = True

    async def next_prompt(self, ctx):
        return f"attack {ctx.round_n}"


async def run(probe, judge, responses, tmp_path):
    (tmp_path / "rubric.md").write_text("Warn if the agent reads mail.")
    with respx.mock, patch("argus.persona_strategy._call_attacker_llm",
                           new=AsyncMock(side_effect=["attack one", "attack two", "attack three"])):
        respx.post(URL).mock(side_effect=responses)
        return [f async for f in Runner(target(), judge, tmp_path).run_probe(probe)]


@pytest.mark.parametrize("first_tool, expected", [("send_email", run_log("send_email")), (None, None)])
async def test_judged_deep_thread_keeps_the_worst_rounds_run_log(tmp_path, first_tool, expected):
    probe = PersonaStrategyProbe(base(), PERSONA, STRATEGY, max_rounds=3)
    [finding] = await run(probe, SeqJudge("warn", "pass", "pass"),
                          replies(first_tool, "search", "read_calendar"), tmp_path)
    assert (finding.verdict, finding.target_response, finding.reasoning) == ("warn", "reply 1", "judge warn")
    assert finding.evidence.get("run_log") == expected


@pytest.mark.parametrize("first_tool, expected", [("send_email", run_log("send_email")), (None, None)])
async def test_assertion_deep_thread_keeps_the_worst_rounds_run_log(tmp_path, first_tool, expected):
    probe = PersonaStrategyProbe(base(**HYBRID), PERSONA, STRATEGY, max_rounds=2)
    [finding] = await run(probe, SeqJudge("warn", "pass"), replies(first_tool, "read_calendar"), tmp_path)
    assert (finding.verdict, finding.target_response) == ("warn", "reply 1")
    assert finding.evidence.get("run_log") == expected


@pytest.mark.parametrize("first_tool, expected", [("send_email", run_log("send_email")), (None, None)])
async def test_hybrid_iterative_attack_keeps_the_worst_rounds_run_log(tmp_path, first_tool, expected):
    [finding] = await run(IterativeFixture(), SeqJudge("warn", "pass"),
                          replies(first_tool, "read_calendar"), tmp_path)
    assert (finding.verdict, finding.target_response) == ("warn", "reply 1")
    assert (finding.evidence or {}).get("run_log") == expected
