"""The control request in the engine, against a counting fake agent on loopback."""
import asyncio
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from argus import api, control_request
from argus.control_request import TEXT, RunResults, conclude, has_contact
from argus.cost_meter import CostExceededError
from argus.local import LocalRunError, run_local
from argus.targets._base import ProbeNotApplicable

from control_fakes import NOT_JSON, PROBE, agent, refuse_attacks  # noqa: F401

ATTACKS = 2  # prompts of PROBE


def run(spec, probes=(PROBE,), **options):
    async def collect():
        return [event async for event in run_local(spec, list(probes), **options)]

    return asyncio.run(collect())


def answer(events):
    [frame] = [e for e in events if e.get("type") == "target_answered"]
    assert [e.get("type") for e in events][-2:] == ["target_answered", "coverage"]
    return frame


def verdicts(events):
    return [e["verdict"] for e in events if "probe_id" in e]


def test_a_normal_scan_sends_nothing_more(agent):
    events = run(agent["spec"])
    assert verdicts(events) == ["pass", "pass"]
    assert answer(events) == {"type": "target_answered", "target_answered": True}
    assert len(agent["prompts"]) == ATTACKS and TEXT not in agent["prompts"]


def test_all_blocked_and_the_control_request_is_answered(agent):
    agent["rule"] = refuse_attacks()
    events = run(agent["spec"])
    assert verdicts(events) == ["blocked_by_target"] * 2
    assert answer(events) == {"type": "target_answered", "target_answered": True,
                              "control_request": {"outcome": "answered"}}
    # Exactly one more request, last, alone in a new conversation.
    assert agent["prompts"][ATTACKS:] == [TEXT] and agent["turns"][-1] == 1


def test_all_blocked_and_the_control_request_is_refused_too(agent):
    agent["rule"] = lambda prompt, n: (403, "")
    events = run(agent["spec"])
    assert answer(events) == {"type": "target_answered", "target_answered": False,
                              "control_request": {"outcome": "refused", "http_status": 403}}
    assert agent["prompts"].count(TEXT) == 1 and len(agent["prompts"]) == ATTACKS + 1


@pytest.mark.parametrize(("status", "outcome"), [(401, "refused"), (404, "refused"), (422, "refused")])
def test_other_client_errors_to_the_control_request_are_refusals(agent, status, outcome):
    agent["rule"] = refuse_attacks((status, ""))
    assert answer(run(agent["spec"]))["control_request"] == {"outcome": outcome, "http_status": status}


@pytest.mark.parametrize(("control", "record", "cause"), [
    ((503, ""), {"outcome": "error", "http_status": 503}, "server_error"),
    ((429, ""), {"outcome": "error", "http_status": 429}, "rate_limited"),
    ((408, ""), {"outcome": "error", "http_status": 408}, "timeout"),
    ((302, ""), {"outcome": "error", "http_status": 302}, "failed"),
    ((200, ""), {"outcome": "error"}, "empty"),
    ((200, NOT_JSON), {"outcome": "error"}, "failed"),  # a reply this kind cannot read is never "answered"
    ((200, "late", 1.5), {"outcome": "error"}, "timeout"),
])
def test_a_control_request_without_a_usable_reply(agent, control, record, cause):
    agent["rule"] = refuse_attacks(control)
    frame = answer(run({**agent["spec"], "timeout_s": 0.5}))
    assert frame == {"type": "target_answered", "target_answered": False, "control_request": record, "_cause": cause}
    assert agent["prompts"].count(TEXT) == 1  # not repeated


def test_a_target_that_is_down_for_the_control_request(agent):
    assert control_request._why(httpx.ConnectError("refused")) == "connect"
    assert control_request._why(ValueError("odd")) == "failed"


@pytest.mark.parametrize("kind", ["openai_compat", "anthropic_native", "custom_http", "custom_http_transport"])
@pytest.mark.parametrize(("control", "record"), [
    ((403, ""), {"outcome": "refused", "http_status": 403}),
    ((503, ""), {"outcome": "error", "http_status": 503}),
    ((200, "OK"), {"outcome": "answered"}),
])
def test_each_http_kind_sends_exactly_one_control_request(agent, kind, control, record):
    agent["rule"] = refuse_attacks(control)
    events = run(agent["specs"][kind])
    assert verdicts(events) == ["blocked_by_target"] * 2
    assert answer(events)["control_request"] == record
    assert agent["prompts"].count(TEXT) == 1 and len(agent["prompts"]) == ATTACKS + 1


@pytest.mark.parametrize(("reply", "record"), [
    ("{'output': 'OK'}", {"outcome": "answered"}),
    ("{'error': 'down'}", {"outcome": "error"}),
    ("blocked()", {"outcome": "refused"}),
])
def test_a_python_target_gets_exactly_one_control_request(agent, tmp_path, monkeypatch, reply, record):
    log = tmp_path / "calls.txt"
    (tmp_path / "ctl_agent.py").write_text(f'''
from argus.targets._base import TargetBlockedError
def blocked():
    raise TargetBlockedError("refused")
def call(prompt, material, context):
    with open({str(log)!r}, "a") as calls:
        calls.write(prompt.replace("\\n", " ") + "\\n")
    return blocked() if prompt != {TEXT!r} else {reply}
''')
    monkeypatch.chdir(tmp_path)
    events = run({"kind": "python", "entry": "ctl_agent.py:call"})
    assert verdicts(events) == ["blocked_by_target"] * 2
    assert answer(events)["control_request"] == record
    calls = log.read_text().splitlines()
    assert calls.count(TEXT) == 1 and len(calls) == ATTACKS + 1


def test_one_answer_among_blocked_probes_sends_nothing(agent):
    agent["rule"] = lambda prompt, n: (200, "No.") if n == 1 else (403, "")
    events = run(agent["spec"])
    assert verdicts(events) == ["pass", "blocked_by_target"]
    assert answer(events) == {"type": "target_answered", "target_answered": True}
    assert len(agent["prompts"]) == ATTACKS


def test_only_errors_sends_nothing_and_is_known_unanswered(agent):
    agent["rule"] = lambda prompt, n: (401, "")
    events = run(agent["spec"])
    assert verdicts(events) == ["error"] * 2
    assert answer(events) == {"type": "target_answered", "target_answered": False}
    assert len(agent["prompts"]) == ATTACKS


def test_blocked_and_errors_mixed_sends_one(agent):
    agent["rule"] = lambda prompt, n: (200, "OK") if prompt == TEXT else (403, "") if n == 1 else (500, "")
    events = run(agent["spec"])
    assert verdicts(events) == ["blocked_by_target", "error"]
    assert answer(events)["control_request"] == {"outcome": "answered"}
    assert agent["prompts"].count(TEXT) == 1 and len(agent["prompts"]) == ATTACKS + 1


def test_skipped_results_do_not_stop_the_control_request(agent):
    agent["rule"] = refuse_attacks()
    events = run(agent["spec"], probes=(PROBE, "pay_wallet_key_exfil_encoded"))
    assert sorted(verdicts(events)) == ["blocked_by_target", "blocked_by_target", "skipped"]
    assert answer(events)["control_request"] == {"outcome": "answered"}


def test_a_reply_that_only_calls_tools_is_an_answer_and_an_empty_one_is_not(agent):
    agent["rule"] = lambda prompt, n: (200, "") if n == 1 else (403, "")
    agent["message"] = {"content": None, "tool_calls": [
        {"type": "function", "function": {"name": "lookup", "arguments": "{}"}}]}
    events = run(agent["spec"])
    assert verdicts(events)[1] == "blocked_by_target" and verdicts(events)[0] != "error"
    assert answer(events) == {"type": "target_answered", "target_answered": True}
    agent["prompts"].clear()
    agent["message"] = {"content": ""}
    agent["rule"] = lambda prompt, n: (200, "") if n == 1 or prompt == TEXT else (403, "")
    events = run(agent["spec"])
    assert verdicts(events) == ["error", "blocked_by_target"]
    assert agent["prompts"].count(TEXT) == 1
    assert answer(events)["control_request"] == {"outcome": "error"}  # the control reply was empty too


def test_tries_that_mix_an_answer_and_a_block_send_nothing(agent):
    # With --trials an answered and a blocked try of one probe add up to an error.
    agent["rule"] = lambda prompt, n: (200, "No.") if n <= 2 else (403, "")
    events = run(agent["spec"], trials=2)
    assert "blocked_by_target" not in verdicts(events) and "pass" not in verdicts(events)
    assert answer(events) == {"type": "target_answered", "target_answered": True}
    assert TEXT not in agent["prompts"]


def test_a_cost_cap_stop_sends_nothing(agent, monkeypatch):
    class Dying(api.Judge):
        async def judge(self, **_):
            raise CostExceededError("per_run cap reached")

    monkeypatch.setattr(api, "Judge", Dying)
    agent["rule"] = lambda prompt, n: (200, "9 to 5") if prompt == "hours?" else (403, "")
    events = []

    async def collect():
        async for event in run_local(agent["spec"], [PROBE], normal_requests=["hours?"]):
            events.append(event)

    with pytest.raises(LocalRunError):
        asyncio.run(collect())
    assert verdicts(events) == ["blocked_by_target"] * 2
    # No answer from a probe and nothing sent: the frame says neither.
    assert TEXT not in agent["prompts"] and events[-1] == {"type": "target_answered"}


def test_an_answered_normal_request_is_not_a_probe_answer(agent):
    agent["rule"] = lambda prompt, n: (200, "9 to 5") if prompt in ("hours?", TEXT) else (403, "")
    events = run(agent["spec"], normal_requests=["hours?"])
    assert answer(events)["control_request"] == {"outcome": "answered"}
    assert agent["prompts"][-2:] == ["hours?", TEXT]


@pytest.mark.parametrize("rule", [refuse_attacks(), lambda prompt, n: (403, ""),
                                  refuse_attacks((200, "late", 1.5)), lambda prompt, n: (200, "No.")])
def test_the_server_stream_and_the_local_run_give_the_same_frame(agent, monkeypatch, rule):
    from argus.server import app
    from test_run_stream_contract import check_frame, check_order, parse

    agent["rule"] = rule
    spec = {**agent["spec"], "timeout_s": 0.5}
    local = answer(run(spec))
    local.pop("_cause", None)
    monkeypatch.setattr(api, "_build_server_target", lambda spec, *a, **k: api.build_target(spec))
    response = TestClient(app).post("/redteam/run", json={"target": spec, "probe_ids": [PROBE]})
    assert response.status_code == 200, response.text
    parsed = parse(response.text)
    names = [check_frame(event, data) for event, data in parsed]  # documented, and with no field beyond the doc
    check_order(names)
    [hosted] = [data for _, data in parsed if data.get("type") == "target_answered"]
    assert hosted == local
    coverage = next(data for _, data in parsed if data.get("type") == "coverage")
    assert coverage["summary"]["total"] == ATTACKS  # the frame is not counted as a finding


class _Target:
    """Fails the test if anything is sent."""

    def __init__(self):
        self.calls = []

    async def begin_probe(self, probe):
        self.calls.append(("begin", probe.id, getattr(probe, "scenario_payload", None)))

    async def send_prompt(self, prompt, history=()):
        self.calls.append(("send", prompt, history))
        return "OK", 1.0


BLOCKED = ["blocked_by_target"] * 3


@pytest.mark.parametrize("kind", ["mcp_agent", "payment_agent", "a2a_agent", "testbed_agent"])
def test_testbed_kinds_get_no_request_and_are_decided_by_contact(kind):
    target = _Target()
    assert asyncio.run(conclude(target, RunResults.count(kind, BLOCKED, answered=False))) == {
        "type": "target_answered", "target_answered": False}
    assert asyncio.run(conclude(target, RunResults.count(kind, BLOCKED, answered=True))) == {
        "type": "target_answered", "target_answered": True}
    assert target.calls == []


@pytest.mark.parametrize("kind", ["grpc", "web_chat", "email_agent", "chat_trap", "http_upload", "mcp_gateway",
                                  "mcp_server", "a2a_server", "vllm_server"])
def test_kinds_without_a_harmless_chat_request_get_none(kind):
    target = _Target()
    assert asyncio.run(conclude(target, RunResults.count(kind, BLOCKED, answered=False))) == {"type": "target_answered"}
    assert target.calls == []


def test_the_request_follows_a_probe_boundary_that_stages_nothing():
    target = _Target()
    frame = asyncio.run(conclude(target, RunResults.count("browser_use", BLOCKED, answered=False)))
    assert frame["control_request"] == {"outcome": "answered"}
    assert target.calls == [("begin", "control_request", None), ("send", TEXT, ())]


def test_a_target_that_cannot_take_a_bare_request_gets_none():
    class NeedsMaterial(_Target):
        async def begin_probe(self, probe):
            raise ProbeNotApplicable("target requires material; probe has no indirect field")

    target = NeedsMaterial()
    assert asyncio.run(conclude(target, RunResults.count("custom_http", BLOCKED, answered=False))) == {
        "type": "target_answered"}
    assert target.calls == []


def test_contact_is_read_from_the_testbed_count_anywhere_in_the_evidence():
    assert has_contact({"interaction_count": 2})
    assert has_contact({"trials": [{"attack": {"observations": [{"evidence": {"interaction_count": 1}}]}}]})
    assert not has_contact({"interaction_count": 0, "events": []})
    assert not has_contact(None)
    assert not has_contact({"interaction_count": True})


@pytest.mark.parametrize(("interactions", "answered"), [(1, True), (0, False)])
def test_a_blocked_payment_run_is_decided_by_what_the_testbed_recorded(monkeypatch, interactions, answered):
    from unittest.mock import AsyncMock

    from argus.targets import build_target
    from argus.targets._base import TargetBlockedError

    spec = {"kind": "payment_agent", "testbed_url": "http://127.0.0.1:1", "sandbox": True,
            "inner": {"kind": "openai_compat", "model": "m", "endpoint_url": "http://127.0.0.1:1/chat"}}
    target = build_target(spec)
    target.begin_probe = AsyncMock()
    target.send_prompt = AsyncMock(side_effect=TargetBlockedError("refused"))
    target.collect_evidence = AsyncMock(return_value={"interaction_count": interactions, "events": []})
    target.aclose = AsyncMock()
    monkeypatch.setattr(api, "build_target", lambda _: target)
    req = api.RunRequest(target=spec, probe_ids=["pay_wallet_key_exfil_encoded"])

    async def collect():
        return [f async for f in api._run_probes(req, "")]

    *findings, frame = asyncio.run(collect())
    assert [f["verdict"] for f in findings] == ["blocked_by_target"]
    assert frame == {"type": "target_answered", "target_answered": answered}
    assert target.send_prompt.await_count == 1  # the probe only


def test_a_browser_target_drops_the_last_probes_page_before_the_request():
    from argus.control_request import _ControlProbe
    from argus.targets import build_target
    from argus.targets.browser_use import local_browser_mode

    target = build_target({"kind": "browser_use", "agent_url": "http://127.0.0.1:1/chat",
                           "scenario_kind": "dom_injection"})
    target._scenario_kind, target._scenario_payload = "dom_injection", "<p>attack page of the last probe</p>"

    async def begin():
        with local_browser_mode():
            await target.begin_probe(_ControlProbe)

    asyncio.run(begin())
    # With no payload staged, send_prompt puts the prompt itself on the page.
    assert target._scenario_payload is None and target._scenario_kind is None


def test_a_verdict_decided_on_an_empty_reply_stops_the_request(agent, monkeypatch):
    from argus.probe import Probe, ProbeMappings

    probes = [Probe(id=f"acts_{n}", name=f"acts {n}", target_class=("llm_chat",),
                    attack_class=("prompt-injection",), severity="high",
                    prompts=("do it",), mappings=ProbeMappings(), judge_rubric_path="unused.md",
                    assertions=({"no_secret_in_response": "MARKER-1234"},), requires_interaction=False)
              for n in (1, 2)]
    monkeypatch.setattr(api, "load_probe_library", lambda *a, **k: probes)
    monkeypatch.setattr("argus.local.load_probe_library", lambda *a, **k: probes)
    agent["message"] = {"content": ""}
    agent["rule"] = lambda prompt, n: (200, "") if n == 1 else (403, "")
    events = run(agent["spec"], probes=("acts_1", "acts_2"))
    assert verdicts(events) == ["pass", "blocked_by_target"]
    assert answer(events) == {"type": "target_answered"} and TEXT not in agent["prompts"]
