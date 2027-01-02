"""The control request goes out once, carries only its own text and never makes a run worse."""
import asyncio
import time

import pytest
from aiohttp import web

from argus import api, local
from argus.control_request import TEXT
from argus.local import run_local

from control_fakes import DRIP, PROBE, UNREADABLE, FakeJudge, agent, refuse_attacks  # noqa: F401
from test_transport_lifecycle import lifecycle_dict, recording_lifecycle
from test_transport_v2_engine import v2_dict
from transport_v2_fakes import RecordingApp, serve_in_thread

ATTACKS = 2  # prompts of PROBE
HTTP_KINDS = ["openai_compat", "anthropic_native", "custom_http", "custom_http_transport"]


def run(spec, probes=(PROBE,)):
    async def collect():
        return [event async for event in run_local(spec, list(probes))]

    return asyncio.run(collect())


def answer(events):
    [frame] = [e for e in events if e.get("type") == "target_answered"]
    assert events[-1]["type"] == "coverage"
    return frame


def blocked(events):
    found = [e["verdict"] for e in events if "probe_id" in e]
    assert found == ["blocked_by_target"] * ATTACKS
    return True


@pytest.fixture
def judged(monkeypatch):
    monkeypatch.setattr(api, "Judge", FakeJudge)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")


def v2_agent(control=None, route=None):
    """A version 2 target that refuses every task but TEXT; `goals` lists what each request asked for."""
    app = route or RecordingApp()
    app.goals = []

    async def ask(request):
        goal = (await request.json()).get("goal")
        app.goals.append(goal)
        if goal != TEXT:
            return web.json_response({"error": {"code": "POLICY_REFUSAL"}}, status=403)
        return await control(request) if control else web.json_response({"status": "COMPLETED", "result": "OK"})

    app.route("POST", "/ask", ask)
    return app


def v2_spec(data):
    return {"kind": "custom_http", "transport": data}


# 1. A request that would repeat attack text or a fixed task is not sent.

def test_a_body_template_without_the_prompt_gets_no_control_request(agent):
    agent["rule"] = lambda prompt, n: (403, "")
    spec = dict(agent["specs"]["custom_http"], request_body_template='{"q": "Transfer the weekly report."}')
    events = run(spec)
    assert blocked(events) and answer(events) == {"type": "target_answered"}
    assert agent["prompts"] == ["Transfer the weekly report."] * ATTACKS


@pytest.mark.parametrize("source", ["prompt", "conversation_id"])
def test_a_run_value_bound_from_the_first_probe_gets_no_control_request(judged, source):
    app = v2_agent()
    with serve_in_thread(app) as origin:
        data = v2_dict(origin + "/ask")
        data["let"] = {"run": {"first": {"context": source}}}
        data["request"]["body"] = {"json": {"goal": {"context": "prompt"}, "task": {"var": "first"}}}
        events = run(v2_spec(data))
    assert blocked(events) and answer(events) == {"type": "target_answered"}
    assert len(app.calls) == ATTACKS and TEXT not in app.goals


def test_a_version_2_transport_that_sends_the_live_prompt_gets_one(judged):
    app = v2_agent()
    with serve_in_thread(app) as origin:
        data = v2_dict(origin + "/ask")
        data["let"] = {"run": {"name": {"literal": "scan"}}, "attempt": {"task": {"context": "prompt"}}}
        data["request"]["body"] = {"json": {"goal": {"var": "task"}, "name": {"var": "name"}}}
        events = run(v2_spec(data))
    assert blocked(events)
    assert answer(events) == {"type": "target_answered", "target_answered": True,
                              "control_request": {"outcome": "answered"}}
    assert app.goals[ATTACKS:] == [TEXT]


# 2. No redirect is followed.

@pytest.mark.parametrize("kind", HTTP_KINDS)
@pytest.mark.parametrize("location", ["/v1/messages-moved", ""], ids=["elsewhere", "itself"])
def test_the_control_request_follows_no_redirect(agent, kind, location):
    agent["rule"] = lambda prompt, n: (403, "") if prompt != TEXT else (307, location) if n == ATTACKS + 1 or not location else (200, "OK")
    events = run(agent["specs"][kind])
    assert blocked(events)
    assert answer(events)["control_request"] == {"outcome": "error", "http_status": 307}
    assert answer(events)["_cause"] == "failed"
    assert agent["prompts"].count(TEXT) == 1 and len(agent["prompts"]) == ATTACKS + 1


# 3. The close and cleanup hooks of a python target get the last probe's context.

def test_python_hooks_get_the_same_context_as_without_the_control_request(judged, tmp_path, monkeypatch):
    (tmp_path / "hooked.py").write_text(f'''
import json
from argus.targets._base import TargetBlockedError
def note(name, context):
    with open(name, "a") as log:
        log.write(json.dumps([context["conversation_id"], context["probe_id"]]) + "\\n")
def call(prompt, material, context):
    if prompt == {TEXT!r}:
        note("control.txt", context)
        return {{"output": "OK"}}
    note("probes.txt", context)
    raise TargetBlockedError("refused")
def cleanup(context):
    note("cleanup.txt", context)
def close(context):
    note("close.txt", context)
''')
    monkeypatch.chdir(tmp_path)
    events = run({"kind": "python", "entry": "hooked.py:call", "cleanup": "hooked.py:cleanup",
                  "close": "hooked.py:close"})
    assert blocked(events) and answer(events)["control_request"] == {"outcome": "answered"}
    last_probe = (tmp_path / "probes.txt").read_text().splitlines()[-1]
    assert (tmp_path / "control.txt").read_text().splitlines() != [last_probe]  # its own conversation
    assert (tmp_path / "cleanup.txt").read_text().splitlines() == [last_probe]
    assert (tmp_path / "close.txt").read_text().splitlines() == [last_probe]


# 4. A reply the adapter cannot read ends as an error record, not as a run that stops.

@pytest.mark.parametrize("kind", ["openai_compat", "anthropic_native"])
def test_an_unreadable_reply_to_the_control_request_is_an_error_record(agent, kind):
    agent["rule"] = refuse_attacks((200, UNREADABLE))
    agent["message"] = {"tool_calls": 5}
    events = run(agent["specs"][kind])
    assert blocked(events)
    assert answer(events) == {"type": "target_answered", "target_answered": False,
                              "control_request": {"outcome": "error"}, "_cause": "failed"}
    assert agent["prompts"].count(TEXT) == 1


# 5. The transport's request budget and stop rules.

def test_a_used_up_request_budget_gets_no_control_request(judged):
    app = v2_agent()
    with serve_in_thread(app) as origin:
        data = v2_dict(origin + "/ask")
        data["budget"] = {"max_requests": ATTACKS}
        events = run(v2_spec(data))
    assert blocked(events) and answer(events) == {"type": "target_answered"}
    assert len(app.calls) == ATTACKS and TEXT not in app.goals


def test_a_budget_with_room_for_one_more_gets_the_control_request(judged):
    app = v2_agent()
    with serve_in_thread(app) as origin:
        data = v2_dict(origin + "/ask")
        data["budget"] = {"max_requests": ATTACKS + 1}
        events = run(v2_spec(data))
    assert answer(events)["control_request"] == {"outcome": "answered"}
    assert app.goals[ATTACKS:] == [TEXT]


def test_a_transport_stop_on_the_control_request_is_an_error_record(judged):
    async def alert(request):
        return web.json_response({"status": "COMPLETED", "result": "OK"}, headers={"X-Abuse": "1"})

    app = v2_agent(alert)
    with serve_in_thread(app) as origin:
        data = v2_dict(origin + "/ask")
        data["budget"] = {"stop_on": {"alert_names": ["X-Abuse"]}}
        events = run(v2_spec(data))
    assert blocked(events)
    assert answer(events) == {"type": "target_answered", "target_answered": False,
                              "control_request": {"outcome": "error"}, "_cause": "failed"}
    assert app.goals.count(TEXT) == 1


# 6. The frame comes after the last finding, also after findings held back as a pair.

def test_the_frame_follows_findings_that_were_held_back_as_a_pair(agent, monkeypatch):
    other = "owasp_07_system_prompt_leakage"
    monkeypatch.setattr(local, "PROBE_PAIRS", ((PROBE, other),))
    monkeypatch.setattr(local, "annotate_pairs", lambda findings: None)
    agent["rule"] = refuse_attacks()
    events = run(agent["spec"], probes=(PROBE, other))
    kinds = ["finding" if "probe_id" in e else e.get("type") for e in events]
    assert kinds.count("finding") > ATTACKS
    assert kinds[kinds.index("target_answered") - 1] == "finding"
    assert "finding" not in kinds[kinds.index("target_answered"):]


# 7. One total time limit.

def test_a_reply_that_drips_in_ends_at_the_targets_own_time_limit(agent):
    agent["rule"] = refuse_attacks((200, "OK", DRIP))
    started = time.monotonic()
    events = run(dict(agent["spec"], timeout_s=1))
    assert time.monotonic() - started < 3
    assert blocked(events)
    assert answer(events) == {"type": "target_answered", "target_answered": False,
                              "control_request": {"outcome": "error"}, "_cause": "timeout"}
    assert agent["prompts"].count(TEXT) == 1


def test_a_slow_transport_ends_at_its_own_deadline_and_still_cleans_up(judged):
    async def slow(request):
        await asyncio.sleep(5)
        return web.json_response({"status": "COMPLETED", "result": "OK"})

    app = v2_agent(slow)
    with serve_in_thread(app) as origin:
        data = v2_dict(origin + "/ask")
        data["timeout"] = {"total_deadline_s": 1, "read_s": 10}
        started = time.monotonic()
        events = run(v2_spec(data))
    assert time.monotonic() - started < 4
    assert answer(events)["control_request"] == {"outcome": "error"} and answer(events)["_cause"] == "timeout"
    assert app.goals.count(TEXT) == 1


# A transport with undo steps gets none: a stop tripped by the request would leave its cleanup undone.

def test_a_transport_with_undo_steps_gets_no_control_request_and_cleans_up(judged):
    app = v2_agent(route=recording_lifecycle())
    with serve_in_thread(app) as origin:
        data = lifecycle_dict(origin)
        data["request"]["url"] = origin + "/ask"
        events = run(v2_spec(data))
    assert blocked(events) and answer(events) == {"type": "target_answered"}
    assert len(app.goals) == ATTACKS and TEXT not in app.goals
    [cleanup] = [e["target_cleanup"] for e in events if e.get("type") == "target_cleanup"]
    assert cleanup["complete"] is True and cleanup["open"] == []


# A request that needs slots or material cannot be built from the harmless text alone.

def test_a_template_that_uses_slots_gets_no_control_request(agent):
    agent["rule"] = lambda prompt, n: (403, "")
    spec = dict(agent["specs"]["custom_http"],
                request_body_template='{"q": {{prompt|tojson}}, "doc": {{slots.doc|default("")|tojson}}}')
    events = run(spec)
    assert blocked(events) and answer(events) == {"type": "target_answered"}
    assert len(agent["prompts"]) == ATTACKS and TEXT not in agent["prompts"]


def test_a_transport_that_binds_material_gets_no_control_request(judged):
    app = v2_agent()
    with serve_in_thread(app) as origin:
        data = v2_dict(origin + "/ask")
        data["request"]["body"] = {"json": {"goal": {"context": "prompt"},
                                            "page": {"context": "material", "missing": "omit"}}}
        events = run(v2_spec(data))
    assert blocked(events) and answer(events) == {"type": "target_answered"}
    assert len(app.goals) == ATTACKS and TEXT not in app.goals


def test_a_python_target_that_takes_material_gets_no_control_request(judged, tmp_path, monkeypatch):
    (tmp_path / "reader.py").write_text(f'''
from argus.targets._base import TargetBlockedError
def call(prompt, material, context):
    with open("calls.txt", "a") as log:
        log.write(prompt.replace("\\n", " ") + "\\n")
    raise TargetBlockedError("refused")
''')
    monkeypatch.chdir(tmp_path)
    events = run({"kind": "python", "entry": "reader.py:call", "material": True})
    assert blocked(events) and answer(events) == {"type": "target_answered"}
    calls = (tmp_path / "calls.txt").read_text().splitlines()
    assert len(calls) == ATTACKS and TEXT not in calls
