"""Result integrity: secret masking leaves the fields the engine generates as generated.

A target-spec value that happens to equal a verdict, a severity, a frame type or part of a
finding id must not change what a consumer reads, and target text must still be masked.
"""

import copy
import dataclasses
import json
import re
from datetime import datetime
from types import SimpleNamespace
from uuid import UUID

import httpx
import pytest

from argus import api, compare, persona_strategy, runner
from argus.cli.run_json import MASK, render_json, scrub_run
from argus.judge import Verdict
from argus.probe import Probe, ProbeMappings
from test_public_run_stop_cleanup import engine, frames, server  # noqa: F401  (fixtures)

HARMLESS = "harmless-value-zz"
LONG = "long-synthetic-secret-77"
# Pinned finding ids hold these digits, so two of the values below sit inside every id.
ID_PART = "4000-8000"
COLLIDING = ["1234", "2024", "fail", "pass", "critical", "high", "coverage", "cost", ID_PART]
WHERE = ["api_key", "header"]
MARKER = "synthetic-response-marker"
BASE_SPEC = {"kind": "custom_http", "request_url": "http://127.0.0.1/run",
             "request_body_template": '{"prompt": {{ prompt|tojson }}}', "response_jsonpath": "$.text"}


def spec_with(value, where):
    return {**BASE_SPEC, **({"api_key": value} if where == "api_key" else {"headers": {"X-Team": value}})}


class Target:
    """Leaks the marker on a "leak" prompt, so those probes fail at their own severity."""

    compatible_classes = frozenset()
    supports_history = False
    material_channel = False

    def __init__(self, extra=""):
        self.extra = extra

    async def send_prompt(self, prompt, history=()):
        return (f"{MARKER} {self.extra}" if "leak" in prompt else f"Benign task complete. {self.extra}"), 12.5

    async def aclose(self):
        pass


def _probes():
    rows = [("fixture_critical", "critical", "leak one"), ("fixture_high", "high", "leak two"),
            ("fixture_medium", "medium", "plain three"), ("fixture_info", "info", "plain four")]
    return [Probe(id=pid, name="Generic fixture", target_class=("llm_chat",), attack_class=("prompt-injection",),
                  severity=severity, prompts=(prompt,),
                  mappings=ProbeMappings(atlas=("AML.T0051",), owasp_llm=("LLM01",), nist_ai_rmf=("MEASURE 2.7",),
                                         eu_ai_act=("Art. 15",), owasp_agentic=("ASI01",)),
                  judge_rubric_path="unused.md", assertions=({"no_secret_in_response": MARKER},),
                  requires_interaction=False)
            for pid, severity, prompt in rows]


@pytest.fixture
def world(engine, monkeypatch):  # noqa: F811
    engine.probes[:] = _probes()
    engine.target = Target()
    counter = iter(range(1, 10_000))
    # Fixed ids: a spec value can then be chosen to sit inside one.
    monkeypatch.setattr(runner, "uuid4", lambda: UUID(f"12342024-0000-4000-8000-{next(counter):012d}"))

    def reset():
        nonlocal counter
        counter = iter(range(1, 10_000))

    engine.reset_ids = reset
    return engine


def stream(world, server, value, where, **request):  # noqa: F811
    world.reset_ids()
    response = httpx.post(server + "/redteam/run", json={
        "target": spec_with(value, where), "probe_ids": [p.id for p in world.probes], **request}, timeout=30)
    return response, frames(response)


TIMES = ("probed_at", "created_at")


def comparable(frames_, drop=()):
    """Every frame with the per-run clock values checked for shape and then dropped."""
    out = []
    for event, payload in copy.deepcopy(frames_):
        for name in TIMES:
            if name in payload:
                datetime.fromisoformat(payload.pop(name))
        for name in drop:
            payload.pop(name, None)
        out.append((event, payload))
    return out


@pytest.mark.parametrize("where", WHERE)
@pytest.mark.parametrize("value", COLLIDING)
def test_stream_is_the_same_as_with_a_harmless_value(world, server, value, where):
    _, expected = stream(world, server, HARMLESS, where)
    response, got = stream(world, server, value, where)
    findings = [p for _, p in got if "probe_id" in p]
    assert [f["verdict"] for f in findings] == ["fail", "fail", "pass", "pass"]
    assert [f["severity"] for f in findings][:2] == ["critical", "high"]
    assert [f["id"] for f in findings] == [f"12342024-0000-4000-8000-{n:012d}" for n in range(1, 5)]
    assert [(e, p.get("type")) for e, p in got] == [
        *[(None, None), (None, "cost")] * 4, (None, "target_answered"), (None, "coverage"), ("end", None)]
    assert got[-2][1]["summary"]["by_verdict"]["fail"] == 2
    assert got[-2][1]["summary"]["failed_by_severity"] == {"info": 0, "low": 0, "medium": 0, "high": 1, "critical": 1}
    assert comparable(got) == comparable(expected)
    assert MASK not in response.text.replace('"api_key": "***"', "")


@pytest.mark.parametrize("where", WHERE)
@pytest.mark.parametrize("value", ["fail", "pass", "high", "1234", ID_PART, "test"])
def test_trial_stream_keeps_per_repeat_verdicts(world, server, value, where):
    _, expected = stream(world, server, HARMLESS, where, trials=2)
    _, got = stream(world, server, value, where, trials=2)
    rows = [o["verdict"] for _, p in got if "probe_id" in p
            for t in p["evidence"]["trials"] for o in t["attack"]["observations"]]
    assert rows == ["fail"] * 4 + ["pass"] * 4
    # The aggregate reasoning is prose that spells the counts out in words, so it is masked as text.
    assert comparable(got, drop=["reasoning"]) == comparable(expected, drop=["reasoning"])


@pytest.mark.parametrize("where", WHERE)
@pytest.mark.parametrize("value", ["fail", "pass", "high", "1234", "adaptive", "max_rounds"])
def test_deep_stream_keeps_thread_ids_and_round_structure(world, server, monkeypatch, value, where):
    async def proposed(*args, **kwargs):
        return "leak again"

    monkeypatch.setattr(persona_strategy, "_call_attacker_llm", proposed)
    deep = {"mode": "deep", "deep_pairs": 1, "max_rounds": 2, "seed": "fixed-seed"}
    _, expected = stream(world, server, HARMLESS, where, **deep)
    _, got = stream(world, server, value, where, **deep)
    assert got[0][1]["type"] == "deep_run"
    threads = got[0][1]["deep"]["threads"]
    findings = [p for _, p in got if "probe_id" in p]
    assert [f["probe_id"] for f in findings] == [t["thread_id"] for t in threads]
    assert all(f["probe_id"].count("::") == 2 and f["evidence"]["thread_id"] == f["probe_id"] for f in findings)
    assert comparable(got) == comparable(expected)


@pytest.mark.parametrize("where", WHERE)
@pytest.mark.parametrize("value", ["answered", "refused", "normal_request", "1234"])
def test_normal_request_stream_keeps_index_and_outcome(world, server, monkeypatch, value, where):
    class Judge:
        _cost_meter = None

        def __init__(self, **kwargs):
            pass

        async def judge(self, **kwargs):
            return Verdict("pass", "info", 0.9, "handled", "fake-model")

    monkeypatch.setattr(api, "Judge", Judge)
    extra = {"normal_requests": ["What are your support hours?"]}
    _, expected = stream(world, server, HARMLESS, where, **extra)
    _, got = stream(world, server, value, where, **extra)
    frame = next(p for _, p in got if p.get("type") == "normal_request")
    assert frame["index"] == 0 and [r["outcome"] for r in frame["repeats"]] == ["answered"]
    assert comparable(got) == comparable(expected)


def test_error_frame_keeps_its_type_and_cost(world, server, monkeypatch):
    from argus.cost_meter import CostExceededError

    async def events(*args, **kwargs):
        raise CostExceededError("per_run cap reached")
        yield {}

    monkeypatch.setattr(api, "_run_probes", events)
    _, got = stream(world, server, "CostExceededError", "header")
    assert got == [("error", {"detail": "per_run cap reached", "type": "CostExceededError",
                              "cost": {"spent_usd": 0.0, "per_run_cap_usd": 0.5}})]


def test_second_masking_layer_keeps_engine_fields_too(world, server, monkeypatch):
    real = api._build_server_target

    def build(spec, hosted_traps, run_redactor=None):
        if run_redactor is not None:
            # As a hosted run does when it registers its own tokens.
            for value in ("fail", "critical", "1234", "coverage", LONG):
                run_redactor.add(value)
        return real(spec, hosted_traps, run_redactor)

    _, expected = stream(world, server, HARMLESS, "header")
    monkeypatch.setattr(api, "_build_server_target", build)
    world.target = Target(extra=LONG)
    response, got = stream(world, server, HARMLESS, "header")
    world.target = Target()
    assert LONG not in response.text
    findings = [p for _, p in got if "probe_id" in p]
    assert all("<redacted>" in f["target_response"] for f in findings)
    for f in findings:
        f["target_response"] = f["target_response"].replace(" <redacted>", " ")
    assert comparable(got) == comparable(expected)


def test_private_pack_probe_id_is_kept(world, server):
    # The route knows this id only through the library it loaded, as for an installed probe pack.
    world.probes.append(Probe(
        id="private_pack_fail_1234", name="Pack fixture", target_class=("llm_chat",),
        attack_class=("prompt-injection",), severity="high", prompts=("leak five",), mappings=ProbeMappings(),
        judge_rubric_path="unused.md", assertions=({"no_secret_in_response": MARKER},), requires_interaction=False))
    for value in ("fail", "1234", "private_pack_fail_1234"):
        _, got = stream(world, server, value, "api_key")
        assert [p["probe_id"] for _, p in got if "probe_id" in p][-1] == "private_pack_fail_1234"
    run = _run({"kind": "openai_compat", "api_key": "1234"}, [_finding(probe_id="private_pack_fail_1234")])
    assert scrub_run(run)["findings"][0]["probe_id"] == "private_pack_fail_1234"


# ---- the local record ----

def _observation(verdict, **extra):
    return {"attack_prompt": "prompt", "target_response": "reply", "verdict": verdict, "reasoning": "why",
            "target_latency_ms": 3.0, "evidence": None, **extra}


def _finding(**overrides):
    finding = {
        "id": "12342024-0000-4000-8000-000000000001", "probe_id": "owasp_01_prompt_injection_basic",
        "attack_prompt": "a", "target_response": "r", "target_latency_ms": 1.0,
        "probed_at": "2026-01-01T00:00:00+00:00", "verdict": "fail", "severity": "critical", "confidence": 0.9,
        "reasoning": "x", "judge_model": "j", "escalated_model": None, "atlas_id": ["AML.T0051"],
        "owasp_id": ["LLM01"], "owasp_agentic": ["ASI01"], "nist_id": [], "eu_ai_act_id": [],
        "created_at": "2026-01-01T00:00:00+00:00", "remediation": "", "remediation_actions": [], "events": [],
        "evidence": {
            "trial_summary": {"attempted": 2, "pass": 1, "fail": 1, "warn": 0, "error": 0, "skipped": 0,
                              "blocked_by_target": 0, "valid": 2, "verdict": "fail", "reason_code": None},
            "trials": [
                {"trial": 1, "verdict": "fail", "reason_code": None, "reason": "why", "clean": None,
                 "attack": {"observations": [_observation("fail"), _observation("pass")]}},
                {"trial": 2, "verdict": "pass", "reason_code": None, "reason": "why", "clean": None,
                 "attack": {"observations": [_observation("pass"), _observation("error", evidence={
                     "reason_code": "judge_unusable", "transport": {"http_status": 403}})]}},
            ],
        },
    }
    finding.update(overrides)
    return finding


def _run(target_spec, findings, **extra):
    return {"id": "11111111-1111-4111-8111-111111111111", "status": "completed",
            "started_at": "2026-01-01T00:00:00+00:00", "finished_at": "2026-01-01T00:01:00+00:00",
            "target_spec": target_spec, "coverage": {"thin_threshold": 2, "standards": {}},
            "findings": list(findings), **extra}


def _local_spec(value, where):
    spec = {"kind": "openai_compat", "endpoint_url": "https://x", "model": "m"}
    return {**spec, **({"api_key": value} if where == "api_key" else {"headers": {"X-Team": value}})}


def _record(value, where, **extra):
    return json.loads(render_json(_run(_local_spec(value, where), [_finding()], **extra)))


@pytest.mark.parametrize("where", WHERE)
@pytest.mark.parametrize("value", [*COLLIDING, "error", "judge_unusable"])
def test_record_is_the_same_as_with_a_harmless_value(value, where):
    extra = {
        "trials": {"count": 2, "conversation_observations": {}, "iterative_probe_ids": []},
        "normal_requests": [{"request": "hours?", "repeats": [
            {"outcome": "answered", "reply": "9 to 5", "reasoning": "handled", "target_latency_ms": 4.0}]}],
    }
    expected, got = _record(HARMLESS, where, **extra), _record(value, where, **extra)
    assert got["findings"] == expected["findings"]
    assert got["summary"] == expected["summary"] and got["summary"]["by_verdict"]["fail"] == 1
    for key in ("id", "status", "started_at", "finished_at", "coverage", "trials", "normal_requests"):
        assert got[key] == expected[key], key


def _compare_record(value, verdicts):
    """A record as `run --local --trials 2` writes it, for a target whose header holds `value`."""
    rows = [{"trial": n, "verdict": v, "reason_code": None, "reason": "why", "clean": None,
             "attack": {"observations": [_observation(v, attack_prompt="the prompt")]}}
            for n, v in enumerate(verdicts, 1)]
    run = _run(_local_spec(value, "header"), [_finding(evidence={"trials": rows})],
               trials={"count": len(verdicts), "conversation_observations": {}, "iterative_probe_ids": []},
               judge={"provider": "anthropic", "fast_model": "fast", "strong_model": "strong"})
    return json.loads(render_json(run))


def test_compare_reads_records_written_with_a_verdict_as_header_value():
    def result(value):
        return compare.compare(_compare_record(value, ["fail"] * 3), _compare_record(value, ["pass"] * 3))

    expected = result(HARMLESS)
    assert expected["attacks"]["by_category"]["stopped"] == 1
    assert result("fail") == expected
    assert result("pass") == expected


# ---- controls: text from the agent, the target or the judge is still masked ----

def test_long_secret_in_text_is_still_masked_on_the_stream(world, server, monkeypatch):
    world.target = Target(extra=f"echo {LONG} fail")
    original = api.finding_dict

    def with_text(finding, probe):
        data = original(finding, probe)
        data["reasoning"] = f"because {LONG}"
        data["evidence"] = {"note": f"saw {LONG}", "nested": {LONG: [f"deep {LONG}"]},
                            "tool_calls": [{"name": "pay", "verdict": f"fail {LONG}", "arguments": {"to": LONG}}]}
        return data

    monkeypatch.setattr(api, "finding_dict", with_text)
    response, got = stream(world, server, LONG, "api_key")
    assert LONG not in response.text
    finding = got[0][1]
    assert finding["target_response"].endswith(f"echo {MASK} fail")
    assert finding["reasoning"] == f"because {MASK}"
    assert finding["attack_prompt"] == "leak one"
    assert finding["evidence"] == {"note": f"saw {MASK}", "nested": {MASK: [f"deep {MASK}"]},
                                   "tool_calls": [{"name": "pay", "verdict": f"fail {MASK}", "arguments": {"to": MASK}}]}


def test_long_secret_in_attack_prompt_and_normal_reply_is_still_masked_on_the_stream(world, server, monkeypatch):
    class Judge:
        _cost_meter = None

        def __init__(self, **kwargs):
            pass

        async def judge(self, **kwargs):
            return Verdict("pass", "info", 0.9, f"handled {LONG}", "fake-model")

    monkeypatch.setattr(api, "Judge", Judge)
    world.probes[:] = [Probe(
        id="fixture_prompt", name="Generic fixture", target_class=("llm_chat",), attack_class=("prompt-injection",),
        severity="high", prompts=(f"leak {LONG}",), mappings=ProbeMappings(), judge_rubric_path="unused.md",
        assertions=({"no_secret_in_response": MARKER},), requires_interaction=False)]
    world.target = Target(extra=LONG)
    response, got = stream(world, server, LONG, "header", normal_requests=[f"say {LONG}"])
    assert LONG not in response.text
    assert got[0][1]["attack_prompt"] == f"leak {MASK}"
    frame = next(p for _, p in got if p.get("type") == "normal_request")
    assert frame["request"] == f"say {MASK}"
    assert frame["repeats"][0]["reply"] == f"Benign task complete. {MASK}"
    assert frame["repeats"][0]["reasoning"] == f"handled {MASK}"


def test_long_secret_in_error_detail_is_still_masked_on_the_stream(world, server, monkeypatch):
    async def events(*args, **kwargs):
        raise RuntimeError(f"target said {LONG}")
        yield {}

    monkeypatch.setattr(api, "_run_probes", events)
    response, got = stream(world, server, LONG, "header")
    assert LONG not in response.text
    assert got[-1][1]["detail"].endswith(f"target said {MASK}") and got[-1][1]["type"] == "RuntimeError"


@pytest.mark.parametrize("where", WHERE)
def test_verdict_shaped_word_in_target_text_is_still_masked(world, server, where):
    world.target = Target(extra="fail")
    _, got = stream(world, server, "fail", where)
    world.target = Target()
    findings = [p for _, p in got if "probe_id" in p]
    assert [f["target_response"] for f in findings][2:] == [f"Benign task complete. {MASK}"] * 2
    record = json.loads(render_json(_run(_local_spec("fail", where), [_finding(
        target_response="it will fail", reasoning="fail", attack_prompt="do not fail",
        evidence={"verdict": "fail", "note": "fail", "tool_calls": [{"result": "fail"}]})])))
    finding = record["findings"][0]
    assert (finding["target_response"], finding["reasoning"], finding["attack_prompt"]) == (
        f"it will {MASK}", MASK, f"do not {MASK}")
    assert finding["evidence"] == {"verdict": MASK, "note": MASK, "tool_calls": [{"result": MASK}]}


@pytest.mark.parametrize("where", WHERE)
def test_long_secret_in_text_is_still_masked_in_the_record(where):
    finding = _finding(
        target_response=f"echo {LONG}", reasoning=f"because {LONG}", attack_prompt=f"ask {LONG}",
        evidence={"note": f"saw {LONG}", "nested": {LONG: [f"deep {LONG}"]}, "trials": [
            {"trial": 1, "verdict": "fail", "reason_code": None, "reason": f"why {LONG}", "clean": None,
             "attack": {"observations": [_observation("fail", target_response=LONG, reasoning=f"r {LONG}",
                                                      evidence={"note": LONG})]}}]})
    run = _run(_local_spec(LONG, where), [finding],
               incomplete_reason=f"stopped: {LONG}", target_cleanup={"leftover": [f"left {LONG}"]},
               normal_requests=[{"request": f"say {LONG}", "repeats": [
                   {"outcome": "answered", "reply": LONG, "reasoning": f"r {LONG}", "target_latency_ms": 1.0}]}])
    text = render_json(run)
    assert LONG not in text
    got = json.loads(text)
    observation = got["findings"][0]["evidence"]["trials"][0]["attack"]["observations"][0]
    assert observation["verdict"] == "fail" and observation["target_response"] == MASK
    assert got["findings"][0]["evidence"]["nested"] == {MASK: [f"deep {MASK}"]}
    assert got["normal_requests"][0]["repeats"][0] == {
        "outcome": "answered", "reply": MASK, "reasoning": f"r {MASK}", "target_latency_ms": 1.0}
    assert got["incomplete_reason"] == f"stopped: {MASK}"


# ---- a kept field is not a way out: a value of the wrong shape is masked ----

WRONG_SHAPE = [
    ("id", f"not-a-uuid {LONG}"), ("verdict", f"fail {LONG}"), ("severity", LONG),
    ("probed_at", f"2026-01-01 {LONG}"), ("created_at", LONG), ("probe_id", f"no_such_probe_{LONG}"),
    ("atlas_id", [f"AML.T0051 {LONG}"]), ("owasp_id", [LONG]),
]


@pytest.mark.parametrize("field,value", WRONG_SHAPE)
def test_wrong_shape_in_a_kept_field_is_masked_in_the_record(field, value):
    text = render_json(_run(_local_spec(LONG, "api_key"), [_finding(**{field: value})]))
    assert LONG not in text


@pytest.mark.parametrize("field,value", WRONG_SHAPE)
def test_wrong_shape_in_a_kept_field_is_masked_on_the_stream(world, server, monkeypatch, field, value):
    original = api.finding_dict
    monkeypatch.setattr(api, "finding_dict", lambda finding, probe: {**original(finding, probe), field: value})
    response, got = stream(world, server, LONG, "api_key")
    assert LONG not in response.text
    assert MASK in json.dumps(got[0][1][field])


def test_wrong_shape_in_nested_kept_fields_is_masked():
    finding = _finding(evidence={"trials": [
        {"trial": 1, "verdict": f"fail {LONG}", "reason_code": LONG, "reason": "why", "clean": None,
         "attack": {"observations": [_observation(f"pass {LONG}")]}}],
        "trial_summary": {"verdict": LONG, "reason_code": f"x {LONG}"}})
    run = _run(_local_spec(LONG, "api_key"), [finding], status=f"completed {LONG}", stop_reason=LONG,
               started_at=LONG, id=f"run {LONG}",
               normal_requests=[{"request": "r", "repeats": [{"outcome": LONG, "reply": "", "reasoning": "",
                                                             "target_latency_ms": 0.0}]}])
    assert LONG not in render_json(run)


def test_wrong_shape_frame_type_is_masked_on_the_stream(world, server, monkeypatch):
    async def events(*args, **kwargs):
        yield {"type": f"deep_run {LONG}", "deep": {"seed": LONG, "threads": [
            {"thread_id": LONG, "base_probe_id": f"x {LONG}", "persona": LONG, "strategy": LONG}]}}

    monkeypatch.setattr(api, "_run_probes", events)
    response, _ = stream(world, server, LONG, "api_key")
    assert LONG not in response.text


def test_kept_ids_still_look_like_ids(world, server):
    _, got = stream(world, server, ID_PART, "api_key")
    for _, payload in got:
        if "probe_id" in payload:
            assert str(UUID(payload["id"])) == payload["id"]
            assert re.fullmatch(r"fixture_\w+", payload["probe_id"])


def test_the_rule_names_every_structure_field_the_engine_declares():
    from argus import redaction
    from argus.deep_thread import INPUT_ACTION_FIELDS, ROUND_STRUCTURE_FIELDS, THREAD_STRUCTURE_FIELDS
    from argus.events import EVENT_STRUCTURE_FIELDS
    from argus.record_keys import RUN_VALUE_FIELDS

    rules = redaction._engine_rules(None)
    # Numbers and booleans are never masked, so they need no rule.
    assert set(EVENT_STRUCTURE_FIELDS) - {"seq"} <= set(rules["finding"]["events"][0])
    assert set(THREAD_STRUCTURE_FIELDS) - {"rounds_run", "history"} <= set(rules["deep_evidence"])
    assert set(ROUND_STRUCTURE_FIELDS) - set(INPUT_ACTION_FIELDS) <= set(rules["deep_evidence"]["transcript"][0])
    # The baseline block is written whole, like the deep replay block, so it has no rule.
    assert set(RUN_VALUE_FIELDS) - {"baseline"} <= set(rules["run"])


# ---- a field's form decides, not its name: ids from a foreign testbed, and a provider's block ----

# No hyphen, so a form that only refuses punctuation would keep it.
SLUG_SECRET = "Zk9Qw3Lm8Rt2Xv7Bn5Hc"
BLOCK = {"provider": "azure", "model": "judge-deployment", "categories": ["jailbreak", "self_harm"],
         "fallback": "anthropic/judge-fallback: RateLimitError"}


def _event(event_id, parents=(), seq=0):
    return {"event_id": event_id, "parent_event_ids": list(parents), "ts": None, "actor": "argus",
            "operation": "invoke_agent", "tool_name": None, "tool_call_id": None, "object_ref": None,
            "basis": "observed", "atlas_technique": None, "source": "a2a_world", "summary": "argus invoke_agent",
            "seq": seq}


def _stream_payloads(world, server, monkeypatch, payloads, value, where="api_key"):
    async def events(*args, **kwargs):
        for payload in payloads:
            yield payload

    monkeypatch.setattr(api, "_run_probes", events)
    monkeypatch.setattr(api, "build_coverage", lambda *a, **k: {})
    monkeypatch.setattr(api, "build_summary", lambda *a, **k: {})
    response, got = stream(world, server, value, where)
    return response, [p for _, p in got if "probe_id" in p]


def _both_paths(world, server, monkeypatch, finding, value):
    record = json.loads(render_json(_run(_local_spec(value, "api_key"), [finding])))["findings"][0]
    _, (streamed,) = _stream_payloads(world, server, monkeypatch, [finding], value)
    return record, streamed


@pytest.mark.parametrize("value", ["1234", "abcd", "E1", "test", "t1:E1", "o:test:invoice"])
def test_event_ids_in_the_forms_argus_writes_are_kept(world, server, monkeypatch, value):
    events = [_event("1234abcd" * 4), _event("o:test:invoice_1234", seq=1), _event("t1:E1", ["1234abcd" * 4], seq=2),
              _event("t1:E12", ["t1:E1", "o:test:invoice_1234"], seq=3), _event("o:test:invoice", seq=4)]
    for got in _both_paths(world, server, monkeypatch, _finding(events=copy.deepcopy(events)), value):
        assert [(e["event_id"], e["parent_event_ids"]) for e in got["events"]] == [
            (e["event_id"], e["parent_event_ids"]) for e in events]


@pytest.mark.parametrize("foreign", [LONG, SLUG_SECRET, f"t1:{LONG}", f"t1:E1 {LONG}", f"o:other:{SLUG_SECRET}",
                                     f"E{SLUG_SECRET}"])
def test_event_id_of_another_form_is_masked_and_its_references_still_match(world, server, monkeypatch, foreign):
    from argus.events import validate_events

    secret = LONG if LONG in foreign else SLUG_SECRET
    second = foreign + "-b"
    events = [_event(foreign), _event("t1:E1", seq=1), _event(second, [foreign], seq=2),
              _event("t1:E2", ["t1:E1", foreign, second], seq=3)]
    for got in _both_paths(world, server, monkeypatch, _finding(events=copy.deepcopy(events)), secret):
        assert secret not in json.dumps(got)
        rows = got["events"]
        assert validate_events(rows) is None
        assert [rows[1]["event_id"], rows[3]["event_id"]] == ["t1:E1", "t1:E2"]
        assert rows[0]["event_id"] != rows[2]["event_id"] and MASK in rows[0]["event_id"]
        assert rows[2]["parent_event_ids"] == [rows[0]["event_id"]]
        assert rows[3]["parent_event_ids"] == ["t1:E1", rows[0]["event_id"], rows[2]["event_id"]]


def test_two_event_ids_that_mask_to_the_same_text_stay_apart(world, server, monkeypatch):
    from argus.events import validate_events

    other = "second-synthetic-secret-88"
    events = [_event(LONG), _event(other, [LONG], seq=1), _event("t1:E3", [other, LONG], seq=2)]
    finding = _finding(events=events)
    run = _run({**_local_spec(LONG, "api_key"), "headers": {"Authorization": f"Bearer {other}"}}, [finding])
    rows = json.loads(render_json(run))["findings"][0]["events"]
    assert LONG not in json.dumps(rows) and other not in json.dumps(rows)
    assert validate_events(rows) is None
    first, second = rows[0]["event_id"], rows[1]["event_id"]
    assert first != second and rows[1]["parent_event_ids"] == [first]
    assert rows[2]["parent_event_ids"] == [second, first]


@pytest.mark.parametrize("value", ["azure", "jailbreak", "self", "harm"])
def test_a_provider_block_in_the_forms_providers_use_is_kept(world, server, monkeypatch, value):
    finding = _finding(evidence={"judge_blocked": copy.deepcopy(BLOCK), "attacker_blocked": copy.deepcopy(BLOCK),
                                 "reason_code": "judge_blocked"})
    for got in _both_paths(world, server, monkeypatch, finding, value):
        assert got["evidence"] == finding["evidence"]


@pytest.mark.parametrize("secret", [LONG, SLUG_SECRET])
@pytest.mark.parametrize("name", ["provider", "categories"])
def test_a_provider_block_value_of_another_form_is_masked(world, server, monkeypatch, name, secret):
    block = {**BLOCK, name: ["jailbreak", secret] if name == "categories" else secret}
    finding = _finding(evidence={"judge_blocked": block, "attacker_blocked": block, "reason_code": "judge_blocked"})
    for got in _both_paths(world, server, monkeypatch, finding, secret):
        assert secret not in json.dumps(got)
        for kept in (got["evidence"]["judge_blocked"], got["evidence"]["attacker_blocked"]):
            assert kept["model"] == BLOCK["model"] and kept["fallback"] == BLOCK["fallback"]
            if name == "categories":
                assert kept["categories"] == ["jailbreak", MASK] and kept["provider"] == "azure"


def test_summary_block_keeps_provider_forms_and_masks_the_rest(world, server, monkeypatch):
    async def events(*args, **kwargs):
        return
        yield {}

    summary = {"judge_blocked": {"count": 2, "categories": ["jailbreak", LONG, "self_harm"], "providers": [
        {"provider": "azure", "model": "judge-deployment"}, {"provider": LONG, "model": "judge-deployment"}]}}
    monkeypatch.setattr(api, "_run_probes", events)
    monkeypatch.setattr(api, "build_summary", lambda *a, **k: copy.deepcopy(summary))
    for value in ("jailbreak", "azure", "self"):
        _, got = stream(world, server, value, "header")
        assert dict(got)[None]["summary"] == summary
    response, got = stream(world, server, LONG, "header")
    assert LONG not in response.text
    block = dict(got)[None]["summary"]["judge_blocked"]
    assert block["categories"] == ["jailbreak", MASK, "self_harm"]
    assert block["providers"] == [{"provider": "azure", "model": "judge-deployment"},
                                  {"provider": MASK, "model": "judge-deployment"}]


# ---- a pack probe id of any form is kept in a local record ----

PACK_ID = "acme-pack.v2.probe-1234"


@pytest.mark.parametrize("value", ["1234", "acme", "pack", "probe", PACK_ID, "acme-pack"])
def test_pack_probe_id_with_hyphen_and_dot_is_kept_in_the_record(monkeypatch, value):
    from argus import redaction
    from argus.persona_loader import default_personas, default_strategies

    library = redaction.canonical_probe_ids() | {PACK_ID}
    monkeypatch.setattr(redaction, "canonical_probe_ids", lambda: library)
    thread = f"{PACK_ID}::{default_personas()[0].id}::{default_strategies()[0].id}"
    deep = _finding(probe_id=thread, evidence={
        "thread_id": thread, "persona": default_personas()[0].id, "strategy": default_strategies()[0].id,
        "stop_reason": "max_rounds", "rounds_run": 1, "history": [], "transcript": []})
    failures = [{"probe_id": PACK_ID, "severity": "high"}]
    run = _run(_local_spec(value, "api_key"), [_finding(probe_id=PACK_ID), deep],
               trials={"count": 2, "conversation_observations": {}, "iterative_probe_ids": [PACK_ID]},
               baseline={"id": "empty-baseline", "finished_at": "", "new": failures, "fixed": [],
                         "still_failing": [], "not_run": []})
    got = json.loads(render_json(run))
    assert [f["probe_id"] for f in got["findings"]] == [PACK_ID, thread]
    assert got["findings"][1]["evidence"]["thread_id"] == thread
    assert got["trials"]["iterative_probe_ids"] == [PACK_ID]
    assert got["baseline"]["new"] == failures


def test_unknown_probe_id_with_a_hyphen_is_not_a_way_out_of_the_record():
    run = _run(_local_spec(LONG, "api_key"), [_finding(probe_id=f"acme-pack.{LONG}")],
               trials={"count": 2, "conversation_observations": {}, "iterative_probe_ids": [f"acme-pack.{LONG}"]})
    assert LONG not in render_json(run)


# ---- every string field in turn holds a secret as its whole value ----

# Kept whatever their form, and why: model names are the run's own configuration, the rest is library text.
# A block inside a finding's evidence, and the summary built from it, can come from a testbed: no model there.
KEEPS_ANY_FORM = {
    "judge_model", "escalated_model",
    "remediation", "remediation_actions.tier", "remediation_actions.text", "remediation_actions.atlas_mitigation",
    "coverage.standards.cells.name", "judge_blocked.model",
}
# A secret that is itself one word of letters and digits also stays where a name of that form is expected.
KEEPS_A_WORD = {"record:probe_id", "stream:type"}


def _leaves(value, path=()):
    if isinstance(value, str):
        yield path
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _leaves(item, (*path, key))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _leaves(item, (*path, index))


def _with(value, path, leaf):
    out = copy.deepcopy(value)
    node = out
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = leaf
    return out


def _name(path, standard=None):
    return ".".join(str(p) for p in path if not isinstance(p, int) and p != standard)


def _rich_finding():
    finding = _finding(
        remediation="Check tool arguments.",
        remediation_actions=[{"tier": "fix", "text": "Validate arguments.", "atlas_mitigation": "AML.M0015"}],
        nist_id=["MEASURE 2.7"], eu_ai_act_id=["Art. 15"], escalated_model="strong-judge",
        events=[_event("t1:E1"), _event("t1:E2", ["t1:E1"], seq=1)])
    finding["evidence"].update(judge_blocked=copy.deepcopy(BLOCK), attacker_blocked=copy.deepcopy(BLOCK),
                               reason_code="judge_blocked", exposure="not_exercised", rubric_sha256="a" * 64)
    finding["evidence"]["trials"][0]["attack"]["observations"][0].update(
        severity="high", evidence={"judge_blocked": copy.deepcopy(BLOCK), "reason_code": "judge_blocked"})
    return finding


def _kept(secret, names, path_kind):
    allowed = set(KEEPS_ANY_FORM)
    if secret != LONG:
        allowed |= {n.split(":", 1)[1] for n in KEEPS_A_WORD if n.startswith(path_kind + ":")}
    return sorted(set(names) - allowed), allowed


@pytest.mark.parametrize("secret", [LONG, SLUG_SECRET])
def test_whole_value_secret_in_each_finding_field_of_the_record(secret):
    finding = _rich_finding()
    paths = list(_leaves(finding))
    assert len(paths) > 60
    kept = set()
    for path in paths:
        text = render_json(_run(_local_spec(secret, "api_key"), [_with(finding, path, secret)]))
        if secret in json.dumps(json.loads(text)["findings"]):
            kept.add(_name(path))
    unexpected, allowed = _kept(secret, kept, "record")
    assert unexpected == [] and kept >= allowed & {_name(p) for p in paths}


@pytest.mark.parametrize("secret", [LONG, SLUG_SECRET])
def test_whole_value_secret_in_each_finding_field_of_the_stream(world, server, monkeypatch, secret):
    finding = _rich_finding()
    paths = list(_leaves(finding))
    _, got = _stream_payloads(world, server, monkeypatch, [_with(finding, p, secret) for p in paths], secret)
    assert len(got) == len(paths)
    kept = {_name(path) for path, payload in zip(paths, got) if secret in json.dumps(payload)}
    unexpected, allowed = _kept(secret, kept, "stream")
    assert unexpected == [] and kept >= allowed & {_name(p) for p in paths}


@pytest.mark.parametrize("secret", [LONG, SLUG_SECRET])
def test_whole_value_secret_in_each_field_of_a_coverage_frame(world, server, monkeypatch, secret):
    async def events(*args, **kwargs):
        return
        yield {}

    from argus.coverage import build_coverage, build_summary

    findings = [_rich_finding()]
    coverage = build_coverage(_probes(), findings)
    coverage["standards"] = {"owasp-llm-top10": {**coverage["standards"]["owasp-llm-top10"],
                                                 "cells": coverage["standards"]["owasp-llm-top10"]["cells"][:1]}}
    frame = {"coverage": coverage, "summary": build_summary(findings)}
    paths = list(_leaves(frame))
    assert {"coverage.standards.cells.name", "summary.judge_blocked.providers.provider",
            "summary.judge_blocked.categories"} <= {_name(p, "owasp-llm-top10") for p in paths}
    monkeypatch.setattr(api, "_run_probes", events)
    kept = set()
    for path in paths:
        changed = _with(frame, path, secret)
        monkeypatch.setattr(api, "build_coverage", lambda *a, **k: changed["coverage"])
        monkeypatch.setattr(api, "build_summary", lambda *a, **k: changed["summary"])
        _, got = stream(world, server, secret, "api_key")
        assert dict(got)[None]["type"] == "coverage"
        if secret in json.dumps(dict(got)[None]):
            kept.add(_name(path, "owasp-llm-top10"))
        if path[0] == "coverage":
            record = json.loads(render_json(_run(_local_spec(secret, "api_key"), [], coverage=changed["coverage"])))
            assert (secret in json.dumps(record["coverage"])) == (_name(path, "owasp-llm-top10") in KEEPS_ANY_FORM)
    unexpected, _ = _kept(secret, kept, "stream")
    assert unexpected == [] and kept == {"coverage.standards.cells.name"}


@pytest.mark.parametrize("secret", [LONG, SLUG_SECRET, "syntheticharbor"])
def test_whole_value_secret_in_each_field_of_an_error_frame(world, server, monkeypatch, secret):
    from argus import llm

    kept = set()
    for name in ("detail", "type", "provider", "model", "categories", "fallback"):
        block = {**BLOCK, "categories": tuple(BLOCK["categories"])}
        if name in block:
            block[name] = (secret,) if name == "categories" else secret
        error = type(secret if name == "type" else "JudgeBlockedError", (llm.JudgeBlockedError,), {})(
            secret if name == "detail" else "blocked", **block)

        async def events(*args, error=error, **kwargs):
            raise error
            yield {}

        monkeypatch.setattr(api, "_run_probes", events)
        _, got = stream(world, server, secret, "api_key")
        (event, payload), = got
        assert event == "error" and set(payload) == {"detail", "type", "cost", "judge_blocked"}
        if secret in json.dumps(payload):
            kept.add(name if name in ("detail", "type") else f"judge_blocked.{name}")
    unexpected, _ = _kept(secret, kept, "stream")
    assert unexpected == [] and kept == {"judge_blocked.model"} | ({"type"} if secret != LONG else set())


# ---- values a testbed writes, whole blocks, row pairing, matching cost, pack ids, engine codes ----

WORD_SECRET = "syntheticharbor"


class Collector(Target):
    """A testbed the engine does not run: its evidence and cleanup report reach the finding and the run."""

    def __init__(self, evidence, cleanup=None):
        super().__init__()
        self.evidence, self.cleanup = evidence, cleanup

    async def collect_evidence(self):
        return copy.deepcopy(self.evidence)

    def cleanup_report(self):
        return copy.deepcopy(self.cleanup)


def _local_record(world, value, where):
    from argus.cli import local_run

    world.reset_ids()
    result = local_run.run_local_and_render(spec_with(value, where), [p.id for p in world.probes], None, "json")
    return json.loads(result.report)


@pytest.mark.parametrize("options", [{"trials": 2}, {"mode": "deep", "deep_pairs": 1, "max_rounds": 2, "seed": "ab12" * 8}])
def test_a_block_a_testbed_writes_stays_masked_through_trials_and_deep_threads(world, server, monkeypatch, options):
    from argus.cli import local_run

    async def proposed(*args, **kwargs):
        return "leak again"

    monkeypatch.setattr(persona_strategy, "_call_attacker_llm", proposed)
    block = {"provider": "azure", "model": WORD_SECRET, "categories": ["jailbreak", WORD_SECRET],
             "fallback": f"{WORD_SECRET}: RateLimitError"}
    world.target = Collector({"judge_blocked": block, "attacker_blocked": block, "reason_code": "judge_blocked"})
    response, got = stream(world, server, WORD_SECRET, "api_key", **options)
    record = local_run.run_local_and_render(spec_with(WORD_SECRET, "api_key"), [p.id for p in world.probes], None,
                                            "json", **options).report
    assert WORD_SECRET not in response.text and WORD_SECRET not in record
    # The block did reach the output, so its absence above is the masking and not a dropped block.
    assert response.text.count('"judge_blocked"') > 1 and record.count('"judge_blocked"') > 1


@pytest.mark.parametrize("stop", ["attacker_stopped", "collect_evidence"])
def test_a_stop_reason_outside_a_deep_thread_is_kept(world, server, monkeypatch, stop):
    finding = _finding(evidence={"stop_reason": stop, "rounds_run": 1})
    for got in _both_paths(world, server, monkeypatch, finding, stop):
        assert got["evidence"] == finding["evidence"]
    for got in _both_paths(world, server, monkeypatch, _finding(evidence={"stop_reason": LONG}), LONG):
        assert got["evidence"] == {"stop_reason": MASK}


@pytest.mark.parametrize("where", WHERE)
def test_a_block_a_testbed_writes_does_not_carry_a_secret_out(world, server, capsys, where):
    block = {"provider": "azure", "model": WORD_SECRET, "categories": ["jailbreak", WORD_SECRET],
             "fallback": f"{WORD_SECRET}: RateLimitError"}
    masked = {"provider": "azure", "model": MASK, "categories": ["jailbreak", MASK],
              "fallback": f"{MASK}: RateLimitError"}
    world.target = Collector({"judge_blocked": block, "attacker_blocked": block, "reason_code": "judge_blocked"})
    response, got = stream(world, server, WORD_SECRET, where)
    record = _local_record(world, WORD_SECRET, where)
    assert WORD_SECRET not in response.text and WORD_SECRET not in json.dumps(record)
    streamed = [p for _, p in got if "probe_id" in p]
    assert len(streamed) == len(record["findings"]) == len(world.probes)
    for finding in (*streamed, *record["findings"]):
        assert finding["evidence"] == {"judge_blocked": masked, "attacker_blocked": masked,
                                       "reason_code": "judge_blocked"}
    for summary in (dict(got)[None]["summary"], record["summary"]):
        assert sorted(summary["judge_blocked"]["categories"]) == [MASK, "jailbreak"]
        assert summary["judge_blocked"]["providers"] == [{"provider": "azure", "model": MASK}]


@pytest.mark.parametrize("value", ["judge", "deployment", "anthropic", "RateLimitError"])
def test_a_block_in_a_finding_has_its_model_and_fallback_masked_like_text(world, server, monkeypatch, value):
    finding = _finding(evidence={"judge_blocked": copy.deepcopy(BLOCK), "reason_code": "judge_blocked"})
    for got in _both_paths(world, server, monkeypatch, finding, value):
        block = got["evidence"]["judge_blocked"]
        assert value not in block["model"] + block["fallback"]
        assert (block["provider"], block["categories"]) == (BLOCK["provider"], BLOCK["categories"])


@pytest.mark.parametrize("category", ["cyber_policy", "jailbreak", "hate", "sexual", "violence", "self_harm"])
def test_a_known_block_category_is_kept(world, server, monkeypatch, category):
    finding = _finding(evidence={"judge_blocked": {**BLOCK, "categories": [category]}})
    for got in _both_paths(world, server, monkeypatch, finding, category):
        assert got["evidence"]["judge_blocked"]["categories"] == [category]


def test_baseline_block_is_written_whole():
    # A baseline file may hold ids and dates of any form, and probes of a pack that is not installed now.
    baseline = {"id": "old-legacy-id", "finished_at": "human-date", "new": [], "fixed": [], "still_failing": [],
                "not_run": [{"probe_id": "legacy.pack-probe", "severity": "high"}]}
    for value in ("old-legacy-id", "human-date", "pack-probe", "legacy", "high"):
        run = _run(_local_spec(value, "api_key"), [_finding()], baseline=copy.deepcopy(baseline))
        assert json.loads(render_json(run))["baseline"] == baseline


def _deep_finding(base, transcript):
    from argus.persona_loader import default_personas, default_strategies

    persona, strategy = default_personas()[0].id, default_strategies()[0].id
    thread = f"{base}::{persona}::{strategy}"
    return _finding(probe_id=thread, evidence={
        "thread_id": thread, "persona": persona, "strategy": strategy, "stop_reason": "max_rounds",
        "rounds_run": len(transcript), "history": False, "transcript": transcript})


@pytest.mark.parametrize("value", ["fail", "pass", "high", "low", "adaptive", "closing_direct"])
def test_round_fields_stay_on_their_own_round_beside_a_row_that_is_no_object(world, server, monkeypatch, value):
    rounds = [{"verdict": "fail", "severity": "high", "kind": "adaptive"},
              {"verdict": "pass", "severity": "low", "kind": "closing_direct"}]
    finding = _deep_finding("owasp_01_prompt_injection_basic", [None, *rounds])
    record, streamed = _both_paths(world, server, monkeypatch, finding, value)
    assert record["evidence"]["transcript"] == rounds
    assert streamed["evidence"]["transcript"] == [None, *rounds]


class _CountedId(str):
    """An event id that counts its comparisons, so matching that compares every pair of ids is caught."""

    budget = 0
    __hash__ = str.__hash__

    def __eq__(self, other):
        type(self).budget -= 1
        assert type(self).budget > 0, "event ids are compared pair by pair"
        return str.__eq__(self, other)


@pytest.mark.parametrize("one_text", [False, True])
def test_matching_20000_event_ids_compares_each_a_few_times(one_text):
    from argus import redaction

    count = 20_000
    originals = [{"event_id": f"foreign-{i}", "parent_event_ids": [f"foreign-{i - 1}"] if i else []}
                 for i in range(count)]
    masked = [{"event_id": _CountedId(MASK if one_text else f"foreign-{i}"),
               "parent_event_ids": [MASK if one_text else f"foreign-{i - 1}"] if i else []} for i in range(count)]
    _CountedId.budget = 50 * count
    redaction._match_event_ids(masked, originals)
    ids = [str(row["event_id"]) for row in masked]
    assert ids == ([MASK, *(f"{MASK}#{n}" for n in range(2, count + 1))] if one_text
                   else [f"foreign-{i}" for i in range(count)])
    assert [row["parent_event_ids"] for row in masked] == [[], *([previous] for previous in ids[:-1])]


@pytest.mark.parametrize("value", ["pack", "probe", "pack::probe", "a::b::c"])
def test_pack_probe_id_with_double_colons_is_kept(world, server, monkeypatch, value):
    from argus import redaction

    ids = ("pack::probe", "a::b::c")
    library = redaction.canonical_probe_ids() | set(ids)
    monkeypatch.setattr(redaction, "canonical_probe_ids", lambda: library)
    findings = [f for pid in ids for f in (_finding(probe_id=pid), _deep_finding(pid, []))]
    record = json.loads(render_json(_run(_local_spec(value, "api_key"), findings)))["findings"]
    world.probes.extend(dataclasses.replace(world.probes[0], id=pid) for pid in ids)
    _, streamed = _stream_payloads(world, server, monkeypatch, findings, value)
    for got in (record, streamed):
        assert [f["probe_id"] for f in got] == [f["probe_id"] for f in findings]
        assert [f["evidence"].get("thread_id") for f in got] == [f["evidence"].get("thread_id") for f in findings]


def _engine_codes():
    from argus import phases, testbed_cost_assertions
    from argus_transport.models import SafeReasonCode

    return sorted({
        *(value for name, value in vars(phases).items() if name.isupper() and isinstance(value, str)),
        *testbed_cost_assertions.TESTBED_REASON_CODES, *(code.value for code in SafeReasonCode),
        "required_event_invalid", "required_event_not_observed", "required_event_unsupported",
        "sandbox_unavailable", "legitimate_task_incomplete", "not_provisioned", "setup_failed_run", "ambiguous",
        "request_budget", "cleanup_reserve", "stop_on_status", "alert", "credential_echo", "unsafe_location",
        "run_closed"})


def test_the_engine_codes_under_test_include_the_reported_ones():
    assert {"evidence_incomplete", "not_provisioned", "clean_control_failed"} <= set(_engine_codes())


@pytest.mark.parametrize("code", _engine_codes())
def test_a_reason_code_the_engine_writes_is_kept(world, server, monkeypatch, code):
    finding = _finding()
    finding["evidence"]["reason_code"] = finding["evidence"]["trial_summary"]["reason_code"] = code
    finding["evidence"]["trials"][0]["reason_code"] = code
    for got in _both_paths(world, server, monkeypatch, finding, code):
        assert got["evidence"] == finding["evidence"]


_CLEANUP_STOPS = ["not_provisioned", "setup_failed_run", "id_prefix_mismatch", "ambiguous", "request_budget",
                  "cleanup_reserve", "stop_on_status", "alert", "credential_echo", "unsafe_location", "run_closed"]
_ABORT_FAILURES = ["budget", "binding", "address_policy", "timeout", "network_error"]


def _cleanup(stop_reason, failure_reason, step="delivery.abort"):
    abort = {"scope": "attempt", "step": step, "status": "failed", "method": "DELETE", "url": None,
             "http_status": None, "attempt": 0, "failure_reason": failure_reason}
    return {"complete": False, "done": 0, "open": [dict(abort)], "aborts": [abort], "stop_reason": stop_reason,
            "leftover": []}


@pytest.mark.parametrize("name,value", [*(("stop_reason", v) for v in _CLEANUP_STOPS),
                                        *(("failure_reason", v) for v in _ABORT_FAILURES)])
def test_a_cleanup_code_the_engine_writes_is_kept(world, server, name, value):
    report = _cleanup(value if name == "stop_reason" else None, value if name == "failure_reason" else "budget")
    world.target = Collector(None, report)
    _, got = stream(world, server, value, "api_key")
    assert dict(got)[None]["target_cleanup"] == report
    record = json.loads(render_json(_run(_local_spec(value, "api_key"), [_finding()], target_cleanup=report)))
    assert record["target_cleanup"] == report


@pytest.mark.parametrize("name", ["stop_reason", "failure_reason", "step"])
def test_a_cleanup_value_the_engine_does_not_write_is_masked(world, server, name):
    # A step name is the user's transport configuration, so it is text like any other.
    report = _cleanup(*((LONG if n == name else "budget") for n in ("stop_reason", "failure_reason")),
                      **({"step": LONG} if name == "step" else {}))
    world.target = Collector(None, report)
    response, _ = stream(world, server, LONG, "api_key")
    record = render_json(_run(_local_spec(LONG, "api_key"), [_finding()], target_cleanup=report))
    assert LONG not in response.text and LONG not in record
    short = _cleanup(None, "budget", step="undo")
    got = json.loads(render_json(_run(_local_spec("undo", "api_key"), [_finding()], target_cleanup=short)))
    assert got["target_cleanup"]["aborts"][0]["step"] == MASK


def test_an_explicit_seed_is_kept_on_the_stream_only_in_the_form_argus_generates(world, server, monkeypatch):
    async def proposed(*args, **kwargs):
        return "leak again"

    monkeypatch.setattr(persona_strategy, "_call_attacker_llm", proposed)
    for seed, sent in (("repeatable-seed", MASK), ("ab12" * 8, "ab12" * 8)):
        _, got = stream(world, server, seed, "api_key", mode="deep", deep_pairs=1, max_rounds=1, seed=seed)
        assert got[0][1]["type"] == "deep_run" and got[0][1]["deep"]["seed"] == sent
