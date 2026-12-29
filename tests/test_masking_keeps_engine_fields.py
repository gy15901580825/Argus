"""Result integrity: secret masking leaves the fields the engine generates as generated.

A target-spec value that happens to equal a verdict, a severity, a frame type or part of a
finding id must not change what a consumer reads, and target text must still be masked.
"""

import copy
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
        *[(None, None), (None, "cost")] * 4, (None, "coverage"), ("end", None)]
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
    assert set(RUN_VALUE_FIELDS) <= set(rules["run"])
