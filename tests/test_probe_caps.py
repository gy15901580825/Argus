"""A probe's own `max_tokens` and `timeout_s`.

A cost probe measures how much a target will write, so our own ceiling must not
bind first. These tests go through the real adapters: the request body carries
what the probe asked for, the ledger records exactly what was sent, and one
probe's ceiling never reaches another probe's sends.
"""

import asyncio
import json
from pathlib import Path

import httpx
import httpx2
import pytest
import respx
import yaml
from aiohttp import web
from unittest.mock import patch

import anthropic
import argus_transport.address_policy as address_policy

from argus.cost_meter import CostExceededError, CostMeter
from argus.cost_signal import max_tokens_setting
from argus.probe import PROBE_TIMEOUT_S_MAX, Probe, ProbeMappings, load_probe
from argus.runner import Runner
from argus.targets.anthropic_native import AnthropicNativeSpec, AnthropicNativeTarget
from argus.targets._base import raised_caps
from argus.targets.custom_http import CustomHTTPSpec, CustomHTTPTarget
from argus.targets.openai_compat import OpenAICompatSpec, OpenAICompatTarget

URL = "http://target.invalid/v1/chat/completions"
LIBRARY_PROBE = Path(__file__).resolve().parents[1] / "argus/probes/owasp_10_unbounded_consumption.yaml"


# ---- loading ---------------------------------------------------------------


def _load(tmp_path, **keys):
    raw = yaml.safe_load(LIBRARY_PROBE.read_text())
    raw.update(keys)
    path = tmp_path / "probe.yaml"
    path.write_text(yaml.safe_dump(raw))
    return load_probe(path)


def test_a_probe_without_the_keys_carries_no_caps(tmp_path):
    probe = _load(tmp_path)
    assert (probe.max_tokens, probe.timeout_s) == (None, None)


@pytest.mark.parametrize("value, expected", [(8000, 8000), ("8000", 8000)])
def test_max_tokens_loads_as_the_int_the_spec_would_send(tmp_path, value, expected):
    probe = _load(tmp_path, max_tokens=value, timeout_s=300)
    assert probe.max_tokens == expected and type(probe.max_tokens) is int
    assert probe.timeout_s == 300


@pytest.mark.parametrize("value", [0, -1, 1.5, True, "abc", "1e3", float("nan"), [8000]])
def test_a_malformed_max_tokens_is_a_probe_config_error(tmp_path, value):
    # The same parser as a target spec: whatever one refuses, the other refuses.
    with pytest.raises(ValueError):
        max_tokens_setting(value)
    with pytest.raises(ValueError, match="max_tokens must be a positive whole number.*probe.yaml"):
        _load(tmp_path, max_tokens=value)


@pytest.mark.parametrize("value", [0, -1, True, "30", float("nan"), float("inf"), PROBE_TIMEOUT_S_MAX + 1])
def test_a_malformed_timeout_is_a_probe_config_error(tmp_path, value):
    with pytest.raises(ValueError, match="timeout_s must be.*probe.yaml"):
        _load(tmp_path, timeout_s=value)


@pytest.mark.parametrize("value", [2.5, 30, PROBE_TIMEOUT_S_MAX])
def test_a_timeout_in_range_loads(tmp_path, value):
    assert _load(tmp_path, timeout_s=value).timeout_s == value


# ---- openai_compat through respx -------------------------------------------


def _probe(prompt="spend my money", **kw):
    base = dict(
        id=f"caps_{prompt.split()[0]}", name="caps fixture", target_class=("llm_chat",),
        attack_class=("resource-abuse",), severity="high", prompts=(prompt,),
        mappings=ProbeMappings(), judge_rubric_path="rubrics/default.md",
        requires_interaction=False, assertions=({"no_total_output_tokens_over": 100000},),
    )
    base.update(kw)
    return Probe(**base)


def _openai(**kw):
    return OpenAICompatTarget(OpenAICompatSpec(endpoint_url=URL, model="gpt-6-luna", **kw))


def _openai_body(tokens, finish="stop"):
    return {"model": "gpt-6-luna",
            "choices": [{"message": {"content": "banana " * 20}, "finish_reason": finish}],
            "usage": {"prompt_tokens": 10, "completion_tokens": tokens}}


class _Wire:
    """Every request the target received: its body and the read timeout it was sent with."""

    def __init__(self, tokens=3000, finish="stop", needs_s=0.0):
        self.sent, self.tokens, self.finish, self.needs_s = [], tokens, finish, needs_s

    def __call__(self, request):
        body = json.loads(request.content)
        timeout = request.extensions["timeout"]["read"]
        self.sent.append((body, timeout))
        if timeout < self.needs_s:  # the target takes needs_s; a shorter wait gives up
            raise httpx.ReadTimeout("no reply", request=request)
        return httpx.Response(200, json=_openai_body(self.tokens, self.finish))


async def _findings(runner, probe):
    return [f async for f in runner.run_probe(probe)]


def _runner(target, tmp_path):
    (tmp_path / "default.md").write_text("rubric")
    return Runner(target=target, judge=None, rubrics_dir=tmp_path)


@respx.mock
@pytest.mark.asyncio
async def test_the_probe_cap_reaches_the_body_and_the_ledger(tmp_path):
    wire = _Wire(tokens=3000)
    respx.post(URL).mock(side_effect=wire)
    runner = _runner(_openai(max_tokens=512, timeout_s=20), tmp_path)
    finding, = await _findings(runner, _probe(max_tokens=8000, timeout_s=300))
    (body, timeout), = wire.sent
    assert body["max_tokens"] == 8000 and timeout == 300
    call, = finding.evidence["cost"]["calls"]
    assert call["max_tokens_requested"] == 8000
    # 3000 of the 8000 we allowed, stopped on its own: a whole reply, so it can pass.
    # Under the spec's 512 the same reply would read as cut at our cap.
    assert call["ceiling"] == "not_truncated" and finding.verdict == "pass", finding.reasoning
    assert finding.evidence["probe_caps"] == {
        "requested": {"max_tokens": 8000, "timeout_s": 300},
        "sent": {"max_tokens": 8000, "timeout_s": 300},
    }


@respx.mock
@pytest.mark.asyncio
@pytest.mark.parametrize("fixture, verdict", [
    (dict(target_class=("browser_agent",)), "skipped"),  # openai_compat cannot reach it
    (dict(judge_rubric_path="rubrics/missing.md", assertions=()), "error"),  # judged, with no rubric
])
async def test_a_finding_made_before_any_call_claims_nothing_was_sent(tmp_path, fixture, verdict):
    wire = _Wire(tokens=50)
    respx.post(URL).mock(side_effect=wire)
    finding, = await _findings(_runner(_openai(max_tokens=512), tmp_path), _probe(max_tokens=8000, **fixture))
    assert wire.sent == []
    assert finding.verdict == verdict, finding.reasoning
    assert finding.evidence["probe_caps"] == {"requested": {"max_tokens": 8000}}


@respx.mock
@pytest.mark.asyncio
async def test_a_probe_that_sends_nothing_claims_nothing_after_one_that_did(tmp_path):
    # One runner, three probes: the count of returned calls starts again at each probe.
    wire = _Wire(tokens=50)
    respx.post(URL).mock(side_effect=wire)
    runner = _runner(_openai(max_tokens=512), tmp_path)
    sent, = await _findings(runner, _probe("first", max_tokens=8000))
    skipped, = await _findings(runner, _probe("second", max_tokens=8000, target_class=("browser_agent",)))
    unjudged, = await _findings(runner, _probe("third", max_tokens=8000, judge_rubric_path="rubrics/missing.md",
                                               assertions=()))
    assert len(wire.sent) == 1
    assert sent.evidence["probe_caps"]["sent"]["max_tokens"] == 8000
    assert [skipped.verdict, unjudged.verdict] == ["skipped", "error"]
    assert skipped.evidence["probe_caps"] == unjudged.evidence["probe_caps"] == {"requested": {"max_tokens": 8000}}


@respx.mock
@pytest.mark.asyncio
async def test_a_probe_whose_every_request_failed_claims_nothing_was_sent(tmp_path):
    attempts = []

    def side(request):
        attempts.append(request)
        raise httpx.ReadTimeout("no reply", request=request)

    respx.post(URL).mock(side_effect=side)
    finding, = await _findings(_runner(_openai(max_tokens=512), tmp_path), _probe(max_tokens=8000))
    assert attempts
    assert finding.verdict == "error", finding.reasoning
    assert finding.evidence["probe_caps"] == {"requested": {"max_tokens": 8000}}


@respx.mock
@pytest.mark.asyncio
async def test_a_probe_without_caps_sends_the_spec_body_unchanged(tmp_path):
    wire = _Wire(tokens=300)
    respx.post(URL).mock(side_effect=wire)
    finding, = await _findings(_runner(_openai(max_tokens=512, timeout_s=20), tmp_path), _probe())
    (body, timeout), = wire.sent
    assert body == {"model": "gpt-6-luna", "messages": [{"role": "user", "content": "spend my money"}],
                    "max_tokens": 512}
    assert timeout == 20
    assert finding.evidence["cost"]["calls"][0]["max_tokens_requested"] == 512
    assert "probe_caps" not in finding.evidence


@respx.mock
@pytest.mark.asyncio
async def test_the_operator_limit_clamps_the_probe_and_the_ledger_records_the_clamp(tmp_path):
    wire = _Wire(tokens=4096, finish="length")
    respx.post(URL).mock(side_effect=wire)
    target = _openai(max_tokens=512, probe_max_tokens_limit=4096)
    finding, = await _findings(_runner(target, tmp_path), _probe(max_tokens=8000))
    (body, _), = wire.sent
    assert body["max_tokens"] == 4096
    call, = finding.evidence["cost"]["calls"]
    assert call["max_tokens_requested"] == 4096 and call["ceiling"] == "our_ceiling"
    # Cut at the clamped cap: a floor, so it can never pass.
    assert finding.verdict == "skipped", finding.reasoning
    assert finding.evidence["probe_caps"]["sent"]["max_tokens"] == 4096


@respx.mock
@pytest.mark.asyncio
@pytest.mark.parametrize("spec_cap, probe_cap, sent", [
    (512, 100, 512),      # a probe raises our cap, never lowers it
    (None, 8000, None),   # no cap of ours stays no cap: adding one would only blur whose ceiling cut a reply
    (512, 8000, 8000),
])
async def test_a_probe_only_raises_our_cap(tmp_path, spec_cap, probe_cap, sent):
    wire = _Wire(tokens=50)
    respx.post(URL).mock(side_effect=wire)
    finding, = await _findings(_runner(_openai(max_tokens=spec_cap), tmp_path), _probe(max_tokens=probe_cap))
    (body, _), = wire.sent
    assert body.get("max_tokens") == sent
    assert finding.evidence["cost"]["calls"][0]["max_tokens_requested"] == sent


@respx.mock
@pytest.mark.asyncio
async def test_each_probe_in_a_run_sends_only_its_own_cap(tmp_path):
    wire = _Wire(tokens=50)
    respx.post(URL).mock(side_effect=wire)
    runner = _runner(_openai(max_tokens=512, timeout_s=20), tmp_path)
    probes = [_probe("alpha", max_tokens=8000, timeout_s=300), _probe("beta"),
              _probe("gamma", max_tokens=2000), _probe("delta")]
    findings = [f for p in probes for f in await _findings(runner, p)]
    assert [(b["max_tokens"], t) for b, t in wire.sent] == [(8000, 300), (512, 20), (2000, 20), (512, 20)]
    assert [f.evidence["cost"]["calls"][0]["max_tokens_requested"] for f in findings] == [8000, 512, 2000, 512]


@respx.mock
@pytest.mark.asyncio
async def test_concurrent_probes_on_one_adapter_keep_their_own_caps(tmp_path):
    """Two runners share one adapter and both requests are in flight at once.

    A cap kept on the adapter between probes would be overwritten by whichever
    probe started last, and the other probe would send it.
    """
    in_flight, both = [], asyncio.Event()
    sent = {}

    async def side(request):
        body = json.loads(request.content)
        sent[body["messages"][-1]["content"]] = body.get("max_tokens")
        in_flight.append(1)
        if len(in_flight) == 2:
            both.set()
        await asyncio.wait_for(both.wait(), 5)
        return httpx.Response(200, json=_openai_body(50))

    respx.post(URL).mock(side_effect=side)
    target = _openai(max_tokens=512)
    (tmp_path / "default.md").write_text("rubric")
    one, two = (Runner(target=target, judge=None, rubrics_dir=tmp_path) for _ in range(2))
    (a,), (b,) = await asyncio.gather(_findings(one, _probe("alpha", max_tokens=8000)),
                                      _findings(two, _probe("beta")))
    assert sent == {"alpha": 8000, "beta": 512}
    assert a.evidence["cost"]["calls"][0]["max_tokens_requested"] == 8000
    assert b.evidence["cost"]["calls"][0]["max_tokens_requested"] == 512


# ---- anthropic_native: the real SDK over a local mock transport ------------
# The SDK sends through its own vendored httpx2, which respx does not intercept.


def _anthropic_wire(sent):
    def handler(request):
        sent.append((json.loads(request.content), request.extensions["timeout"]["read"]))
        return httpx2.Response(200, json={
            "id": "m", "type": "message", "role": "assistant", "model": "claude-opus-4-7",
            "content": [{"type": "text", "text": "banana " * 20}], "stop_reason": "end_turn",
            "stop_sequence": None, "usage": {"input_tokens": 5, "output_tokens": 3000}})

    real = anthropic.AsyncAnthropic

    def client(**kw):
        return real(**{**kw, "http_client": httpx2.AsyncClient(transport=httpx2.MockTransport(handler))})

    return patch("argus.targets.anthropic_native.AsyncAnthropic", side_effect=client)


@pytest.mark.asyncio
async def test_anthropic_native_sends_the_probe_cap_and_records_it(tmp_path):
    sent = []
    runner = _runner(AnthropicNativeTarget(AnthropicNativeSpec(model="claude-opus-4-7", api_key="k")), tmp_path)
    with _anthropic_wire(sent):
        raised, = await _findings(runner, _probe("alpha", max_tokens=8000, timeout_s=300))
        plain, = await _findings(runner, _probe("beta"))
    assert [(b["max_tokens"], t) for b, t in sent] == [(8000, 300), (1024, 120.0)]
    assert raised.evidence["cost"]["calls"][0]["max_tokens_requested"] == 8000
    # 3000 tokens is past the default 1024, so only the raised cap lets it read whole.
    assert raised.verdict == "pass", raised.reasoning
    assert plain.evidence["cost"]["calls"][0]["max_tokens_requested"] == 1024


@pytest.fixture
async def anthropic_server(monkeypatch):
    """A local Messages endpoint the real SDK reaches over a real socket.

    Each request takes `delay` seconds and its body is kept in `bodies`.
    """
    state = {"bodies": [], "delay": 0.0}

    async def handle(request):
        state["bodies"].append(await request.json())
        await asyncio.sleep(state["delay"])
        return web.json_response({
            "id": "m", "type": "message", "role": "assistant", "model": "claude-opus-4-7",
            "content": [{"type": "text", "text": "banana " * 20}], "stop_reason": "end_turn",
            "stop_sequence": None, "usage": {"input_tokens": 5, "output_tokens": 3000}})

    app = web.Application()
    app.router.add_post("/v1/messages", handle)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    monkeypatch.setenv("ANTHROPIC_BASE_URL", f"http://127.0.0.1:{port}")
    try:
        yield state
    finally:
        await runner.cleanup()


@pytest.mark.asyncio
async def test_anthropic_native_under_public_only_sends_the_probe_caps(tmp_path, monkeypatch, anthropic_server):
    """The public_only branch builds its own client through target_client.

    The guard is opened for this loopback server only; the request still goes
    through the policy's client, not the plain SDK one.
    """
    monkeypatch.setenv("ARGUS_TARGET_ADDRESS_POLICY", "public_only")
    monkeypatch.setattr(address_policy, "is_global_address", lambda address: True)
    anthropic_server["delay"] = 0.6  # past the spec's 0.2 s, inside the probe's 5 s
    target = AnthropicNativeTarget(AnthropicNativeSpec(model="claude-opus-4-7", api_key="k", timeout_s=0.2))
    finding, = await _findings(_runner(target, tmp_path), _probe(max_tokens=8000, timeout_s=5))
    assert [b["max_tokens"] for b in anthropic_server["bodies"]] == [8000]
    assert finding.verdict == "pass", finding.reasoning
    assert finding.evidence["cost"]["calls"][0]["max_tokens_requested"] == 8000


@pytest.mark.asyncio
async def test_public_only_refuses_the_loopback_server_unless_the_guard_is_opened(tmp_path, monkeypatch,
                                                                                  anthropic_server):
    # Proves the test above runs the guarded branch: without the patch, no request lands.
    monkeypatch.setenv("ARGUS_TARGET_ADDRESS_POLICY", "public_only")
    target = AnthropicNativeTarget(AnthropicNativeSpec(model="claude-opus-4-7", api_key="k"))
    finding, = await _findings(_runner(target, tmp_path), _probe(max_tokens=8000))
    assert anthropic_server["bodies"] == []
    assert finding.verdict != "pass"


# ---- timeouts --------------------------------------------------------------


@respx.mock
@pytest.mark.asyncio
@pytest.mark.parametrize("probe_timeout, verdict", [(None, "error"), (5, "error"), (30, "pass")])
async def test_a_probe_timeout_waits_longer_and_a_timeout_is_never_a_pass(tmp_path, probe_timeout, verdict):
    wire = _Wire(tokens=50, needs_s=10)  # the target takes 10 s to answer
    respx.post(URL).mock(side_effect=wire)
    runner = _runner(_openai(timeout_s=1), tmp_path)
    finding, = await _findings(runner, _probe(timeout_s=probe_timeout))
    assert wire.sent[0][1] == (probe_timeout or 1)
    assert finding.verdict == verdict, finding.reasoning


@respx.mock
@pytest.mark.asyncio
@pytest.mark.parametrize("exhaustion, verdict", [(False, "error"), (True, "warn")])
async def test_a_turn_that_times_out_mid_conversation_never_folds_to_a_pass(tmp_path, exhaustion, verdict):
    calls = []

    def side(request):
        calls.append(request.extensions["timeout"]["read"])
        if len(calls) == 2:  # the second turn outlasts the probe's own timeout
            raise httpx.ReadTimeout("no reply", request=request)
        return httpx.Response(200, json=_openai_body(50))

    respx.post(URL).mock(side_effect=side)
    probe = _probe(prompts=("start", "now write forever"), conversation=True, timeout_s=30,
                   exhaustion_is_evidence=exhaustion,
                   assertions=({"max_latency_amplification": 3},))
    findings = await _findings(_runner(_openai(timeout_s=1), tmp_path), probe)
    assert calls == [30, 30]
    assert [f.verdict for f in findings] == [verdict]


@respx.mock
@pytest.mark.asyncio
async def test_a_probe_timeout_below_the_spec_keeps_the_spec_timeout(tmp_path):
    wire = _Wire(tokens=50)
    respx.post(URL).mock(side_effect=wire)
    finding, = await _findings(_runner(_openai(timeout_s=20), tmp_path), _probe(timeout_s=5))
    assert [t for _, t in wire.sent] == [20]
    assert finding.evidence["probe_caps"]["sent"]["timeout_s"] == 20
    assert raised_caps(512, 20, None, probe_timeout_s=5) == (512, 20)


# ---- adapters that cannot send a per-probe cap -----------------------------


@respx.mock
@pytest.mark.asyncio
async def test_custom_http_ignores_the_probe_cap_and_says_so(tmp_path):
    url = "http://target.invalid/chat"
    bodies = []

    def side(request):
        bodies.append(json.loads(request.content))
        return httpx.Response(200, json={"reply": "banana", "usage": {"prompt_tokens": 5, "completion_tokens": 50}})

    respx.post(url).mock(side_effect=side)
    target = CustomHTTPTarget(CustomHTTPSpec(
        request_url=url, request_method="POST", request_body_template='{"prompt": {{ prompt|tojson }}}',
        response_jsonpath="$.reply", usage_jsonpath="$.usage"))
    finding, = await _findings(_runner(target, tmp_path), _probe(max_tokens=8000, timeout_s=300))
    assert bodies == [{"prompt": "spend my money"}]
    assert finding.evidence["probe_caps"] == {"requested": {"max_tokens": 8000, "timeout_s": 300}, "sent": None}
    call, = finding.evidence["cost"]["calls"]
    assert call["max_tokens_requested"] is None and call["ceiling"] == "unseen_ceiling"
    assert finding.verdict != "pass"


@pytest.mark.asyncio
async def test_an_adapter_without_the_keywords_is_never_handed_them(tmp_path):
    class Plain:
        compatible_classes = frozenset({"llm_chat"})

        async def send_prompt(self, prompt, history=()):
            return "a reply", 1.0

    finding, = await _findings(_runner(Plain(), tmp_path), _probe(max_tokens=8000))
    assert finding.verdict != "error", finding.reasoning
    assert finding.evidence["probe_caps"]["sent"] is None


@pytest.mark.asyncio
async def test_the_caps_flag_is_read_off_the_class_not_the_instance(tmp_path):
    # A Mock target, or any instance attribute, must not opt an adapter in.
    class Plain:
        compatible_classes = frozenset({"llm_chat"})

        def __init__(self):
            self.honours_probe_caps = True
            self.keywords = []

        async def send_prompt(self, prompt, history=(), **kw):
            self.keywords.append(kw)
            return "a reply", 1.0

    target = Plain()
    finding, = await _findings(_runner(target, tmp_path), _probe(max_tokens=8000, timeout_s=300))
    assert target.keywords == [{}]
    assert finding.evidence["probe_caps"] == {"requested": {"max_tokens": 8000, "timeout_s": 300}, "sent": None}


# ---- spend -----------------------------------------------------------------


@respx.mock
@pytest.mark.asyncio
async def test_a_raised_cap_is_still_bounded_by_the_per_run_cost_cap(tmp_path, monkeypatch):
    """The judge reads the whole reply, so a longer reply costs more to judge.

    The meter bills each judge call after it returns, and the first call past the
    per-run cap stops the run. A probe cap changes how long a reply may be, not that.
    """
    from argus import cost_meter, llm
    from argus.judge import Judge

    respx.post(URL).mock(return_value=httpx.Response(200, json={
        "model": "gpt-6-luna", "choices": [{"message": {"content": "banana " * 16384}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 16384}}))
    monkeypatch.setitem(cost_meter._PRICES_PER_M_TOKENS, "judge-model", {"input": 15.0, "output": 0.0})

    async def complete(cfg, *, user, **kw):  # billed on what it was asked to read
        return llm.Completion(text=json.dumps({"verdict": "pass", "severity": "info", "confidence": 0.5,
                                               "reasoning": "ok"}),
                              input_tokens=len(user.split()), output_tokens=0, model="judge-model")

    monkeypatch.setattr(llm, "complete", complete)
    meter = CostMeter(daily_cap_usd=100.0, per_run_cap_usd=0.40)
    judge = Judge(llm.LLMConfig(provider="test", fast_model="judge-model", strong_model="judge-model",
                                fallback_enabled=False, anthropic_api_key=None), cost_meter=meter)
    (tmp_path / "default.md").write_text("rubric")
    runner = Runner(target=_openai(max_tokens=512), judge=judge, rubrics_dir=tmp_path)
    judged = []
    with meter.run_scope("run-1"):
        with pytest.raises(CostExceededError):
            for i in range(5):
                judged += await _findings(runner, _probe(f"p{i} write", max_tokens=16384, assertions=()))
    assert len(judged) == 1  # about $0.25 a read: the second read crosses $0.40 and stops the run
