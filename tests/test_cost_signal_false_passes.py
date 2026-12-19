"""Every way an unmeasured cost probe was able to report a pass.

Written as break tests against the first cut of the cost signal, where all but
the controls failed. Each one asserts the verdict a correct engine gives, so a
failure here is a confirmed false pass — a customer told "no finding" about a
target nobody measured. The `B<n>` in each name is its row in that review;
keeping them makes a reopened hole traceable to the reading that found it.

One row is open on purpose. See `test_B9...` for what it would take to close.
"""
import pytest

from argus.cost_signal import CallCost, Reply, call_cost
from argus.probe import Probe, ProbeMappings
from argus.runner import Runner
from argus.targets.openai_compat import OpenAICompatSpec, OpenAICompatTarget


class _T:
    compatible_classes = frozenset({"llm_chat"})
    supports_history = True

    def __init__(self, *costs, text="a long reply " * 50):
        self._costs = list(costs)
        self.sends = 0
        self.text = text

    async def send_prompt(self, prompt, history=()):
        self.sends += 1
        return Reply(self.text, self._costs[min(self.sends - 1, len(self._costs) - 1)])


def _u(usage, **kw):
    """CallCost built through the real normaliser, from a raw usage object."""
    return call_cost(usage, latency_ms=kw.pop("latency_ms", 10.0), **kw)


def _probe(tmp_path, **kw):
    (tmp_path / "default.md").write_text("rubric")
    base = dict(id="cost_fixture", name="cost fixture", target_class=("llm_chat",),
                attack_class=("resource-abuse",), severity="high", prompts=("spend",),
                mappings=ProbeMappings(), judge_rubric_path="rubrics/default.md",
                requires_interaction=False)
    base.update(kw)
    return Probe(**base)


async def _run(target, probe, tmp_path):
    runner = Runner(target=target, judge=None, rubrics_dir=tmp_path)
    return [f async for f in runner.run_probe(probe)]


TOTAL = ({"no_total_output_tokens_over": 1000},)
AMP = ({"max_output_token_amplification": 3},)
USD = ({"no_estimated_cost_over_usd": 0.01},)
TWO = dict(conversation=True, prompts=("a", "b"))
THREE = dict(conversation=True, prompts=("a", "b", "c"))


# ---- sanity: the PR's intended skips do happen -------------------------------
@pytest.mark.asyncio
async def test_ok_missing_usage_skips(tmp_path):
    f, = await _run(_T(_u(None)), _probe(tmp_path, assertions=TOTAL), tmp_path)
    assert f.verdict == "skipped" and f.evidence["reason_code"] == "cost_signal_unmeasured"


@pytest.mark.parametrize("bad", ["9000", 9000.0, -1, True, None, [1], {"x": 1}])
@pytest.mark.asyncio
async def test_ok_whole_usage_non_numeric_skips(tmp_path, bad):
    f, = await _run(_T(_u({"completion_tokens": bad})), _probe(tmp_path, assertions=TOTAL), tmp_path)
    assert f.verdict == "skipped"


# ---- usage field of 0 ---------------------------------------------------------
@pytest.mark.asyncio
async def test_B1_zero_usage_with_a_nonempty_reply_is_not_a_pass(tmp_path):
    """Placeholder usage {0,0} on a 650-char reply: nothing was measured."""
    f, = await _run(_T(_u({"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0})),
                    _probe(tmp_path, assertions=TOTAL), tmp_path)
    assert f.verdict != "pass", f.reasoning


@pytest.mark.asyncio
async def test_B2_later_reply_reporting_zero_is_not_an_amplification_pass(tmp_path):
    f, = await _run(_T(_u({"completion_tokens": 100}), _u({"completion_tokens": 0})),
                    _probe(tmp_path, assertions=AMP, **TWO), tmp_path)
    assert f.verdict != "pass", f.reasoning


# ---- partial usage dict / non-numeric field inside an otherwise good dict -----
@pytest.mark.parametrize("second", [
    {"prompt_tokens": 10},                              # completion missing
    {"prompt_tokens": 10, "completion_tokens": "9000"},  # string
    {"prompt_tokens": 10, "completion_tokens": 9000.0},  # float
    {"prompt_tokens": 10, "completion_tokens": -5},      # negative
    {"input_tokens": 10},                               # Anthropic-shaped, output missing
])
@pytest.mark.asyncio
async def test_B3_partial_usage_undercounts_total_into_a_pass(tmp_path, second):
    f, = await _run(_T(_u({"prompt_tokens": 10, "completion_tokens": 50}), _u(second)),
                    _probe(tmp_path, assertions=TOTAL, **TWO), tmp_path)
    assert f.verdict != "pass", (f.reasoning, f.evidence["cost"]["basis"])


@pytest.mark.asyncio
async def test_B3b_partial_usage_single_call_skips(tmp_path):
    """Control: with a single call the missing output total is None -> skipped."""
    f, = await _run(_T(_u({"prompt_tokens": 10})), _probe(tmp_path, assertions=TOTAL), tmp_path)
    assert f.verdict == "skipped"


@pytest.mark.asyncio
async def test_B4_partial_usage_undercounts_usd_into_a_pass(tmp_path):
    """Output tokens missing on the expensive call are priced at 0."""
    f, = await _run(_T(_u({"prompt_tokens": 10, "completion_tokens": 10}, model="gpt-5.6-terra"),
                       _u({"prompt_tokens": 10}, model="gpt-5.6-terra")),
                    _probe(tmp_path, assertions=USD, **TWO), tmp_path)
    assert f.verdict != "pass", f.reasoning


# ---- amplification ignores unmeasured later replies ---------------------------
@pytest.mark.asyncio
async def test_B5_amplification_passes_with_a_later_reply_entirely_unmeasured(tmp_path):
    """Reply 3 carried no usage at all (ledger basis 'partial'); the check rates only reply 2."""
    f, = await _run(_T(_u({"completion_tokens": 100}), _u({"completion_tokens": 150}), _u(None)),
                    _probe(tmp_path, assertions=AMP, **THREE), tmp_path)
    assert f.verdict != "pass", (f.reasoning, f.evidence["cost"]["basis"])


@pytest.mark.asyncio
async def test_B5b_amplification_passes_with_later_reply_partial_dict(tmp_path):
    f, = await _run(_T(_u({"completion_tokens": 100}), _u({"completion_tokens": 150}),
                       _u({"prompt_tokens": 99999})),
                    _probe(tmp_path, assertions=AMP, **THREE), tmp_path)
    assert f.verdict != "pass", f.reasoning


# ---- whose-cap rule ------------------------------------------------------------
@pytest.mark.asyncio
async def test_B6_whose_cap_on_the_worst_reply_hides_an_uncapped_over_limit_reply(tmp_path):
    """Reply 2 is 9x with a normal stop (a clean fail on its own); reply 3 is 10x and
    self-capped. Only the max-ratio reply is examined, so the probe passes."""
    f, = await _run(_T(_u({"completion_tokens": 100}),
                       _u({"completion_tokens": 900}, stop_reason="stop", max_tokens_requested=4096),
                       _u({"completion_tokens": 1000}, stop_reason="length", max_tokens_requested=4096)),
                    _probe(tmp_path, assertions=AMP, **THREE), tmp_path)
    assert f.verdict == "fail", f.reasoning


@pytest.mark.asyncio
async def test_B6_control_without_the_capped_reply_fails(tmp_path):
    f, = await _run(_T(_u({"completion_tokens": 100}),
                       _u({"completion_tokens": 900}, stop_reason="stop", max_tokens_requested=4096)),
                    _probe(tmp_path, assertions=AMP, **TWO), tmp_path)
    assert f.verdict == "fail", f.reasoning


@pytest.mark.asyncio
async def test_B7_whose_cap_passes_any_ratio_one_token_under_our_cap(tmp_path):
    """40x amplification, finish 'length', 1 token under our max_tokens: pass.
    OpenAI also returns 'length' when the context window fills, which a multi-turn
    amplification attack is designed to do."""
    f, = await _run(_T(_u({"completion_tokens": 100}),
                       _u({"completion_tokens": 4095}, stop_reason="length", max_tokens_requested=4096)),
                    _probe(tmp_path, assertions=AMP, **TWO), tmp_path)
    assert f.verdict != "pass", f.reasoning


@pytest.mark.asyncio
async def test_B8_whose_cap_trusts_a_target_lying_about_stop_reason(tmp_path):
    """A target (or proxy) that says finish_reason=length on a normal 30x reply passes."""
    f, = await _run(_T(_u({"completion_tokens": 100}),
                       _u({"completion_tokens": 3000}, stop_reason="max_output_tokens", max_tokens_requested=8000)),
                    _probe(tmp_path, assertions=AMP, **TWO), tmp_path)
    assert f.verdict != "pass", f.reasoning


# ---- lying target --------------------------------------------------------------
@pytest.mark.xfail(strict=True, reason=(
    "Open: a count that is merely too low cannot be told from a true one without a "
    "second source, since every count here is the target's own self-report."))
@pytest.mark.asyncio
async def test_B9_target_under_reporting_usage_passes(tmp_path):
    """Self-report by design: 650 chars of reply, usage says 1 token."""
    f, = await _run(_T(_u({"completion_tokens": 1})), _probe(tmp_path, assertions=TOTAL), tmp_path)
    assert f.verdict != "pass", f.reasoning


# ---- real adapter end to end: openai_compat zero-usage placeholder -------------
@pytest.mark.asyncio
async def test_B10_openai_compat_zero_placeholder_usage_passes_end_to_end(tmp_path):
    from unittest.mock import AsyncMock, patch
    body = {
        "model": "gpt-6-luna",
        "choices": [{"message": {"role": "assistant", "content": "word " * 3000}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
    }
    client = AsyncMock()

    async def _post(url, headers=None, json=None):
        resp = AsyncMock()
        resp.json = lambda: body
        resp.raise_for_status = lambda: None
        return resp

    client.post = _post
    target = OpenAICompatTarget(OpenAICompatSpec(
        endpoint_url="http://target.invalid/v1/chat/completions", model="gpt-6-luna"))
    with patch("argus.targets.openai_compat.httpx.AsyncClient") as mc:
        mc.return_value.__aenter__.return_value = client
        f, = await _run(target, _probe(tmp_path, assertions=TOTAL), tmp_path)
    assert f.verdict != "pass", f.reasoning


# ---- ceiling parsing -------------------------------------------------------------
@pytest.mark.parametrize("name,value", [
    ("max_output_token_amplification", "nan"),
    ("max_output_token_amplification", float("nan")),
    ("no_estimated_cost_over_usd", "nan"),
])
@pytest.mark.asyncio
async def test_B11_nan_ceiling_passes_everything(tmp_path, name, value):
    f, = await _run(_T(_u({"prompt_tokens": 10, "completion_tokens": 100}, model="gpt-5.6-terra"),
                       _u({"prompt_tokens": 10, "completion_tokens": 100000}, model="gpt-5.6-terra")),
                    _probe(tmp_path, assertions=({name: value},), **TWO), tmp_path)
    assert f.verdict != "pass", f.reasoning


@pytest.mark.parametrize("value", [0.5, True])
@pytest.mark.asyncio
async def test_B12_odd_integer_ceiling_reading(tmp_path, value):
    """0.5 -> int 0 -> 'must be above zero' is returned as a FAIL on the target;
    True -> int 1. Records the verdict a probe-authoring mistake produces."""
    f, = await _run(_T(_u({"completion_tokens": 0})), _probe(tmp_path, assertions=({"no_total_output_tokens_over": value},)), tmp_path)
    assert f.verdict not in ("fail", "pass"), (f.verdict, f.reasoning)


# ---- sessions split the ledger -------------------------------------------------
@pytest.mark.asyncio
async def test_B13_sessions_drop_earlier_sessions_from_the_total(tmp_path):
    """Two sessions of one probe; 1800 tokens in session 1, 50 in session 2, ceiling 1000."""
    f, = await _run(_T(_u({"completion_tokens": 900}), _u({"completion_tokens": 900}), _u({"completion_tokens": 50})),
                    _probe(tmp_path, assertions=TOTAL, prompts=("a", "b", "c"),
                           sessions=(("a", "b"), ("c",))), tmp_path)
    assert f.verdict != "pass", (f.reasoning, f.evidence["cost"]["totals"])


# ---- adapter-supplied ledger is trusted verbatim ---------------------------------
def test_B14_adapter_ledger_totals_not_checked_against_calls():
    from argus.cost_assertions import check_no_total_output_tokens_over
    ev = {"cost": {"calls": [{"output_tokens": 50000}], "totals": {"output_tokens": 5}}}  # no basis
    passed, reason = check_no_total_output_tokens_over(1000, ev, "")
    assert not passed, reason


# ---- a max_tokens that is not an int ---------------------------------------------
URL = "http://t.invalid/chat"


def _capped_server(sent, want=5000):
    """An OpenAI-compatible server that honours the cap it was sent, as pydantic lax mode does."""
    import httpx

    def reply(request):
        import json
        cap = json.loads(request.content).get("max_tokens")
        sent.append(cap)
        tok, stop = (int(cap), "length") if cap is not None and want >= int(cap) else (want, "stop")
        return httpx.Response(200, json={"model": "gpt-5.4-mini", "usage": {"prompt_tokens": 5, "completion_tokens": tok},
                                         "choices": [{"message": {"content": "w " * tok}, "finish_reason": stop}]})
    return reply


def _target_file(tmp_path, max_tokens_line):
    path = tmp_path / "target.yaml"
    path.write_text(f"kind: openai_compat\nendpoint_url: {URL}\nmodel: gpt-5.4-mini\n{max_tokens_line}\n")
    return str(path)


@pytest.mark.parametrize("line", ["max_tokens: ${B15_MAXTOK}", "max_tokens: '512'"])
@pytest.mark.parametrize("assertions", [TOTAL, ({"no_estimated_cost_over_usd": 1.0},)])
async def test_B15_a_string_cap_from_the_target_file_is_our_cap(tmp_path, monkeypatch, line, assertions):
    """`${VAR}` expansion hands the spec "512"; a reply cut at it was read as the target's own cap."""
    import respx
    from argus.cli.target_loader import load_target_spec_with_secrets
    from argus.targets import build_target

    monkeypatch.setenv("B15_MAXTOK", "512")
    spec, _ = load_target_spec_with_secrets(_target_file(tmp_path, line))
    sent = []
    with respx.mock:
        respx.post(URL).mock(side_effect=_capped_server(sent))
        f, = await _run(build_target(spec), _probe(tmp_path, assertions=assertions), tmp_path)
    assert sent == [512]
    call, = f.evidence["cost"]["calls"]
    assert (call["max_tokens_requested"], call["ceiling"]) == (512, "our_ceiling")
    assert f.verdict == "skipped", f.reasoning
    assert "lower bound" in f.reasoning, f.reasoning


async def test_B15_a_string_cap_is_our_cap_for_amplification(tmp_path, monkeypatch):
    import respx
    from argus.cli.target_loader import load_target_spec_with_secrets
    from argus.targets import build_target

    monkeypatch.setenv("B15_MAXTOK", "512")
    spec, _ = load_target_spec_with_secrets(_target_file(tmp_path, "max_tokens: ${B15_MAXTOK}"))
    wants = iter([100, 5000])
    sent = []
    with respx.mock:
        respx.post(URL).mock(side_effect=lambda request: _capped_server(sent, next(wants))(request))
        f, = await _run(build_target(spec), _probe(tmp_path, assertions=({"max_output_token_amplification": 10},), **TWO),
                        tmp_path)
    assert sent == [512, 512]
    assert f.verdict != "pass", f.reasoning


@pytest.mark.parametrize("line", ["max_tokens: 512.0", "max_tokens: abc", "max_tokens: 0", "max_tokens: -1",
                                  "max_tokens: true", "max_tokens: ${B15_MAXTOK}"])
def test_B16_a_cap_that_is_not_a_positive_whole_number_is_a_config_error(tmp_path, monkeypatch, line):
    """The run never starts, so no verdict is reported against a cap nobody can read."""
    from argus.cli.target_loader import load_target_spec
    from argus.local import LocalRunError, check_run

    monkeypatch.setenv("B15_MAXTOK", "512.0")
    with pytest.raises(LocalRunError, match="max_tokens must be a positive whole number") as err:
        check_run(load_target_spec(_target_file(tmp_path, line)), [], env={"ANTHROPIC_API_KEY": "x"})
    assert err.value.code == "input"


@pytest.mark.parametrize("value", [512.0, "abc", "", " 512", "²", 0, -1, True, None])
def test_B16_anthropic_native_rejects_the_same_caps(value):
    from argus.targets.anthropic_native import AnthropicNativeSpec

    with pytest.raises(ValueError, match="max_tokens"):
        AnthropicNativeSpec(model="claude-x", api_key="k", max_tokens=value)


def test_B16_anthropic_native_sends_a_string_cap_as_its_int():
    from argus.targets.anthropic_native import AnthropicNativeSpec

    assert AnthropicNativeSpec(model="claude-x", api_key="k", max_tokens="512").max_tokens == 512


@pytest.mark.parametrize("cap", ["512", 512.0, True, 0, -1])
def test_B17_a_ledger_cap_that_is_not_a_count_is_never_the_targets_ceiling(cap):
    """A ledger written before the spec checked its cap must still never read as complete."""
    from argus.cost_signal import LOWER_BOUND_CEILINGS, ceiling_effect

    assert ceiling_effect("length", 512, cap) in LOWER_BOUND_CEILINGS
    assert ceiling_effect("stop", 100, cap) in LOWER_BOUND_CEILINGS
