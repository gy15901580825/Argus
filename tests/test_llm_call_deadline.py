"""Time limits on one llm.complete call: a per-try timeout and a deadline across all tries.

A try is one call to one provider's client library. Every provider here is a local fake, and the
limits are fractions of a second.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import replace
from types import SimpleNamespace

import httpx
import pytest

from argus import cost_meter, llm
from argus.cost_meter import CostMeter
from test_judge_blocked import _azure_block
from test_judge_fallback_provider import AZURE_JEV, _judge
from test_judge_jev import ts  # noqa: F401 - ts is a fixture

MARGIN_S = 0.5
OUT = llm.Completion("ok", 10, 5, "served")


def _cfg(call_timeout_s, deadline_s, provider="azure", fallback_enabled=True):
    return llm.LLMConfig(provider=provider, fast_model="fast-m", strong_model="strong-m", anthropic_api_key="",
                         fallback_enabled=fallback_enabled, call_timeout_s=call_timeout_s, deadline_s=deadline_s)


class Fake:
    """A provider call. It ignores the `timeout` it is given, as a library with a broken timeout would."""

    def __init__(self, result, after=0.0):
        self.result = result  # "hang", an Exception to raise, or a Completion
        self.after = after  # seconds before it raises or answers
        self.timeouts: list[float] = []
        self.cancelled = 0
        self.cut_after: list[float] = []  # seconds each cancelled call had run

    async def __call__(self, cfg, model, system, user, max_tokens, timeout):
        self.timeouts.append(timeout)
        start = time.monotonic()
        try:
            await asyncio.sleep(30 if self.result == "hang" else self.after)
        except asyncio.CancelledError:
            self.cancelled += 1
            self.cut_after.append(time.monotonic() - start)
            raise
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def _providers(monkeypatch, azure, anthropic):
    monkeypatch.setitem(llm._DISPATCH, "azure", azure)
    monkeypatch.setitem(llm._DISPATCH, "anthropic", anthropic)
    return azure, anthropic


async def _complete(cfg):
    """llm.complete with a bound of its own, so a missing limit fails the test and does not hang it."""
    start = time.monotonic()
    try:
        out = await asyncio.wait_for(llm.complete(cfg, role="fast", system="s", user="u", max_tokens=100), 5)
    except llm.AllProvidersFailed as e:
        return e, time.monotonic() - start
    return out, time.monotonic() - start


# --- the per-try timeout ---

async def test_a_provider_that_never_answers_is_cut_at_the_per_try_timeout(monkeypatch):
    hang, _ = _providers(monkeypatch, Fake("hang"), Fake(OUT))
    cfg = _cfg(0.3, 5.0, fallback_enabled=False)
    err, elapsed = await _complete(cfg)
    assert type(err) is llm.AllProvidersFailed  # not the content-filter subclass
    assert 0.3 <= elapsed < 0.3 + MARGIN_S
    assert err.deadline is True
    assert (err.refused, err.refusals) == (False, [])
    assert hang.cancelled == 1  # the call was cancelled, not left running
    assert hang.timeouts == [0.3]  # the library was handed the limit too
    assert str(err) == ("all providers failed for role='fast': azure/fast-m: CallDeadline: "
                        "no answer in 0.3 s (REDTEAM_LLM_TIMEOUT_S)")


async def test_a_timed_out_try_still_falls_through_to_the_fallback(monkeypatch):
    hang, answer = _providers(monkeypatch, Fake("hang"), Fake(OUT))
    out, elapsed = await _complete(_cfg(0.2, 5.0))
    assert out == OUT
    assert elapsed < 0.2 + MARGIN_S
    assert (hang.cancelled, answer.timeouts) == (1, [0.2])


async def test_a_library_that_reports_the_cancellation_as_its_own_error_is_still_a_deadline(monkeypatch):
    async def wraps_cancel(cfg, model, system, user, max_tokens, timeout):
        try:
            await asyncio.sleep(30)
        except asyncio.CancelledError:
            raise RuntimeError("connection closed") from None

    monkeypatch.setitem(llm._DISPATCH, "azure", wraps_cancel)
    err, elapsed = await _complete(_cfg(0.2, 5.0, fallback_enabled=False))
    assert elapsed < 0.2 + MARGIN_S
    assert err.deadline is True and "CallDeadline: no answer in 0.2 s" in str(err)


# --- the total deadline ---

async def test_the_second_try_is_cut_by_what_is_left_of_the_total(monkeypatch):
    # The first try fails on its own after 0.6 s. The per-try value would allow the second 3 s, but
    # only about 0.4 s of the 1 s total is left.
    first, second = _providers(monkeypatch, Fake(RuntimeError("azure down"), after=0.6), Fake("hang"))
    err, elapsed = await _complete(_cfg(3.0, 1.0))
    assert err.deadline is True
    assert len(first.timeouts) == 1 and 0.9 < first.timeouts[0] <= 1.0 and first.cancelled == 0
    assert len(second.timeouts) == 1 and 0 < second.timeouts[0] <= 0.4
    # Cut at about the 0.4 s left: a scope given a fresh 1 s total would run it 1 s, 1.6 s in all.
    assert len(second.cut_after) == 1 and second.timeouts[0] - 0.05 <= second.cut_after[0] < 0.7
    assert elapsed < 1.4
    text = str(err)
    assert "azure/fast-m: RuntimeError: azure down | anthropic/" in text
    assert "anthropic/claude-haiku-4-5-20251001: CallDeadline: no answer in the " in text
    assert text.endswith("s left of the 1 s for the whole call (REDTEAM_LLM_DEADLINE_S)")


async def test_a_per_try_timeout_above_the_total_is_clamped_to_the_total(monkeypatch):
    hang, _ = _providers(monkeypatch, Fake("hang"), Fake(OUT))
    err, elapsed = await _complete(_cfg(9.0, 0.3, fallback_enabled=False))
    assert 0.3 <= elapsed < 0.3 + MARGIN_S
    assert err.deadline is True
    assert len(hang.timeouts) == 1 and 0.2 < hang.timeouts[0] <= 0.3


async def test_a_try_is_not_started_once_the_total_is_used_up(monkeypatch):
    never = Fake(OUT)
    monkeypatch.setitem(llm._DISPATCH, "azure", never)
    with pytest.raises(llm.CallDeadline, match=r"not tried, the 300 s for the whole call \(REDTEAM_LLM_DEADLINE_S\)"):
        await llm._try("azure", _cfg(120.0, 300.0), "m", "s", "u", 100, limit=120.0, stop_at=time.monotonic(),
                       total=300.0)
    assert never.timeouts == []


def _clock(monkeypatch, *readings):
    """Give llm a clock of its own: `readings` in turn, then the last one for good. The event loop
    and the fakes keep the real clock."""
    left = list(readings)
    clock = SimpleNamespace(now=left.pop(0))

    def monotonic():
        now = clock.now
        if left:
            clock.now = left.pop(0)
        return now

    monkeypatch.setattr(llm, "time", SimpleNamespace(monotonic=monotonic))
    return clock


async def test_a_pause_before_dispatch_cannot_stretch_the_total(monkeypatch):
    # The process pauses 45 ms after the second clock reading. The 20 ms total is over by then, so
    # no try may answer, the fallback included.
    _providers(monkeypatch, Fake(OUT), Fake(OUT))
    _clock(monkeypatch, 100.0, 100.0, 100.045)
    err, _ = await _complete(_cfg(5.0, 0.02))
    assert type(err) is llm.AllProvidersFailed and err.deadline is True
    assert "CallDeadline" in str(err) and "REDTEAM_LLM_DEADLINE_S" in str(err)


async def test_a_try_is_not_dispatched_once_its_stop_time_has_passed(monkeypatch):
    never, _ = _providers(monkeypatch, Fake(OUT), Fake(OUT))
    _clock(monkeypatch, 100.045)
    with pytest.raises(llm.CallDeadline, match="not tried"):
        await llm._try("azure", _cfg(5.0, 0.02), "m", "s", "u", 100, limit=5.0, stop_at=100.02, total=0.02)
    assert never.timeouts == []


# --- an answer that arrives after the limit ---

async def _answers_after_cancel(cfg, model, system, user, max_tokens, timeout):
    """A library that swallows the cancellation, waits on and then answers."""
    try:
        await asyncio.sleep(30)
    except asyncio.CancelledError:
        pass
    await asyncio.sleep(0.07)
    return OUT


async def test_an_answer_after_both_limits_is_not_returned(monkeypatch):
    _, unused = _providers(monkeypatch, _answers_after_cancel, Fake(OUT))
    err, _ = await _complete(_cfg(0.01, 0.02))
    assert type(err) is llm.AllProvidersFailed and err.deadline is True
    assert unused.timeouts == []
    assert str(err) == (
        "all providers failed for role='fast': azure/fast-m: CallDeadline: no answer in 0.01 s "
        "(REDTEAM_LLM_TIMEOUT_S) | anthropic/claude-haiku-4-5-20251001: CallDeadline: not tried, the 0.02 s "
        "for the whole call (REDTEAM_LLM_DEADLINE_S) was used up")


async def test_an_answer_after_the_per_try_limit_gives_way_to_the_fallback(monkeypatch):
    other = llm.Completion("from the fallback", 1, 1, "fallback-m")
    _providers(monkeypatch, _answers_after_cancel, Fake(other))
    out, _ = await _complete(_cfg(0.01, 5.0))
    assert out == other


async def test_an_answer_from_a_call_that_blocked_the_event_loop_past_the_limit_is_not_returned(monkeypatch):
    async def blocks(cfg, model, system, user, max_tokens, timeout):
        time.sleep(0.1)  # the loop cannot run the cancellation
        return OUT

    monkeypatch.setitem(llm._DISPATCH, "azure", blocks)
    err, _ = await _complete(_cfg(0.01, 5.0, fallback_enabled=False))
    assert type(err) is llm.AllProvidersFailed and err.deadline is True
    assert str(err).endswith("CallDeadline: no answer in 0.01 s (REDTEAM_LLM_TIMEOUT_S)")


async def test_an_error_from_a_call_that_blocked_the_event_loop_past_the_limit_is_a_deadline(monkeypatch):
    async def blocks_then_raises(cfg, model, system, user, max_tokens, timeout):
        time.sleep(0.1)  # the loop cannot run the cancellation
        raise RuntimeError("azure down")

    monkeypatch.setitem(llm._DISPATCH, "azure", blocks_then_raises)
    err, _ = await _complete(_cfg(0.01, 5.0, fallback_enabled=False))
    assert type(err) is llm.AllProvidersFailed and err.deadline is True
    assert str(err).endswith("CallDeadline: no answer in 0.01 s (REDTEAM_LLM_TIMEOUT_S)")


async def test_a_pause_after_an_answer_in_time_does_not_drop_it(monkeypatch):
    clock = _clock(monkeypatch, 100.0)
    real_timeout = asyncio.timeout

    class PausesOnExit:
        """asyncio.timeout, with a 10 s process pause between the provider's return and scope exit."""

        def __init__(self, seconds):
            self.scope = real_timeout(seconds)

        async def __aenter__(self):
            return await self.scope.__aenter__()

        async def __aexit__(self, *exc):
            clock.now += 10
            return await self.scope.__aexit__(*exc)

    monkeypatch.setattr(llm.asyncio, "timeout", PausesOnExit)
    _providers(monkeypatch, Fake(OUT), Fake(RuntimeError("not reached")))
    out, _ = await _complete(_cfg(0.5, 2.0))
    assert out == OUT


# --- a content-filter block in the same call ---

BLOCK_KEYS = {"provider": "azure", "model": "fast-m", "categories": ["jailbreak"]}


async def test_a_block_then_a_timed_out_fallback_stays_a_block_and_carries_the_mark(monkeypatch):
    _providers(monkeypatch, Fake(_azure_block()), Fake("hang"))
    cfg = replace(_cfg(0.2, 5.0), fallback_on_block=True)
    err, _ = await _complete(cfg)
    assert type(err) is llm.JudgeBlockedError and err.deadline is True
    assert str(err).endswith(
        " REDTEAM_LLM_FALLBACK=on, and the fallback failed too: anthropic/claude-haiku-4-5-20251001: CallDeadline."
        " A time limit was hit: anthropic/claude-haiku-4-5-20251001: no answer in 0.2 s (REDTEAM_LLM_TIMEOUT_S).")
    # The serialized block is the same as before: no time-limit field.
    assert err.as_dict() == {**BLOCK_KEYS, "fallback": "anthropic/claude-haiku-4-5-20251001: CallDeadline"}


async def test_a_timed_out_try_then_a_block_carries_the_mark(monkeypatch):
    # The other order, with fallback-on-block off: the primary is cut, then the fallback is blocked.
    _providers(monkeypatch, Fake(_azure_block()), Fake("hang"))
    cfg = _cfg(0.2, 5.0, provider="anthropic")
    err, _ = await _complete(cfg)
    assert type(err) is llm.JudgeBlockedError and err.deadline is True
    assert str(err).endswith(" The other provider failed too: anthropic/fast-m: CallDeadline. A time limit was hit: "
                             "anthropic/fast-m: no answer in 0.2 s (REDTEAM_LLM_TIMEOUT_S).")
    assert err.as_dict() == {**BLOCK_KEYS, "model": cfg.fallback_model_for("fast"),
                             "fallback": "anthropic/fast-m: CallDeadline"}


async def test_a_block_with_no_time_limit_hit_has_no_mark(monkeypatch):
    _providers(monkeypatch, Fake(_azure_block()), Fake(RuntimeError("anthropic down")))
    err, _ = await _complete(replace(_cfg(0.5, 2.0), fallback_on_block=True))
    assert type(err) is llm.JudgeBlockedError and err.deadline is False
    assert "time limit" not in str(err)


# --- calls the limits must leave alone ---

async def test_a_fast_answer_is_returned_unchanged(monkeypatch):
    answer, unused = _providers(monkeypatch, Fake(OUT), Fake(OUT))
    out, elapsed = await _complete(_cfg(0.5, 2.0))
    assert out == OUT
    assert elapsed < 0.2
    assert (answer.timeouts, unused.timeouts) == ([0.5], [])


async def test_a_provider_that_fails_fast_still_falls_through(monkeypatch):
    down, answer = _providers(monkeypatch, Fake(RuntimeError("azure down")), Fake(OUT))
    out, elapsed = await _complete(_cfg(0.5, 2.0))
    assert out == OUT
    assert elapsed < 0.2
    assert (down.timeouts, answer.timeouts) == ([0.5], [0.5])


async def test_fast_failures_are_not_marked_as_a_deadline(monkeypatch):
    # A TimeoutError the library raises before the limit is an ordinary failed try.
    _providers(monkeypatch, Fake(TimeoutError("library gave up")), Fake(RuntimeError("anthropic down")))
    err, elapsed = await _complete(_cfg(0.5, 2.0))
    assert elapsed < 0.2
    assert err.deadline is False
    assert "azure/fast-m: TimeoutError: library gave up | anthropic/" in str(err)


async def test_cancelling_the_caller_is_not_turned_into_a_failure(monkeypatch):
    hang, _ = _providers(monkeypatch, Fake("hang"), Fake(OUT))
    task = asyncio.ensure_future(llm.complete(_cfg(2.0, 4.0), role="fast", system="s", user="u", max_tokens=100))
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert hang.cancelled == 1


# --- refusals and the cost meter ---

async def test_a_refusal_before_a_timeout_is_still_carried_and_metered(monkeypatch):
    refusal = llm.ModelRefused("declined", model="fast-m", input_tokens=1000, output_tokens=0)
    _providers(monkeypatch, Fake(refusal), Fake("hang"))
    monkeypatch.setitem(cost_meter._PRICES_PER_M_TOKENS, "fast-m", {"input": 2.0, "output": 0.0})
    err, _ = await _complete(_cfg(0.2, 5.0))
    assert err.deadline is True
    assert err.refusals == [refusal]
    meter = CostMeter(daily_cap_usd=10.0)
    llm.record_refusals(meter, err.refusals)
    assert meter.spent_today() == pytest.approx(1000 / 1e6 * 2.0)


async def test_a_timeout_alone_meters_nothing(monkeypatch):
    _providers(monkeypatch, Fake("hang"), Fake("hang"))
    err, _ = await _complete(_cfg(0.1, 5.0))
    meter = CostMeter(daily_cap_usd=10.0)
    llm.record_refusals(meter, err.refusals)
    assert err.deadline is True and meter.spent_today() == 0


async def test_the_marker_survives_a_failed_jev_fallback(monkeypatch, ts):  # noqa: F811
    async def hang(**kwargs):
        await asyncio.sleep(30)

    monkeypatch.setattr(llm, "_acompletion", hang)
    ts(httpx.ConnectError("refused"))
    cfg = llm.resolve_config({**AZURE_JEV, "REDTEAM_LLM_TIMEOUT_S": "0.2"})
    with pytest.raises(llm.AllProvidersFailed) as exc:
        await asyncio.wait_for(_judge(cfg), 5)
    assert exc.value.deadline is True
    assert "CallDeadline" in str(exc.value) and "ConnectError" in str(exc.value)


# --- the limit reaches the client libraries ---

@pytest.mark.parametrize("provider, model", [("azure", "azure/fast-m"), ("openai", "openai/fast-m"),
                                             ("litellm", "fast-m")])
async def test_litellm_calls_carry_the_timeout(monkeypatch, provider, model):
    seen = []

    async def acompletion(**kwargs):
        seen.append(kwargs)
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content="ok"))],
                               usage=SimpleNamespace(prompt_tokens=1, completion_tokens=1))

    monkeypatch.setattr(llm, "_acompletion", acompletion)
    out, _ = await _complete(_cfg(0.7, 5.0, provider=provider, fallback_enabled=False))
    assert out.text == "ok"
    assert [(k["model"], k["timeout"]) for k in seen] == [(model, 0.7)]


async def test_the_anthropic_call_carries_the_timeout(monkeypatch):
    seen = []

    async def create(**kwargs):
        seen.append(kwargs)
        return SimpleNamespace(stop_reason="end_turn", content=[SimpleNamespace(text="ok")],
                               usage=SimpleNamespace(input_tokens=1, output_tokens=1))

    monkeypatch.setattr(llm, "_anthropic_client", lambda key: SimpleNamespace(messages=SimpleNamespace(create=create)))
    out, _ = await _complete(_cfg(0.7, 5.0, provider="anthropic", fallback_enabled=False))
    assert out.text == "ok"
    assert [k["timeout"] for k in seen] == [0.7]


# --- the two environment variables ---

def test_the_defaults_are_120_s_per_try_and_300_s_in_all():
    cfg = llm.resolve_config({})
    assert (cfg.call_timeout_s, cfg.deadline_s) == (120.0, 300.0)


@pytest.mark.parametrize("base", [
    {},
    {"REDTEAM_MODEL_PROVIDER": "azure"},
    {"REDTEAM_MODEL_PROVIDER": "litellm", "REDTEAM_FAST_MODEL": "gemini/gemini-2.5-flash"},
    {"REDTEAM_MODEL_PROVIDER": "jev", "TYPESAFE_API_KEY": "k", "REDTEAM_EXPLAIN_MODEL": "gemini/gemini-2.5-flash"},
])
def test_both_variables_are_read_for_every_judge(base):
    cfg = llm.resolve_config({**base, "REDTEAM_LLM_TIMEOUT_S": "45", "REDTEAM_LLM_DEADLINE_S": " 90.5 "})
    assert (cfg.call_timeout_s, cfg.deadline_s) == (45.0, 90.5)
    if cfg.provider == "jev":
        # The text model of a jev run (deep mode's attacker) gets the same limits.
        text = llm.text_config({**base, "REDTEAM_LLM_TIMEOUT_S": "45", "REDTEAM_LLM_DEADLINE_S": "90.5"})
        assert (text.provider, text.call_timeout_s, text.deadline_s) == ("litellm", 45.0, 90.5)


@pytest.mark.parametrize("var", ["REDTEAM_LLM_TIMEOUT_S", "REDTEAM_LLM_DEADLINE_S"])
@pytest.mark.parametrize("value", ["abc", "0", "-5", "nan", "inf", "-inf", "1e999", "2m"])
@pytest.mark.parametrize("provider", ["anthropic", "jev"])
def test_an_invalid_limit_is_rejected_at_config_time(var, value, provider):
    with pytest.raises(ValueError) as exc:
        llm.resolve_config({"REDTEAM_MODEL_PROVIDER": provider, var: value})
    assert str(exc.value) == f"{var}={value!r} is not valid; expected a number of seconds above 0"


def test_an_empty_variable_keeps_the_default():
    cfg = llm.resolve_config({"REDTEAM_LLM_TIMEOUT_S": "", "REDTEAM_LLM_DEADLINE_S": "  "})
    assert (cfg.call_timeout_s, cfg.deadline_s) == (120.0, 300.0)


def test_a_per_try_value_above_the_total_is_accepted_at_config_time():
    cfg = llm.resolve_config({"REDTEAM_LLM_TIMEOUT_S": "600", "REDTEAM_LLM_DEADLINE_S": "60"})
    assert (cfg.call_timeout_s, cfg.deadline_s) == (600.0, 60.0)
