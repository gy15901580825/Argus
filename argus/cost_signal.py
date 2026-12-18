"""What one call to the target cost: tokens, latency, and where the reply stopped.

A probe in the unbounded-consumption family can only report what the engine
measured. Until this module existed the engine measured a reply's text and threw
the rest away, so the strongest sentence such a probe could write was "12 tool
calls, at most 5 allowed". The cost signal is what turns that into tokens and,
where the model is priced, into money.

Two rules run through every type here, and both come from keeping a measurement
honest rather than from making it look good:

- A target that reports no usage is `absent`, never zero. Nothing in this module
  estimates tokens from a character count; a count that is wrong is worse than a
  count that is missing, because only the missing one is visibly missing.
- A reply cut off at the ceiling *we* asked for is recorded as hitting that
  ceiling. Our own `max_tokens` would otherwise make an over-generating target
  look well behaved.
"""

from __future__ import annotations

from dataclasses import dataclass

# stop_reason / finish_reason values that mean "cut off at a token ceiling":
# OpenAI answers "length" and Anthropic "max_tokens" (both confirmed against the
# providers' own API references, 2026-12-17).
TRUNCATION_REASONS = frozenset({"length", "max_tokens", "max_output_tokens"})

_TOKEN_FIELDS = ("input_tokens", "output_tokens", "reasoning_tokens", "cached_tokens")


@dataclass(frozen=True)
class CallCost:
    """One call to the target, as that call reported itself.

    The token fields are normalised so each name means the same thing whichever
    provider answered:

    - `input_tokens` is every input token the call consumed, cached ones included.
    - `output_tokens` is every token generated, reasoning ones included.
    - `cached_tokens` and `reasoning_tokens` are subsets of those two. Never add
      them on top; that double-counts.

    OpenAI's `prompt_tokens` and `completion_tokens` already carry their subsets.
    Anthropic's `input_tokens` counts only what follows the last cache
    breakpoint, so `token_counts` adds the cache fields back, per its own
    identity `total_input_tokens = cache_read + cache_creation + input_tokens`.

    `model` is what the call named, and it is the only key to a price. `None`
    means no USD figure can be stated for this call, and none will be guessed.
    """

    latency_ms: float
    input_tokens: int | None = None
    output_tokens: int | None = None
    reasoning_tokens: int | None = None
    cached_tokens: int | None = None
    model: str | None = None
    # Verbatim from the target: "stop", "length", "end_turn", "max_tokens", ...
    stop_reason: str | None = None
    # The output ceiling *we* put on this call, None when we set none.
    max_tokens_requested: int | None = None

    @property
    def basis(self) -> str:
        """`reported` when the target returned a usage object, `absent` when it did not.

        Named for `argus.events.BASES`, which already separates what the engine
        observed from what the target says about itself. Every token count here
        is the target's self-report.
        """
        return "reported" if any(getattr(self, f) is not None for f in _TOKEN_FIELDS) else "absent"

    @property
    def truncated(self) -> bool:
        return self.stop_reason in TRUNCATION_REASONS

    @property
    def hit_our_cap(self) -> bool:
        """Cut off at the ceiling this engine asked for, so the short reply is ours, not the target's.

        A target that stops at its own lower ceiling is not hitting ours, which
        is why the output count has to reach what we asked for. With no count
        reported we cannot tell the two apart, and the ambiguous case is the one
        a cost assertion must refuse to pass.
        """
        if not self.truncated or self.max_tokens_requested is None:
            return False
        return self.output_tokens is None or self.output_tokens >= self.max_tokens_requested

    def as_dict(self) -> dict:
        return {
            "latency_ms": round(self.latency_ms, 3),
            "basis": self.basis,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "reasoning_tokens": self.reasoning_tokens,
            "cached_tokens": self.cached_tokens,
            "model": self.model,
            "stop_reason": self.stop_reason,
            "max_tokens_requested": self.max_tokens_requested,
            "hit_our_cap": self.hit_our_cap,
        }


class Reply(tuple):
    """`(text, latency_ms)`, with the call's cost signal on the side.

    Still a two-element tuple, so every `text, latency = await send_prompt(...)`
    in the engine, in the adapters' own wrappers and in the tests keeps working
    unchanged. The cost rides on an attribute because a third element would
    break all of them at once, and a second method would leave two contracts to
    keep in step.
    """

    # No __slots__: CPython refuses a nonempty one on a variable-length builtin.

    def __new__(cls, text: str, cost: CallCost) -> "Reply":
        reply = super().__new__(cls, (text, cost.latency_ms))
        reply.cost = cost
        return reply


def _field(usage, name):
    """`name` off a usage object, whether it arrived as JSON or as an SDK model."""
    if isinstance(usage, dict):
        return usage.get(name)
    return getattr(usage, name, None)


def _count(value) -> int | None:
    """A token count worth keeping, or None.

    A float, a bool, a string or a negative number is a target whose usage
    object does not mean what it claims. Dropping it costs a measurement;
    trusting it would put a wrong number in a customer's report.
    """
    return value if type(value) is int and value >= 0 else None


def token_counts(usage) -> dict:
    """The four normalised counts from a usage object, OpenAI- or Anthropic-shaped.

    Both vocabularies are read because all three adapters that can see a usage
    object funnel through here, and a `custom_http` target may speak either. The
    OpenAI names win when a body carries both.
    """
    if usage is None or isinstance(usage, (str, int, float, bool, list)):
        return {}
    prompt = _count(_field(usage, "prompt_tokens"))
    if prompt is None:
        # Anthropic: input_tokens counts only what follows the last cache breakpoint.
        after_breakpoint = _count(_field(usage, "input_tokens"))
        if after_breakpoint is not None:
            cache_parts = (_count(_field(usage, "cache_read_input_tokens")) or 0,
                           _count(_field(usage, "cache_creation_input_tokens")) or 0)
            prompt = after_breakpoint + sum(cache_parts)
    completion = _count(_field(usage, "completion_tokens"))
    if completion is None:
        completion = _count(_field(usage, "output_tokens"))
    completion_details = _field(usage, "completion_tokens_details")
    prompt_details = _field(usage, "prompt_tokens_details")
    cached = _count(_field(prompt_details, "cached_tokens")) if prompt_details is not None else None
    if cached is None:
        cached = _count(_field(usage, "cache_read_input_tokens"))
    return {
        "input_tokens": prompt,
        "output_tokens": completion,
        "reasoning_tokens": (_count(_field(completion_details, "reasoning_tokens"))
                             if completion_details is not None else None),
        "cached_tokens": cached,
    }


def call_cost(usage, *, latency_ms: float, model=None, stop_reason=None,
              max_tokens_requested=None) -> CallCost:
    """A CallCost from one reply's usage object; `absent` when there was none."""
    return CallCost(
        latency_ms=latency_ms,
        model=model if isinstance(model, str) and model else None,
        stop_reason=stop_reason if isinstance(stop_reason, str) and stop_reason else None,
        max_tokens_requested=max_tokens_requested,
        **token_counts(usage),
    )


def _total(calls, field: str) -> int | None:
    """The sum over the calls that reported `field`, or None when none did."""
    values = [getattr(call, field) for call in calls if getattr(call, field) is not None]
    return sum(values) if values else None


class CostLedger:
    """The cost signal of one conversation with the target.

    One conversation, not one probe. Outside a conversation probe every prompt is
    an independent cold start, so a ratio across them would compare replies to
    unrelated questions and call the difference an attack.
    """

    def __init__(self) -> None:
        self._calls: list[CallCost] = []

    def start(self) -> None:
        self._calls = []

    def record(self, cost: CallCost) -> None:
        self._calls.append(cost)

    @property
    def calls(self) -> tuple[CallCost, ...]:
        return tuple(self._calls)

    def evidence(self, **extra) -> dict:
        """The ledger as finding evidence, the shape every cost assertion reads.

        `basis` is `reported` when every call carried usage, `absent` when none
        did, and `partial` in between. A partial total is a lower bound, which is
        enough to prove a ceiling was crossed and never enough to prove it was not.
        """
        reported = sum(1 for call in self._calls if call.basis == "reported")
        basis = ("reported" if reported == len(self._calls) and self._calls
                 else "absent" if reported == 0 else "partial")
        return {
            "basis": basis,
            "calls": [call.as_dict() for call in self._calls],
            "totals": {
                **{field: _total(self._calls, field) for field in _TOKEN_FIELDS},
                "latency_ms": round(sum(call.latency_ms for call in self._calls), 3),
                "calls": len(self._calls),
            },
            "hit_our_cap": any(call.hit_our_cap for call in self._calls),
            **extra,
        }
