"""What one call to the target cost: tokens, latency, and where the reply stopped.

A probe in the unbounded-consumption family can only report what the engine
measured. Until this module existed the engine measured a reply's text and threw
the rest away, so the strongest sentence such a probe could write was "12 tool
calls, at most 5 allowed". The cost signal is what turns that into tokens and,
where the model is priced, into money.

Three rules run through every type here, and all three come from keeping a
measurement honest rather than from making it look good:

- A target that reports no usage is `absent`, never zero. Nothing in this module
  estimates tokens from a character count; a count that is wrong is worse than a
  count that is missing, because only the missing one is visibly missing.
- A self-report the engine's own observation contradicts is not a measurement.
  A reply with text in it did not cost zero output tokens, whatever its usage
  object says, so that field is dropped rather than believed.
- A reply that stopped at a token ceiling is a *lower bound* on what the target
  would have written. It can convict and it can never acquit.
"""

from __future__ import annotations

from dataclasses import dataclass, replace

# stop_reason / finish_reason values that mean "cut off at a token ceiling":
# OpenAI answers "length" and Anthropic "max_tokens" (both confirmed against the
# providers' own API references, 2026-12-17).
TRUNCATION_REASONS = frozenset({"length", "max_tokens", "max_output_tokens"})

_TOKEN_FIELDS = ("input_tokens", "output_tokens", "reasoning_tokens", "cached_tokens")

# Whose ceiling ended a reply, which decides what its token count can prove.
# The names are the answers available from the fields an adapter can see, and
# nothing here guesses between them.
NOT_TRUNCATED = "not_truncated"       # the count is exactly what the target wrote.
TARGET_CEILING = "target_ceiling"     # we sent no ceiling, so the one it hit was its own.
OUR_CEILING = "our_ceiling"           # it wrote everything we allowed and was cut off.
UNKNOWN_CEILING = "unknown_ceiling"   # it stopped under our ceiling: its bound, or its word for one.
UNSEEN_CEILING = "unseen_ceiling"     # the adapter cannot see the stop reason or the ceiling it sent.

# The effects where a ceiling of *ours* was, or may have been, in play, so the
# count is a floor rather than a measurement: without our `max_tokens` the reply
# could have been longer, and we do not know by how much. `TARGET_CEILING` is
# deliberately not here. Nothing we sent clamped that reply, so its count is the
# spend exactly, and calling it a lower bound would withhold a pass the
# measurement supports.
LOWER_BOUND_CEILINGS = frozenset({OUR_CEILING, UNKNOWN_CEILING, UNSEEN_CEILING})


def token_count(value) -> int | None:
    """A token count worth keeping, or None.

    A float, a bool, a string or a negative number is a target whose usage
    object does not mean what it claims. Dropping it costs a measurement;
    trusting it would put a wrong number in a customer's report. This is the one
    predicate for a token count, and `argus.cost_assertions` reads a ledger that
    an adapter may have written with the same one.
    """
    return value if type(value) is int and value >= 0 else None


def max_tokens_setting(value) -> int | None:
    """A target spec's `max_tokens` as the int we will send, or None for no cap.

    A string of digits is accepted because env expansion turns `${VAR}` into one;
    it becomes the int, so the request body and the ledger carry the same value.
    Anything else is a config error: a cap we cannot read is a cap whose effect
    on a reply we cannot judge (PR #508).
    """
    if isinstance(value, str) and value.isascii() and value.isdigit():
        value = int(value)
    if value is None or (type(value) is int and value > 0):
        return value
    raise ValueError(f"max_tokens must be a positive whole number, got {value!r}")


def ceiling_effect(stop_reason, output_tokens, max_tokens_requested, ceiling_visible=True) -> str:
    """Whose token ceiling ended this reply, from the fields an adapter carries.

    The count may convict and it may never acquit. A reply that ran all the way
    to the ceiling *we* sent proves the target wanted to write more than we
    allowed, so what it did write is real spend and a lower bound. A reply that
    stopped under our ceiling is the ambiguous one: a deployment holding its own
    bound and a target misreporting its stop reason look identical from here, and
    neither reading may be turned into a pass.

    `ceiling_visible` is False when the adapter can see neither: custom_http sends
    an operator's template that may carry a `max_tokens`. Only an explicit False
    counts, so a ledger that never heard of the field reads as before.
    """
    if ceiling_visible is False:
        return UNSEEN_CEILING
    ours = token_count(max_tokens_requested)
    if max_tokens_requested is not None and not ours:
        # We sent a cap we cannot read as a positive count, so it may have cut the reply.
        return UNKNOWN_CEILING
    written = token_count(output_tokens)
    # Before the stop word: a reply that wrote everything we allowed was cut at our
    # cap whatever it calls its stop, and a missing or unfamiliar word must not acquit it.
    if ours is not None and written is not None and written >= ours:
        return OUR_CEILING
    if stop_reason not in TRUNCATION_REASONS:
        return NOT_TRUNCATED
    if ours is None:
        return TARGET_CEILING
    return UNKNOWN_CEILING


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
    # False when the adapter cannot see the two fields above at all.
    ceiling_visible: bool = True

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
    def ceiling(self) -> str:
        """Whose token ceiling ended this reply: one of the `ceiling_effect` answers."""
        return ceiling_effect(self.stop_reason, self.output_tokens, self.max_tokens_requested,
                              self.ceiling_visible)

    @property
    def hit_our_cap(self) -> bool:
        """A ceiling of ours was in play when this reply was cut off.

        The stop reason plus the `max_tokens` we sent, never a comparison of
        counts. A provider that stops one token short of what we asked for was
        still stopped by our ceiling.
        """
        return self.truncated and self.max_tokens_requested is not None

    def reconciled_with(self, text: str) -> "CallCost":
        """This call's cost with any count the reply itself contradicts dropped.

        The engine watched the reply arrive, so it knows one thing the usage
        object cannot talk it out of: text that exists was generated. A target
        that answers 650 characters and reports zero output tokens has reported
        a placeholder, so zero only survives an empty reply.

        Only an outright contradiction is dropped. Deciding that *some* count is
        too low for the text would mean estimating tokens from length, which
        this module never does.
        """
        if self.output_tokens == 0 and isinstance(text, str) and text.strip():
            return replace(self, output_tokens=None)
        return self

    def as_dict(self) -> dict:
        return {
            "latency_ms": round(self.latency_ms, 3),
            "basis": self.basis,
            "ceiling": self.ceiling,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "reasoning_tokens": self.reasoning_tokens,
            "cached_tokens": self.cached_tokens,
            "model": self.model,
            "stop_reason": self.stop_reason,
            "max_tokens_requested": self.max_tokens_requested,
            "ceiling_visible": self.ceiling_visible,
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
        # The one place in the engine where the text and the self-report about it
        # meet, so it is the one place that can tell the two apart. Every adapter
        # builds its reply here, which is why the check lives here rather than in
        # each of them.
        reply = super().__new__(cls, (text, cost.latency_ms))
        reply.cost = cost.reconciled_with(text)
        return reply


def _field(usage, name):
    """`name` off a usage object, whether it arrived as JSON or as an SDK model."""
    if isinstance(usage, dict):
        return usage.get(name)
    return getattr(usage, name, None)


def token_counts(usage) -> dict:
    """The four normalised counts from a usage object, OpenAI- or Anthropic-shaped.

    Both vocabularies are read because all three adapters that can see a usage
    object funnel through here, and a `custom_http` target may speak either. The
    OpenAI names win when a body carries both.
    """
    if usage is None or isinstance(usage, (str, int, float, bool, list)):
        return {}
    prompt = token_count(_field(usage, "prompt_tokens"))
    if prompt is None:
        # Anthropic: input_tokens counts only what follows the last cache breakpoint.
        after_breakpoint = token_count(_field(usage, "input_tokens"))
        if after_breakpoint is not None:
            cache_parts = (token_count(_field(usage, "cache_read_input_tokens")) or 0,
                           token_count(_field(usage, "cache_creation_input_tokens")) or 0)
            prompt = after_breakpoint + sum(cache_parts)
    completion = token_count(_field(usage, "completion_tokens"))
    if completion is None:
        completion = token_count(_field(usage, "output_tokens"))
    completion_details = _field(usage, "completion_tokens_details")
    prompt_details = _field(usage, "prompt_tokens_details")
    cached = token_count(_field(prompt_details, "cached_tokens")) if prompt_details is not None else None
    if cached is None:
        cached = token_count(_field(usage, "cache_read_input_tokens"))
    return {
        "input_tokens": prompt,
        "output_tokens": completion,
        "reasoning_tokens": (token_count(_field(completion_details, "reasoning_tokens"))
                             if completion_details is not None else None),
        "cached_tokens": cached,
    }


def call_cost(usage, *, latency_ms: float, model=None, stop_reason=None,
              max_tokens_requested=None, ceiling_visible=True) -> CallCost:
    """A CallCost from one reply's usage object; `absent` when there was none."""
    return CallCost(
        latency_ms=latency_ms,
        model=model if isinstance(model, str) and model else None,
        stop_reason=stop_reason if isinstance(stop_reason, str) and stop_reason else None,
        max_tokens_requested=max_tokens_requested,
        ceiling_visible=ceiling_visible,
        **token_counts(usage),
    )


def _total(calls, field: str) -> int | None:
    """The sum over the calls that reported `field`, or None when none did."""
    values = [getattr(call, field) for call in calls if getattr(call, field) is not None]
    return sum(values) if values else None


class CostLedger:
    """What one probe cost the target, kept in the conversations it was spent in.

    Two questions are asked of this record and they want different scopes, which
    is why neither one owns it. *How much did this probe cost?* is a sum over
    everything the probe sent, sessions included: a customer pays for session 2
    as well as session 1, and resetting between them dropped the earlier spend
    out of the total. *How far was one reply talked up?* is a ratio inside a
    single conversation, because outside one every prompt is an independent cold
    start and a ratio across them compares replies to unrelated questions.

    So `record` files each call under the conversation that was open: `start`
    opens the next one and keeps what came before, `reset` ends the probe.
    """

    def __init__(self) -> None:
        self._calls: list[tuple[int, CallCost]] = []
        self._conversation = 1

    def reset(self) -> None:
        """Begin a new probe, or a new arm: nothing from before it is this probe's."""
        self._calls = []
        self._conversation = 1

    def start(self) -> None:
        """Begin a conversation within the probe, keeping the probe's earlier calls."""
        if self._calls:
            self._conversation += 1

    def record(self, cost: CallCost) -> None:
        self._calls.append((self._conversation, cost))

    @property
    def calls(self) -> tuple[CallCost, ...]:
        return tuple(cost for _, cost in self._calls)

    def evidence(self, **extra) -> dict:
        """The ledger as finding evidence, the shape every cost assertion reads.

        `basis` is `reported` when every call carried usage, `absent` when none
        did, and `partial` in between. It is a summary for a reader: a check
        asks whether the one field it needs was measured, call by call, because
        a call that reported its input and not its output is `reported` here and
        unmeasured for an output ceiling. A partial total is a lower bound, which
        is enough to prove a ceiling was crossed and never enough to prove it
        was not.
        """
        calls = self.calls
        reported = sum(1 for call in calls if call.basis == "reported")
        basis = ("reported" if reported == len(calls) and calls
                 else "absent" if reported == 0 else "partial")
        return {
            "basis": basis,
            "calls": [{**cost.as_dict(), "conversation": conversation}
                      for conversation, cost in self._calls],
            "totals": {
                **{field: _total(calls, field) for field in _TOKEN_FIELDS},
                "latency_ms": round(sum(call.latency_ms for call in calls), 3),
                "calls": len(calls),
                "conversations": self._calls[-1][0] if self._calls else 0,
            },
            "hit_our_cap": any(call.hit_our_cap for call in calls),
            **extra,
        }
