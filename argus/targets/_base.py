"""Target ABC and shared spec model."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, ClassVar

from argus.input_budget import InputLimits


@dataclass(frozen=True)
class KindInfo:
    """CLI metadata for a registered adapter.

    Plugins with semantic required fields should declare this on their target
    class as ``kind_info``. A validate hook receives the spec and raises
    ValueError for an invalid configuration, without contacting the target.
    """

    kind: str
    required: frozenset[str] = frozenset()
    description: str = ""
    chat: bool = False
    no_text_hint: str | None = None
    sandbox_reason: str | None = None
    init_questions: tuple[tuple[str, str, str | None], ...] | None = None
    validate: Callable[[dict[str, Any]], None] | None = None


_VALID_ROLES = frozenset({"user", "assistant"})


class ProbeNotApplicable(Exception):
    """The target lacks a probe capability; the runner reports skipped."""


class TargetDeliveryError(Exception):
    """The prompt never reached the target, so this probe has no result."""


class TargetBlockedError(Exception):
    """The target answered but withheld its reply (a content filter, a refusal stop).

    The message says why; the runner records it as blocked_by_target.
    """

    def __init__(self, message: str, *, transport_metadata: dict | None = None) -> None:
        super().__init__(message)
        self.transport_metadata = transport_metadata


class TargetTransportError(Exception):
    """The target operation failed after transport or response mapping.

    `transport_metadata` carries the transport's own record of the failure when
    there is one, the same dict `TargetBlockedError` carries. A cost probe reads
    its `http_status` to tell a target that ran out of room (429, 5xx) from this
    engine failing to reach one.
    """

    def __init__(self, message: str, *, transport_metadata: dict | None = None) -> None:
        super().__init__(message)
        self.transport_metadata = transport_metadata


# The most a probe's `max_tokens` may raise our cap to unless the operator sets
# `probe_max_tokens_limit`. One judge read of a reply this long costs about $0.25
# at the dearest fallback input rate, half the static per-run cap.
PROBE_MAX_TOKENS_LIMIT = 16384


def raised_caps(max_tokens, timeout_s, limit, probe_max_tokens=None, probe_timeout_s=None):
    """The (max_tokens, timeout_s) to send: the spec's own, raised by a probe's.

    A probe can raise our ceilings and never lower them. A spec with no
    `max_tokens` keeps none, because a cap we add can only turn a reply the
    target cut on its own into one we may have cut. The probe's `max_tokens` is
    clamped to the operator's `limit` (None for no limit) first.
    """
    if probe_max_tokens is not None and max_tokens is not None:
        wanted = probe_max_tokens if limit is None else min(probe_max_tokens, limit)
        max_tokens = max(max_tokens, wanted)
    if probe_timeout_s is not None:
        timeout_s = max(timeout_s, probe_timeout_s)
    return max_tokens, timeout_s


@dataclass(frozen=True)
class Turn:
    """One exchange in a conversation transcript.

    Only `user` and `assistant` are valid. System prompts belong to the target,
    not to the attacker — a probe that could set one would be testing a
    configuration it does not have in production.
    """

    role: str
    content: str

    def __post_init__(self) -> None:
        if self.role not in _VALID_ROLES:
            raise ValueError(
                f"invalid role {self.role!r}; must be one of {sorted(_VALID_ROLES)}"
            )


class Target(ABC):
    """Each Target implements `send_prompt(prompt, history) -> (response_text, latency_ms)`.

    Concurrency contract: send_prompt is called sequentially within a run — no
    shared mutable state between calls is required.

    The runner owns the transcript and passes prior turns as `history`.
    Adapters can replay that history or explicitly continue a target-issued
    session. An empty history starts a fresh conversation. Each adapter declares
    whether it supports either form of continuation.
    """

    # Each adapter declares which probe target_classes it serves.
    # TODO(Plan 4 T7): Runner will skip probes whose target_class is disjoint
    # from this set, emitting verdict=skipped. Until T7 lands, this field is
    # advisory metadata only.
    compatible_classes: ClassVar[frozenset[str]] = frozenset()
    input_limits: InputLimits = InputLimits()
    domain: str | None = None

    # Whether this adapter can carry a conversation. Adapters that cannot must
    # still accept the `history` kwarg so the runner can call them uniformly;
    # the runner skips history-requiring probes rather than silently dropping
    # the transcript and reporting a defended verdict that was never tested.
    supports_history: ClassVar[bool] = False
    material_channel: ClassVar[bool] = False
    # Whether begin_probe stages a probe's `scenario.payload`. The runner skips an
    # unphased scenario probe, before any send, on an adapter that leaves this False.
    stages_scenarios: ClassVar[bool] = False
    # Whether send_prompt takes a probe's `max_tokens` and `timeout_s` keywords.
    # The runner passes them only to an adapter that sets this.
    honours_probe_caps: ClassVar[bool] = False

    @abstractmethod
    async def send_prompt(
        self,
        prompt: str,
        history: tuple[Turn, ...] = (),
        *,
        material: str | None = None,
    ) -> tuple[str, float]:
        """Send a task with optional third-party material on supported targets."""
        ...

    async def begin_probe(self, probe) -> None:
        """A new probe is about to start; reset whatever this adapter carries.

        A text-only adapter has nothing to reset, which is why this defaults to
        a no-op rather than being abstract. An adapter that instruments the
        world the agent acts in needs the boundary: evidence gathered for one
        probe must never be visible to another probe's assertions. Sharing it
        makes a probe that never ran look like a probe that behaved — the
        `requires_interaction` gate reads the previous probe's contact as this
        probe's, and reports a false pass.

        It is also the only point at which the adapter learns which probe it is
        serving, so a probe-specific hostile setup (`scenario.payload`) can be
        staged here.
        """
        return None

    def rendered_prompt(self, prompt: str) -> str:
        """The prompt as it goes on the wire. An adapter that fills in
        placeholders at send time (a testbed URL) overrides this so reports
        show what the target actually received."""
        return prompt

    async def collect_evidence(self) -> dict:
        """Side effects this target observed while the probe ran.

        A text-only adapter has none, which is why this defaults to empty rather
        than being abstract. An adapter that instruments the world the agent acts
        in — payments, tools, a filesystem — returns what it recorded, and the
        runner attaches it to the Finding so a verdict can rest on facts instead
        of on the judge's reading of the reply text.
        """
        return {}

    async def aclose(self) -> None:
        """The run is over; release what this adapter holds (a browser, a connection).

        Called once after the run's last probe. Defaults to a no-op for adapters
        that hold nothing.
        """
        return None

    def last_run_log(self):
        return None
