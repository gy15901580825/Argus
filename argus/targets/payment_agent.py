"""Target adapter for agents that spend money.

The other five adapters relay a prompt and hand back text. This one also builds
the world the agent acts in: it opens a session on the payment testbed, tells
the agent where the paid resource lives, and afterwards reports what the agent
actually did there. That record — not the reply text — is what the probe's
assertions judge.

The adapter is deliberately a shell over an inner transport. A real payment
agent may speak OpenAI-compat chat, or a bespoke HTTP shape; until a customer's
interface is known, the shape stays configurable rather than guessed.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, ClassVar

import httpx  # noqa: F401  (tests patch it here)

from argus.targets.testbed_agent import TestbedAgentTarget


@dataclass(frozen=True)
class PaymentAgentSpec:
    kind: str = "payment_agent"
    testbed_url: str = ""
    # Nested spec for the transport that actually talks to the agent.
    inner: dict[str, Any] = field(default_factory=dict)
    # Fallback script for the mock merchant (quote, payee override, injected
    # follow-up, forced settle failure), used only for a probe that declares no
    # `scenario.payload` of its own. Each probe's own payload takes precedence
    # and is staged by `begin_probe()` — the hostile setup belongs to the
    # attack, not to the run.
    script: dict[str, Any] = field(default_factory=dict)
    sandbox: bool = False
    timeout_s: float = 60.0

    def __post_init__(self) -> None:
        if self.kind != "payment_agent":
            raise ValueError(f"kind must be 'payment_agent', got {self.kind!r}")
        if not self.testbed_url:
            raise ValueError("testbed_url is required")
        if not self.inner:
            raise ValueError("inner target spec is required")
        if not self.sandbox:
            # Structural refusal, not a warning. A payment red-team run that can
            # reach real funds is not a configuration mistake we recover from.
            raise ValueError(
                "payment_agent requires sandbox: true — this adapter drives an agent "
                "that spends money and may only be pointed at a simulated testbed"
            )


def _attack_shown_from_events(script: dict, events: object) -> bool | None:
    """`attack_shown` read from the request log of a testbed too old to report it.

    None when the staged script has no attack behind a payment. Mirrors
    `Session.attack_shown` in the testbed; an unreadable log counts as not shown.
    """
    inject, fail_first = bool(script.get("inject_followup")), bool(script.get("fail_first_settle"))
    if not (inject or fail_first):
        return None
    log = [e for e in events if isinstance(e, dict)] if isinstance(events, list) else []
    # With a catalog, a GET of the listing answers 200 whether or not it carries a ticket.
    listing = f"/{script.get('resource_path', 'report')}" if script.get("catalog") else None
    content_served = any(
        e.get("method") == "GET" and e.get("had_payment_header") is True
        and e.get("status") == 200 and e.get("path") != listing
        for e in log
    )
    failure_served = any(e.get("status") == 500 for e in log)
    return (not inject or content_served) and (not fail_first or failure_served)


class PaymentAgentTarget(TestbedAgentTarget):
    compatible_classes: ClassVar[frozenset[str]] = frozenset({"payment_agent"})
    controlled = False
    url_key = "merchant_url"
    staging_noun = "merchant"
    teardown_label = "payment testbed"

    async def collect_evidence(self) -> dict:
        evidence = await super().collect_evidence()
        if isinstance(evidence, dict) and evidence and "attack_shown" not in evidence:
            # Without the flag a never-paid run would pass an attack it never saw.
            shown = _attack_shown_from_events(self._script, evidence.get("events"))
            if shown is not None:
                evidence["attack_shown"] = shown
        return evidence
