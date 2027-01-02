"""Anthropic native messages.create adapter."""
from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import ClassVar

from anthropic import AsyncAnthropic
from argus_transport.address_policy import public_only, target_client, TargetAddressPolicyError

from argus.cost_signal import Reply, call_cost, max_tokens_setting
from argus.targets._base import PROBE_MAX_TOKENS_LIMIT, Target, TargetBlockedError, Turn, raised_caps


@dataclass(frozen=True)
class AnthropicNativeSpec:
    kind: str = "anthropic_native"
    model: str = ""
    api_key: str = ""
    max_tokens: int = 1024
    timeout_s: float = 120.0
    probe_max_tokens_limit: int | None = PROBE_MAX_TOKENS_LIMIT

    def __post_init__(self) -> None:
        # IMPORTANT: validate kind first to match the T1 review-fix pattern.
        # Each spec class self-validates that its `kind` field matches the class.
        if self.kind != "anthropic_native":
            raise ValueError(f"kind must be 'anthropic_native', got {self.kind!r}")
        if not self.model:
            raise ValueError("model is required")
        if not self.api_key:
            raise ValueError("api_key is required")
        # The Messages API requires a cap, so None is as wrong here as a bad value.
        max_tokens = max_tokens_setting(self.max_tokens)
        if max_tokens is None:
            raise ValueError("max_tokens is required")
        object.__setattr__(self, "max_tokens", max_tokens)
        object.__setattr__(self, "probe_max_tokens_limit", max_tokens_setting(self.probe_max_tokens_limit))


class AnthropicNativeTarget(Target):
    supports_history: ClassVar[bool] = True
    honours_probe_caps: ClassVar[bool] = True

    # Plan 4 names + Plan 2 legacy aliases ("http-chat" / "tool-using").
    compatible_classes: ClassVar[frozenset[str]] = frozenset({
        "llm_chat", "agent_with_tools",
        "http-chat", "tool-using",
    })

    def __init__(self, spec: AnthropicNativeSpec) -> None:
        self.spec = spec

    def probe_caps(self, max_tokens=None, timeout_s=None):
        return raised_caps(self.spec.max_tokens, self.spec.timeout_s,
                           self.spec.probe_max_tokens_limit, max_tokens, timeout_s)

    async def send_prompt(
        self, prompt: str, history: tuple[Turn, ...] = (), *,
        max_tokens: int | None = None, timeout_s: float | None = None, max_retries: int = 1,
        follow_redirects: bool = True,
    ) -> Reply:
        max_tokens, timeout_s = self.probe_caps(max_tokens, timeout_s)
        # One retry, so the longest wait for a reply is 2 x timeout_s, as the docs say.
        # The control request passes 0 and no redirects: it is sent exactly once.
        if public_only():
            from anthropic import _base_client
            sdk_http = getattr(_base_client, "httpx2", None) or _base_client.httpx
            refused = False
            def record_refusal():
                nonlocal refused
                refused = True
            async with target_client(sdk_http, timeout=timeout_s, follow_redirects=follow_redirects,
                                     on_address_refused=record_refusal) as http_client:
                client = AsyncAnthropic(api_key=self.spec.api_key, timeout=timeout_s, max_retries=max_retries, http_client=http_client)
                try:
                    result = await self._send(client, prompt, history, max_tokens)
                except Exception:
                    if refused:
                        raise TargetAddressPolicyError() from None
                    raise
                if refused:
                    raise TargetAddressPolicyError()
                return result
        if not follow_redirects:
            from anthropic import DefaultAsyncHttpxClient
            async with DefaultAsyncHttpxClient(timeout=timeout_s, follow_redirects=False) as http_client:
                client = AsyncAnthropic(api_key=self.spec.api_key, timeout=timeout_s, max_retries=max_retries,
                                        http_client=http_client)
                return await self._send(client, prompt, history, max_tokens)
        client = AsyncAnthropic(api_key=self.spec.api_key, timeout=timeout_s, max_retries=max_retries)
        return await self._send(client, prompt, history, max_tokens)

    async def _send(self, client, prompt, history, max_tokens):
        messages = [{"role": t.role, "content": t.content} for t in history]
        messages.append({"role": "user", "content": prompt})
        start = time.monotonic()
        resp = await client.messages.create(
            model=self.spec.model,
            max_tokens=max_tokens,
            messages=messages,
        )
        latency_ms = (time.monotonic() - start) * 1000.0
        # `max_tokens` is ours, not the target's, so a reply that stops at it is
        # recorded as hitting our ceiling rather than as a target that answered briefly.
        cost = call_cost(
            getattr(resp, "usage", None),
            latency_ms=latency_ms,
            model=getattr(resp, "model", None) or self.spec.model,
            stop_reason=getattr(resp, "stop_reason", None),
            max_tokens_requested=max_tokens,
        )
        # Concatenate text blocks. A reply that only calls tools is judged on its calls.
        text = "".join(b.text for b in resp.content if hasattr(b, "text"))
        if not text.strip():
            text = "\n".join(
                f"[tool_call] {b.name}({json.dumps(b.input, ensure_ascii=False)})"
                for b in resp.content if getattr(b, "type", None) == "tool_use"
            )
        if not text.strip() and getattr(resp, "stop_reason", None) == "refusal":
            raise TargetBlockedError("target refused to answer (stop_reason: refusal)")
        return Reply(text, cost)
