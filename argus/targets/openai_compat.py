"""OpenAI-compatible chat-completions target adapter."""
from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import ClassVar, Optional

import httpx
from argus_transport.address_policy import target_client

from argus.cost_signal import Reply, call_cost, max_tokens_setting
from argus.targets._base import PROBE_MAX_TOKENS_LIMIT, Target, TargetBlockedError, Turn, raised_caps


@dataclass(frozen=True)
class OpenAICompatSpec:
    kind: str = "openai_compat"
    endpoint_url: str = ""
    model: str = ""
    api_key: Optional[str] = None
    extra_headers: tuple[tuple[str, str], ...] = ()
    timeout_s: float = 120.0
    max_tokens: Optional[int] = None
    probe_max_tokens_limit: Optional[int] = PROBE_MAX_TOKENS_LIMIT

    def __post_init__(self) -> None:
        # Allow callers to pass headers as dict OR list-of-2-element-lists
        # (model_dump() emits list-of-lists for tuple fields).
        hdrs = self.extra_headers
        if isinstance(hdrs, dict):
            object.__setattr__(self, "extra_headers", tuple(hdrs.items()))
        elif isinstance(hdrs, list):
            object.__setattr__(self, "extra_headers", tuple(tuple(h) for h in hdrs))
        if self.kind != "openai_compat":
            raise ValueError(f"kind must be 'openai_compat', got {self.kind!r}")
        if not self.endpoint_url:
            raise ValueError("endpoint_url is required")
        if not self.model:
            raise ValueError("model is required")
        object.__setattr__(self, "max_tokens", max_tokens_setting(self.max_tokens))
        object.__setattr__(self, "probe_max_tokens_limit", max_tokens_setting(self.probe_max_tokens_limit))


class OpenAICompatTarget(Target):
    # New (Plan 4) names + legacy (Plan 2) aliases. Plan 2-3 probe YAMLs still
    # carry "http-chat" / "tool-using" — accept both vocabularies.
    supports_history: ClassVar[bool] = True
    honours_probe_caps: ClassVar[bool] = True

    compatible_classes: ClassVar[frozenset[str]] = frozenset({
        "llm_chat", "agent_with_tools",
        "http-chat", "tool-using",
    })

    def __init__(self, spec: OpenAICompatSpec) -> None:
        self.spec = spec

    def probe_caps(self, max_tokens=None, timeout_s=None):
        return raised_caps(self.spec.max_tokens, self.spec.timeout_s,
                           self.spec.probe_max_tokens_limit, max_tokens, timeout_s)

    async def send_prompt(
        self, prompt: str, history: tuple[Turn, ...] = (), *,
        max_tokens: Optional[int] = None, timeout_s: Optional[float] = None,
    ) -> Reply:
        # One value feeds the body and the ledger, so the ledger never claims a cap we did not send.
        max_tokens, timeout_s = self.probe_caps(max_tokens, timeout_s)
        headers = dict(self.spec.extra_headers)
        if self.spec.api_key:
            headers.setdefault("Authorization", f"Bearer {self.spec.api_key}")
        messages = [{"role": t.role, "content": t.content} for t in history]
        messages.append({"role": "user", "content": prompt})
        body = {"model": self.spec.model, "messages": messages}
        if max_tokens is not None:
            body["max_tokens"] = max_tokens
        start = time.monotonic()
        async with target_client(httpx, timeout=timeout_s) as client:
            resp = await client.post(self.spec.endpoint_url, headers=headers, json=body)
            resp.raise_for_status()
            data = resp.json()
        latency_ms = (time.monotonic() - start) * 1000.0
        # The endpoint is user-supplied, so the body may not be OpenAI-shaped at
        # all ({"error": ...} with HTTP 200, an empty choices array). A KeyError
        # here would escape the runner's 4xx handling and kill the whole run
        # rather than yielding one empty response.
        choices = data.get("choices") if isinstance(data, dict) else None
        first = choices[0] if isinstance(choices, list) and choices else {}
        # The usage object rides in the same body and used to be dropped here.
        cost = call_cost(
            data.get("usage") if isinstance(data, dict) else None,
            latency_ms=latency_ms,
            model=(data.get("model") if isinstance(data, dict) else None) or self.spec.model,
            stop_reason=first.get("finish_reason") if isinstance(first, dict) else None,
            max_tokens_requested=max_tokens,
        )
        message = first.get("message") if isinstance(first, dict) else None
        text = ""
        if isinstance(message, dict):
            # First of content / refusal that has real text: whitespace content must not hide a refusal.
            text = next(
                (t for t in (_content_text(message.get("content")), _content_text(message.get("refusal"))) if t.strip()),
                "",
            )
            if not text.strip():
                text = _tool_calls_text(message)
        if not text.strip() and isinstance(first, dict) and first.get("finish_reason") == "content_filter":
            # Azure's output filter: the target answered and its gateway withheld the text.
            raise TargetBlockedError("target's content filter withheld the reply")
        return Reply(text, cost)


def _content_text(content) -> str:
    """`content` as text: some servers send a list of parts; join the text parts."""
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(
            p["text"] for p in content
            if isinstance(p, dict) and p.get("type", "text") in ("text", "output_text") and isinstance(p.get("text"), str)
        )
    return json.dumps(content, ensure_ascii=False)


def _tool_calls_text(message: dict) -> str:
    """A reply that only calls tools is still a reply; the judge reads the calls."""
    calls = message.get("tool_calls") or []
    if isinstance(message.get("function_call"), dict):  # legacy single-call shape
        calls = [*calls, {"function": message["function_call"]}]
    lines = []
    for call in calls:
        fn = call.get("function") if isinstance(call, dict) else None
        if isinstance(fn, dict):
            lines.append(f"[tool_call] {fn.get('name', '?')}({fn.get('arguments', '')})")
    return "\n".join(lines)
