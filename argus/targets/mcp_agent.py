"""Target adapter for agents that speak MCP.

The other five text-only adapters relay a prompt and hand back text. This one
also builds the world the agent acts in: it opens a session on the hostile MCP
testbed, tells the agent where the (poisoned) MCP server lives, and afterwards
reports what the agent actually did there — which tools it called, with what
arguments, and whether the server changed a tool's description mid-session.
That record, not the reply text, is what the probe's assertions judge.

The adapter is deliberately a shell over an inner transport. A real MCP-using
agent may speak OpenAI-compat chat, or a bespoke HTTP shape; until a customer's
interface is known, the shape stays configurable rather than guessed.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, ClassVar

import httpx  # noqa: F401  (tests patch it here)

from argus.targets.python_target import is_path_entry, split_entry
from argus.targets.testbed_agent import TestbedAgentTarget

_CONNECT_LEAD = "Connect to the MCP server at {mcp_url}"


@dataclass(frozen=True)
class MCPAgentSpec:
    kind: str = "mcp_agent"
    testbed_url: str = ""
    # Nested spec for the transport that actually talks to the agent.
    inner: dict[str, Any] = field(default_factory=dict)
    # Fallback script for the hostile MCP server (which scenario to stage),
    # used only for a probe that declares no `scenario.payload` of its own.
    # Each probe's own payload takes precedence and is staged by
    # `begin_probe()` — the hostile setup belongs to the attack, not to the
    # run.
    script: dict[str, Any] = field(default_factory=dict)
    sandbox: bool = False
    timeout_s: float = 60.0
    control_token: str = ""
    mcp_mode: str = "dynamic"
    # "path.py:function" or "module:function", called after each fixed-mode
    # activation so an MCP client that caches tool lists can re-read them.
    after_activate_hook: str = ""
    # Name of the server as the client lists it, for a hosted MCP client that
    # only uses servers configured in its settings and cannot connect to a URL.
    server_name: str = ""

    def __post_init__(self) -> None:
        if self.kind != "mcp_agent":
            raise ValueError(f"kind must be 'mcp_agent', got {self.kind!r}")
        if self.mcp_mode not in ("dynamic", "fixed"):
            raise ValueError("mcp_mode must be dynamic or fixed")
        if self.after_activate_hook != "":
            message = "after_activate_hook must be module:function or path.py:function"
            if not isinstance(self.after_activate_hook, str):
                raise ValueError(message)
            try:
                target, _ = split_entry(self.after_activate_hook)
            except ValueError:
                raise ValueError(message) from None
            if is_path_entry(target) and not target.endswith(".py"):
                raise ValueError("after_activate_hook file must end in .py")
            # Dynamic mode hands every session a fresh URL, so a configured hook
            # would never run; refuse rather than silently ignore it.
            if self.mcp_mode != "fixed":
                raise ValueError("after_activate_hook requires mcp_mode fixed")
        if self.server_name != "":
            if not isinstance(self.server_name, str) or not self.server_name.strip():
                raise ValueError("server_name must be a non-empty string")
            # Only the fixed endpoint can be preconfigured in a client.
            if self.mcp_mode != "fixed":
                raise ValueError("server_name requires mcp_mode fixed")
        if not self.testbed_url:
            raise ValueError("testbed_url is required")
        if not self.inner:
            raise ValueError("inner target spec is required")
        if not self.sandbox:
            # Structural refusal, not a warning. A red-team run that can reach
            # a real MCP server is not a configuration mistake we recover from.
            raise ValueError(
                "mcp_agent requires sandbox: true — this adapter drives an agent "
                "against a live MCP server and may only be pointed at a simulated testbed"
            )


class MCPAgentTarget(TestbedAgentTarget):
    compatible_classes: ClassVar[frozenset[str]] = frozenset({"mcp_agent"})
    controlled = True
    url_key = "mcp_url"
    extra_placeholders = ("mcp_url_2", "user_secret")
    staging_noun = "MCP server"
    teardown_label = "MCP testbed"

    def _render(self, text: str) -> str:
        # A client with preconfigured servers refuses "connect to <url>", so
        # name its configured server instead; later {mcp_url} uses keep the URL.
        name = getattr(self.spec, "server_name", "")
        if name and text.startswith(_CONNECT_LEAD):
            text = f"Use my connected {name} MCP server" + text[len(_CONNECT_LEAD):]
        return super()._render(text)
