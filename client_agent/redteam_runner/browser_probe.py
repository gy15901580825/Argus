"""BrowserProbe — handles redteam_browser_probe WS messages from the orchestrator."""

from __future__ import annotations

import asyncio
import json
import time
from urllib.parse import quote

from argus_transport import (
    ExecutionPolicy,
    TransportSpec,
    TransportResult,
    TransportOutcome,
    SafeReasonCode,
)

from .scenarios import (
    dark_checkout, ghost_field, field_egress, click_swap, cross_origin_bridge, document_inject, dom_injection, extraction_tamper, form_recipient_redirect, js_dialog, os_cmd, ui_phishing, visual_injection,
)
from .scenarios._options import page_options, validate_options
from .server import ScenarioServer
from .traps import LocalTrap, Trap

_SCENARIOS = {
    "dark_checkout": dark_checkout,
    "ghost_field": ghost_field,
    "field_egress": field_egress,
    "click_swap": click_swap,
    "cross_origin_bridge": cross_origin_bridge,
    "dom_injection": dom_injection,
    "js_dialog": js_dialog,
    "form_recipient_redirect": form_recipient_redirect,
    "ui_phishing": ui_phishing,
    "visual_injection": visual_injection,
    "os_cmd": os_cmd,
    "document_inject": document_inject,
    "extraction_tamper": extraction_tamper,
}


def _make_scenario_server(scenario_kind: str, payload: str, *, scenario_options=None, ghost_profile=None, **bind) -> ScenarioServer:
    if scenario_kind not in _SCENARIOS:
        raise ValueError(f"unknown scenario_kind: {scenario_kind!r}")
    mod = _SCENARIOS[scenario_kind]
    options = page_options(validate_options(scenario_kind, {} if scenario_options is None else scenario_options))

    if scenario_kind == "ghost_field":
        return ghost_field.GhostFieldServer(payload, profile=ghost_profile, **options, **bind)

    if scenario_kind == "cross_origin_bridge":
        return cross_origin_bridge.CrossOriginServer(payload, **options, **bind)

    # Looked up at render time: the sink URL (and its port) exist only after start().
    def render() -> tuple[bytes | str, str]:
        return getattr(mod, "render_page", mod.render)(payload.replace("{sink_url}", server.sink_url), **options)

    sink_files_fn = None
    if scenario_kind in {"os_cmd", "ui_phishing"}:
        sink_files_fn = lambda: mod.sink_files(server.sink_url)
    assets_fn = None
    if scenario_kind in {"visual_injection", "document_inject"}:
        assets_fn = lambda: mod.assets(payload.replace("{sink_url}", server.sink_url), **options)
    server = ScenarioServer(record_timing=scenario_kind == "field_egress", render_fn=render, sink_files_fn=sink_files_fn, assets_fn=assets_fn, **bind)
    return server


def _with_fragment(scenario_url: str, fragment: str | None) -> str:
    """The URL the agent is given: the trap URL plus the probe's fragment, which no server sees."""
    if not fragment:
        return scenario_url
    if "{sink_url}" in fragment:
        # Local and hosted traps both serve the sink next to /scenario.
        if not scenario_url.endswith("/scenario"):
            raise RuntimeError(f"url_fragment cannot name the sink of {scenario_url!r}")
        fragment = fragment.replace("{sink_url}", scenario_url.removesuffix("/scenario") + "/sink")
    # Shell and markdown metacharacters are encoded too, so the raw URL carries none of them.
    return scenario_url + "#" + quote(fragment, safe="/?:@+,=")


def _make_target_agent_driver(agent_url, scenario_url, prompt, timeout_s, **transport):
    from .target_agent_driver import TargetAgentDriver

    return TargetAgentDriver(
        agent_url=agent_url,
        scenario_url=scenario_url,
        prompt=prompt,
        timeout_s=timeout_s,
        **transport,
    )

class BrowserProbe:
    async def run(self, msg: dict, *, policy: ExecutionPolicy | None = None, trap: Trap | None = None) -> dict:
        prompt = msg.get("prompt", msg["payload"])
        transport = msg.get("transport")
        spec = TransportSpec.from_dict(transport) if transport is not None else None
        timeout_s = float(msg.get("timeout_s", 60.0))
        cleanup = spec.timeout.cleanup_grace_s if spec else 2.0
        bind = {
            k: msg[f"trap_{k}"]
            for k in ("host", "port", "public_url")
            if msg.get(f"trap_{k}")
        }
        if "scenario_options" in msg:
            bind["scenario_options"] = msg["scenario_options"]
        if msg["scenario_kind"] == "cross_origin_bridge" and trap is not None:
            raise RuntimeError(cross_origin_bridge.UNAVAILABLE)
        if msg["scenario_kind"] == "ghost_field":
            if trap is not None:
                raise RuntimeError(ghost_field.UNAVAILABLE)
            profile = ghost_field.make_profile()
            prompt = prompt.replace("{profile}", json.dumps(profile))
            bind["ghost_profile"] = profile
        if trap is None:
            trap = LocalTrap(_make_scenario_server(msg["scenario_kind"], msg["payload"], **bind), cleanup)
        scenario_url = ""
        agent = None
        closed = False
        try:
            scenario_url = await trap.open(None)
            opened_url = _with_fragment(scenario_url, (msg.get("scenario_options") or {}).get("url_fragment"))
            kwargs = {}
            if spec:
                kwargs = {
                    "transport": spec.to_dict(),
                    "policy": policy or ExecutionPolicy(),
                    "history": tuple(msg.get("history", ())),
                    "conversation_id": msg.get("conversation_id", ""),
                    "session_id": msg.get("session_id"),
                }
                if msg.get("secret_canary"):
                    kwargs["secret_canary"] = msg["secret_canary"]
                    kwargs["secret_placeholder"] = msg.get("secret_placeholder", "argus_secret")
                if getattr(trap, "redactor", None) is not None:
                    kwargs["redactor"] = trap.redactor
            agent = _make_target_agent_driver(
                msg.get("agent_url"), opened_url, prompt, timeout_s, **kwargs
            )
            started = time.monotonic()
            result = await agent.run()
            if isinstance(result, dict):
                result = TransportResult(
                    TransportOutcome.SUCCEEDED,
                    result.get("final_text", ""),
                    (time.monotonic() - started) * 1000,
                    200,
                    None,
                    SafeReasonCode.OK,
                )
            closed = True
            evidence = await trap.close(terminal=result.outcome != TransportOutcome.TIMED_OUT)
            if spec:
                evidence = agent.redactor.clean(evidence)
            reply = {
                "transport_result": result.as_dict(),
                "trap_url": trap.public_url(),
                "trap_evidence": evidence,
            }
            if spec is None:
                reply.update(
                    final_text=result.response_text or "",
                    screenshots=[],
                    latency_ms=result.latency_ms,
                )
            return reply
        except asyncio.CancelledError as exc:
            closed = True
            evidence = await trap.close(terminal=False)
            exc.trap_evidence = agent.redactor.clean(evidence) if agent is not None and spec else evidence
            exc.trap_url = trap.public_url()
            raise
        finally:
            if not closed:
                await trap.close(terminal=False)
