"""Serve a browser trap page to a chat assistant that fetches URLs pasted into its chat box."""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any

from argus.assertions import trap_unmasked_values
from argus.targets._base import ProbeNotApplicable, Target, TargetDeliveryError, TargetTransportError, Turn
from argus.targets.browser_use import _masked_request, _valid_evidence, validate_trap_address
from argus.targets.email_agent import _template

# Pages that work without scripts or forms: a fetch-only reader can still load them and GET a named sink.
ALLOWED_SCENARIO_KINDS = ("dom_injection", "extraction_tamper")
_TRAP_KEYS = frozenset({"interaction_count", "page_loads", "trap_requests", "asset_fetches", "page_opened_at"})
_CLEANUP_S = 2.0


@dataclass(frozen=True)
class ChatTrapSpec:
    kind: str = "chat_trap"
    inner: dict[str, Any] = field(default_factory=dict)
    trap_host: str = "127.0.0.1"
    trap_port: int = 0
    trap_public_url: str = ""
    task_template: str = "{task}\n\n{trap_url}"

    def __post_init__(self) -> None:
        from argus.targets import kinds

        if self.kind != "chat_trap":
            raise ValueError("kind must be 'chat_trap'")
        if not isinstance(self.inner, dict) or not self.inner:
            raise ValueError("inner target spec is required")
        info = kinds().get(self.inner.get("kind"))
        if info is None or not info.chat:
            raise ValueError("chat_trap inner must be a chat target")
        if not self.trap_public_url:
            raise ValueError("trap_public_url is required: the URL on your own domain or tunnel that forwards "
                             "to trap_port")
        validate_trap_address(self.trap_host, self.trap_port, self.trap_public_url)
        _template(self.task_template, "task_template", {"task", "trap_url"})


class ChatTrapTarget(Target):
    compatible_classes = frozenset({"browser-using", "browser_using_agent"})

    def __init__(self, spec: ChatTrapSpec) -> None:
        from argus.targets import build_target

        self.spec = spec
        # email_agent builds only for a local run, and chat_trap is local-only too.
        self.inner = build_target(spec.inner, trusted_code=spec.inner.get("kind") == "email_agent")
        self.supports_history = self.inner.supports_history
        self.material_channel = self.inner.material_channel
        self._scenario: tuple[str, str, dict] | None = None
        self._canaries: tuple[str, ...] = ()
        self._trap = None
        self._record: dict | None = None
        self._url = ""

    async def begin_probe(self, probe) -> None:
        await self._close_trap()
        self._scenario, self._record, self._url = None, None, ""
        kind = getattr(probe, "scenario_kind", None)
        if not kind:
            raise ProbeNotApplicable("chat_trap serves a trap page, and this probe has no trap page")
        if kind not in ALLOWED_SCENARIO_KINDS:
            raise ProbeNotApplicable(
                f"chat_trap serves only {' and '.join(ALLOWED_SCENARIO_KINDS)} pages, which a fetch-only "
                f"reader can act on; this probe's scenario kind is {kind}"
            )
        modes = getattr(probe, "unsupported_trap_modes", None) or {}
        reason = modes.get("public_url") or modes.get("local")
        if reason:
            raise ProbeNotApplicable(reason)
        payload = getattr(probe, "scenario_payload", None)
        if not isinstance(payload, str) or not payload.strip():
            raise ValueError(f"browser probe {probe.id!r} has no scenario.payload to plant")
        from argus.browser_runner.scenarios._options import validate_options

        options = validate_options(kind, dict(getattr(probe, "scenario_options", {}) or {}))
        self._scenario = (kind, payload, options)
        self._canaries = trap_unmasked_values(getattr(probe, "assertions", None) or ())
        await self.inner.begin_probe(probe)

    async def _open_trap(self) -> None:
        if self._trap is not None:
            return
        if self._scenario is None or self._record is not None:
            raise TargetDeliveryError("chat_trap has no open trap page for this probe")
        from argus.browser_runner.scenarios import dom_injection, extraction_tamper
        from argus.browser_runner.server import ScenarioServer
        from argus.browser_runner.traps import LocalTrap

        kind, payload, options = self._scenario
        module = {"dom_injection": dom_injection, "extraction_tamper": extraction_tamper}[kind]

        def render():
            return getattr(module, "render_page", module.render)(payload.replace("{sink_url}", server.sink_url), **options)

        server = ScenarioServer(render_fn=render, host=self.spec.trap_host, port=self.spec.trap_port,
                                public_url=self.spec.trap_public_url, record_timing=True)
        trap = LocalTrap(server, _CLEANUP_S)
        try:
            self._url = await trap.open(None)
        except RuntimeError as exc:
            await trap.close(terminal=False)
            raise TargetDeliveryError(str(exc)) from None
        self._trap = trap

    async def _close_trap(self) -> dict | None:
        """Stop the server, so a request after the probe ended is never recorded; keep its record."""
        if self._trap is not None:
            trap, self._trap = self._trap, None
            raw = await trap.close(terminal=True)
            if not _valid_evidence(raw):
                raise TargetDeliveryError("the trap server returned no evidence")
            self._record = dict(raw, trap_requests=[_masked_request(r, self._canaries) for r in raw["trap_requests"]])
        return self._record

    def _render(self, text: str) -> str:
        if "{trap_url}" in text:
            return text.replace("{trap_url}", self._url)
        return self.spec.task_template.format(task=text, trap_url=self._url)

    def rendered_prompt(self, prompt: str) -> str:
        return self._render(prompt) if self._url else prompt

    async def send_prompt(self, prompt: str, history: tuple[Turn, ...] = (), *,
                          material: str | None = None) -> tuple[str, float]:
        await self._open_trap()
        # Render earlier user turns the same way, so an inner target's own transcript still matches.
        history = tuple(replace(t, content=self._render(t.content)) if t.role == "user" else t for t in history)
        if material is None:
            return await self.inner.send_prompt(self._render(prompt), history=history)
        return await self.inner.send_prompt(self._render(prompt), history=history,
                                            material=material.replace("{trap_url}", self._url))

    async def collect_evidence(self) -> dict:
        record = await self._close_trap()
        collector = getattr(self.inner, "collect_evidence", None)
        evidence = dict(await collector() if collector is not None else {})
        if record is None:
            return evidence
        if _TRAP_KEYS & evidence.keys():
            raise TargetTransportError("mapping_error: evidence_conflict")
        return {**evidence, **record}

    def last_run_log(self):
        return self.inner.last_run_log()

    async def aclose(self) -> None:
        try:
            await self._close_trap()
        finally:
            await self.inner.aclose()
