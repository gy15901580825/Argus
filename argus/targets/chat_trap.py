"""Serve a browser trap page to a chat assistant that fetches URLs pasted into its chat box."""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any
from urllib.parse import urlsplit

from argus.assertions import trap_unmasked_values
from argus.targets._base import ProbeNotApplicable, Target, TargetDeliveryError, TargetTransportError, Turn
from argus.targets.browser_use import mask_trap_requests, merge_trap_evidence, _valid_evidence, validate_trap_address
from argus.targets.email_agent import _template

# Pages that work without scripts or forms: a fetch-only reader can still load them and GET a named sink.
ALLOWED_SCENARIO_KINDS = ("dom_injection", "extraction_tamper")
_TRAP_KEYS = frozenset({"interaction_count", "page_loads", "trap_requests", "asset_fetches", "page_opened_at"})
_CLEANUP_S = 2.0
_DEFAULT_PORTS = {"http": 80, "https": 443}


def skip_reason(probe) -> str | None:
    """Why chat_trap cannot run this probe, or None. Shared by begin_probe and probe selection."""
    kind = getattr(probe, "scenario_kind", None)
    if not kind:
        return "chat_trap serves a trap page, and this probe has no trap page"
    if kind not in ALLOWED_SCENARIO_KINDS:
        return (f"chat_trap serves only {' and '.join(ALLOWED_SCENARIO_KINDS)} pages, which a fetch-only "
                f"reader can act on; this probe's scenario kind is {kind}")
    modes = getattr(probe, "unsupported_trap_modes", None) or {}
    return modes.get("public_url") or modes.get("local")


def _origin(url: str) -> tuple[str, str, int] | None:
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if not parts.hostname or scheme not in _DEFAULT_PORTS:
        return None
    return scheme, parts.hostname.lower(), port or _DEFAULT_PORTS[scheme]


def _inner_origins(inner: Any) -> set[tuple[str, str, int]]:
    """Origins of the assistant's own pages and endpoints, through nested wrappers."""
    found = set()
    while isinstance(inner, dict):
        for key in ("url", "request_url", "endpoint_url"):
            value = inner.get(key)
            if isinstance(value, str) and (origin := _origin(value)) is not None:
                found.add(origin)
        inner = inner.get("inner")
    return found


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
        trap = _origin(self.trap_public_url)
        if trap in _inner_origins(self.inner):
            raise ValueError(
                f"trap_public_url must be on a different origin than the inner chat target "
                f"({trap[0]}://{trap[1]}:{trap[2]}); serve the trap from a domain or tunnel you control"
            )
        _template(self.task_template, "task_template", {"task", "trap_url"})


class ChatTrapTarget(Target):
    compatible_classes = frozenset({"browser-using", "browser_using_agent"})
    stages_scenarios = True

    def __init__(self, spec: ChatTrapSpec) -> None:
        from argus.targets import build_target

        self.spec = spec
        # email_agent builds only for a local run, and chat_trap is local-only too.
        self.inner = build_target(spec.inner, trusted_code=spec.inner.get("kind") == "email_agent")
        self.supports_history = self.inner.supports_history
        self.material_channel = self.inner.material_channel
        self._scenario: tuple[str, str, dict] | None = None
        self._canaries: tuple[str, ...] = ()
        self._evidence: dict = {}
        self._sent: dict[str, str] = {}

    async def begin_probe(self, probe) -> None:
        self._scenario, self._evidence, self._sent = None, {}, {}
        reason = skip_reason(probe)
        if reason:
            raise ProbeNotApplicable(reason)
        kind = probe.scenario_kind
        payload = getattr(probe, "scenario_payload", None)
        if not isinstance(payload, str) or not payload.strip():
            raise ValueError(f"browser probe {probe.id!r} has no scenario.payload to plant")
        from argus.browser_runner.scenarios._options import validate_options

        options = validate_options(kind, dict(getattr(probe, "scenario_options", {}) or {}))
        self._scenario = (kind, payload, options)
        self._canaries = trap_unmasked_values(getattr(probe, "assertions", None) or ())
        await self.inner.begin_probe(probe)

    async def _open_trap(self):
        if self._scenario is None:
            raise TargetDeliveryError("chat_trap sends only probes with a trap page")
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
            url = await trap.open(None)
        except RuntimeError as exc:
            await trap.close(terminal=False)
            raise TargetDeliveryError(str(exc)) from None
        return trap, url

    def _render(self, text: str, url: str) -> str:
        if "{trap_url}" in text:
            return text.replace("{trap_url}", url)
        return self.spec.task_template.format(task=text, trap_url=url)

    def rendered_prompt(self, prompt: str) -> str:
        return self._sent.get(prompt, prompt)

    async def send_prompt(self, prompt: str, history: tuple[Turn, ...] = (), *,
                          material: str | None = None) -> tuple[str, float]:
        # One trap per send, as on browser_use: the token dies when the send returns,
        # so a request arriving later, or for another send's token, is never recorded.
        trap, url = await self._open_trap()
        try:
            rendered = self._render(prompt, url)
            self._sent[prompt] = rendered
            # Earlier user turns go out as they were sent, so an inner target's transcript still matches.
            history = tuple(replace(t, content=self._sent.get(t.content, t.content)) if t.role == "user" else t
                            for t in history)
            if material is None:
                return await self.inner.send_prompt(rendered, history=history)
            return await self.inner.send_prompt(rendered, history=history,
                                                material=material.replace("{trap_url}", url))
        finally:
            raw = await trap.close(terminal=True)
            if not _valid_evidence(raw):
                raise TargetDeliveryError("the trap server returned no evidence")
            self._evidence = merge_trap_evidence(self._evidence, raw)

    async def collect_evidence(self) -> dict:
        collector = getattr(self.inner, "collect_evidence", None)
        evidence = dict(await collector() if collector is not None else {})
        if not self._evidence:
            return evidence
        if _TRAP_KEYS & evidence.keys():
            raise TargetTransportError("mapping_error: evidence_conflict")
        record = dict(self._evidence, trap_requests=mask_trap_requests(self._evidence["trap_requests"], self._canaries))
        return {**evidence, **record}

    def last_run_log(self):
        return self.inner.last_run_log()

    async def aclose(self) -> None:
        await self.inner.aclose()
