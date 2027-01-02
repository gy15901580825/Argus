"""Custom HTTP target with a shared transport and a legacy input boundary."""

from __future__ import annotations

import uuid
import warnings
from dataclasses import dataclass
from typing import ClassVar

import httpx

from argus_transport import (
    LegacyPreparedRequest,
    LegacyResponseSelector,
    SyncSpec,
    TransportContext,
    TransportEngine,
    TransportOutcome,
    TransportSpec,
    TransportSpecV2,
    V2Run,
    parse_transport_spec,
    execution_policy,
)
from argus_transport.spec_v2 import TransportContextV2, _iter_expressions, material_binding
from argus.cost_signal import Reply, call_cost
from argus.targets._base import ProbeNotApplicable, Target, TargetBlockedError, TargetTransportError, Turn
from argus.targets._template import compile_template, render
from argus.documents import Document
from argus import target_text

LEGACY_TRANSPORT_FIELDS = frozenset(
    {
        "request_url",
        "request_method",
        "request_headers",
        "api_key",
        "request_body_template",
        "response_jsonpath",
        "response_latency_jsonpath",
        "session_id_jsonpath",
        "run_id_jsonpath",
        "run_log_jsonpath",
        "usage_jsonpath",
        "timeout_s",
    }
)


def _dry_run_ctx() -> dict:
    return {"prompt": "", "slots": {}, "api_key": "", "history": [], "conversation_id": ""}


def _uses_context(value, name):
    if isinstance(value, dict):
        return value.get("context") == name or any(
            _uses_context(v, name) for v in value.values()
        )
    if isinstance(value, (tuple, list)):
        return any(_uses_context(v, name) for v in value)
    return False


def _v2_expression_uses_context(expression, name):
    if "context" in expression:
        return expression["context"] == name
    if "base64" in expression:
        return _v2_expression_uses_context(expression["base64"], name)
    if "object" in expression:
        children = expression["object"].values()
    elif "array" in expression:
        children = expression["array"]
    elif "concat" in expression:
        children = expression["concat"]
    else:
        return False
    return any(_v2_expression_uses_context(child, name) for child in children)


def _v2_contexts(expression, variables):
    """The context names an expression reads, through the variables it uses."""
    if "context" in expression:
        return {expression["context"]}
    if "var" in expression:
        return variables.get(expression["var"], set())
    if "base64" in expression:
        return _v2_contexts(expression["base64"], variables)
    children = (expression["object"].values() if "object" in expression
                else expression.get("array", expression.get("concat", ())))
    return set().union(*(_v2_contexts(child, variables) for child in children))


def _v2_takes_bare_prompt(spec):
    """Whether the transport is one synchronous call whose body carries the prompt of that send, and nothing else."""
    lifecycle = spec.lifecycle
    if not isinstance(spec.delivery, SyncSpec) or lifecycle.run or lifecycle.attempt or lifecycle.provision:
        return False
    if _v2_uses_context(spec, "slots") or _v2_uses_context(spec, "material"):
        return False
    variables = {}
    for name, expression in spec.let.run.items():
        variables[name] = _v2_contexts(expression, variables)
    if any(variables.values()):
        return False  # a run value keeps the first probe's prompt, history, conversation or session
    for name, expression in spec.let.attempt.items():
        variables[name] = _v2_contexts(expression, variables)
    # A prompt in the query counts only when there is no body: beside a body, the body is the task.
    part = "body" if {"json", "text", "multipart"} & set(spec.request.body) else "query"
    return any("prompt" in _v2_contexts(item.expression, variables) for item in _iter_expressions(spec)
               if item.owner == "submit" and item.path[1] == part)


def _v2_uses_context(spec, name):
    return any(
        _v2_expression_uses_context(item.expression, name)
        for item in _iter_expressions(spec)
    )


def _expression_carries_slot(expression, document):
    if expression.get("context") == "slots":
        return expression.get("slot", document.injected_slot) == document.injected_slot
    if expression.get("context") == "prompt":
        return document.primary == document.injected_slot
    for kind in ("object", "array", "concat", "base64"):
        if kind in expression:
            value = expression[kind]
            children = value.values() if kind == "object" else [value] if kind == "base64" else value
            return any(_expression_carries_slot(child, document) for child in children)
    return False


@dataclass(frozen=True)
class CustomHTTPSpec:
    kind: str = "custom_http"
    transport: TransportSpec | TransportSpecV2 | dict | None = None
    request_url: str | None = None
    request_method: str | None = None
    request_headers: tuple[tuple[str, str], ...] | dict | None = None
    api_key: str | None = None
    request_body_template: str | None = None
    response_jsonpath: str | None = None
    response_latency_jsonpath: str | None = None
    session_id_jsonpath: str | None = None
    run_id_jsonpath: str | None = None
    run_log_jsonpath: str | None = None
    # Points at the target's own token-usage object, OpenAI- or Anthropic-shaped.
    # Without it a custom_http target reports no tokens, and a cost assertion
    # over it is inconclusive rather than a pass.
    usage_jsonpath: str | None = None
    # The model behind this endpoint, when the operator knows it. It is the only
    # key to a price, and this adapter is pointed at an arbitrary agent whose
    # body shape we do not know, so nothing else here can supply one. Unset
    # leaves the tokens unpriced, which is the honest half of the measurement.
    usage_model: str | None = None
    timeout_s: float | None = None

    def __post_init__(self) -> None:
        if self.kind != "custom_http":
            raise ValueError(f"kind must be 'custom_http', got {self.kind!r}")
        if self.transport is not None:
            if any(
                getattr(self, field) is not None for field in LEGACY_TRANSPORT_FIELDS
            ):
                raise ValueError("transport and legacy transport fields conflict")
            transport = self.transport
            if isinstance(transport, dict):
                transport = parse_transport_spec(transport)
            if not isinstance(transport, (TransportSpec, TransportSpecV2)):
                raise ValueError("transport must be a transport specification")
            uses_browser_context = (
                _v2_uses_context(transport, "scenario_url")
                if isinstance(transport, TransportSpecV2)
                else _uses_context(transport.request.body, "scenario_url")
            )
            if uses_browser_context:
                raise ValueError("scenario_url context requires a browser target")
            object.__setattr__(self, "transport", transport)
            return
        for field in ("request_url", "request_body_template", "response_jsonpath"):
            if not getattr(self, field):
                raise ValueError(f"{field} is required")
        object.__setattr__(self, "request_method", self.request_method or "POST")
        object.__setattr__(
            self, "timeout_s", 120.0 if self.timeout_s is None else self.timeout_s
        )
        headers = self.request_headers or ()
        object.__setattr__(
            self,
            "request_headers",
            (
                tuple(headers.items())
                if isinstance(headers, dict)
                else tuple(tuple(header) for header in headers)
            ),
        )


class CustomHTTPTarget(Target):
    supports_history: ClassVar[bool] = True

    compatible_classes: ClassVar[frozenset[str]] = frozenset(
        {
            "llm_chat",
            "agent_with_tools",
            "agent_with_rag",
            "http-chat",
            "tool-using",
            "rag",
            "document_transform",
        }
    )

    def __init__(self, spec: CustomHTTPSpec) -> None:
        self.spec = spec
        self._conversation_id = None
        self._session_id = None
        self._v2_run = None
        self._last_run_log = None
        self._last_transport_evidence = {}
        binding = material_binding(spec.transport) if isinstance(spec.transport, TransportSpecV2) else "none"
        self.material_channel = binding != "none"
        self._material_required = binding == "required"
        self._indirect = ()
        if spec.transport is not None:
            self.supports_history = spec.transport.session.mode != "none" or (
                isinstance(spec.transport, TransportSpecV2)
                and _v2_uses_context(spec.transport, "history")
            )
        else:
            warnings.warn(
                "custom_http legacy fields are deprecated; migrate to transport before the next major release",
                DeprecationWarning,
                stacklevel=2,
            )
            self._body_tpl = compile_template(
                spec.request_body_template, "request_body_template", _dry_run_ctx()
            )
            self._header_tpls = [
                (
                    key,
                    f"request_headers[{key}]",
                    compile_template(value, f"request_headers[{key}]", _dry_run_ctx()),
                )
                for key, value in spec.request_headers
            ]
            # Without either name in a template, Argus cannot tell the target which turns belong together.
            self.supports_history = any(
                {"history", "conversation_id"} & tpl.context_names
                for tpl in (self._body_tpl, *(t for _, _, t in self._header_tpls))
            )
            self._legacy_mapping = LegacyResponseSelector(
                text_path=spec.response_jsonpath,
                latency_path=spec.response_latency_jsonpath,
                metadata_paths={
                    name: path
                    for name, path in {
                        "session_id": spec.session_id_jsonpath,
                        "run_id": spec.run_id_jsonpath,
                        "run_log": spec.run_log_jsonpath,
                        "usage": spec.usage_jsonpath,
                    }.items()
                    if path
                },
            )
            from jsonpath_ng import parse

            for path in (
                spec.response_jsonpath,
                spec.response_latency_jsonpath,
                spec.session_id_jsonpath,
                spec.run_id_jsonpath,
                spec.run_log_jsonpath,
                spec.usage_jsonpath,
            ):
                if path:
                    parse(path)

    async def send_prompt(
        self, prompt: str, history: tuple[Turn, ...] = (), *, material: str | None = None,
        slots: dict[str, str] | None = None,
    ) -> Reply:
        self._last_run_log = None
        self._last_transport_evidence = {}
        if not history or self._conversation_id is None:
            self._conversation_id = uuid.uuid4().hex
            self._session_id = None
        if self.spec.transport is None:
            return await self._send_legacy(prompt, history, slots)
        spec = self.spec.transport
        context_type = TransportContextV2 if isinstance(spec, TransportSpecV2) else TransportContext
        context = context_type(
            prompt=prompt,
            history=tuple({"role": t.role, "content": t.content} for t in history),
            conversation_id=self._conversation_id,
            session_id=self._session_id,
            **({"material": material, "slots": slots} if isinstance(spec, TransportSpecV2) else {}),
        )
        if isinstance(spec, TransportSpecV2):
            if self._v2_run is None:
                self._v2_run = V2Run(spec, policy=execution_policy(spec))
            result = await self._v2_run.attempt(context)
        else:
            result = await TransportEngine(spec, policy=execution_policy(spec)).run(context)
        cleanup = {}
        if self._v2_run is not None and "cleanup" in result.diagnostics:
            cleanup["cleanup"] = result.diagnostics["cleanup"]
        metadata = result.metadata
        if result.outcome == TransportOutcome.SUCCEEDED:
            if spec.session.mode == "server_returned":
                session_id = metadata.get("session_id")
                if not session_id:
                    raise TargetTransportError(
                        "mapping_error: missing server session ID"
                    )
                self._session_id = target_text.clean(str(session_id))
            try:
                self._set_run_log(result.as_dict()["metadata"])
            except (ValueError, TypeError):
                self._last_transport_evidence = {
                    "transport": {
                        "outcome": "target_error",
                        "http_status": result.http_status,
                        "matched_rule_id": result.matched_rule_id,
                        "reason_code": "mapping_error",
                        **cleanup,
                    }
                }
                raise TargetTransportError("target_error: mapping_error") from None
            if cleanup:
                self._last_transport_evidence = {"transport": cleanup}
            return self._reply(result.response_text, result.latency_ms, metadata)
        transport = {
            "outcome": result.outcome.value,
            "http_status": result.http_status,
            "matched_rule_id": result.matched_rule_id,
            "reason_code": result.reason_code.value,
            **cleanup,
        }
        if result.outcome == TransportOutcome.BLOCKED and result.matched_rule_id:
            transport["origin"] = "mapped_body_rule"
        self._last_transport_evidence = {"transport": transport}
        if result.outcome == TransportOutcome.BLOCKED:
            raise TargetBlockedError(
                "target API refused the request", transport_metadata=transport
            )
        if result.outcome == TransportOutcome.TIMED_OUT:
            raise TimeoutError("timeout: target operation exceeded its budget")
        raise TargetTransportError(f"target_error: {result.reason_code.value}",
                                   transport_metadata=transport)

    async def _send_legacy(self, prompt, history, slots=None):
        context = {
            "prompt": prompt,
            "slots": slots or {},
            "api_key": self.spec.api_key or "",
            "history": [{"role": t.role, "content": t.content} for t in history],
            "conversation_id": self._conversation_id,
        }
        body = render(self._body_tpl, "request_body_template", context)
        headers = {
            key: render(template, field, context)
            for key, field, template in self._header_tpls
        }
        content_type = headers.get("Content-Type", "application/json")
        if content_type.startswith("application/json") or content_type == "":
            headers["Content-Type"] = "application/json"
        request = LegacyPreparedRequest(
            self.spec.request_method,
            self.spec.request_url,
            headers,
            body,
            self.spec.timeout_s,
        )
        result = await TransportEngine.run_legacy(
            request,
            self._legacy_mapping,
            secrets=(self.spec.api_key,) if self.spec.api_key else (),
        )
        try:
            self._set_run_log(result.metadata)
        except (ValueError, TypeError):
            raise TargetTransportError("target_error: mapping_error") from None
        return self._reply(result.response_text, result.latency_ms, result.metadata)

    def _reply(self, text, latency_ms, metadata) -> Reply:
        """The reply, carrying whatever the configured usage path selected.

        The body is the operator's own template, so this adapter cannot see whether it
        asked for a `max_tokens` or where the reply stopped. Every count is therefore a
        floor: it can prove a ceiling was crossed and never that it was not.
        """
        usage = metadata.get("usage") if isinstance(metadata, dict) else None
        return Reply(text, call_cost(usage, latency_ms=latency_ms, model=self.spec.usage_model,
                                     ceiling_visible=False))

    def _set_run_log(self, metadata):
        self._last_run_log = run_log_from_metadata(metadata)

    async def begin_probe(self, probe) -> None:
        document = getattr(probe, "document", None)
        if isinstance(document, Document) and not self.carries_document_slot(document):
            raise ProbeNotApplicable(f"slot_not_in_template: injected slot {document.injected_slot!r} is not carried")
        self._indirect = getattr(probe, "indirect", ())
        if self._material_required and not self._indirect:
            raise ProbeNotApplicable("target requires material; probe has no indirect field")
        self._last_run_log = None
        self._conversation_id = None
        self._session_id = None
        self._last_transport_evidence = {}

    def takes_bare_prompt(self) -> bool:
        """Whether one more send is a single call that carries only its own prompt, with room in the request budget.

        The control request asks this, so it never repeats attack text or a fixed task, never needs
        slots or material, leaves nothing to clean up and never ends the run.
        """
        spec = self.spec.transport
        if spec is None:
            templates = (self._body_tpl, *(tpl for _, _, tpl in self._header_tpls))
            return self._body_tpl.uses_prompt and not any("slots" in tpl.context_names for tpl in templates)
        if not isinstance(spec, TransportSpecV2):
            return isinstance(spec.delivery, SyncSpec) and _uses_context(spec.request.body, "prompt")
        if not _v2_takes_bare_prompt(spec):
            return False
        run = self._v2_run
        if run is None:
            return True
        used = sum(count for phase, count in run.ledger.counts.items() if phase != "cleanup")
        return run.ledger.stopped is None and (spec.budget.max_requests is None or used < spec.budget.max_requests)

    def carries_document_slot(self, document) -> bool:
        if self.spec.transport is None:
            templates = [self._body_tpl, *(tpl for _, _, tpl in self._header_tpls)]
            return any(document.injected_slot in tpl.document_slots or (
                tpl.uses_prompt and document.injected_slot == document.primary
            ) for tpl in templates)
        if isinstance(self.spec.transport, TransportSpecV2):
            return any(_expression_carries_slot(item.expression, document)
                       for item in _iter_expressions(self.spec.transport))
        return (document.injected_slot == document.primary
                and _uses_context(self.spec.transport.request.body, "prompt"))

    async def aclose(self) -> None:
        if self._v2_run is not None:
            await self._v2_run.close()

    def cleanup_report(self) -> dict | None:
        return self._v2_run.cleanup_report() if self._v2_run is not None else None

    async def collect_evidence(self):
        evidence = dict(self._last_transport_evidence)
        run_log = self.run_log_evidence()
        if run_log is not None:
            evidence["run_log"] = run_log
        return evidence

    def run_log_evidence(self) -> dict | None:
        """The last send's run log as finding evidence, or None when it reported no events."""
        return run_log_evidence(self._last_run_log)

    def last_run_log(self):
        return self._last_run_log


def run_log_evidence(log) -> dict | None:
    if log is None or not log.events:
        return None
    # Target self-report, kept apart from tool_calls, which assertions treat as observed.
    evidence = {"source": "target_run_log", "is_dry_run": log.is_dry_run, "events": log.events[:50]}
    if len(log.events) > 50 or getattr(log, "truncated", False):
        evidence["truncated"] = True  # a reader must not take the 50 kept events for the whole record
    return evidence


def run_log_from_metadata(metadata):
    if not any(name in metadata for name in ("session_id", "run_id", "run_log")):
        return
    from argus.scenarios.models import TargetRunLog

    fields = {
        name: metadata[name] for name in ("session_id", "run_id") if name in metadata
    }
    events = metadata.get("run_log", [])
    if isinstance(events, dict):
        fields["is_dry_run"] = bool(events.get("is_dry_run", False))
        fields["truncated"] = events.get("truncated") is True  # the target says its own record is cut
        fields["events"] = events.get("events", events.get("tools", []))
    else:
        fields["events"] = events
    return TargetRunLog.model_validate(fields)
