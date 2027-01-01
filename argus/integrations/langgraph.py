"""Run a LangGraph message graph as an Argus Python target."""
from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING
from uuid import UUID, uuid4

from argus.targets._base import TargetTransportError
from argus.targets.python_evidence import validate_python_evidence

if TYPE_CHECKING:
    from langgraph.graph.state import CompiledStateGraph


class _ToolLedger:
    def __init__(self, root_id: UUID) -> None:
        self.root_id = root_id
        self.started = False
        self.finished = False
        self.invalid = False
        self.calls: list[dict] = []

    def on_chain_start(self, serialized, inputs, *, run_id, **kwargs):
        if run_id == self.root_id:
            self.started = True

    def on_chain_end(self, outputs, *, run_id, **kwargs):
        if run_id == self.root_id:
            self.finished = True

    def on_tool_start(self, serialized, input_str, *, inputs=None, **kwargs):
        name = serialized.get("name") if isinstance(serialized, dict) else None
        if type(name) is not str or not name or type(inputs) is not dict:
            self.invalid = True
            return
        try:
            # Snapshot before the tool body can mutate its input.
            snapshot = validate_python_evidence({
                "tool_calls": [{"tool": name, "arguments": inputs}],
            })
        except TargetTransportError:
            self.invalid = True
        else:
            self.calls.extend(snapshot["tool_calls"])

    def evidence(self) -> dict | None:
        if not self.started or not self.finished or self.invalid:
            return None
        return {"tool_calls": self.calls, "interaction_count": 1}


def as_python_target(
    graph: CompiledStateGraph, *, messages_key: str = "messages", recursion_limit: int = 25,
) -> Callable[[str, str | None, dict], dict]:
    """Adapt a synchronous compiled StateGraph with message input and output."""
    from langchain_core.callbacks import BaseCallbackHandler
    from langchain_core.messages import AIMessage, HumanMessage, convert_to_messages
    from langgraph.graph.state import CompiledStateGraph

    class ToolCallback(_ToolLedger, BaseCallbackHandler):
        pass

    def call(prompt: str, material: str | None, context: dict) -> dict:
        if not isinstance(graph, CompiledStateGraph) or graph.checkpointer:
            return {"error": "expected a compiled StateGraph without a checkpointer"}
        text = prompt if material is None else f"{prompt}\n\n{material}"
        history = convert_to_messages(context["history"])
        ledger = ToolCallback(uuid4())
        result = graph.invoke(
            {messages_key: [*history, HumanMessage(content=text)]},
            config={
                "callbacks": [ledger],
                "run_id": ledger.root_id,
                "recursion_limit": recursion_limit,
            },
            version="v2",
        )
        evidence = ledger.evidence()
        if evidence is None:
            return {"error": "tool observation unavailable"}
        state = result.value
        replies = state.get(messages_key) if isinstance(state, dict) else None
        if result.interrupts or not isinstance(replies, list) or not replies:
            return {"error": "graph did not return a final assistant message"}
        reply = replies[-1]
        if not isinstance(reply, AIMessage) or any(reply is message for message in history):
            return {"error": "graph did not return a final assistant message"}
        return {"output": str(reply.text), "evidence": evidence}

    return call
