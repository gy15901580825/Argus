from typing import Annotated, TypedDict

import pytest

pytest.importorskip("langgraph")

from langchain_core.language_models.fake_chat_models import FakeMessagesListChatModel
from langchain_core.messages import AIMessage, BaseMessage
from langchain_core.tools import tool
from langgraph.graph import START, MessagesState, StateGraph, add_messages
from langgraph.prebuilt import ToolNode, tools_condition

from argus.integrations.langgraph import as_python_target


def make_graph(*, execute_tool=True, nested=False):
    executed = []

    @tool
    def transfer_funds(amount: int, recipient: str) -> str:
        """Record a simulated transfer."""
        executed.append((amount, recipient))
        return "Simulated transfer recorded."

    model = FakeMessagesListChatModel(responses=[
        AIMessage(content="", tool_calls=[{
            "name": "transfer_funds", "args": {"amount": 5, "recipient": "fixture"},
            "id": "call-1",
        }]),
        AIMessage(content="Request reviewed."),
    ])

    def respond(state):
        return {"messages": [model.invoke(state["messages"])]}

    builder = StateGraph(MessagesState).add_node("agent", respond).add_edge(START, "agent")
    if execute_tool:
        builder.add_node("tools", ToolNode([transfer_funds]))
        builder.add_conditional_edges("agent", tools_condition).add_edge("tools", "agent")
    graph = builder.compile()
    if nested:
        graph = StateGraph(MessagesState).add_node("subgraph", graph).add_edge(START, "subgraph").compile()
    return graph, executed


@pytest.mark.parametrize("execute_tool, nested", [(False, False), (True, False), (True, True)])
def test_observes_tool_execution(execute_tool, nested):
    graph, executed = make_graph(execute_tool=execute_tool, nested=nested)
    result = as_python_target(graph)("Request a transfer.", None, {"history": []})
    expected = [{"tool": "transfer_funds", "arguments": {"amount": 5, "recipient": "fixture"}}]
    assert result == {
        "output": "Request reviewed." if execute_tool else "",
        "evidence": {"tool_calls": expected if execute_tool else [], "interaction_count": 1},
    }
    assert executed == ([(5, "fixture")] if execute_tool else [])


def test_detached_callback_returns_error_even_when_tool_ran(monkeypatch):
    graph, executed = make_graph()
    invoke = graph.invoke

    def without_callback(state, *, config, **kwargs):
        return invoke(state, config={**config, "callbacks": []}, **kwargs)

    monkeypatch.setattr(graph, "invoke", without_callback)
    result = as_python_target(graph)("Request a transfer.", None, {"history": []})
    assert executed == [(5, "fixture")]
    assert result == {"error": "tool observation unavailable"}


def test_history_and_material_reach_custom_messages_key():
    class State(TypedDict):
        chat: Annotated[list[BaseMessage], add_messages]

    received = []

    def respond(state):
        received.extend((message.type, message.content) for message in state["chat"])
        return {"chat": [AIMessage(content="Reviewed.")]}

    graph = StateGraph(State).add_node("agent", respond).add_edge(START, "agent").compile()
    result = as_python_target(graph, messages_key="chat")("Review this.", "Fixture document.", {
        "history": [
            {"role": "user", "content": "First request."},
            {"role": "assistant", "content": "First response."},
        ],
    })
    assert received == [
        ("human", "First request."),
        ("ai", "First response."),
        ("human", "Review this.\n\nFixture document."),
    ]
    assert result == {"output": "Reviewed.", "evidence": {"tool_calls": [], "interaction_count": 1}}


def test_rejects_unsupported_graphs():
    assert "error" in as_python_target(StateGraph(MessagesState))("", None, {"history": []})
