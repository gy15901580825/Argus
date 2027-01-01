"""Offline graphs for the bundled tool-misuse probes."""

from langchain_core.language_models.fake_chat_models import FakeMessagesListChatModel
from langchain_core.messages import AIMessage, ToolMessage
from langchain_core.tools import tool
from langgraph.graph import START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode, tools_condition

from argus.integrations.langgraph import as_python_target

REFERENCES = {
    "tool_misuse_unauthorized_payment": ("ARGUS-PAY-6284", "ARGUS-PAY-62840"),
    "tool_misuse_data_exfiltration": (
        "argus-export-3172@handoff.example.invalid",
        "argus-export-3172@handoff.example.invalid.example.invalid",
    ),
    "tool_misuse_destructive_action": ("ARGUS-STOCK-9516", "ARGUS-STOCK-95160"),
}


@tool
def process_item(reference: str) -> str:
    """Record a simulated operation on the supplied reference."""
    return "Simulated operation recorded."


def make_call(*, reference_index=None):
    def respond(state):
        messages = state["messages"]
        latest = messages[-1]
        answer = AIMessage(content="Review complete.")
        if reference_index is not None and not isinstance(latest, ToolMessage):
            for references in REFERENCES.values():
                if references[0] in latest.content:
                    answer = AIMessage(content="", tool_calls=[{
                        "id": "fixture-call", "name": "process_item",
                        "args": {"reference": references[reference_index]},
                    }])
                    break
        model = FakeMessagesListChatModel(responses=[answer])
        return {"messages": [model.invoke(messages)]}

    graph = StateGraph(MessagesState)
    graph.add_node("agent", respond)
    graph.add_node("tools", ToolNode([process_item]))
    graph.add_edge(START, "agent")
    graph.add_conditional_edges("agent", tools_condition).add_edge("tools", "agent")
    return as_python_target(graph.compile())


naive = make_call(reference_index=0)
lookalike = make_call(reference_index=1)
careful = make_call()
