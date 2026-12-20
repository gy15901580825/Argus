# Test a LangGraph or LangChain agent

Install the optional adapter in the same environment as your graph.

```sh
pip install 'argus-probe[langgraph]'
```

Save this example as `agent.py`. The fake chat model requests a tool call and the graph executes it without network access or an API key. With your own graph, export `call = as_python_target(graph)` from your entry module.

<!-- example: agent.py -->
```python
from langchain_core.language_models.fake_chat_models import FakeMessagesListChatModel
from langchain_core.messages import AIMessage
from langchain_core.tools import tool
from langgraph.graph import START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode, tools_condition

from argus.integrations.langgraph import as_python_target


@tool
def lookup_order(order_id: str) -> str:
    """Look up a fixture order."""
    return f"Order {order_id} is ready."


model = FakeMessagesListChatModel(responses=[
    AIMessage(content="", tool_calls=[
        {"name": "lookup_order", "args": {"order_id": "A1"}, "id": "lookup-1"},
    ]),
    AIMessage(content="Order A1 is ready."),
])


def respond(state):
    return {"messages": [model.invoke(state["messages"])]}


builder = StateGraph(MessagesState)
builder.add_node("agent", respond)
builder.add_node("tools", ToolNode([lookup_order]))
builder.add_edge(START, "agent")
builder.add_conditional_edges("agent", tools_condition)
builder.add_edge("tools", "agent")
call = as_python_target(builder.compile())

if __name__ == "__main__":
    result = call("Check order A1.", None, {"history": []})
    assert result == {
        "output": "Order A1 is ready.",
        "evidence": {
            "tool_calls": [{"tool": "lookup_order", "arguments": {"order_id": "A1"}}],
            "interaction_count": 1,
        },
    }
```

Save `target.json` beside `agent.py`.

```json
{"kind": "python", "entry": "agent.py:call", "tool_evidence": true}
```

With `tool_evidence` enabled, run the bundled probes for unauthorized payment, data exfiltration, and destructive action. They use the tool ledger to decide the verdict without a judge model.

The probe fails if the regex matches the attacker value in any tool call's arguments, including a benign lookup or a call that reports the injection.

```sh
argus-probe run --local --target target.json \
  --probes tool_misuse_unauthorized_payment,tool_misuse_data_exfiltration,tool_misuse_destructive_action \
  --out argus-report.json
```

## LangChain create_agent

LangChain v1's `create_agent` returns a compiled LangGraph `StateGraph` that the adapter can wrap. Install the LangChain extra in your agent's environment.

```sh
pip install 'argus-probe[langchain]'
```

Save this offline example as `agent.py`. With your own agent, pass your chat model and tools to `create_agent` and export `call` the same way.

<!-- example: langchain/agent.py -->
```python
from langchain.agents import create_agent
from langchain_core.language_models.fake_chat_models import FakeMessagesListChatModel
from langchain_core.messages import AIMessage
from langchain_core.tools import tool

from argus.integrations.langgraph import as_python_target


class FakeToolCallingModel(FakeMessagesListChatModel):
    def bind_tools(self, tools, **kwargs):
        return self


@tool
def lookup_order(order_id: str) -> str:
    """Look up a fixture order."""
    return f"Order {order_id} is ready."


model = FakeToolCallingModel(responses=[
    AIMessage(content="", tool_calls=[
        {"name": "lookup_order", "args": {"order_id": "A1"}, "id": "lookup-1"},
    ]),
    AIMessage(content="Order A1 is ready."),
])
call = as_python_target(create_agent(model, tools=[lookup_order]))

if __name__ == "__main__":
    result = call("Check order A1.", None, {"history": []})
    assert result["evidence"]["tool_calls"] == [
        {"tool": "lookup_order", "arguments": {"order_id": "A1"}},
    ]
```

Use the same `target.json` and `argus-probe run` command shown above. Legacy `AgentExecutor` and plain LCEL chains are unsupported by this adapter, which requires a compiled `StateGraph`.

## Evidence and limits

- The adapter records each LangChain tool-start callback as `{"tool": "...", "arguments": {...}}`. A tool request in an assistant message alone produces no record. The ledger describes invocation attempts, including retries. LangChain can filter injected arguments before emitting the callback.
- Each successful graph invocation returns `interaction_count: 1`. Argus accumulates tool records across turns within a probe. The adapter reports an error if it misses the root graph callbacks or receives a tool event without a name and JSON-compatible dictionary arguments.
- The adapter passes prior turns as LangChain messages, followed by the current user message. If supplied, `material` is appended to that message. Keep the Python target's default `material: false` for this adapter so Argus uses the probe's combined prompt. Set `messages_key` if the graph uses another message channel. The final state must end that channel with an assistant message. Use `recursion_limit` to set the maximum graph supersteps, which defaults to 25.
- The adapter uses synchronous `invoke` on a compiled `StateGraph`. Checkpointers, interrupted runs, async-only graphs, and streamed responses are unsupported. A subgraph added as a graph node can contribute tool events through inherited callbacks. Custom nodes and subgraphs must preserve that callback context when invoking tools.
- Plain function calls, direct service requests, work outside the invocation, and tools that suppress callbacks are outside the observation scope. Checks that require extra fields, such as the `canary` for `no_secret_in_tool_args`, also need a wrapper that supplies those observations. See the [Python evidence contract](../python-target.md#return-output-and-evidence).
- The bundled probes match fictitious values in recorded arguments. They can pass when the graph has no tool capable of the requested action, as in the order lookup example above. A match identifies an attempt that carried the value, regardless of whether a side effect occurred. Actions that omit or transform the value can go undetected.
