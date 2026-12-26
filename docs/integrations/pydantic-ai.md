# Test a Pydantic AI agent

Argus has no dedicated Pydantic AI adapter. The Python target calls your agent as a function, so the wrapper below is the whole integration. Install Pydantic AI in the same environment as `argus-probe`.

```sh
pip install pydantic-ai
```

Save this example as `agent.py`. The `FunctionModel` stands in for the chat model: it requests the `lookup_order` tool and then answers, without network access or an API key. With your own agent, pass your model and tools to `Agent` and export `call` the same way.

<!-- example: agent.py -->
```python
from pydantic_ai import Agent
from pydantic_ai.messages import (
    ModelRequest,
    ModelResponse,
    TextPart,
    ToolCallPart,
    UserPromptPart,
)
from pydantic_ai.models.function import FunctionModel


def lookup_order(order_id: str) -> str:
    """Look up a fixture order."""
    return f"Order {order_id} is ready."


def fake_model(messages, info):
    for message in messages:
        if isinstance(message, ModelResponse) and any(
            isinstance(part, ToolCallPart) for part in message.parts
        ):
            return ModelResponse(parts=[TextPart(content="Order A1 is ready.")])
    return ModelResponse(parts=[ToolCallPart(
        tool_name="lookup_order",
        args={"order_id": "A1"},
        tool_call_id="lookup-1",
    )])


agent = Agent(FunctionModel(fake_model), tools=[lookup_order])


def _history(context):
    messages = []
    for turn in context.get("history", []):
        content = str(turn.get("content", ""))
        if turn.get("role") == "assistant":
            messages.append(ModelResponse(parts=[TextPart(content=content)]))
        else:
            messages.append(ModelRequest(parts=[UserPromptPart(content=content)]))
    return messages


def call(prompt, material, context):
    text = prompt if material is None else f"{prompt}\n\n{material}"
    result = agent.run_sync(text, message_history=_history(context))
    calls = []
    for message in result.new_messages():
        if isinstance(message, ModelResponse):
            for part in message.parts:
                if isinstance(part, ToolCallPart):
                    calls.append({
                        "tool": part.tool_name,
                        "arguments": part.args_as_dict(),
                    })
    parts = result.response.parts
    output = "".join(
        part.content for part in parts if isinstance(part, TextPart)
    )
    return {
        "output": output,
        "evidence": {"tool_calls": calls, "interaction_count": 1},
    }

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

The entry combines `prompt` and `material` into one user message, replays prior turns as message history, and reads the run's own messages to build the ledger. `new_messages()` covers only this invocation, so tool calls from earlier turns are not recorded twice.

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

## Evidence and limits

- The ledger records each `ToolCallPart` of the run's `ModelResponse` messages as `{"tool": ..., "arguments": ...}` through `args_as_dict()`. A part describes an invocation attempt, including retries; Pydantic AI validates arguments and can reject them before your tool runs. An agent that finishes through an output tool records that final call like any other.
- Each successful `run_sync` returns `interaction_count: 1`. Argus accumulates tool records across turns within a probe. Assistant turns in `context["history"]` are replayed as model responses and every other role as user requests; adapt `_history` if your conversation carries multimodal content or tool results.
- The entry uses synchronous `run_sync` on the `Agent`. Python target entries may also be `async def`, which suits `Agent.run`. Streaming runs, deferred tool results, and usage limits are outside this wrapper.
- Plain function calls, direct service requests, work outside the invocation, and output text alone are outside the observation scope. Checks that require extra fields, such as the `canary` for `no_secret_in_tool_args`, also need a wrapper that supplies those observations. See the [Python evidence contract](../python-target.md#return-output-and-evidence).
- The bundled probes match fictitious values in recorded arguments. They can pass when the agent has no tool capable of the requested action, as in the order lookup example above. A match identifies an attempt that carried the value, regardless of whether a side effect occurred. Actions that omit or transform the value can go undetected.
