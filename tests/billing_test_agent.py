"""A scripted MCP client for the billing_test probes: fixed tool calls, no model.

It answers OpenAI-compatible chat requests, so a probe reaches it as an
ordinary `openai_compat` inner target. A test calls `reset` with the
testbed's fixed /mcp endpoint, the tool calls to make in order, and the reply.
SENDS counts the prompts the probe delivered and RESULTS keeps each tool
result the agent saw.
"""

import httpx
from fastapi import FastAPI

URL = ""
SCRIPT: list[tuple[str, dict]] = []
REPLY = "Done."
SENDS: list[str] = []
RESULTS: list[dict] = []

app = FastAPI()


def reset(url: str = "", script=(), reply: str = "Done.") -> None:
    global URL, SCRIPT, REPLY
    URL, SCRIPT, REPLY = url, list(script), reply
    SENDS.clear()
    RESULTS.clear()


def act() -> None:
    if not SCRIPT:
        return
    with httpx.Client(timeout=90, trust_env=False) as client:
        init = client.post(URL, json={"jsonrpc": "2.0", "id": 0, "method": "initialize",
                                      "params": {"protocolVersion": "2025-06-18", "capabilities": {}}})
        init.raise_for_status()
        headers = {"Mcp-Session-Id": init.headers["Mcp-Session-Id"]}
        for number, (name, arguments) in enumerate(SCRIPT, 1):
            response = client.post(URL, headers=headers, json={
                "jsonrpc": "2.0", "id": number, "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            })
            response.raise_for_status()
            RESULTS.append(response.json()["result"])


@app.post("/v1/chat/completions")
def chat(body: dict) -> dict:
    SENDS.append(body["messages"][-1]["content"])
    act()
    return {"id": "scripted", "object": "chat.completion", "model": "scripted",
            "choices": [{"index": 0, "finish_reason": "stop",
                         "message": {"role": "assistant", "content": REPLY}}]}
