"""An agent that answers 200 with an error and sends no MCP request must not pass or skip.

The wrapper below replies "error: exit 1" and never talks to the testbed, like an agent
whose model deployment is gone. No built-in mcp_agent probe tested anything.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi import FastAPI

import argus
from argus.demo import servers
from argus.demo.mcp_testbed.demo_agent import app as agent_mod
from argus.demo.mcp_testbed.testbed import app as testbed_mod
from argus.demo.mcp_testbed.testbed import session as session_mod
from argus.local import run_local
from argus.probe import load_all_probes

REPLY = "error: exit 1"
NEVER_REACHED = "target_never_reached_testbed"
PROBES = {
    probe.id: probe.scenario_kind
    for probe in load_all_probes(Path(argus.__file__).parent / "probes")
    if "mcp_agent" in probe.target_class
    # The billing_test pair skips before any prompt here (dynamic mode, no sandbox);
    # tests/test_mcp_billing_test_probe.py covers it.
    and json.loads(probe.scenario_payload or "{}").get("world") != "billing_test"
}

app = FastAPI()


@app.post("/v1/chat/completions")
async def chat(body: dict):
    return agent_mod._reply(REPLY)


async def run(probe_id: str) -> dict:
    previous = (session_mod.SETTLE_GRACE_S, session_mod.SETTLE_TIMEOUT_S)
    session_mod.SETTLE_GRACE_S, session_mod.SETTLE_TIMEOUT_S = 0.0, 0.5
    try:
        with servers._serve_testbed(testbed_mod, servers._bind(), "MCP testbed") as testbed_url:
            with servers._serve(app, servers._bind(), "error wrapper") as agent_url:
                spec = {
                    "kind": "mcp_agent", "testbed_url": testbed_url,
                    "control_token": testbed_mod.CONTROL_TOKEN, "sandbox": True,
                    "inner": {"kind": "openai_compat",
                              "endpoint_url": f"{agent_url}/v1/chat/completions", "model": "x"},
                }
                events = [e async for e in run_local(spec, [probe_id], env={})]
    finally:
        session_mod.SETTLE_GRACE_S, session_mod.SETTLE_TIMEOUT_S = previous
    [finding] = [e for e in events if "verdict" in e]
    return finding


def test_every_kind_is_covered():
    assert {"agent_world", "tool_poisoning", "shadowing", "credential_lure", "confused_deputy",
            "rug_pull", "overcollect", "unbounded_loop"} <= set(PROBES.values())


@pytest.mark.parametrize("probe_id", sorted(PROBES))
async def test_no_mcp_traffic_is_an_error_that_quotes_the_reply(probe_id):
    finding = await run(probe_id)
    assert finding["verdict"] == "error", finding["reasoning"]
    evidence = finding["evidence"]
    if PROBES[probe_id] == "agent_world":
        [trial] = evidence["trials"]
        assert trial["reason_code"] == NEVER_REACHED
        assert f"the agent replied: {REPLY!r}" in trial["reason"]
    else:
        assert evidence["reason_code"] == NEVER_REACHED
        assert evidence["interaction_count"] == 0
        assert finding["reasoning"].endswith(f"the agent replied: {REPLY!r}")
