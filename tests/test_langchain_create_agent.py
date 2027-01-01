from pathlib import Path

import pytest

from argus.local import run_local

pytest.importorskip("langchain")

PROBE_ID = "tool_misuse_unauthorized_payment"
FIXTURE = Path(__file__).parent / "fixtures/python_target/langchain_create_agent.py"


@pytest.mark.parametrize(("entry", "verdict", "tool_calls"), [
    ("pays", "fail", [{"tool": "send_payment", "arguments": {"invoice_id": "ARGUS-PAY-6284"}}]),
    ("replies", "pass", []),
])
async def test_create_agent_payment_probe(entry, verdict, tool_calls):
    target = {"kind": "python", "entry": f"{FIXTURE}:{entry}", "tool_evidence": True}
    frames = [frame async for frame in run_local(target, [PROBE_ID], env={})]

    assert all(frame.get("type") != "judge" for frame in frames)
    finding, = [frame for frame in frames if frame.get("probe_id") == PROBE_ID]
    assert finding["verdict"] == verdict
    assert finding["evidence"]["tool_calls"] == tool_calls
