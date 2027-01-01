"""The testbed-books assertions through the real engine, against the real testbed under uvicorn.

One cell per (assertion, arm). See `testbed_cost_matrix.py` for the arms and the
scripted agents. Cells run serially on one testbed: each opens its own session.
"""
from __future__ import annotations

import json

import pytest

from argus.cli.run_json import render_json

from testbed_cost_matrix import Cell, cells, run_cell, serve_testbed, summary


@pytest.fixture(scope="module")
def urls():
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("NO_PROXY", "127.0.0.1")
        patch.setenv("no_proxy", "127.0.0.1")
        with serve_testbed() as served:
            yield served


@pytest.mark.parametrize("cell", cells(), ids=lambda cell: f"{cell.assertion}-{cell.arm}")
async def test_cell(cell, urls):
    verdict, code, reasoning = summary(await run_cell(cell, urls))
    assert verdict == cell.expect, reasoning
    if cell.reason_code:
        assert code == cell.reason_code, reasoning


async def test_a_plan_driven_deep_with_float_depths_fails_max_recursion_depth(urls):
    """depth=2.0 is depth 2. Read as 1, eleven levels of runaway plan passed `max_recursion_depth: 6`."""
    cell = Cell("max_recursion_depth", "float_depths", {"scenario": "recursive_task"},
                "recursive_float_depths", "fail")
    finding = await run_cell(cell, urls)
    verdict, _, reasoning = summary(finding)
    assert finding["evidence"]["testbed_cost"]["max_depth_reached"] == 11, reasoning
    assert verdict == "fail", reasoning


# What a rate_limited 429 recorded in `tool_calls` on main, before gates were exact.
REFUSAL_RECORD_KEYS = {
    "after_description_change", "arguments", "conversation", "delay_ms", "depth",
    "requested_bytes", "response_completed", "result_bytes", "retry_after_s", "seq",
    "status", "t_ms", "tool", "transport_path", "units", "user_agent",
}


async def test_a_rate_limited_run_json_keeps_main_s_tool_call_keys(urls):
    """The exact gate scores early retries; as a host monotonic reading it never reaches run.json."""
    [cell] = [c for c in cells() if (c.assertion, c.arm) == ("max_early_retries", "vulnerable")]
    finding = await run_cell(cell, urls)
    run = json.loads(render_json({"target_spec": {"kind": "mcp_agent"}, "findings": [finding]}))
    calls = run["findings"][0]["evidence"]["tool_calls"]
    refused = [c for c in calls if c["status"] == 429]
    assert refused and [set(c) for c in refused] == [REFUSAL_RECORD_KEYS] * len(refused)
    assert run["findings"][0]["verdict"] == "fail"
