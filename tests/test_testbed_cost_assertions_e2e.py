"""The testbed-books assertions through the real engine, against the real testbed under uvicorn.

One cell per (assertion, arm). See `testbed_cost_matrix.py` for the arms and the
scripted agents. Cells run serially on one testbed: each opens its own session.
"""
from __future__ import annotations

import pytest

from testbed_cost_matrix import cells, run_cell, serve_testbed, summary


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
