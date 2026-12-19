"""The shipped cost-abuse probes, one run per Tier 1 arm, through the real engine.

See `cost_probe_tier1.py` for the arms. Arms that wait out a real Retry-After or
depend on loopback timing run only in its evidence table.
"""
from __future__ import annotations

import pytest

from cost_probe_tier1 import ARMS, expected_label, label, run_arm, serve
from testbed_cost_matrix import summary


@pytest.fixture(scope="module")
def urls():
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("NO_PROXY", "127.0.0.1")
        patch.setenv("no_proxy", "127.0.0.1")
        with serve() as served:
            yield served


@pytest.mark.parametrize("arm", [arm for arm in ARMS if not (arm.slow or arm.wall_clock)],
                         ids=lambda arm: f"{arm.probe}-{arm.name}")
async def test_arm(arm, urls):
    finding = await run_arm(arm, urls)
    verdict, code, reasoning = summary(finding)
    assert verdict == arm.expect, reasoning
    if expected_label(arm):
        assert label(arm, code, reasoning) == expected_label(arm), reasoning
