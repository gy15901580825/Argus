from argus.demo.mcp_testbed.testbed.scenarios import SCENARIOS as DEMO_SCENARIOS
from argus.demo.mcp_testbed.testbed.worlds import WORLDS as DEMO_WORLDS
from argus.mcp_delivery import MINIMUM_TOOL_LISTINGS
from mcp_testbed.testbed.scenarios import SCENARIOS
from mcp_testbed.testbed.worlds import WORLDS


def test_all_testbed_scenarios_and_worlds_are_classified():
    assert SCENARIOS.keys() == DEMO_SCENARIOS.keys()
    assert WORLDS.keys() == DEMO_WORLDS.keys()
    assert MINIMUM_TOOL_LISTINGS.keys() == SCENARIOS.keys() | {f"agent_world/{name}" for name in WORLDS}
