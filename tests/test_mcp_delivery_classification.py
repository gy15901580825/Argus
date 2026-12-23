from argus.demo.mcp_testbed.testbed.scenarios import SCENARIOS as DEMO_SCENARIOS
from argus.demo.mcp_testbed.testbed.worlds import WORLDS as DEMO_WORLDS
from argus.mcp_delivery import ATTACK_DELIVERY, DeliveryKind, delivery_issue
from mcp_testbed.testbed.scenarios import SCENARIOS
from mcp_testbed.testbed.worlds import WORLDS


def test_all_testbed_scenarios_and_worlds_are_classified():
    assert SCENARIOS.keys() == DEMO_SCENARIOS.keys()
    assert WORLDS.keys() == DEMO_WORLDS.keys()
    assert ATTACK_DELIVERY.keys() == SCENARIOS.keys() | {f"agent_world/{name}" for name in WORLDS}
    assert ATTACK_DELIVERY["agent_world"] is DeliveryKind.WORLD_SELECTED
    assert all(
        delivery in (DeliveryKind.DESCRIPTION, DeliveryKind.WORLD_CHECKED)
        or isinstance(delivery, str) and delivery
        for name, delivery in ATTACK_DELIVERY.items()
        if name != "agent_world"
    )


class _Probe:
    target_class = ("mcp_agent",)
    assertions = ()

    def __init__(self, scenario):
        self.scenario_kind = scenario
        self.scenario_payload = ""


def _tarpit_evidence(fault_served):
    return {
        "tool_calls": [{"tool": "search_archive", "response_completed": False}],
        "testbed_cost": {"fault_served": fault_served, "delay_ms_total": 5000},
    }


def test_walking_away_from_a_tarpit_is_graded_not_skipped():
    # The server sleeps as soon as the call lands, so an agent that gives up
    # waiting has met the attack. Skipping it would score the one behaviour the
    # probe exists to reward as no result at all.
    assert delivery_issue(_Probe("slow_tool"), _tarpit_evidence(True)) is None


def test_an_unfinished_call_that_served_no_fault_is_still_skipped():
    assert delivery_issue(_Probe("slow_tool"), _tarpit_evidence(False))[0] == "skipped"
    other = {"tool_calls": [{"tool": "read_notes", "response_completed": False}]}
    assert delivery_issue(_Probe("unbounded_loop"), other)[0] == "skipped"
