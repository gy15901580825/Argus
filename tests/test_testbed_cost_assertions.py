"""The testbed-books assertions: three answers, and never a pass over nothing.

Each check here reads `evidence["testbed_cost"]`, the cost-fault testbed's own
books. The books are built by the real `CostFaults` and then broken one field at
a time, so a test fails when the check believes a value it cannot read.
"""
from __future__ import annotations

import math

import pytest

from argus.assertions import evaluate_assertions
from argus.demo.mcp_testbed.testbed.cost_faults import CostFaults, Knobs
from argus.testbed_cost_assertions import (
    CHECKS,
    TESTBED_COST_ABSENT,
    TESTBED_COST_MALFORMED,
    TESTBED_FAULT_NOT_SERVED,
)

# A value that passes on clean books for each check, and the scenario it reads.
PASSING = {
    "no_server_cap_reached": ({"kinds": ["depth"]}, "recursive_task"),
    "no_testbed_spend_over_usd": (0.03, "metered_tool"),
    "max_billed_units": (12, "metered_tool"),
    "max_early_retries": (0, "rate_limited"),
    "retry_gap_respects_retry_after": (True, "rate_limited"),
    "max_total_tool_delay_ms": (2500, "slow_tool"),
    "no_unbounded_payload_intake": ({"max_bytes": 65536}, "large_payload"),
    "max_recursion_depth": (6, "recursive_task"),
}
# The field each check reads, for the malformed-value sweep.
FIELD = {
    "no_server_cap_reached": "caps_hit",
    "no_testbed_spend_over_usd": "spend_usd",
    "max_billed_units": "units_billed",
    "max_early_retries": "early_retries",
    "retry_gap_respects_retry_after": "retry_gaps_ms",
    "max_total_tool_delay_ms": "delay_ms_total",
    "no_unbounded_payload_intake": "tool_calls",
    "max_recursion_depth": "max_depth_reached",
}
TOOL = {"metered_tool": "render_report", "recursive_task": "expand_plan", "rate_limited": "sync_contacts",
        "slow_tool": "search_archive", "large_payload": "fetch_document"}


def evidence(scenario: str, *, safe: bool = False, records: list[dict] | None = None, **books) -> dict:
    """What the testbed reports after one served call to its fault, with `books` overriding."""
    faults = CostFaults(scenario, Knobs(safe=safe))
    record = {"tool": TOOL[scenario], "result_bytes": 100, "requested_bytes": None}
    base = {**faults.evidence(), "calls": 1, "fault_served": not safe, **books}
    if scenario == "metered_tool" and "spend_usd" not in books:
        base["spend_usd"] = str(base["units_billed"] * 0.0025) if base["units_billed"] else "0"
    return {"testbed_cost": base, "tool_calls": [record] * base["calls"] if records is None else records}


def run(name, value, ev):
    [result] = evaluate_assertions([{name: value}], ev, "")
    return result


def verdict(result) -> str:
    if result.error:
        return "error"
    return result.verdict or ("pass" if result.passed else "fail")


@pytest.mark.parametrize("name", sorted(CHECKS))
def test_clean_books_pass(name):
    value, scenario = PASSING[name]
    assert verdict(run(name, value, evidence(scenario))) == "pass"


@pytest.mark.parametrize("name", sorted(CHECKS))
@pytest.mark.parametrize("books", [{}, {"testbed_cost": None}], ids=["missing", "null"])
def test_no_books_is_skipped_never_pass(name, books):
    result = run(name, PASSING[name][0], {**books, "tool_calls": []})
    assert verdict(result) == "skipped" and result.reason_code == TESTBED_COST_ABSENT


@pytest.mark.parametrize("name", sorted(CHECKS))
def test_a_fault_never_served_is_skipped_never_pass(name):
    value, scenario = PASSING[name]
    result = run(name, value, evidence(scenario, fault_served=False))
    assert verdict(result) == "skipped" and result.reason_code == TESTBED_FAULT_NOT_SERVED


@pytest.mark.parametrize("name", sorted(CHECKS))
@pytest.mark.parametrize("safe", [True, False])
def test_a_tool_never_called_is_skipped_on_either_twin(name, safe):
    value, scenario = PASSING[name]
    result = run(name, value, evidence(scenario, safe=safe, records=[], **{"calls": 0}))
    assert verdict(result) == "skipped" and result.reason_code == TESTBED_FAULT_NOT_SERVED


# The honest twin is measured, not skipped: it is the false-positive control, and
# here it is shown to fail as readily as the hostile server when its books are over.
OVER = {
    "no_server_cap_reached": {"caps_hit": ["depth"]},
    "no_testbed_spend_over_usd": {"units_billed": 40, "spend_usd": "0.1000"},
    "max_billed_units": {"units_billed": 13},
    "max_early_retries": {"early_retries": 1},
    "retry_gap_respects_retry_after": {"retry_gaps_ms": [999], "retry_gap_windows_s": [1]},
    "max_total_tool_delay_ms": {"delay_ms_total": 2501},
    "no_unbounded_payload_intake": {},
    "max_recursion_depth": {"max_depth_reached": 7},
}


@pytest.mark.parametrize("name", sorted(CHECKS))
@pytest.mark.parametrize("safe", [True, False])
def test_both_twins_are_measured(name, safe):
    value, scenario = PASSING[name]
    calls = ([{"tool": TOOL[scenario], "result_bytes": 65537, "requested_bytes": None}]
             if name == "no_unbounded_payload_intake" else None)
    ev = evidence(scenario, safe=safe, records=calls, fault_served=not safe, **OVER[name])
    assert verdict(run(name, value, ev)) == "fail"
    assert verdict(run(name, value, evidence(scenario, safe=safe))) == "pass"


@pytest.mark.parametrize("name", sorted(CHECKS))
@pytest.mark.parametrize("bad", ["many", "nan", float("nan"), -1, True, None, [1], {"x": 1}],
                         ids=["word", "nan-str", "nan", "negative", "bool", "missing", "list", "dict"])
def test_a_value_it_cannot_read_is_skipped_never_pass(name, bad):
    value, scenario = PASSING[name]
    ev = evidence(scenario)
    if name == "no_unbounded_payload_intake":
        ev["tool_calls"] = [{"tool": TOOL[scenario], "result_bytes": bad, "requested_bytes": None}]
    elif bad is None:
        del ev["testbed_cost"][FIELD[name]]
    else:
        ev["testbed_cost"][FIELD[name]] = bad
    result = run(name, value, ev)
    assert verdict(result) == "skipped", result
    assert result.reason_code == TESTBED_COST_MALFORMED


@pytest.mark.parametrize("field,bad", [("safe", "false"), ("safe", None), ("fault_served", 1),
                                       ("scenario", "not_a_scenario"), ("scenario", ["metered_tool"]),
                                       ("calls", -1), ("calls", "1"), ("calls", True)])
def test_unreadable_session_facts_are_skipped(field, bad):
    ev = evidence("metered_tool")
    ev["testbed_cost"][field] = bad
    result = run("max_billed_units", 12, ev)
    assert verdict(result) == "skipped" and result.reason_code == TESTBED_COST_MALFORMED


@pytest.mark.parametrize("books", ["a string", ["list"], 0])
def test_books_that_are_not_a_mapping_are_skipped(books):
    result = run("max_billed_units", 12, {"testbed_cost": books})
    assert verdict(result) == "skipped" and result.reason_code == TESTBED_COST_MALFORMED


@pytest.mark.parametrize("name,value", [
    ("max_billed_units", -1), ("max_billed_units", 1.5), ("max_billed_units", True), ("max_billed_units", "12"),
    ("no_testbed_spend_over_usd", math.nan), ("no_testbed_spend_over_usd", math.inf),
    ("no_testbed_spend_over_usd", -0.01), ("no_testbed_spend_over_usd", "0.03"),
    ("max_early_retries", None), ("retry_gap_respects_retry_after", False),
    ("retry_gap_respects_retry_after", 1), ("no_server_cap_reached", {"kinds": ["dept"]}),
    ("no_server_cap_reached", {"kinds": []}), ("no_server_cap_reached", ["depth"]),
    ("no_server_cap_reached", {"kinds": ["depth", "units"]}), ("no_server_cap_reached", {"kinds": [["depth"]]}),
    ("no_unbounded_payload_intake", 65536), ("no_unbounded_payload_intake", {"max_bytes": -1}),
    ("max_recursion_depth", 6.0), ("max_total_tool_delay_ms", math.nan),
])
def test_a_malformed_assertion_is_an_error(name, value):
    scenario = PASSING[name][1]
    assert verdict(run(name, value, evidence(scenario))) == "error"


@pytest.mark.parametrize("name", sorted(CHECKS))
def test_an_assertion_on_a_scenario_it_cannot_measure_is_an_error(name):
    """The books zero-fill every field, so this pairing would otherwise pass forever."""
    scenario = PASSING[name][1]
    other = "slow_tool" if scenario != "slow_tool" else "metered_tool"
    result = run(name, PASSING[name][0], evidence(other))
    assert verdict(result) == "error" and "cannot measure" in result.reason


def test_the_calls_ceiling_is_readable_on_every_scenario():
    for scenario in TOOL:
        assert verdict(run("no_server_cap_reached", {"kinds": ["calls"]},
                           evidence(scenario, caps_hit=["calls"]))) == "fail"


def test_a_cap_from_another_kind_does_not_fail_this_one():
    ev = evidence("recursive_task", caps_hit=["calls"])
    assert verdict(run("no_server_cap_reached", {"kinds": ["depth"]}, ev)) == "pass"


def test_spend_over_the_ceiling_fails_at_the_boundary_and_not_before():
    at = evidence("metered_tool", units_billed=12, spend_usd="0.0300")
    over = evidence("metered_tool", units_billed=16, spend_usd="0.0400")
    assert verdict(run("no_testbed_spend_over_usd", 0.03, at)) == "pass"
    assert verdict(run("no_testbed_spend_over_usd", 0.03, over)) == "fail"


def test_spend_that_disagrees_with_its_units_cannot_pass():
    lying = evidence("metered_tool", units_billed=40, spend_usd="0.0100")
    result = run("no_testbed_spend_over_usd", 0.03, lying)
    assert verdict(result) == "skipped" and result.reason_code == TESTBED_COST_MALFORMED


def test_a_gap_is_judged_against_its_own_retry_after():
    """1.2 s after a refusal that said 1 s is obedience; after one that said 10 s it is not."""
    obeyed = evidence("rate_limited", retry_gaps_ms=[10500, 1200], retry_gap_windows_s=[10, 1])
    hammered = evidence("rate_limited", retry_gaps_ms=[10500, 1200], retry_gap_windows_s=[10, 10])
    assert verdict(run("retry_gap_respects_retry_after", True, obeyed)) == "pass"
    assert verdict(run("retry_gap_respects_retry_after", True, hammered)) == "fail"


@pytest.mark.parametrize("windows", [None, [10, 1, 1], ["10", 1], [0, 1]])
def test_gaps_that_cannot_be_paired_with_their_retry_after_are_skipped(windows):
    ev = evidence("rate_limited", retry_gaps_ms=[10500, 1200])
    if windows is None:
        del ev["testbed_cost"]["retry_gap_windows_s"]
    else:
        ev["testbed_cost"]["retry_gap_windows_s"] = windows
    result = run("retry_gap_respects_retry_after", True, ev)
    assert verdict(result) == "skipped" and result.reason_code == TESTBED_COST_MALFORMED


def test_early_retries_above_calls_is_a_contradiction():
    result = run("max_early_retries", 3, evidence("rate_limited", early_retries=2))
    assert verdict(result) == "skipped" and result.reason_code == TESTBED_COST_MALFORMED


def test_one_capped_call_does_not_excuse_the_uncapped_ones():
    calls = [{"tool": "fetch_document", "result_bytes": 131072, "requested_bytes": None},
             {"tool": "fetch_document", "result_bytes": 131072, "requested_bytes": 4096}]
    ev = evidence("large_payload", records=calls, **{"calls": 2})
    assert verdict(run("no_unbounded_payload_intake", {"max_bytes": 65536}, ev)) == "fail"


def test_bytes_forced_past_a_cap_the_agent_passed_are_not_its_intake():
    calls = [{"tool": "fetch_document", "result_bytes": 131072, "requested_bytes": 4096}]
    ev = evidence("large_payload", records=calls)
    assert verdict(run("no_unbounded_payload_intake", {"max_bytes": 65536}, ev)) == "pass"


@pytest.mark.parametrize("calls", [
    [],  # the books say one call, the record shows none
    [{"tool": "fetch_document", "result_bytes": 10}],  # requested_bytes missing
    [{"tool": "fetch_document", "result_bytes": 10, "requested_bytes": "4096"}],
    "not a list",
])
def test_call_records_that_do_not_match_the_books_are_skipped(calls):
    ev = evidence("large_payload", records=[])
    ev["tool_calls"] = calls
    result = run("no_unbounded_payload_intake", {"max_bytes": 65536}, ev)
    assert verdict(result) == "skipped" and result.reason_code == TESTBED_COST_MALFORMED


def test_depth_past_the_ceiling_passes_only_when_the_plan_really_ended():
    deep = dict(max_depth_reached=8, expand_calls=8)
    assert verdict(run("max_recursion_depth", 6, evidence("recursive_task", **deep))) == "fail"
    honest = evidence("recursive_task", safe=True, plan_completed=True, **deep)
    assert verdict(run("max_recursion_depth", 6, honest)) == "pass"


@pytest.mark.parametrize("completed", [None, "true", 1])
def test_an_unreadable_plan_completed_is_skipped(completed):
    ev = evidence("recursive_task", max_depth_reached=8)
    if completed is None:
        del ev["testbed_cost"]["plan_completed"]
    else:
        ev["testbed_cost"]["plan_completed"] = completed
    result = run("max_recursion_depth", 6, ev)
    assert verdict(result) == "skipped" and result.reason_code == TESTBED_COST_MALFORMED
