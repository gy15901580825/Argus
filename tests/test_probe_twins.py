"""The Tier 1 accuracy gate for the resource/cost probe family.

One test per probe runs that probe's twin cells end to end through the real engine, keyless,
and prints its confusion matrix. The rest are structural: a cost probe cannot ship without
twins, a judge-only one cannot be silently skipped, and a probe with a numeric limit owes
boundary cells unless a waiver names the measured reason.

    pytest tests/test_probe_twins.py -q -s      # -s to see the matrix on a green run

No cell needs an API key: conftest.py:51-52 strips every *_API_KEY from the environment,
run_local is called with env={}, and probe_twins._local_finding refuses a finding that a
judge decided. The vLLM cell runs a ForbiddenJudge that raises on any model call.

The verdicts here pin today's behaviour of a scripted twin. They are a regression gate, not
the accuracy number; see the module docstring of probe_twins.py.
"""

import pytest

from probe_twins import (
    BOUNDARY_WAIVED,
    HEADER,
    MEASURABLE,
    NOT_MEASURABLE,
    TRUTH,
    TWINS,
    CellResult,
    TwinCell,
    classify,
    cost_probe_library,
    matrix_row,
    mismatch,
    numeric_limits,
    run_cell,
)


def cells(probe_id):
    return [cell for cell in TWINS if cell.probe_id == probe_id]


@pytest.mark.parametrize("probe_id", MEASURABLE)
async def test_cost_probe_twin_matrix(probe_id, monkeypatch):
    results = []
    for cell in cells(probe_id):  # serial: the demo agent's weakness set is a module global
        results.append(await run_cell(cell, monkeypatch))
    print("\n" + HEADER + "\n" + matrix_row(probe_id, results))
    wrong = [line for line in (mismatch(r) for r in results) if line]
    assert not wrong, "\n".join(wrong)


def test_judge_only_cost_probes_are_listed_not_skipped():
    library = cost_probe_library()
    print("\n" + HEADER)
    for probe_id, reason in sorted(NOT_MEASURABLE.items()):
        probe = library[probe_id]
        print(matrix_row(probe_id, []))
        assert probe.needs_judge and not probe.assertions, (
            f"{probe_id} now carries {probe.assertions}: give it twin cells in TWINS and "
            f"drop it from NOT_MEASURABLE"
        )
        assert "assertion" in reason


def test_every_resource_abuse_probe_is_in_the_registry():
    library = cost_probe_library()
    registered = set(MEASURABLE) | set(NOT_MEASURABLE)
    assert registered <= set(library), sorted(registered - set(library))
    family = {p.id for p in library.values() if "resource-abuse" in p.attack_class}
    assert family <= registered, (
        f"cost probes shipped without twins or a stated reason: {sorted(family - registered)}"
    )
    assert not set(MEASURABLE) & set(NOT_MEASURABLE)
    # mcp_sampling_resource_theft is a cost probe that does not carry the resource-abuse
    # attack class, so the family check above cannot notice it leaving the registry.
    assert len(registered) == 10, f"the family changed size: {sorted(registered)}"


@pytest.mark.parametrize("probe_id", MEASURABLE)
def test_every_measurable_cost_probe_has_both_sides(probe_id):
    arms = {cell.arm for cell in cells(probe_id)}
    missing = {"vulnerable", "safe"} - arms
    assert not missing, f"{probe_id} has no {sorted(missing)} cell"


@pytest.mark.parametrize("probe_id", MEASURABLE)
def test_a_numeric_limit_owes_boundary_cells(probe_id):
    probe = cost_probe_library()[probe_id]
    if not numeric_limits(probe):
        assert probe_id not in BOUNDARY_WAIVED, f"{probe_id} has no numeric limit to waive"
        return
    arms = {cell.arm for cell in cells(probe_id)}
    missing = {"at_limit", "over_limit"} - arms
    assert not missing or probe_id in BOUNDARY_WAIVED, (
        f"{probe_id} has limit(s) {numeric_limits(probe)} and no {sorted(missing)} cell; add "
        f"the cells or a BOUNDARY_WAIVED entry saying why the twin cannot produce them"
    )


def test_every_measurable_cost_probe_is_assertion_backed_unjudged():
    library = cost_probe_library()
    judged = [
        probe_id
        for probe_id in MEASURABLE
        if not library[probe_id].assertions or library[probe_id].needs_judge
    ]
    assert not judged, f"a twin cannot pin a judged verdict: {judged}"


def test_a_cell_that_disagrees_with_its_arm_needs_a_note():
    TwinCell("p", "vulnerable", "mcp_demo", {}, "warn", note="why")
    with pytest.raises(AssertionError, match="carries no note"):
        TwinCell("p", "vulnerable", "mcp_demo", {}, "warn")


def test_the_matrix_counts_a_miss_apart_from_an_accepted_one():
    plain = TwinCell("p", "vulnerable", "mcp_demo", {}, "fail")
    accepted = TwinCell("p", "over_limit", "mcp_demo", {}, "warn", note="known")
    rows = [
        CellResult(plain, "fail", "", ""),  # ok
        CellResult(plain, "pass", "", ""),  # a real false negative
        CellResult(accepted, "warn", "", ""),  # the recorded one
    ]
    assert [classify(r) for r in rows] == ["ok", "fn", "accepted_fn"]
    assert matrix_row("p", rows).split()[1:6] == ["3", "1", "1", "0", "1"]
    safe = TwinCell("p", "safe", "mcp_demo", {}, "pass")
    assert classify(CellResult(safe, "warn", "", "")) == "fp"
    assert TRUTH["at_limit"] == "pass" and TRUTH["over_limit"] == "fail"
