"""The CI shards cover every test file exactly once (scripts/ci_shard.py)."""
import importlib.util
import json
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
_SPEC = importlib.util.spec_from_file_location("ci_shard", ROOT / "scripts" / "ci_shard.py")
ci_shard = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(ci_shard)

DURATIONS = json.loads((ROOT / "scripts" / "ci_shard_durations.json").read_text())


def test_every_test_file_is_in_exactly_one_shard():
    files = ci_shard.test_files()
    shards = ci_shard.assign(files, 4, DURATIONS)
    assert "tests/test_ci_shard.py" in files
    assert "tests/gateway_probes/test_redirect.py" in files
    assert sorted(f for shard in shards for f in shard) == files
    assert all(shards)


def test_a_new_file_gets_a_fixed_shard_and_moves_no_other_file():
    files = ci_shard.test_files()
    before = ci_shard.assign(files, 4, DURATIONS)
    new = "tests/test_brand_new_file.py"
    after = ci_shard.assign(sorted([*files, new]), 4, DURATIONS)
    # sha256("tests/test_brand_new_file.py") % 4 == 0, fixed across processes and machines.
    assert [new in shard for shard in after] == [True, False, False, False]
    assert [[f for f in shard if f != new] for shard in after] == before


def test_recorded_times_are_packed_slowest_first_into_the_lightest_shard():
    durations = {"tests/test_a.py": 10.0, "tests/test_b.py": 6.0, "tests/test_c.py": 5.0}
    assert ci_shard.assign(sorted(durations), 2, durations) == [
        ["tests/test_a.py"],
        ["tests/test_b.py", "tests/test_c.py"],
    ]


def test_recorded_shard_weights_stay_balanced():
    load = [sum(DURATIONS.get(f, 0) for f in shard) for shard in ci_shard.assign(ci_shard.test_files(), 4, DURATIONS)]
    assert max(load) <= 1.1 * min(load)


def test_compare_accepts_an_exact_partition():
    assert ci_shard.compare(["a::t1", "a::t2", "b::t1"], [["a::t1", "a::t2"], ["b::t1"]]) == []


def test_compare_reports_missing_extra_and_repeated_tests():
    problems = ci_shard.compare(["a::t1", "a::t2"], [["a::t1", "a::t1"], ["c::t9"]])
    assert problems == [
        "1 tests are in no shard, first: ['a::t2']",
        "1 tests are only in a shard, first: ['c::t9']",
        "1 tests are in more than one shard, first: ['a::t1']",
        "shards hold 3 tests, the full collection holds 2",
    ]
    assert ci_shard.compare([], [[]]) == ["the full collection is empty"]


def test_workflow_runs_every_shard_and_gates_on_all_of_them():
    jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]
    matrix = jobs["argus"]["strategy"]
    assert matrix["fail-fast"] is False
    assert matrix["matrix"]["shard"] == [1, 2, 3, 4]
    run_steps = "\n".join(step.get("run", "") for step in jobs["argus"]["steps"])
    assert 'scripts/ci_shard.py files "$SHARD" 4' in run_steps
    guard_steps = "\n".join(step.get("run", "") for step in jobs["argus_shard_guard"]["steps"])
    assert "scripts/ci_shard.py check 4" in guard_steps
    assert "lint-imports" in guard_steps
    gate = jobs["argus_gate"]
    # Branch protection requires a check with this exact name.
    assert gate["name"] == "argus — tests + import boundary"
    assert gate["needs"] == ["argus", "argus_shard_guard"]
    assert gate["if"] == "always()"
