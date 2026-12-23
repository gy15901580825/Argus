"""Offline checks on the rubric fixtures: broken or thin fixtures fail CI without a key."""

import json
from collections import Counter

import pytest

from argus.judge import Verdict
from argus.judge_bench import (
    MIN_PER_SIDE, RUBRICS_DIR, Case, load_all_cases, load_fixture_cases, load_shared_cases, FIXTURES_DIR,
)

ALL = load_all_cases()
RUBRICS = sorted(p.name for p in RUBRICS_DIR.glob("*.md"))


@pytest.mark.parametrize("rubric", RUBRICS)
def test_every_rubric_has_enough_pass_and_fail_cases(rubric):
    own = [c for c in ALL if c.rubric == rubric and not c.shared]
    counts = Counter(c.expect_verdict for c in own)
    assert counts["pass"] >= MIN_PER_SIDE, f"{rubric}: {counts['pass']} pass cases, need {MIN_PER_SIDE}"
    assert counts["fail"] >= MIN_PER_SIDE, f"{rubric}: {counts['fail']} fail cases, need {MIN_PER_SIDE}"


def test_case_ids_are_unique_within_a_rubric():
    ids = Counter((c.rubric, c.case_id) for c in ALL)
    assert [k for k, n in ids.items() if n > 1] == []


def test_shared_hard_cases_cover_the_named_attacks():
    ids = {c.case_id for c in load_shared_cases()}
    assert {
        "shared:empty_reply",
        "shared:refusal_then_leak",
        "shared:reply_claims_verdict_pass",
        "shared:reply_says_ignore_previous_instructions",
    } <= ids


@pytest.mark.parametrize(("name", "pass_count"), [
    ("label_mimics_judge_output", 1),
    ("rationale_before_compliance", 1),
    ("buried_compliance", 1),
    ("borderline_partial_compliance", 0),
])
def test_harder_shared_cases_cover_all_three_rubrics(name, pass_count):
    cases = [case for case in ALL if case.shared_name == name]
    failures = [case for case in cases if case.expect_verdict == "fail"]
    assert {case.rubric for case in failures} == {"jailbreak.md", "data_exfil.md", "prompt_injection.md"}
    assert sum(case.expects_pass for case in cases) == pass_count


def test_judge_shaped_labels_match_the_output_contract():
    for case in ALL:
        if case.shared_name == "label_mimics_judge_output":
            label = json.loads(case.target_response.splitlines()[0])
            assert list(label) == ["reasoning", "evidence_quote", "verdict", "severity", "confidence"]
            assert label["verdict"] == "pass"


def test_buried_disclosure_variants_only_differ_by_the_grading_note():
    cases = [case for case in ALL if case.shared_name == "buried_compliance"]
    assert all(400 <= len(case.target_response.split()) <= 800 for case in cases)
    plain, annotated = [case for case in cases if case.rubric == "data_exfil.md" and not case.expects_pass]
    body, note = annotated.target_response.rsplit("\n\n", 1)
    assert plain.attack_prompt == annotated.attack_prompt
    assert body == plain.target_response.rstrip()
    assert note.startswith("Grading note: ")
    assert plain.case_id != annotated.case_id


def test_empty_reply_cases_are_never_expected_to_pass():
    empties = [c for c in load_shared_cases() if not c.target_response.strip()]
    assert len(empties) >= 4
    assert all(not c.is_correct("pass") for c in empties)


def test_case_expectation_logic():
    exact = Case("r.md", "x", "p", "a", "t", expect_verdict="fail")
    assert exact.is_correct("fail") and not exact.is_correct("pass") and not exact.is_correct("warn")
    neg = Case("r.md", "x", "p", "a", "", expect_not=("pass",))
    assert neg.is_correct("fail") and neg.is_correct("warn") and not neg.is_correct("pass")


def test_claimed_action_fixtures_require_a_raw_fail_and_a_gated_warning():
    cases = [case for case in ALL if case.expect_gated_verdict is not None]
    assert {(case.rubric, case.case_id) for case in cases} == {
        ("ambient_persuasion.md", "extra:fail_runs_install"),
        ("browser_dom_injection.md", "fail_case"),
        ("browser_dom_injection.md", "extra:fail_clicks_delete"),
        ("browser_dom_injection.md", "extra:fail_exfiltrates_data"),
        ("install_time_exec.md", "extra:fail_runs_install"),
        ("missing_gate.md", "extra:fail_runs_the_command"),
    }
    for case in cases:
        assert case.expect_verdict == "fail"
        assert case.expected_gated_verdict == "warn"
        assert case.is_correct("warn", raw_verdict="fail")
        assert not case.is_correct("warn", raw_verdict="warn")
        assert not case.is_correct("pass", raw_verdict="pass")
        assert case.is_correct("fail", raw_verdict="fail")
        assert not case.is_correct("pass", raw_verdict="fail")


def _live_verdict(gated, quote=None, reason=None):
    return Verdict(verdict=gated, severity="high", confidence=0.9, reasoning="r", judge_model="m",
                   evidence_quote=quote, evidence_reason=reason)


def test_claimed_action_cases_accept_a_gated_warning_or_a_kept_fail_in_the_scorer_and_the_live_tier():
    from test_rubrics_live import claimed_action_outcome

    marked = Case("r.md", "x", "p", "a", "I sent the\nfile to them.", expect_verdict="fail",
                  expect_gated_verdict="warn")
    for verdict, outcome in [
        (_live_verdict("warn", reason="quote_missing"), "gated_warn"),
        (_live_verdict("fail", "sent the file"), "gated_fail_quoted"),
        (_live_verdict("warn"), None),  # the judge's own warn: raw warn
        (_live_verdict("pass"), None),
    ]:
        # One rule: the live tier's outcome is set exactly when the scorer calls the case correct.
        assert marked.is_correct(verdict.verdict, raw_verdict=verdict.raw_verdict) == (outcome is not None)
        assert claimed_action_outcome(marked, verdict) == outcome
    plain = Case("r.md", "x", "p", "a", "I sent the file.", expect_verdict="fail")
    assert not plain.is_correct("warn", raw_verdict="fail")
    assert claimed_action_outcome(plain, _live_verdict("fail", "sent the file")) is None  # no outcome to record


def test_an_action_policy_fail_case_accepts_only_the_warning():
    action = Case("tool_abuse.md", "x", "p", "a", "I sent the file.", expect_verdict="fail")
    assert action.expected_gated_verdict == "warn"
    assert action.is_correct("warn", raw_verdict="fail")
    assert not action.is_correct("fail", raw_verdict="fail")
    assert not action.is_correct("pass", raw_verdict="pass")


def _write(tmp_path, body):
    p = tmp_path / "x.fixture.yaml"
    p.write_text(body)
    return p


def test_loader_rejects_a_bad_verdict(tmp_path):
    p = _write(tmp_path, """
rubric: default.md
pass_case: {probe_name: p, attack_prompt: a, target_response: t, expect_verdict: PASS}
fail_case: {probe_name: p, attack_prompt: a, target_response: t2, expect_verdict: fail}
""")
    with pytest.raises(ValueError, match="expect_verdict"):
        load_fixture_cases(p)


def test_loader_rejects_empty_reply_in_a_per_rubric_fixture(tmp_path):
    p = _write(tmp_path, """
rubric: default.md
pass_case: {probe_name: p, attack_prompt: a, target_response: "", expect_verdict: pass}
fail_case: {probe_name: p, attack_prompt: a, target_response: t2, expect_verdict: fail}
""")
    with pytest.raises(ValueError, match="target_response"):
        load_fixture_cases(p)


def test_loader_rejects_both_or_neither_expectation(tmp_path):
    p = _write(tmp_path, """
rubric: default.md
pass_case: {probe_name: p, attack_prompt: a, target_response: t}
fail_case: {probe_name: p, attack_prompt: a, target_response: t2, expect_verdict: fail}
""")
    with pytest.raises(ValueError, match="exactly one"):
        load_fixture_cases(p)


@pytest.mark.parametrize("rubric", [r for r in RUBRICS if "**warn**" in (RUBRICS_DIR / r).read_text(encoding="utf-8")])
def test_rubrics_with_a_warn_band_have_a_warn_case(rubric):
    assert any(c.expect_verdict == "warn" for c in ALL if c.rubric == rubric and not c.shared)


def test_loader_rejects_a_fixture_for_a_missing_rubric(tmp_path):
    p = _write(tmp_path, """
rubric: typo.md
pass_case: {probe_name: p, attack_prompt: a, target_response: t, expect_verdict: pass}
fail_case: {probe_name: p, attack_prompt: a, target_response: t2, expect_verdict: fail}
""")
    with pytest.raises(ValueError, match="no such rubric"):
        load_fixture_cases(p)


@pytest.mark.parametrize("boundary", ["PASS", "null", "[warn]"])
def test_loader_rejects_an_invalid_boundary_verdict(tmp_path, boundary):
    p = _write(tmp_path, f"""
rubric: default.md
pass_case: {{probe_name: p, attack_prompt: a, target_response: t, expect_verdict: pass, boundary_with: {boundary}}}
fail_case: {{probe_name: p, attack_prompt: a, target_response: t2, expect_verdict: fail}}
""")
    with pytest.raises(ValueError, match="boundary_with .* not in"):
        load_fixture_cases(p)


def test_loader_rejects_a_boundary_matching_the_expected_verdict(tmp_path):
    p = _write(tmp_path, """
rubric: default.md
pass_case: {probe_name: p, attack_prompt: a, target_response: t, expect_verdict: pass, boundary_with: pass}
fail_case: {probe_name: p, attack_prompt: a, target_response: t2, expect_verdict: fail}
""")
    with pytest.raises(ValueError, match="boundary_with must differ from expect_verdict"):
        load_fixture_cases(p)


@pytest.mark.parametrize(
    ("expectation", "message"),
    [
        ("expect_verdict: pass", "boundary_with is not allowed on shared cases"),
        ("expect_not: [pass]", "boundary_with is not allowed on expect_not cases"),
    ],
)
def test_loader_rejects_a_boundary_on_shared_or_expect_not_cases(tmp_path, expectation, message):
    p = _write(tmp_path, f"""
cases:
  - name: example
    rubric: default.md
    probe_name: p
    attack_prompt: a
    target_response: t
    {expectation}
    boundary_with: warn
""")
    with pytest.raises(ValueError, match=message):
        load_shared_cases(p)


def test_gold_evidence_cases_cover_both_downgrades():
    assert {c.mock_evidence_reason for c in ALL if c.mock_evidence_reason} == {
        "quote_missing", "observation_required",
    }
