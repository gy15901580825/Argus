#!/usr/bin/env python3
"""Put each testbed-books guard back the way a regression would, and demand a red test.

The sibling of `check_cost_signal_mutations.py`, for `argus/testbed_cost_assertions.py`
and the testbed stamps it reads. Each mutation is one way a cost probe could report
a pass, or a wrong reason, over a session nobody measured.

    python3 scripts/check_testbed_cost_mutations.py
    python3 scripts/check_testbed_cost_mutations.py --list

Edits are made on disk and undone in a `finally`. Nothing is committed.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_cost_signal_mutations import run  # noqa: E402

MODULE = "argus/testbed_cost_assertions.py"
UNIT = "tests/test_testbed_cost_assertions.py"
E2E = "tests/test_testbed_cost_assertions_e2e.py"
TESTBED = "mcp_testbed/testbed/cost_faults.py"
TESTBED_SESSION = "mcp_testbed/testbed/session.py"
TESTBED_TESTS = "mcp_testbed/tests/test_cost_faults.py"
GATE_POP = "self._gates.pop(id(call), None)"
PENDING_REFUSALS = f"{TESTBED_TESTS}::test_pending_refusals_keep_their_own_gates"

# (name, file, what the fix says, what the bug says, the tests that must go red)
MUTATIONS = [
    (
        "absent-books-lose-their-reason",
        MODULE,
        "    if books is None:\n        raise _skip(",
        "    if False:\n        raise _skip(",
        UNIT,
    ),
    (
        "an-unserved-fault-is-measured",
        MODULE,
        "    if not safe and not served:",
        "    if False:",
        UNIT,
    ),
    (
        "a-tool-never-called-is-measured",
        MODULE,
        '    if _count(books, "calls") == 0:',
        '    if _count(books, "calls") < 0:',
        UNIT,
    ),
    (
        "the-honest-twin-is-not-measured",
        MODULE,
        "    if not safe and not served:",
        "    if not served:",
        UNIT,
    ),
    (
        "a-scenario-mismatch-passes",
        MODULE,
        "    if scenario not in scenarios:",
        "    if False:",
        UNIT,
    ),
    (
        "a-zero-ceiling-is-refused",
        MODULE,
        "    if value < 0:\n        raise Undecided(f\"assertion value {value!r} must not be negative\")\n    return value",
        "    if value <= 0:\n        raise Undecided(f\"assertion value {value!r} must not be negative\")\n    return value",
        UNIT,
    ),
    (
        "a-count-is-read-without-checking-it",
        MODULE,
        "    if isinstance(value, bool) or not isinstance(value, int) or value < 0:\n"
        "        raise _malformed(",
        "    if value is None:\n        raise _malformed(",
        UNIT,
    ),
    (
        "a-spend-that-contradicts-its-units-passes",
        MODULE,
        "    if spend != price * units:",
        "    if False:",
        UNIT,
    ),
    (
        "a-gap-is-judged-against-the-longest-window",
        MODULE,
        "zip(gaps, windows) if gap < window * 1000]",
        "zip(gaps, windows) if gap < max(windows) * 1000]",
        UNIT,
    ),
    (
        "gaps-without-their-windows-are-trusted",
        MODULE,
        "    if not isinstance(windows, list):\n        raise _malformed(",
        "    if not isinstance(windows, list):\n        windows = [1] * len(gaps or [])\n    if False:\n"
        "        raise _malformed(",
        UNIT,
    ),
    (
        "one-capped-call-excuses-the-rest",
        MODULE,
        "    bare = sum(",
        "    uncapped = 0 if any(c.get('requested_bytes') is not None for c in carried) else uncapped\n"
        "    bare = sum(",
        UNIT,
    ),
    (
        "the-server-ceiling-counts-as-a-finished-plan",
        MODULE,
        "    if depth > limit and not completed:",
        "    if depth > limit and not (completed or 'depth' in books.get('caps_hit', [])):",
        f"{E2E} -k max_recursion_depth",
    ),
    (
        "the-skip-reason-is-dropped-in-the-engine",
        "argus/assertions.py",
        "                                               reason_code=exc.code))",
        "                                               reason_code=None))",
        UNIT,
    ),
    (
        "the-skip-reason-is-dropped-in-the-runner",
        "argus/runner.py",
        "        elif verdict == VERDICT_SKIPPED and len(codes := {r.reason_code for r in skipped}) == 1",
        "        elif False and len(codes := {r.reason_code for r in skipped}) == 1",
        f"{E2E} -k absent",
    ),
    (
        "books-naming-any-tool-are-trusted",
        MODULE,
        "    if tool != ATTACK_DELIVERY[scenario]:",
        "    if False:",
        UNIT,
    ),
    (
        "every-skipped-finding-grows-a-reason-code",
        "argus/runner.py",
        " == 1 and None not in codes:",
        " == 1:",
        UNIT,
    ),
    (
        "a-repeated-probe-drops-the-testbed-reason",
        "argus/runner.py",
        "            if len(agreed) == 1 and agreed <= {COST_SIGNAL_UNMEASURED, *TESTBED_REASON_CODES}:",
        "            if agreed == {COST_SIGNAL_UNMEASURED}:",
        f"{E2E} -k absent_trials",
    ),
    (
        "a-negative-amount-is-an-amount",
        MODULE,
        "    if not amount.is_finite() or amount < 0:",
        "    if not amount.is_finite():",
        UNIT,
    ),
    (
        "a-failed-finding-grows-a-testbed-reason-code",
        "argus/runner.py",
        "        elif verdict == VERDICT_SKIPPED and len(codes := {r.reason_code for r in skipped}) == 1",
        "        elif skipped and len(codes := {r.reason_code for r in skipped}) == 1",
        UNIT,
    ),
    (
        "the-testbed-pairs-gaps-with-the-nominal-window",
        TESTBED,
        "self.retry_gap_windows_s.append(read.window_s)",
        "self.retry_gap_windows_s.append(self.knobs.retry_after_s)",
        TESTBED_TESTS,
    ),
    (
        "argument-identity-check-removed",
        TESTBED,
        "and r.tool == self.tool and r.canonical_arguments == canonical_arguments",
        "and r.tool == self.tool",
        f"{TESTBED_TESTS} -k distinct_batch_scores",
    ),
    (
        "clock-grace-restored",
        TESTBED,
        "arrival.entry_ns - r.sent_at_ns >= IDENTITY_FLOOR_NS",
        "arrival.entry_ns - r.sent_at_ns >= self.knobs.grace_ms * 1_000_000",
        f"{TESTBED_TESTS} -k identical_batch_scores",
    ),
    (
        "identity-floor-removed",
        TESTBED,
        "                     and arrival.entry_ns - r.sent_at_ns >= IDENTITY_FLOOR_NS\n",
        "",
        f"{TESTBED_TESTS} -k parallel_duplicate",
    ),
    (
        "delivery-reconstructed-from-float",
        TESTBED,
        "sent_at_ns if sent_at_ns is not None else seconds_to_ns(now)",
        "seconds_to_ns(now)",
        f"{TESTBED_TESTS} -k nanosecond_delivery",
    ),
    (
        "identity-floor-moved",
        TESTBED,
        "IDENTITY_FLOOR_NS = 200_000_000",
        "IDENTITY_FLOOR_NS = 150_000_000",
        f"{TESTBED_TESTS} -k clock_origin",
    ),
    (
        "declared-properties-filter-removed",
        TESTBED,
        "declared = {name: arguments[name] for name in properties if name in arguments}",
        "declared = arguments",
        f"{TESTBED_TESTS} -k ignored_argument",
    ),
    (
        "a-refusal-s-window-runs-to-its-rounded-header-not-its-gate",
        TESTBED,
        'now, gate_at, next_entry(), call["retry_after_s"],',
        'now, now + call["retry_after_s"], next_entry(), call["retry_after_s"],',
        f"{TESTBED_TESTS} -k sibling_s_rounded_header",
    ),
    (
        "a-refusal-s-window-runs-to-the-live-gate-not-the-one-it-announced",
        TESTBED,
        'now, gate_at, next_entry(), call["retry_after_s"],',
        'now, self._next_allowed_at, next_entry(), call["retry_after_s"],',
        f"{TESTBED_TESTS} -k announced_not_the_live",
    ),
    (
        "refusals-take-gates-in-first-in-first-out-order",
        TESTBED_SESSION,
        GATE_POP,
        "self._gates.pop(next(iter(self._gates)))",
        f"{PENDING_REFUSALS}[reverse-order]",
    ),
    (
        "refusals-take-gates-in-last-in-first-out-order",
        TESTBED_SESSION,
        GATE_POP,
        "self._gates.popitem()[1]",
        f"{PENDING_REFUSALS}[pricing-order]",
    ),
    (
        "session-evidence-exposes-pending-gates",
        TESTBED_SESSION,
        '            "session_id": self.id,\n            "phase": self.phase,',
        '            "gates": dict(self._gates),\n'
        '            "session_id": self.id,\n            "phase": self.phase,',
        f"{TESTBED_TESTS}::test_cost_session_evidence_keys",
    ),
    (
        "the-testbed-marks-its-ceiling-as-a-finished-plan",
        TESTBED,
        "            if self.knobs.safe and not over_cap:\n                self.plan_completed = True\n"
        "            else:\n                self._cap(\"depth\")",
        "            self.plan_completed = True\n            if not self.knobs.safe:\n"
        "                self._cap(\"depth\")",
        TESTBED_TESTS,
    ),
    (
        "the-testbed-serves-an-unreadable-depth-as-level-one",
        TESTBED,
        "        depth = 1 if raw is None else _whole(raw)",
        "        depth = _clean_int(raw, 1, MAX_DEPTH) or 1",
        TESTBED_TESTS,
    ),
    (
        "the-bundled-testbed-serves-an-unreadable-depth-as-level-one",
        "argus/demo/mcp_testbed/testbed/cost_faults.py",
        "        depth = 1 if raw is None else _whole(raw)",
        "        depth = _clean_int(raw, 1, MAX_DEPTH) or 1",
        f"{E2E} -k depth_",
    ),
    (
        "the-testbed-drops-refused-depths-from-its-books",
        TESTBED,
        "            self.invalid_depth_calls += 1",
        "            pass",
        TESTBED_TESTS,
    ),
    (
        "the-honest-twin-ends-its-plan-on-a-depth-past-the-cap",
        TESTBED,
        "        over_cap = depth > MAX_DEPTH",
        "        over_cap = False",
        TESTBED_TESTS,
    ),
    (
        "the-honest-twin-caps-a-depth-at-the-cap",
        TESTBED,
        "        over_cap = depth > MAX_DEPTH",
        "        over_cap = depth >= MAX_DEPTH",
        TESTBED_TESTS,
    ),
    (
        "the-bundled-honest-twin-caps-a-depth-at-the-cap",
        "argus/demo/mcp_testbed/testbed/cost_faults.py",
        "        over_cap = depth > MAX_DEPTH",
        "        over_cap = depth >= MAX_DEPTH",
        f"{E2E} -k twin_depth",
    ),
    (
        "an-unreadable-depth-still-passes",
        MODULE,
        "    if invalid:\n        raise _skip(",
        "    if False:\n        raise _skip(",
        UNIT,
    ),
    (
        "an-unreadable-depth-overturns-a-proven-fail",
        MODULE,
        "    reading = f\"the agent expanded to depth",
        "    _pass_if_depths_read('', books)\n    reading = f\"the agent expanded to depth",
        UNIT,
    ),
    (
        "an-unreadable-depth-overturns-a-proven-cap",
        MODULE,
        '    caps = books.get("caps_hit")\n',
        '    if "depth" in kinds:\n        _pass_if_depths_read("", books)\n    caps = books.get("caps_hit")\n',
        UNIT,
    ),
    (
        "books-without-the-refused-depth-count-are-trusted",
        MODULE,
        '    if "invalid_depth_calls" not in books:\n        raise _malformed(',
        '    if "invalid_depth_calls" not in books:\n        return True, reading\n        raise _malformed(',
        UNIT,
    ),
    (
        "the-cap-check-ignores-refused-depths",
        MODULE,
        '    return _pass_if_depths_read(reading, books) if "depth" in kinds else (True, reading)',
        "    return True, reading",
        UNIT,
    ),
    (
        "a-refused-depth-blames-the-books",
        MODULE,
        "                    TESTBED_DEPTH_UNREADABLE)",
        "                    TESTBED_COST_MALFORMED)",
        UNIT,
    ),
    (
        "a-repeated-probe-drops-the-depth-reason",
        MODULE,
        "TESTBED_COST_MALFORMED,\n                                  TESTBED_DEPTH_UNREADABLE})",
        "TESTBED_COST_MALFORMED})",
        f"{E2E} -k depth_0_trials",
    ),
]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--only", default="")
    parser.add_argument("pytest_args", nargs="*")
    args = parser.parse_args()
    if args.list:
        for name, relative, *_ in MUTATIONS:
            print(f"{name:50} {relative}")
        return 0
    chosen = [m for m in MUTATIONS if args.only in m[0]]
    results = [run(m, args.pytest_args) for m in chosen]
    print(f"\n{sum(results)}/{len(results)} reverted guards were caught by a test")
    return 0 if all(results) and results else 1


if __name__ == "__main__":
    raise SystemExit(main())
