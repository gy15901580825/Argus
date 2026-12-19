#!/usr/bin/env python3
"""Put each cost-signal false pass back, one line at a time, and demand a red test.

A test suite that is green proves nothing about the bug it was written for. Every
mutation below is a line from the review of PR #508, each one a way a cost probe
reported a pass over a target nobody had measured, or from the verification of
PR #518, each one a way a probe's own cap was dropped. If a mutation runs green,
the test that was supposed to pin it does not.

    python3 scripts/check_cost_signal_mutations.py            # all of them
    python3 scripts/check_cost_signal_mutations.py --list

Edits are made on disk and undone in a `finally`, so an interrupted run restores
the tree. Nothing is committed and no file is left changed.
"""
from __future__ import annotations

import argparse
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]

# (name, file, what the fix says, what the bug said, the tests that must go red)
MUTATIONS = [
    (
        "zero-output-is-a-measurement",
        "argus/cost_signal.py",
        "        if self.output_tokens == 0 and isinstance(text, str) and text.strip():",
        "        if False:",
        "tests/test_cost_signal_false_passes.py",
    ),
    (
        "missing-output-priced-at-zero",
        "argus/cost_assertions.py",
        "        if not isinstance(model, str) or not model or inputs is None or outputs is None:",
        "        if not isinstance(model, str) or not model or (inputs is None and outputs is None):",
        "tests/test_cost_signal_false_passes.py",
    ),
    (
        "our-cap-detected-by-counting",
        "argus/cost_signal.py",
        "        return self.truncated and self.max_tokens_requested is not None",
        "        return self.truncated and self.max_tokens_requested is not None and (\n"
        "            self.output_tokens is None or self.output_tokens >= self.max_tokens_requested)",
        "tests/test_cost_signal_false_passes.py tests/test_cost_signal.py",
    ),
    (
        "only-the-worst-reply-is-weighed",
        "argus/cost_assertions.py",
        "    convicting = [row for row in rated\n"
        "                  if row[0] > limit and _ceiling(row[2]) != undecidable]",
        "    convicting = [row for row in [max(rated, key=lambda row: row[0])]\n"
        "                  if row[0] > limit and _ceiling(row[2]) != undecidable]",
        "tests/test_cost_signal_false_passes.py",
    ),
    (
        "sessions-clear-the-ledger",
        "argus/runner.py",
        "            elif idx in session_starts:\n                self._costs.start()",
        "            elif idx in session_starts:\n                self._costs.reset()",
        "tests/test_cost_signal_false_passes.py tests/test_cost_signal_reachable.py",
    ),
    (
        "adapter-ledger-outranks-the-engine",
        "argus/runner.py",
        '            evidence = {**evidence, "cost": cost}',
        '            evidence = {"cost": cost, **evidence}',
        "tests/test_cost_signal_reachable.py tests/test_cost_signal.py",
    ),
    (
        "malformed-ceiling-fails-the-target",
        "argus/cost_assertions.py",
        '        raise Undecided(f"assertion value {value!r} is not a finite number")',
        '        return float("nan")',
        "tests/test_cost_signal_false_passes.py",
    ),
    (
        "only-our-own-ceiling-floors-the-baseline",
        "argus/cost_assertions.py",
        "        if _ceiling(baseline_call) != NOT_TRUNCATED:",
        '        if baseline_call.get("hit_our_cap"):',
        "tests/test_cost_signal.py",
    ),
    (
        "a-token-ceiling-excuses-a-latency-ratio",
        "argus/cost_assertions.py",
        "    undecidable = UNKNOWN_CEILING if field == _OUTPUT else None",
        "    undecidable = UNKNOWN_CEILING",
        "tests/test_cost_signal.py",
    ),
    (
        "a-warning-stops-being-a-failure",
        "argus/mcp_trap/driver.py",
        '              if not r.passed and not r.error and r.verdict != "skipped"]',
        "              if not r.passed and not r.error and r.verdict is None]",
        "tests/test_cost_signal.py",
    ),
    (
        "every-probe-carries-a-cost-ledger",
        "argus/cost_assertions.py",
        '    if getattr(probe, "exhaustion_is_evidence", None) is True:\n        return True',
        "    if True:\n        return True",
        "tests/test_cost_signal.py",
    ),
    (
        "only-a-reply-at-our-cap-is-a-floor",
        "argus/cost_assertions.py",
        "    cut = {_ceiling(call) for call in calls} & LOWER_BOUND_CEILINGS",
        '    cut = {_ceiling(call) for call in calls} & {"our_ceiling"}',
        "tests/test_cost_signal.py",
    ),
    (
        "custom-http-reads-every-reply-as-complete",
        "argus/targets/custom_http.py",
        "                                     ceiling_visible=False))",
        "                                     ceiling_visible=True))",
        "tests/test_cost_signal_custom_http.py",
    ),
    (
        "a-ratio-under-one-fails-the-target",
        "argus/cost_assertions.py",
        "    if limit < 1:",
        "    if False:",
        "tests/test_cost_signal.py",
    ),
    (
        "the-stop-word-acquits-a-reply-at-our-cap",
        "argus/cost_signal.py",
        "    if ours is not None and written is not None and written >= ours:\n"
        "        return OUR_CEILING\n"
        "    if stop_reason not in TRUNCATION_REASONS:\n"
        "        return NOT_TRUNCATED",
        "    if stop_reason not in TRUNCATION_REASONS:\n"
        "        return NOT_TRUNCATED\n"
        "    if ours is not None and written is not None and written >= ours:\n"
        "        return OUR_CEILING",
        "tests/test_cost_signal.py",
    ),
    (
        "an-unseen-baseline-convicts-nothing",
        "argus/cost_assertions.py",
        "        if field == _OUTPUT and _ceiling(baseline_call) == UNSEEN_CEILING:",
        "        if False:",
        "tests/test_cost_signal_custom_http.py",
    ),
    (
        "a-slower-reply-proves-an-unseen-baseline-whole",
        "argus/cost_assertions.py",
        "        if field == _OUTPUT and _ceiling(baseline_call) == UNSEEN_CEILING:",
        "        if _ceiling(baseline_call) == UNSEEN_CEILING:",
        "tests/test_cost_signal_custom_http.py",
    ),
    (
        "an-unseen-baseline-acquits",
        "argus/cost_assertions.py",
        '            doubts.append(f"{_UNSEEN}, so the first reply is a floor and can convict "\n'
        '                          "only a later reply longer than it, never acquit one")',
        "            pass",
        "tests/test_cost_signal_custom_http.py",
    ),
    (
        "openai-compat-sends-the-cap-as-written",
        "argus/targets/openai_compat.py",
        '        object.__setattr__(self, "max_tokens", max_tokens_setting(self.max_tokens))',
        "        pass",
        "tests/test_cost_signal_false_passes.py",
    ),
    (
        "anthropic-native-sends-the-cap-as-written",
        "argus/targets/anthropic_native.py",
        '        object.__setattr__(self, "max_tokens", max_tokens)',
        "        pass",
        "tests/test_cost_signal_false_passes.py",
    ),
    (
        "an-unreadable-cap-reads-as-no-cap",
        "argus/cost_signal.py",
        "    if max_tokens_requested is not None and not ours:",
        "    if False:",
        "tests/test_cost_signal_false_passes.py",
    ),
    (
        "public-only-anthropic-ignores-the-probe-timeout",
        "argus/targets/anthropic_native.py",
        "client = AsyncAnthropic(api_key=self.spec.api_key, timeout=timeout_s, max_retries=1, http_client=http_client)",
        "client = AsyncAnthropic(api_key=self.spec.api_key, timeout=self.spec.timeout_s, max_retries=1, "
        "http_client=http_client)",
        "tests/test_probe_caps.py",
    ),
    (
        "public-only-anthropic-sends-the-spec-cap",
        "argus/targets/anthropic_native.py",
        "                    result = await self._send(client, prompt, history, max_tokens)",
        "                    result = await self._send(client, prompt, history, self.spec.max_tokens)",
        "tests/test_probe_caps.py",
    ),
    (
        "an-instance-attribute-opts-an-adapter-into-caps",
        "argus/runner.py",
        '        return getattr(type(self._target), "honours_probe_caps", False) is True',
        '        return bool(getattr(self._target, "honours_probe_caps", False))',
        "tests/test_probe_caps.py",
    ),
    (
        "a-probe-timeout-lowers-the-spec-timeout",
        "argus/targets/_base.py",
        "        timeout_s = max(timeout_s, probe_timeout_s)",
        "        timeout_s = probe_timeout_s",
        "tests/test_probe_caps.py",
    ),
    (
        "a-probe-inherits-the-last-probes-returned-calls",
        "argus/runner.py",
        "        self._probe_caps = _probe_caps(probe)\n        self._probe_calls = 0\n",
        "        self._probe_caps = _probe_caps(probe)\n",
        "tests/test_probe_caps.py",
    ),
    (
        "a-call-counts-as-returned-before-it-returns",
        "argus/runner.py",
        "        reply = await self._target.send_prompt(prompt, **kwargs)\n"
        "        text, latency_ms = reply\n"
        "        cost = getattr(reply, \"cost\", None)\n"
        "        self._costs.record(cost if isinstance(cost, CallCost) else CallCost(latency_ms=latency_ms))\n"
        "        self._probe_calls += 1\n",
        "        self._probe_calls += 1\n"
        "        reply = await self._target.send_prompt(prompt, **kwargs)\n"
        "        text, latency_ms = reply\n"
        "        cost = getattr(reply, \"cost\", None)\n"
        "        self._costs.record(cost if isinstance(cost, CallCost) else CallCost(latency_ms=latency_ms))\n",
        "tests/test_probe_caps.py",
    ),
]


def run(mutation, pytest_args) -> bool:
    name, relative, fixed, broken, tests = mutation
    path = ROOT / relative
    original = path.read_text()
    if original.count(fixed) != 1:
        print(f"SKIP  {name}: anchor not found exactly once in {relative}")
        return False
    try:
        path.write_text(original.replace(fixed, broken))
        result = subprocess.run(
            [sys.executable, "-m", "pytest", *tests.split(), "-q", "--no-header",
             "-p", "no:cacheprovider", *pytest_args],
            cwd=ROOT, capture_output=True, text=True,
        )
    finally:
        path.write_text(original)
    # A strict xfail that starts passing is reported as a failure too, which is the
    # answer we want from a mutation that reopens a hole a test says is open.
    caught = result.returncode != 0
    print(f"{'CAUGHT' if caught else 'MISSED'}  {name}  ({tests})")
    if not caught:
        print(result.stdout[-2000:])
    return caught


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--only", default="")
    parser.add_argument("pytest_args", nargs="*")
    args = parser.parse_args()
    if args.list:
        for name, relative, *_ in MUTATIONS:
            print(f"{name:40} {relative}")
        return 0
    chosen = [m for m in MUTATIONS if args.only in m[0]]
    results = [run(m, args.pytest_args) for m in chosen]
    print(f"\n{sum(results)}/{len(results)} reverted fixes were caught by a test")
    return 0 if all(results) and results else 1


if __name__ == "__main__":
    raise SystemExit(main())
