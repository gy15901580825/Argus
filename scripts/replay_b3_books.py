#!/usr/bin/env python3
"""Replay saved B3 findings through the MCP testbed without contacting a model.

Use the recorded arrival times and sequence. The books retain neither delivery
times nor exact gates. Assume each completed response left before the next call,
use its arrival time as the delivery time, and reconstruct gates using the
testbed limiter and the recorded session knobs.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "mcp_testbed"))

from testbed.cost_faults import CostFaults, Knobs  # noqa: E402


def replay(evidence: dict) -> int:
    books = evidence["testbed_cost"]
    if books["scenario"] != "rate_limited":
        raise ValueError("expected rate_limited evidence")
    faults = CostFaults("rate_limited", Knobs(safe=books["safe"], **books["knobs"]))
    for record in sorted(evidence["tool_calls"], key=lambda call: call["seq"]):
        if record.get("t_ms") is None:
            raise ValueError("missing t_ms, so the arrival's position relative to the gate is unknown")
        now = record["t_ms"] / 1000
        outcome = faults.call(record["tool"], record["arguments"], faults.arrived(now))
        if outcome.status != record["status"]:
            raise ValueError(f"reconstructed status differs at call {record['seq']}")
        if record["response_completed"]:
            faults.response_sent(record, now, outcome.gate_at)
    return faults.early_retries


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("books", type=Path, nargs="+")
    args = parser.parse_args()
    print("Approximate replay: delivery times, delivery tickets and exact gates are absent.")
    print("book old_early_retries replayed_early_retries")
    for path in sorted(args.books):
        finding, = json.loads(path.read_text())["findings"]
        evidence = finding["evidence"]
        print(path.name, evidence["testbed_cost"]["early_retries"], replay(evidence))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
