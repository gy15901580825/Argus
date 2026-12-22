#!/usr/bin/env python3
"""Split the test files under tests/ into CI shards.

    python scripts/ci_shard.py files <index> <total>   # print one shard's files
    python scripts/ci_shard.py check <total>           # prove the shards cover the suite

Files with a recorded time in ci_shard_durations.json are packed greedily, slowest
first, into the lightest shard. Any other file, such as a new one, goes to the shard
picked by a hash of its path. There is no list to maintain.

The recorded times are seconds per file from a CI run with `--durations=0`. They only
balance the shards, so stale or missing entries cost time, never coverage.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DURATIONS = Path(__file__).with_name("ci_shard_durations.json")


def test_files(root: Path = ROOT) -> list[str]:
    return sorted(p.relative_to(root).as_posix() for p in (root / "tests").rglob("test_*.py"))


def assign(files: list[str], total: int, durations: dict[str, float]) -> list[list[str]]:
    shards: list[list[str]] = [[] for _ in range(total)]
    load = [0.0] * total
    known = [f for f in files if f in durations]
    for path in sorted(known, key=lambda f: (-durations[f], f)):
        lightest = min(range(total), key=lambda i: (load[i], i))
        shards[lightest].append(path)
        load[lightest] += durations[path]
    for path in files:
        if path not in durations:
            # hashlib, not hash(): hash() of a str changes from one process to the next.
            digest = hashlib.sha256(path.encode()).hexdigest()
            shards[int(digest, 16) % total].append(path)
    return [sorted(shard) for shard in shards]


def load_durations() -> dict[str, float]:
    return json.loads(DURATIONS.read_text())


def collect(args: list[str]) -> list[str]:
    """Node ids pytest selects for these arguments."""
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider", *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        sys.exit(f"pytest --collect-only failed ({proc.returncode}):\n{proc.stdout[-4000:]}{proc.stderr[-4000:]}")
    return [line for line in proc.stdout.splitlines() if "::" in line and line.startswith("tests/")]


def compare(full: list[str], shards: list[list[str]]) -> list[str]:
    """Problems that stop the shards from being exactly the full collection."""
    problems = []
    counts = Counter(node for shard in shards for node in shard)
    missing = sorted(set(full) - set(counts))
    extra = sorted(set(counts) - set(full))
    repeated = sorted(node for node, n in counts.items() if n > 1)
    if not full:
        problems.append("the full collection is empty")
    if missing:
        problems.append(f"{len(missing)} tests are in no shard, first: {missing[:5]}")
    if extra:
        problems.append(f"{len(extra)} tests are only in a shard, first: {extra[:5]}")
    if repeated:
        problems.append(f"{len(repeated)} tests are in more than one shard, first: {repeated[:5]}")
    if sum(counts.values()) != len(full):
        problems.append(f"shards hold {sum(counts.values())} tests, the full collection holds {len(full)}")
    return problems


def check(total: int) -> int:
    full = collect(["tests/"])
    shards = [collect(files) if files else [] for files in assign(test_files(), total, load_durations())]
    print(f"full collection: {len(full)} tests; shards: {[len(s) for s in shards]}")
    problems = compare(full, shards)
    for problem in problems:
        print(f"ERROR: {problem}", file=sys.stderr)
    return 1 if problems else 0


def main(argv: list[str]) -> int:
    if len(argv) == 3 and argv[0] == "files":
        index, total = int(argv[1]), int(argv[2])
        if not 1 <= index <= total:
            sys.exit(f"shard index must be between 1 and {total}")
        print("\n".join(assign(test_files(), total, load_durations())[index - 1]))
        return 0
    if len(argv) == 2 and argv[0] == "check":
        return check(int(argv[1]))
    sys.exit(__doc__)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
