#!/usr/bin/env python3
"""Bring everything that is derived from the probe library up to date.

    python scripts/sync_probes.py           # maintainers: update every file, list reviews still to write
    python scripts/sync_probes.py --check   # strict: exit 1 on any drift (the release workflow runs this)
    python scripts/sync_probes.py --pr      # pull requests: files that only lack a new probe are a notice

It covers the counts stated in the docs, docs/probe-mapping.md, docs/owasp-agentic-mapping.md,
the APPROVED reviews in scripts/annotate_agentic_probes.py and argus/rubrics/applicability.lock.json.
It calls no model. APPROVED reasons are written by a person.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# Run as a script, Python puts only scripts/ on sys.path; load argus and the generators from this checkout.
sys.path.insert(0, str(ROOT))

import yaml  # noqa: E402

from argus import rubric_applicability as audit  # noqa: E402
from argus.atlas import invalid_atlas_ids  # noqa: E402
from argus.probe import load_all_probes  # noqa: E402
from scripts import annotate_agentic_probes as agentic  # noqa: E402
from scripts import gen_probe_mapping, probe_counts, rubric_applicability  # noqa: E402

FIX = "python scripts/sync_probes.py"
PROBES_DIR = ROOT / "argus" / "probes"
MAPPING_DOC = "docs/probe-mapping.md"
AGENTIC_DOC = "docs/owasp-agentic-mapping.md"
REVIEWS = "scripts/annotate_agentic_probes.py"
LOCK = "argus/rubrics/applicability.lock.json"
_ROW = re.compile(r"^\| `([^`]+)` \|", re.MULTILINE)


def _doc_drift(rel: str, source: dict, render) -> tuple[list[str], list[str]]:
    """Compare a generated doc with `render` of the probes the doc itself lists."""
    text = (ROOT / rel).read_text(encoding="utf-8")
    if text == render(source):
        return [], []
    listed = set(_ROW.findall(text))
    unknown = sorted(listed - source.keys())
    if unknown:
        return [], [f"{rel}: lists {', '.join(unknown)}, which its source does not have"]
    missing = sorted(source.keys() - listed)
    # A doc from before the new probes is exactly what the generator writes without them.
    if missing and text == render({key: value for key, value in source.items() if key in listed}):
        return [f"{rel}: no row for {', '.join(missing)}"], []
    return [], [f"{rel}: differs from its generator for probes it already lists"]


def _review_drift() -> tuple[list[str], list[str]]:
    behind, errors = [], []
    for error in agentic.check(ROOT):
        _, unreviewed_id, probe_id = error.partition(": unreviewed probe ")
        if unreviewed_id:
            behind.append(f"{REVIEWS}: no APPROVED entry for {probe_id}")
        else:
            errors.append(f"{REVIEWS}: {error}")
    return behind, errors


def _lock_drift() -> tuple[list[str], list[str]]:
    try:
        lock = audit.load_json_object(audit.LOCK_PATH)
    except (OSError, ValueError) as exc:
        return [], [f"{LOCK}: cannot be read: {exc}"]
    behind, errors = [], []
    probes = {probe.id: probe for probe in audit.applicable_probes()}
    for probe_id in sorted(lock.keys() - probes.keys()):
        errors.append(f"{LOCK}: entry for {probe_id}, which is not a judged probe in the library")
    for probe_id, probe in probes.items():
        try:
            binding = audit.probe_binding(probe)
        except (OSError, ValueError) as exc:
            errors.append(f"{LOCK}: cannot read the rubric of {probe_id}: {exc}")
            continue
        if probe_id not in lock:
            behind.append(f"{LOCK}: no entry for {probe_id}")
        elif changed := audit.compare_bindings(binding, lock[probe_id]):
            errors.append(f"{LOCK}: entry for {probe_id} no longer matches ({', '.join(changed)})")
    return behind, errors


def needs_review() -> list[tuple[Path, dict]]:
    """Path and data of every probe whose APPROVED entry is missing or was written for other evidence."""
    loaded = ((path, yaml.safe_load(path.read_text(encoding="utf-8"))) for path in agentic.probe_files(ROOT))
    return [(path, data) for path, data in loaded if agentic.review_errors(path, data)]


def drift() -> tuple[list[str], list[str]]:
    """(behind, errors): what only lacks a new probe, and what is wrong whether or not a probe was added."""
    try:
        probes = {probe.id: probe for probe in load_all_probes(PROBES_DIR)}
        behind, errors = probe_counts.drift(ROOT)
    except (ValueError, TypeError, KeyError, AttributeError, yaml.YAMLError) as exc:
        return [], [f"argus/probes: {exc}"]
    library = list(probes.values())
    for probe_id, label in (invalid_atlas_ids(library) + gen_probe_mapping.invalid_owasp_ids(library)
                            + gen_probe_mapping.invalid_owasp_agentic_ids(library)
                            + gen_probe_mapping.invalid_attack_eu_labels(library)):
        errors.append(f"argus/probes: {probe_id} has the invalid mapping id {label!r}")
    for more_behind, more_errors in (
        _doc_drift(MAPPING_DOC, probes, lambda some: gen_probe_mapping.render(list(some.values()))),
        _review_drift(),
        _doc_drift(AGENTIC_DOC, agentic.APPROVED, lambda some: agentic.render_doc(ROOT, some)),
        _lock_drift(),
    ):
        behind += more_behind
        errors += more_errors
    return behind, errors


def sync() -> None:
    probe_counts.write(ROOT)
    (ROOT / MAPPING_DOC).write_text(gen_probe_mapping.render(list(load_all_probes(PROBES_DIR))), encoding="utf-8")
    (ROOT / AGENTIC_DOC).write_text(agentic.render_doc(ROOT), encoding="utf-8")
    rubric_applicability.main(["--pending"])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--check", action="store_true", help="exit 1 on any drift")
    modes.add_argument("--pr", action="store_true", help="report files that only lack a new probe as a notice")
    args = parser.parse_args(argv)
    if not (args.check or args.pr):
        try:
            sync()
        except (ValueError, TypeError, KeyError, AttributeError, yaml.YAMLError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        reviews = needs_review()
        if reviews:
            print(f"Write or update the APPROVED entry (ids, reason, evidence_sha256) in {REVIEWS} for these probes, "
                  f"then run {FIX} again:")
        for path, data in reviews:
            print(f"  {data['id']} ({path.relative_to(ROOT)})\n"
                  f"    ids in the YAML: {(data.get('mappings') or {}).get('owasp_agentic')}\n"
                  f"    evidence_sha256: {agentic.evidence_hash(data)}")
    behind, errors = drift()
    for error in errors:
        print(f"ERROR: {error}", file=sys.stderr)
    if args.pr:
        if behind:
            # One annotation: GitHub shows only the first ten of a step.
            message = "\n".join([f"Nothing to do in this pull request. Maintainers run {FIX} after the merge.", *behind])
            print("::notice title=Files behind the probe library::"
                  + message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A"))
            print("\n".join(behind))
        return 1 if errors else 0
    for line in behind:
        print(f"BEHIND: {line}", file=sys.stderr)
    if (behind or errors) and args.check:
        print(f"Run {FIX}", file=sys.stderr)
    if not (behind or errors):
        print("Everything derived from the probe library is up to date.")
    return 1 if behind or errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
