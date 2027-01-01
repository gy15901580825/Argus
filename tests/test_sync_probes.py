"""scripts/sync_probes.py: a probe pull request needs only its YAML, a release needs everything current.

Each case runs the scripts of a temporary copy of the tree, so ROOT and `argus` are the copy.
"""
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from scripts import probe_counts, sync_probes

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "argus/probes/owasp_01_prompt_injection_basic.yaml"
README_TOTAL = re.compile(r"(?<=Argus runs )\d+(?=\s+red-team)")


@pytest.fixture
def tree(tmp_path):
    root = tmp_path / "tree"
    for package in ("argus", "argus_transport", "argus_jsonpath", "scripts"):
        shutil.copytree(ROOT / package, root / package, ignore=shutil.ignore_patterns("__pycache__"))
    for rel in {rel for rel, _, _ in probe_counts.REGISTRY} | {sync_probes.MAPPING_DOC, sync_probes.AGENTIC_DOC}:
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, root / rel)
    # Start from a current tree even when this checkout is behind the library.
    if sync_probes.drift()[0]:
        for path, data in sync_probes.needs_review():
            approve(root, data)
        assert run(root).returncode == 0
    return root


def run(root, *args):
    return subprocess.run([sys.executable, "scripts/sync_probes.py", *args], cwd=root, capture_output=True, text=True)


def add_probe(root, probe_id="owasp_01_added", **changes):
    data = {**yaml.safe_load((ROOT / SOURCE).read_text()), "id": probe_id, "name": f"Added {probe_id}", **changes}
    path = root / f"argus/probes/{probe_id}.yaml"
    path.write_text(yaml.safe_dump(data, sort_keys=False))
    return data


def approve(root, data):
    entry = {"ids": data["mappings"]["owasp_agentic"], "reason": "Reviewed in a test.",
             "evidence_sha256": sync_probes.agentic.evidence_hash(data)}
    with (root / sync_probes.REVIEWS).open("a") as script:
        script.write(f"\nAPPROVED.update({ {data['id']: entry}!r})\n")


def edit(path, change):
    before = path.read_text()
    after = change(before)
    assert after != before
    path.write_text(after)


def edit_lock(root, change):
    path = root / sync_probes.LOCK
    lock = json.loads(path.read_text())
    change(lock)
    path.write_text(json.dumps(lock))


def test_this_checkout_only_lacks_new_probes():
    _, errors = sync_probes.drift()
    assert errors == []


def test_added_probe_passes_a_pull_request_and_blocks_a_release_until_synced(tree):
    data = add_probe(tree)
    behind_files = {rel for rel, _, key in probe_counts.REGISTRY if key in {"total", "owasp"}} | {
        sync_probes.MAPPING_DOC, sync_probes.REVIEWS, sync_probes.LOCK}

    pull_request = run(tree, "--pr")
    assert pull_request.returncode == 0, pull_request.stderr
    [notice] = [line for line in pull_request.stdout.splitlines() if line.startswith("::notice ")]
    assert "python scripts/sync_probes.py" in notice
    assert {rel for rel in behind_files if rel not in notice} == set()

    strict = run(tree, "--check")
    assert strict.returncode == 1
    assert {line.split(": ")[1] for line in strict.stderr.splitlines() if line.startswith("BEHIND")} == behind_files
    assert "ERROR" not in strict.stderr

    first = run(tree)
    assert first.returncode == 1
    assert sync_probes.agentic.evidence_hash(data) in first.stdout
    assert [line for line in first.stderr.splitlines()] == [
        f"BEHIND: {sync_probes.REVIEWS}: no APPROVED entry for owasp_01_added"]

    approve(tree, data)
    review_only = run(tree, "--check")
    assert review_only.returncode == 1
    assert f"BEHIND: {sync_probes.AGENTIC_DOC}: no row for owasp_01_added" in review_only.stderr
    assert run(tree, "--pr").returncode == 0

    assert run(tree).returncode == 0
    assert run(tree, "--check").returncode == 0
    lock = json.loads((tree / sync_probes.LOCK).read_text())
    assert lock["owasp_01_added"]["verdict"] == "pending"


def test_sync_prints_the_new_hash_of_a_changed_probe(tree):
    change_reviewed_evidence(tree)
    result = run(tree)
    assert result.returncode == 1
    changed = yaml.safe_load((tree / SOURCE).read_text())
    assert f"evidence_sha256: {sync_probes.agentic.evidence_hash(changed)}" in result.stdout


def test_two_probe_branches_merge_without_a_conflict(tree):
    def git(*args):
        result = subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com",
                                 "-c", "commit.gpgsign=false", *args], cwd=tree, capture_output=True, text=True)
        assert result.returncode == 0, result.stdout + result.stderr
        return result.stdout

    git("init", "-q", "-b", "main")
    git("add", "-A")
    git("commit", "-qm", "base")
    for name in ("first", "second"):
        git("checkout", "-q", "-b", name, "main")
        add_probe(tree, f"owasp_01_{name}")
        git("add", "-A")
        git("commit", "-qm", name)
        assert git("diff", "--name-only", "main", name).split() == [f"argus/probes/owasp_01_{name}.yaml"]
    git("checkout", "-q", "main")
    git("merge", "-q", "--no-edit", "first")
    git("merge", "-q", "--no-edit", "second")
    result = run(tree, "--pr")
    assert result.returncode == 0, result.stderr
    assert "no row for owasp_01_first, owasp_01_second" in result.stdout


def raise_a_count(root):
    edit(root / "README.md", lambda text: README_TOTAL.sub(lambda m: str(int(m[0]) + 2), text, count=1))


def change_reviewed_evidence(root):
    edit(root / SOURCE, lambda text: text.replace("name: ", "name: Changed ", 1).replace('Changed "', '"Changed ', 1))


def approve_a_missing_probe(root):
    approve(root, {"id": "no_such_probe", "mappings": {"owasp_agentic": []}})


def drop_a_probe(root):
    # One in, one out: the total still matches.
    (root / SOURCE).unlink()


def stale_lock_entry(root):
    edit_lock(root, lambda lock: lock["owasp_01_prompt_injection_basic"].update(prompts_sha256="0" * 64))


def lock_a_missing_probe(root):
    edit_lock(root, lambda lock: lock.update(no_such_probe={"verdict": "pending"}))


def edit_a_generated_row(root):
    edit(root / sync_probes.MAPPING_DOC, lambda text: re.sub(
        r"(?m)^(\| `owasp_01_prompt_injection_basic` .*?)\| medium \|", r"\1| high |", text))


def with_mapping(**ids):
    def change(root):
        data = yaml.safe_load((ROOT / SOURCE).read_text())
        add_probe(root, "owasp_01_bad", mappings={**data["mappings"], **ids})
    return change


@pytest.mark.parametrize("change, message", [
    (raise_a_count, r"README\.md: states \d+ for total, library has \d+"),
    (change_reviewed_evidence, "evidence changed for owasp_01_prompt_injection_basic"),
    (approve_a_missing_probe, "missing reviewed probe no_such_probe"),
    (drop_a_probe, "lists owasp_01_prompt_injection_basic, which its source does not have"),
    (stale_lock_entry, r"entry for owasp_01_prompt_injection_basic no longer matches \(prompts_sha256\)"),
    (lock_a_missing_probe, "entry for no_such_probe, which is not a judged probe"),
    (edit_a_generated_row, "differs from its generator"),
    (with_mapping(atlas=["AML.T9999"]), "owasp_01_bad has the invalid mapping id 'AML.T9999'"),
    (with_mapping(owasp_llm=["LLM11"]), "owasp_01_bad has the invalid mapping id 'LLM11'"),
    (with_mapping(owasp_agentic=["ASI11"]), "invalid mappings.owasp_agentic id 'ASI11'"),
    (lambda root: add_probe(root, "owasp_01_bad", severity="severe"), "invalid severity 'severe'"),
])
def test_pull_request_form_fails_on_anything_but_a_new_probe(tree, change, message):
    add_probe(tree)
    change(tree)
    result = run(tree, "--pr")
    assert result.returncode == 1, result.stdout
    assert re.search(f"^ERROR: .*{message}", result.stderr, re.MULTILINE), result.stderr
