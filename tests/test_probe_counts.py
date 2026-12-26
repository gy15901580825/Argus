"""Every probe count stated in the docs matches the library (scripts/probe_counts.py)."""
import importlib.util
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_SPEC = importlib.util.spec_from_file_location("probe_counts", ROOT / "scripts" / "probe_counts.py")
probe_counts = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(probe_counts)


def test_stated_counts_match_the_library():
    # A count may trail the library by probes added since the last scripts/sync_probes.py.
    _, errors = probe_counts.drift()
    assert errors == [], "\n".join([*errors, probe_counts.FIX])


def test_families_cover_every_probe_once():
    counts = probe_counts.counts()
    parts = [n for key, n in counts.items() if key != "total" and key != "mcp_abuse"]
    assert sum(parts) == counts["total"]


def test_every_file_is_counted_and_no_stated_family_is_empty():
    counts = probe_counts.counts()
    assert counts["total"] == len(list((ROOT / "argus/probes").rglob("*.yaml")))
    assert [key for _, _, key in probe_counts.REGISTRY if not counts.get(key)] == []


@pytest.fixture
def copy_root(tmp_path):
    for rel in {rel for rel, _, _ in probe_counts.REGISTRY}:
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, tmp_path / rel)
    probe_counts.write(tmp_path, ROOT / "argus" / "probes")
    return tmp_path


def _check(root):
    return probe_counts.check(root, ROOT / "argus" / "probes")


def test_check_catches_a_drifted_count_and_write_fixes_it(copy_root):
    total = probe_counts.counts()["total"]
    citation = copy_root / "CITATION.cff"
    citation.write_text(citation.read_text().replace(f"runs {total} red-team", f"runs {total - 1} red-team"))
    errors = _check(copy_root)
    assert any(e.startswith(f"CITATION.cff: states {total - 1} for total") for e in errors), errors
    assert probe_counts.write(copy_root, ROOT / "argus" / "probes") == ["CITATION.cff"]
    assert _check(copy_root) == []
    assert probe_counts.write(copy_root, ROOT / "argus" / "probes") == []


def test_check_catches_an_unregistered_stale_total(copy_root):
    total = probe_counts.counts()["total"]
    readme = copy_root / "README.md"
    readme.write_text(readme.read_text() + f"\nArgus now has {total - 1} bundled probes.\n")
    assert _check(copy_root) == [f"README.md: stale total '{total - 1} bundled probes', library has {total}"]


def test_check_reports_a_reworded_site(copy_root):
    cheatsheet = copy_root / "docs/onboarding/probe-id-cheatsheet.md"
    cheatsheet.write_text(cheatsheet.read_text().replace("Argus ships", "Argus includes"))
    errors = _check(copy_root)
    assert any(e.startswith("docs/onboarding/probe-id-cheatsheet.md: expected one match") for e in errors), errors
    with pytest.raises(ValueError, match="expected one match"):
        probe_counts.write(copy_root, ROOT / "argus" / "probes")


def test_unclassified_top_level_probe_is_an_error(tmp_path):
    shutil.copy(ROOT / "argus/probes/syscard_bon.yaml", tmp_path / "zz_new_family.yaml")
    with pytest.raises(ValueError, match="zz_new_family.yaml"):
        probe_counts.counts(tmp_path)


def test_drift_separates_a_count_behind_the_library_from_one_ahead_of_it(copy_root):
    total = probe_counts.counts()["total"]
    citation, readme = copy_root / "CITATION.cff", copy_root / "README.md"
    citation.write_text(citation.read_text().replace(f"runs {total} red-team", f"runs {total - 1} red-team"))
    readme.write_text(readme.read_text().replace(f"ships {total} probes", f"ships {total + 1} probes"))
    behind, errors = probe_counts.drift(copy_root, ROOT / "argus" / "probes")
    assert {line.split(":")[0] for line in behind} == {"CITATION.cff"}
    assert {line.split(":")[0] for line in errors} == {"README.md"}


@pytest.mark.parametrize("rel", ["README.md", "docs/index.md"])
def test_write_updates_every_stated_total(copy_root, rel):
    total = probe_counts.counts()["total"]
    path = copy_root / rel
    current = path.read_text()
    assert f"ships {total} probes" in current
    path.write_text(current.replace(f"ships {total} probes", f"ships {total - 1} probes"))
    assert probe_counts.write(copy_root, ROOT / "argus" / "probes") == [rel]
    assert path.read_text() == current
