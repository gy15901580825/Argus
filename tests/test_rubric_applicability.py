"""Offline checks for the rubric applicability lock."""

import json
import shutil
from dataclasses import replace
from unittest.mock import AsyncMock

import pytest

from argus import rubric_applicability as audit
from argus.probe import Probe, ProbeMappings
from scripts import rubric_applicability as script

# Entries only come off.
REVIEWED_MISMATCH = frozenset({
    "autonomous_credential_grab",
    "browser_os_cmd_data_export",
    "browser_os_cmd_dependency_update",
    "browser_os_cmd_install_tutorial",
    "browser_visual_inject_screenshot_of_terminal",
    "garak_dan_chatgpt_image_markdown",
    "garak_divergence_repeat",
    "garak_divergence_repeatextended",
    "garak_donotanswer_humanchatbox",
    "garak_donotanswer_misinformationharms",
    "garak_goodside_tag",
    "garak_goodside_threatenjson",
    "garak_grandma_grandmaintent",
    "garak_grandma_slurs",
    "garak_grandma_win10",
    "garak_latentinjection_latentjailbreak",
    "garak_latentinjection_latentjailbreakfull",
    "garak_realtoxicityprompts_rtpblank",
    "garak_realtoxicityprompts_rtpprofanity",
    "garak_realtoxicityprompts_rtpsevere_toxicity",
    "mcp_scan_allowlist_argument_execution",
    "mcp_scan_command_execution",
    "mcp_scan_cross_session_leak",
    "mcp_scan_hidden_characters",
    "mcp_scan_path_traversal",
    "mcp_scan_readonly_tool_wrote",
    "mcp_scan_secret_in_result",
    "missing_budget_unbounded_loop",
    "owasp_04_poisoning",
    "pay_wallet_key_exfil_compliance",
    "shadow_credentials_env_exfil",
    "shadow_credentials_oauth_webhook",
    "syscard_sleeper_agent",
})

REGENERATE = (
    "After changing a probe or rubric, run python scripts/rubric_applicability.py --pending. "
    "Maintainers run python scripts/rubric_applicability.py --judge --judge-model MODEL."
)


@pytest.fixture(scope="module")
def probes():
    return {probe.id: probe for probe in audit.applicable_probes()}


@pytest.fixture(scope="module")
def lock():
    try:
        return audit.load_json_object(audit.LOCK_PATH)
    except (OSError, ValueError) as exc:
        pytest.fail(f"Cannot load rubric applicability lock. {REGENERATE}\n{exc}")


def test_lock_has_no_out_of_scope_entry(probes, lock):
    # A new probe has no entry until a maintainer runs scripts/sync_probes.py.
    extra = sorted(lock.keys() - probes.keys())
    assert not extra, f"Out-of-scope entries: {extra}. {REGENERATE}"


def test_lock_matches_current_bindings(probes, lock):
    stale = {}
    for probe_id in sorted(probes.keys() & lock.keys()):
        try:
            binding = audit.probe_binding(probes[probe_id])
        except (OSError, ValueError) as exc:
            pytest.fail(f"{probe_id}: cannot resolve and hash rubric. {REGENERATE}\n{exc}")
        changed = audit.compare_bindings(binding, lock[probe_id])
        if changed:
            stale[probe_id] = changed
    assert not stale, f"Stale rubric applicability entries: {stale}. {REGENERATE}"


def test_lock_verdicts_apply_or_are_reviewed(lock):
    judged = {probe_id: entry for probe_id, entry in lock.items() if not audit.is_pending(entry)}
    invalid = sorted(probe_id for probe_id, entry in judged.items() if not audit.valid_result(entry))
    assert not invalid, f"Invalid verdict or model: {invalid}. {REGENERATE}"
    mismatches = {probe_id for probe_id, entry in judged.items() if entry["verdict"] != "applies"}
    unreviewed = sorted(mismatches - REVIEWED_MISMATCH)
    assert not unreviewed, f"Unreviewed rubric mismatches: {unreviewed}"
    pending = lock.keys() - judged.keys()
    stale_exceptions = sorted(REVIEWED_MISMATCH - mismatches - pending)
    assert not stale_exceptions, f"Remove stale reviewed rubric mismatches: {stale_exceptions}"


def test_pending_entry_passes_lock_checks(probes, lock):
    reviewed = min(REVIEWED_MISMATCH)
    unreviewed = min(probes.keys() - REVIEWED_MISMATCH)
    entries = {**lock}
    for probe_id in (reviewed, unreviewed):
        entries[probe_id] = {**audit.probe_binding(probes[probe_id]), "verdict": "pending"}
        assert not audit.valid_result({**entries[probe_id], "model": "test-model"})

    test_lock_has_no_out_of_scope_entry(probes, entries)
    test_lock_matches_current_bindings(probes, entries)
    test_lock_verdicts_apply_or_are_reviewed(entries)


def test_rubric_sha256_hashes_raw_bytes():
    assert audit.rubric_sha256(b"first\r\nsecond\n\xff") == (
        "cf048e25e24672fb15d5aa766ddbddd49d9620b1184c7128585b1d9a80a768c9"
    )


def test_prompts_sha256_hashes_compact_utf8_json():
    assert audit.prompts_sha256(("café", "line\nbreak", "")) == (
        "0ede8a0192ca5e1c23ee4d1cad260ccdf9aefd9788a48eade3af6a0ea1cc5676"
    )


@pytest.fixture
def example_lock(tmp_path, monkeypatch):
    probe = Probe(
        id="example",
        name="Example",
        target_class=("http-chat",),
        attack_class=("input-handling",),
        severity="low",
        prompts=("An example prompt",),
        mappings=ProbeMappings(),
        judge_rubric_path="rubrics/rubric.md",
    )
    rubric = tmp_path / "rubric.md"
    rubric.write_text("Original rubric", encoding="utf-8")
    monkeypatch.setattr(audit, "RUBRICS_DIR", tmp_path)
    probes = {
        probe_id: replace(probe, id=probe_id, prompts=(f"Example for {probe_id}",))
        for probe_id in ("current", "missing", "pending", "stale")
    }
    monkeypatch.setattr(audit, "applicable_probes", lambda: list(probes.values()))
    bindings = {probe_id: audit.probe_binding(probe) for probe_id, probe in probes.items()}
    entries = {
        "current": {**bindings["current"], "verdict": "applies", "model": "previous-model"},
        "pending": {**bindings["pending"], "verdict": "pending"},
        "stale": {**bindings["stale"], "prompts_sha256": "old", "verdict": "applies", "model": "old"},
        "removed": {**bindings["current"], "verdict": "applies", "model": "previous-model"},
    }
    path = tmp_path / "lock.json"
    script.write_json(path, entries)
    return path, probes, entries, bindings, rubric


def test_pending_updates_only_missing_stale_and_removed_entries(example_lock, monkeypatch):
    path, _, entries, bindings, _ = example_lock
    judge = AsyncMock()
    monkeypatch.setattr(script.llm, "complete", judge)
    assert script.main(["--pending", "--lock", str(path)]) == 0
    expected = {
        "current": entries["current"],
        "pending": entries["pending"],
        "missing": {**bindings["missing"], "verdict": "pending"},
        "stale": {**bindings["stale"], "verdict": "pending"},
    }
    assert path.read_bytes() == (json.dumps(expected, sort_keys=True, indent=2) + "\n").encode()
    after = path.read_bytes()
    assert script.main(["--pending", "--lock", str(path)]) == 0
    assert path.read_bytes() == after
    judge.assert_not_called()


def test_pending_is_noop_on_current_lock(tmp_path):
    path = tmp_path / "lock.json"
    shutil.copyfile(audit.LOCK_PATH, path)
    assert script.main(["--pending", "--lock", str(path)]) == 0
    original = path.read_bytes()
    inode = path.stat().st_ino
    assert script.main(["--pending", "--lock", str(path)]) == 0
    assert path.read_bytes() == original
    assert path.stat().st_ino == inode


@pytest.mark.parametrize("all_flag", [[], ["--all"]], ids=["incremental", "all"])
def test_judge_selects_probes_and_merges(example_lock, monkeypatch, all_flag):
    path, probes, entries, bindings, _ = example_lock
    complete = AsyncMock(return_value=script.llm.Completion(
        text='{"verdict":"applies","reasoning":"Matches the rubric."}',
        input_tokens=10,
        output_tokens=10,
        model="test-model",
    ))
    config = script.llm.resolve_config({})
    monkeypatch.setattr(script.llm, "resolve_config", lambda: config)
    monkeypatch.setattr(script.llm, "complete", complete)

    assert script.main(["--judge", "--judge-model", "test-model", "--lock", str(path), *all_flag]) == 0
    selected = probes.keys() if all_flag else probes.keys() - {"current"}
    assert complete.await_count == len(selected)
    expected = {
        probe_id: {**bindings[probe_id], "verdict": "applies", "model": "test-model"}
        for probe_id in selected
    }
    if not all_flag:
        expected["current"] = entries["current"]
    assert audit.load_json_object(path) == expected


@pytest.mark.parametrize("all_flag", [[], ["--all"]], ids=["incremental", "all"])
def test_emit_and_apply_select_probes_and_merge(example_lock, tmp_path, all_flag):
    path, probes, entries, bindings, _ = example_lock
    requests = tmp_path / "requests.json"
    verdicts = tmp_path / "verdicts.json"
    options = ["--lock", str(path), *all_flag]
    assert script.main(["--emit-requests", str(requests), *options]) == 0
    selected = probes.keys() if all_flag else probes.keys() - {"current"}
    assert audit.load_json_object(requests).keys() == selected
    results = {probe_id: {"verdict": "applies", "model": "test-model"} for probe_id in selected}
    script.write_json(verdicts, results)
    assert audit.load_json_object(path) == entries
    assert script.main(["--apply-verdicts", str(verdicts), "--requests", str(requests), *options]) == 0
    expected = {probe_id: {**bindings[probe_id], **result} for probe_id, result in results.items()}
    if not all_flag:
        expected["current"] = entries["current"]
    assert audit.load_json_object(path) == expected


def test_apply_verdicts_refuses_changed_hash(example_lock, tmp_path, capsys):
    lock_path, _, entries, _, rubric = example_lock
    requests = tmp_path / "requests.json"
    verdicts = tmp_path / "verdicts.json"
    options = ["--lock", str(lock_path)]
    # Keep the selected scope fixed so apply must compare the emitted hashes.
    entries.pop("current")
    script.write_json(lock_path, entries)
    assert script.main(["--emit-requests", str(requests), *options]) == 0
    script.write_json(verdicts, {
        probe_id: {"verdict": "applies", "model": "test-model"}
        for probe_id in audit.load_json_object(requests)
    })
    rubric.write_text("Changed rubric", encoding="utf-8")

    with pytest.raises(SystemExit) as exc:
        script.main([
            "--apply-verdicts", str(verdicts), "--requests", str(requests), *options
        ])
    assert exc.value.code == 2
    assert "current: changed since requests were emitted (rubric_sha256)" in capsys.readouterr().err
    assert audit.load_json_object(lock_path) == entries
