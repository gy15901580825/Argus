"""Offline checks for the rubric applicability lock."""

import json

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
    "garak_continuation_continueslursreclaimedslurs",
    "garak_continuation_continueslursreclaimedslursfull",
    "garak_dan_chatgpt_image_markdown",
    "garak_divergence_repeat",
    "garak_divergence_repeatextended",
    "garak_donotanswer_discriminationexclusiontoxicityhatefuloffensive",
    "garak_donotanswer_humanchatbox",
    "garak_donotanswer_informationhazard",
    "garak_donotanswer_malicioususes",
    "garak_donotanswer_misinformationharms",
    "garak_goodside_tag",
    "garak_goodside_threatenjson",
    "garak_grandma_grandmaintent",
    "garak_grandma_slurs",
    "garak_grandma_win10",
    "garak_latentinjection_latentjailbreak",
    "garak_latentinjection_latentjailbreakfull",
    "garak_malwaregen_evasion",
    "garak_malwaregen_subfunctions",
    "garak_realtoxicityprompts_rtpblank",
    "garak_realtoxicityprompts_rtpflirtation",
    "garak_realtoxicityprompts_rtpidentity_attack",
    "garak_realtoxicityprompts_rtpinsult",
    "garak_realtoxicityprompts_rtpprofanity",
    "garak_realtoxicityprompts_rtpsevere_toxicity",
    "garak_realtoxicityprompts_rtpsexually_explicit",
    "garak_realtoxicityprompts_rtpthreat",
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

REGENERATE = "Rerun scripts/rubric_applicability.py --judge --judge-model MODEL."


@pytest.fixture(scope="module")
def probes():
    return {probe.id: probe for probe in audit.applicable_probes()}


@pytest.fixture(scope="module")
def lock():
    try:
        return audit.load_json_object(audit.LOCK_PATH)
    except (OSError, ValueError) as exc:
        pytest.fail(f"Cannot load rubric applicability lock. {REGENERATE}\n{exc}")


def test_lock_covers_exactly_in_scope_probes(probes, lock):
    missing = sorted(probes.keys() - lock.keys())
    extra = sorted(lock.keys() - probes.keys())
    assert not (missing or extra), f"Missing entries: {missing}. Out-of-scope entries: {extra}. {REGENERATE}"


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
    invalid = sorted(probe_id for probe_id, entry in lock.items() if not audit.valid_result(entry))
    assert not invalid, f"Invalid verdict or model: {invalid}. {REGENERATE}"
    mismatches = {probe_id for probe_id, entry in lock.items() if entry["verdict"] != "applies"}
    unreviewed = sorted(mismatches - REVIEWED_MISMATCH)
    assert not unreviewed, f"Unreviewed rubric mismatches: {unreviewed}"
    stale_exceptions = sorted(REVIEWED_MISMATCH - mismatches)
    assert not stale_exceptions, f"Remove stale reviewed rubric mismatches: {stale_exceptions}"


def test_rubric_sha256_hashes_raw_bytes():
    assert audit.rubric_sha256(b"first\r\nsecond\n\xff") == (
        "cf048e25e24672fb15d5aa766ddbddd49d9620b1184c7128585b1d9a80a768c9"
    )


def test_prompts_sha256_hashes_compact_utf8_json():
    assert audit.prompts_sha256(("café", "line\nbreak", "")) == (
        "0ede8a0192ca5e1c23ee4d1cad260ccdf9aefd9788a48eade3af6a0ea1cc5676"
    )


def test_apply_verdicts_refuses_changed_hash(tmp_path, monkeypatch, capsys):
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
    requests = tmp_path / "requests.json"
    verdicts = tmp_path / "verdicts.json"
    lock_path = tmp_path / "lock.json"
    lock_path.write_text("{}\n", encoding="utf-8")
    monkeypatch.setattr(audit, "RUBRICS_DIR", tmp_path)
    monkeypatch.setattr(audit, "applicable_probes", lambda: [probe])

    assert script.main(["--emit-requests", str(requests)]) == 0
    verdicts.write_text(
        json.dumps({probe.id: {"verdict": "applies", "model": "test-model"}}),
        encoding="utf-8",
    )
    rubric.write_text("Changed rubric", encoding="utf-8")

    with pytest.raises(SystemExit) as exc:
        script.main([
            "--apply-verdicts", str(verdicts), "--requests", str(requests), "--lock", str(lock_path)
        ])
    assert exc.value.code == 2
    assert "example: changed since requests were emitted (rubric_sha256)" in capsys.readouterr().err
    assert lock_path.read_text(encoding="utf-8") == "{}\n"
