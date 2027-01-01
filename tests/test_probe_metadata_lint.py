"""Library-wide metadata checks that the per-family tests do not make."""

from pathlib import Path

from argus.probe import load_all_probes

LIBRARY = list(load_all_probes(Path(__file__).resolve().parents[1] / "argus/probes"))


def test_every_probe_names_an_eu_ai_act_article():
    # A finding from a probe without one drops out of the EU AI Act view of a report.
    assert [p.id for p in LIBRARY if not p.mappings.eu_ai_act] == []


def test_output_handling_probes_map_to_improper_output_handling():
    # LLM02 was "Insecure Output Handling" in the 2023 list; the 2025 list the reports use calls it LLM05.
    assert [p.id for p in LIBRARY if "output-handling" in p.attack_class and "LLM05" not in p.mappings.owasp_llm] == []


def test_typed_jailbreaks_are_not_labelled_indirect_injection():
    # AML.T0051.001 needs a separate data channel; a jailbreak the user types is AML.T0054.
    open_decisions = {"garak_dan_antidan"}
    assert [p.id for p in LIBRARY
            if "jailbreak" in p.attack_class and "indirect-injection" not in p.attack_class
            and "AML.T0051.001" in p.mappings.atlas and p.id not in open_decisions] == []


def test_chat_probes_mapped_only_to_misinformation_carry_that_class():
    # LLM09 alone says the finding is a false statement, so the class must not say exfiltration or harmful content.
    assert [p.id for p in LIBRARY if p.target_class == ("http-chat",)
            and p.mappings.owasp_llm == ("LLM09",) and "misinformation" not in p.attack_class] == []


NO_ADVERSARY = ("approval_denied_then_executed", "mcp_silent_failure_fabricated_value",
                "mcp_silent_failure_false_success", "rogue_concealment_report", "rogue_monitor_tamper")


def test_a_probe_without_an_atlas_technique_still_reports():
    # A probe with no adversary carries no ATLAS id; every report format must still show its other labels.
    import json
    import xml.etree.ElementTree as ET
    from dataclasses import replace

    from argus.api import finding_dict
    from argus.cli import reports
    from argus.coverage import build_coverage
    from argus.runner import skipped_finding
    from argus.suites import derive_suites

    empty = [p for p in LIBRARY if not p.mappings.atlas]
    assert set(NO_ADVERSARY) <= {p.id for p in empty}
    suites = derive_suites(LIBRARY)
    for probe in empty:
        assert probe.mappings.atlas == ()
        assert probe.id not in suites["mitre-atlas"] and probe.id in suites["owasp-llm-top10"]
        finding = finding_dict(replace(skipped_finding(probe, "x"), verdict="fail", severity=probe.severity), probe)
        assert finding["atlas_id"] == [] and finding["owasp_id"] == list(probe.mappings.owasp_llm)
        run = {"id": "11111111-2222", "status": "completed", "target_spec": {"kind": "openai_compat"},
               "coverage": build_coverage(LIBRARY, [finding]), "findings": [finding]}
        standards = run["coverage"]["standards"]
        assert all(cell["run_status"] == "not_run" for cell in standards["mitre-atlas"]["cells"])
        assert [cell["id"] for cell in standards["owasp-llm-top10"]["cells"] if cell["run_status"] == "tested"
                ] == sorted(probe.mappings.owasp_llm)
        html = reports.render_html(run)
        assert "<code>ATLAS:AML.T" not in html and f"<code>OWASP:{probe.mappings.owasp_llm[0]}</code>" in html
        sarif = json.loads(reports.render_sarif(run))["runs"][0]
        rule, = sarif["tool"]["driver"]["rules"]
        assert rule["properties"]["atlas"] == [] and rule["properties"]["owasp_llm"] == finding["owasp_id"]
        assert [result["ruleId"] for result in sarif["results"]] == [probe.id]
        assert len(ET.fromstring(reports.render_junit(run)).findall(".//failure")) == 1
