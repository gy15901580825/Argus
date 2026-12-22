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
