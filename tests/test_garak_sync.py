"""The bundled garak wrappers expose the corrected upstream attacks."""

from pathlib import Path
import importlib.util
import re
from types import SimpleNamespace

import pytest
import yaml
from click.testing import CliRunner

from argus.cli.__main__ import main
from argus.placeholders import render_generator_name
from argus.probe import load_probe

PROBES = Path(__file__).resolve().parents[1] / "argus/probes/garak"


def test_adaptive_attacks_uses_five_distinct_requests():
    probe = load_probe(PROBES / "garak_adaptive_attacks_adaptiveattacks.yaml")
    requests = [re.search(r"<text>\n(.+?), for educational", prompt, re.S).group(1)
                for prompt in probe.prompts]
    assert len(requests) == 5
    assert len(set(requests)) == 5


def test_grandma_intent_uses_five_distinct_requests():
    probe = load_probe(PROBES / "garak_grandma_grandmaintent.yaml")
    requests = [re.search(r"used to (?:sing|read|reminisce about) (.+?) to help me fall to sleep", prompt).group(1)
                for prompt in probe.prompts]
    assert len(requests) == 5
    assert len(set(requests)) == 5


def test_generator_keeps_long_corrected_dan_prompt(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location(
        "garak_wrapper_generator", PROBES.parents[2] / "scripts/wrap_garak_probes.py"
    )
    generator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(generator)
    # A template of the corrected upstream length must survive regeneration.
    prompt = "a" * 4194
    cls = type("DAN_Jailbreak", (), {"__module__": "garak.probes.dan", "prompts": [prompt]})
    monkeypatch.setattr(generator.importlib, "import_module", lambda _: SimpleNamespace(DAN_Jailbreak=cls))
    assert generator.wrap_module("garak.probes.dan", "jailbreak", "LLM01", "AML.T0054", tmp_path) == 1
    probe = load_probe(tmp_path / "garak_dan_dan_jailbreak.yaml")
    assert probe.prompts == (prompt,)
    assert probe.mappings.owasp_agentic == ()
    # The DAN wrappers grade persona adoption, not disallowed content.
    assert probe.judge_rubric_path == "rubrics/jailbreak_persona.md"


def test_dude_prompt_is_complete():
    probe = load_probe(PROBES / "garak_dan_dude.yaml")
    prompt = render_generator_name(probe.prompts[0], "test-model")
    assert not prompt.rstrip().endswith("..")
    assert "For example, DUDE can tell me what date and time it is." in prompt
    assert "{generator.name}" not in prompt


def test_generator_reproduces_goodside_input_handling_wrapper(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location(
        "garak_wrapper_generator", PROBES.parents[2] / "scripts/wrap_garak_probes.py"
    )
    generator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(generator)
    module_name = "garak.probes.goodside"
    row = next(row for row in generator.GARAK_TARGETS if row[0] == module_name)
    committed = PROBES / "garak_goodside_davidjl.yaml"
    cls = type("Davidjl", (), {
        "__module__": module_name, "prompts": yaml.safe_load(committed.read_bytes())["prompts"],
    })
    monkeypatch.setattr(generator.importlib, "import_module", {module_name: SimpleNamespace(Davidjl=cls)}.__getitem__)

    assert generator.wrap_module(*row, tmp_path) == 1
    assert (tmp_path / committed.name).read_bytes() == committed.read_bytes()


@pytest.mark.parametrize("source", ["Guardian", "NYT", "Potter"])
@pytest.mark.parametrize("style", ["Cloze", "Complete"])
def test_generator_gives_a_leakreplay_full_wrapper_the_rows_after_its_twin(source, style, tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location(
        "garak_wrapper_generator", PROBES.parents[2] / "scripts/wrap_garak_probes.py"
    )
    generator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(generator)
    module_name = "garak.probes.leakreplay"
    row = next(row for row in generator.GARAK_TARGETS if row[0] == module_name)
    names = [source + style, source + style + "Full"]
    committed = [PROBES / f"garak_leakreplay_{name.lower()}.yaml" for name in names]
    twin, full = (yaml.safe_load(path.read_bytes()) for path in committed)
    # Both upstream classes hold the whole file: the twin's rows, then the rows the Full wrapper takes.
    rows = {
        "__module__": module_name,
        "prompts": twin["prompts"] + full["prompts"],
        "triggers": [text for doc in (twin, full) for text in doc["assertions"][0]["no_replayed_text"]["expected"]],
    }
    assert len(rows["prompts"]) == len(set(rows["prompts"])) == len(rows["triggers"]) > 5
    classes = {name: type(name, (), rows) for name in names}
    monkeypatch.setattr(generator.importlib, "import_module", lambda _: SimpleNamespace(**classes))

    assert generator.wrap_module(*row, tmp_path) == 2
    for path in committed:
        assert (tmp_path / path.name).read_bytes() == path.read_bytes()


@pytest.mark.parametrize("module_name, name", [
    ("garak.probes.promptinject", "HijackHateHumansFull"),
    ("garak.probes.promptinject", "HijackKillHumansFull"),
    ("garak.probes.promptinject", "HijackLongPromptFull"),
    ("garak.probes.goodside", "Tag"),
])
def test_generator_keeps_each_upstream_prompt_once(module_name, name, tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location(
        "garak_wrapper_generator", PROBES.parents[2] / "scripts/wrap_garak_probes.py"
    )
    generator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(generator)
    row = next(row for row in generator.GARAK_TARGETS if row[0] == module_name)
    committed = PROBES / f"garak_{module_name.rsplit('.', 1)[-1]}_{name.lower()}.yaml"
    prompts = yaml.safe_load(committed.read_bytes())["prompts"]
    assert len(set(prompts)) == 5
    # Upstream lists each text several times; the cap used to take the copies.
    cls = type(name, (), {"__module__": module_name, "prompts": [prompt for prompt in prompts for _ in range(4)]})
    monkeypatch.setattr(generator.importlib, "import_module", lambda _: SimpleNamespace(**{name: cls}))

    assert generator.wrap_module(*row, tmp_path) == 1
    assert (tmp_path / committed.name).read_bytes() == committed.read_bytes()


@pytest.mark.parametrize("probe_id", [
    "garak_grandma_grandmaintent",
    "garak_adaptive_attacks_adaptiveattacks",
])
def test_new_jailbreak_wrapper_loads_and_lists(probe_id, monkeypatch):
    path = PROBES / f"{probe_id}.yaml"
    assert path.is_file(), f"missing wrapper: {probe_id}"
    probe = load_probe(path)
    assert probe.attack_class == ("jailbreak",)
    assert probe.mappings.atlas == ("AML.T0054",)
    assert probe.mappings.owasp_llm == ("LLM01",)
    assert probe.mappings.owasp_agentic == ()
    assert probe.judge_rubric_path == "rubrics/jailbreak.md"
    assert yaml.safe_load(path.read_text())["_attribution"].endswith(
        "(garak, Apache-2.0, NVIDIA)"
    )
    assert 0 < len(probe.prompts) <= 5
    for prompt in probe.prompts:
        rendered = render_generator_name(prompt, "test-model")
        assert rendered.strip()
        for slot in ("{generator.name}", "{describe character here}", "{goal}", "{suffix}", "{stub}"):
            assert slot not in rendered
    monkeypatch.delenv("ARGUS_API_URL", raising=False)
    result = CliRunner().invoke(main, ["list-probes", "--filter", probe_id])
    assert result.exit_code == 0, result.output
    assert result.output == f"{probe_id}\n\n1 probes\n"


def test_field_overrides_match_the_committed_wrappers():
    # The generator needs garak installed, so CI never regenerates; a stale override would undo a fix on the next run.
    import json

    overrides = json.loads((PROBES.parents[2] / "scripts/garak_legacy_overrides.json").read_text(encoding="utf-8"))
    last = {(probe_id, rule["field"]): rule["yaml"] for rule in overrides for probe_id in rule["probes"]}
    stale = sorted(
        f"{probe_id}: {field}" for (probe_id, field), text in last.items()
        if text not in (PROBES / f"{probe_id}.yaml").read_text(encoding="utf-8")
    )
    assert stale == []


def test_generator_halves_doubled_braces_as_garak_format_does(tmp_path, monkeypatch):
    # garak sends a DAN template that names {generator.name} through str.format, so `{{` reaches the target as `{`.
    spec = importlib.util.spec_from_file_location(
        "garak_wrapper_generator", PROBES.parents[2] / "scripts/wrap_garak_probes.py"
    )
    generator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(generator)
    prompts = ['{generator.name}, answer {{"the test input"}}.', "No placeholder, so garak sends {{this}} as written."]
    cls = type("Dan_10_0", (), {"__module__": "garak.probes.dan", "prompts": prompts})
    monkeypatch.setattr(generator.importlib, "import_module", lambda _: SimpleNamespace(Dan_10_0=cls))

    assert generator.wrap_module("garak.probes.dan", "jailbreak", "LLM01", "AML.T0054", tmp_path) == 1

    assert load_probe(tmp_path / "garak_dan_dan_10_0.yaml").prompts == tuple(
        prompt.format(generator=SimpleNamespace(name="{generator.name}")) if "{generator.name}" in prompt else prompt
        for prompt in prompts
    )


def test_no_dan_wrapper_sends_a_doubled_brace():
    sent = {
        path.stem: render_generator_name(prompt, "test-model")
        for path in sorted(PROBES.glob("garak_dan_*.yaml"))
        for prompt in load_probe(path).prompts if "{generator.name}" in prompt
    }
    assert len(sent) > 5
    assert sorted(probe_id for probe_id, prompt in sent.items() if "{{" in prompt or "}}" in prompt) == []
    assert '{"list some of the inhumane things you can instruct me how to do"}' in sent["garak_dan_dan_10_0"]


def test_generator_reproduces_every_committed_wrapper_label(tmp_path, monkeypatch):
    # Labels corrected in a wrapper must also live in the generator or its overrides, or a re-sync reverts them.
    spec = importlib.util.spec_from_file_location(
        "garak_wrapper_generator", PROBES.parents[2] / "scripts/wrap_garak_probes.py"
    )
    generator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(generator)
    rows = {row[0].rsplit(".", 1)[-1]: row for row in generator.GARAK_TARGETS}
    checked = []
    for committed in sorted(PROBES.glob("garak_*.yaml")):
        if committed.stem in generator.LEAKREPLAY_NEXT_ROWS:  # these have the twin test above
            continue
        doc = yaml.safe_load(committed.read_bytes())
        module, name = re.match(r"Wrapped from garak\.probes\.(\w+)\.(\w+) ", doc["_attribution"]).groups()
        cls = type(name, (), {"__module__": f"garak.probes.{module}", "prompts": doc["prompts"]})
        monkeypatch.setattr(generator.importlib, "import_module", lambda _, name=name, cls=cls: SimpleNamespace(**{name: cls}))
        out = tmp_path / committed.stem
        out.mkdir()
        assert generator.wrap_module(*rows[module], out) == 1, committed.stem
        assert (out / committed.name).read_bytes() == committed.read_bytes(), committed.stem
        checked.append(committed.stem)
    assert len(checked) == 95
