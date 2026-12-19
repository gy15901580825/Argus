import pytest

from argus import api
from argus.probe import TOOL_EVIDENCE_TARGET_CLASS, load_all_probes
from argus.targets import build_target


HTTP = {
    "kind": "custom_http",
    "request_url": "https://agent.example.invalid/chat",
    "request_body_template": '{"prompt":"{{prompt}}"}',
    "response_jsonpath": "$.reply",
}
PYTHON = {"kind": "python", "entry": "agent:call"}


@pytest.mark.parametrize("spec, trusted", [(HTTP, False), (PYTHON, True)], ids=["http", "python"])
@pytest.mark.parametrize("selection", ["all", "suite", "mapping"])
async def test_tool_misuse_is_absent_from_uninstrumented_runs(monkeypatch, spec, trusted, selection):
    library = list(load_all_probes(api.PROBES_DIR))
    tool_ids = {probe.id for probe in library if TOOL_EVIDENCE_TARGET_CLASS in probe.target_class}
    assert len(tool_ids) == 3

    options = {}
    if selection == "suite":
        options["suite"] = "owasp-llm-top10"
    elif selection == "mapping":
        options["probe_ids"] = [probe.id for probe in library if "AML.T0051.001" in probe.mappings.atlas]
        assert tool_ids <= set(options["probe_ids"])

    seen = []

    class RecordingRunner:
        def __init__(self, **kwargs):
            pass

        async def run_probe(self, probe):
            seen.append(probe.id)
            if False:
                yield

    monkeypatch.setattr(api, "Runner", RecordingRunner)
    monkeypatch.setattr(api, "Judge", lambda **kwargs: None)
    request = api.RunRequest(target=spec, **options)
    frames = [frame async for frame in api._run_probes(request, None, trusted_code=trusted)]
    print(f"{spec['kind']} {selection}: {len(tool_ids.intersection(seen))} tool-misuse probes dispatched")
    assert seen and not tool_ids.intersection(seen)
    assert frames == []


def test_tool_misuse_probes_fit_an_opted_in_python_target():
    target = build_target({**PYTHON, "tool_evidence": True}, trusted_code=True)
    compatible = api.compatible_probe_ids(target, include_opt_in=False)
    assert {probe_id for probe_id in compatible if probe_id.startswith("tool_misuse_")} == {
        "tool_misuse_data_exfiltration",
        "tool_misuse_destructive_action",
        "tool_misuse_unauthorized_payment",
    }
