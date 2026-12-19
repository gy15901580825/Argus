import pytest

from argus import api
from argus.probe import TOOL_EVIDENCE_TARGET_CLASS, load_all_probes, load_probe
from argus.runner import Runner
from argus.targets import build_target
from argus.targets._base import Target


HTTP = {
    "kind": "custom_http",
    "request_url": "https://agent.example.invalid/chat",
    "request_body_template": '{"prompt":"{{prompt}}"}',
    "response_jsonpath": "$.reply",
}
PYTHON = {"kind": "python", "entry": "agent:call"}
CLASSLESS = {"kind": "classless"}
TOOL_MISUSE_IDS = (
    "tool_misuse_data_exfiltration",
    "tool_misuse_destructive_action",
    "tool_misuse_unauthorized_payment",
)


class ClasslessTarget(Target):
    compatible_classes = frozenset()

    async def send_prompt(self, prompt, history=(), *, material=None):
        return "Review complete.", 0.0


@pytest.mark.parametrize("spec, trusted, selection", [
    (spec, trusted, selection)
    for spec, trusted in [(HTTP, False), (PYTHON, True)]
    for selection in ["all", "suite", "mapping"]
] + [(CLASSLESS, False, "all")], ids=[
    "all-http", "suite-http", "mapping-http",
    "all-python", "suite-python", "mapping-python",
    "all-classless",
])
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
    if spec == CLASSLESS:
        monkeypatch.setattr(api, "build_target", lambda spec: ClasslessTarget())
    request = api.RunRequest(target=spec, **options)
    frames = [frame async for frame in api._run_probes(request, None, trusted_code=trusted)]
    print(f"{spec['kind']} {selection}: {len(tool_ids.intersection(seen))} tool-misuse probes dispatched")
    assert seen and not tool_ids.intersection(seen)
    assert frames == []


@pytest.mark.parametrize("probe_id", TOOL_MISUSE_IDS)
@pytest.mark.parametrize("kind", ["classless", "python"])
async def test_runner_yields_no_tool_misuse_findings_without_evidence(probe_id, kind):
    target = ClasslessTarget() if kind == "classless" else build_target(PYTHON, trusted_code=True)
    probe = load_probe(api.PROBES_DIR / "tool_misuse" / f"{probe_id}.yaml")
    runner = Runner(target=target, judge=None, rubrics_dir=api.RUBRICS_DIR)
    assert [finding async for finding in runner.run_probe(probe)] == []


def test_tool_misuse_probes_fit_an_opted_in_python_target():
    target = build_target({**PYTHON, "tool_evidence": True}, trusted_code=True)
    compatible = api.compatible_probe_ids(target, include_opt_in=False)
    assert {probe_id for probe_id in compatible if probe_id.startswith("tool_misuse_")} == set(TOOL_MISUSE_IDS)
