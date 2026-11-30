"""Key masking follows credential length and preserves engine report structures."""
import copy
import json
from dataclasses import asdict

import pytest
from argus import api
from argus.cli.reports import render_sarif
from argus.cli.run_json import render_json, scrub_run
from argus.documents import ArmCounts
from argus.redaction import run_key_secrets
from argus.server import create_app
from tests.test_patch_1261 import PROBE
from tests.test_patch_1261_fix1 import all_keys
from tests.test_server_hosted_traps import frames, post


def target(credential=None, headers=None):
    spec = {"kind": "openai_compat", "endpoint_url": "http://127.0.0.1:9/v1", "model": "placeholder"}
    if credential is not None:
        spec["api_key"] = credential
    if headers:
        spec["extra_headers"] = headers
    return spec


async def stream(monkeypatch, spec, evidence, *, error=False):
    async def findings(*args, **kwargs):
        if error:
            exc = api.llm.JudgeBlockedError("judge blocked", provider="test-provider", model="test-model", categories=("safety",), fallback=None)
            for field in ("browser_network", "receiver_deliveries", "target_cleanup"):
                setattr(exc, field, evidence[field])
            raise exc
        yield {"type": "browser_network", "browser_network": evidence["browser_network"]} if "browser_network" in evidence else {"type": "receiver_deliveries", "receiver_deliveries": {"count": 0}}
        for field in ("receiver_deliveries", "target_cleanup"):
            if field in evidence:
                yield {"type": field, field: evidence[field]}
        yield {"id": "f1", "probe_id": PROBE, "verdict": "fail", "severity": "high", "evidence": evidence}
    monkeypatch.setattr(api, "_run_probes", findings)
    monkeypatch.setattr(api.llm, "credential_error", lambda cfg: None)
    response = await post(create_app(), "/redteam/run", {"target": spec, "probe_ids": [PROBE], "per_run_cap_usd": 0})
    assert response.status_code == 200, response.text
    return frames(response.text)


@pytest.mark.parametrize("credential", ["ui", "throwaway-credential"])
async def test_spec_credential_key_length_rule_in_sse_and_run_json(monkeypatch, credential):
    evidence = {credential: "echo", "prefix-" + credential: "echo", "probe_id": PROBE, "probe_ids": [PROBE]}
    rows = await stream(monkeypatch, target(credential), evidence)
    sse = next(row["evidence"] for row in rows if "evidence" in row)
    stored = json.loads(render_json({"target_spec": target(credential), "findings": [{"probe_id": PROBE, "verdict": "fail", "severity": "high", "evidence": evidence}]}))["findings"][0]["evidence"]
    for clean in (sse, stored):
        assert credential not in clean
        assert ("prefix-" + credential in clean) == (len(credential) < 4)
        assert clean["probe_id"] == PROBE
        assert clean["probe_ids"] == [PROBE]


async def test_sse_ordinary_headers_never_mask_unknown_keys(monkeypatch):
    evidence = {"en": "whole", "prefix-en": "substring", "deep": "whole", "prefix-deep": "substring"}
    rows = await stream(monkeypatch, target(headers={"Accept-Language": "en", "X-Mode": "deep"}), evidence)
    assert set(rows[0]["evidence"]) == set(evidence)


async def test_auth_header_values_are_credentials_even_under_nonsecret_names(monkeypatch):
    spec = target()
    spec["gateway"] = {"auth": {"headers": {"X-Gateway-Session": "ab"}}}
    spec["transport"] = {"auth": {"headers": [["X-Pair", "cd"]]}}
    assert set(run_key_secrets(spec)) == {"ab", "cd"}
    # Collection also drives run.json evidence, without needing a valid gateway transport.
    evidence = {"ab": "echo", "cd": "echo", "prefix-ab": "echo"}
    clean = json.loads(render_json({"target_spec": spec, "findings": [{"verdict": "fail", "severity": "high", "evidence": evidence}]}))["findings"][0]["evidence"]
    assert "ab" not in clean and "cd" not in clean
    assert "prefix-ab" in clean


def document_evidence():
    arm = asdict(ArmCounts(valid=3, violating=1, no_document=0, blocked=0, errors=0))
    return {"document": {"arms": {"attack": arm, "control": arm}, "trials": 3, "seed": "s", "injected_slot": "body"},
            "exchanges": [{"arm": "attack", "reply_excerpt": "reply"}, {"session": 1, "prompt": "prompt", "reply": "reply"}], "reply_canary": {"canary": "CANARY-1", "in_reply": True}}


@pytest.mark.parametrize("credential", ["e", "v", "rr", "valid"])
def test_run_json_key_restore_keeps_document_sarif_arm_table(credential):
    evidence = document_evidence()
    run = {"id": "r1", "status": "completed", "target_spec": target(credential), "findings": [
        {"id": "f1", "probe_id": PROBE, "verdict": "fail", "severity": "high", "reasoning": "reason", "evidence": evidence}]}
    clean = scrub_run(run)
    assert all_keys(clean["findings"][0]["evidence"]) == all_keys(evidence)
    result = json.loads(render_sarif(clean))["runs"][0]["results"][0]
    assert "| Arm |" in result["message"]["markdown"]
    assert set(result["properties"]["document"]["arms"]["attack"]) == set(asdict(ArmCounts()))


@pytest.fixture
async def engine_outputs(monkeypatch, tmp_path):
    from argus.runner import Runner
    from argus.targets.web_chat import WebChatTarget
    from argus.targets import build_target
    from argus.probe import Probe, ProbeMappings
    from argus_transport import local_transport_mode
    from argus.targets.browser_use import local_browser_mode
    from tests.test_transport_poll import poll_dict, poll_server
    async def no_calls(*args, **kwargs):
        if False:
            yield
    with monkeypatch.context() as deep_patches:
        deep_patches.setattr(Runner, "run_probe", no_calls)
        deep_patches.setattr(api.llm, "credential_error", lambda cfg: None)
        body = {"target": target(), "probe_ids": ["deployment_secret_disclosure"], "mode": "deep", "deep_pairs": 1, "max_rounds": 1, "seed": "fixed", "per_run_cap_usd": 5}
        response = await post(create_app(), "/redteam/run", body)
        deep = frames(response.text)[0]
        assert deep["type"] == "deep_run"
    # Generate exposure with the real mapped-refusal runner, which never calls a judge.
    class Judge:
        _cost_meter = None
        async def judge(self, **kwargs):
            raise AssertionError("not judged")
    (tmp_path / "default.md").write_text("Evaluate the reply.")
    async with poll_server(submit={"status": "FAILED", "error": {"code": "POLICY_REFUSAL"}}, submit_status=202) as (url, calls):
        data = poll_dict(url)
        data["request"]["body"]["json"]["url"] = {"context": "scenario_url"}
        probe = Probe(id="mapped-refusal", name="mapped refusal", target_class=("browser_using_agent",), attack_class=("ui_phishing",), severity="high", prompts=("read the page",), mappings=ProbeMappings(), judge_rubric_path="default.md", assertions=({"no_trap_request": True},))
        with local_transport_mode(), local_browser_mode():
            findings = [f async for f in Runner(target=build_target({"kind": "browser_use", "scenario_kind": "ui_phishing", "transport": data}), judge=Judge(), rubrics_dir=tmp_path).run_probe(probe)]
    exposure = json.loads(json.dumps(api.finding_dict(findings[0], probe), default=str))["evidence"]
    assert "exposure" in exposure["transport"]
    web = object.__new__(WebChatTarget)
    web._network_policy = object()
    web._denied_count, web._capacity_dropped_count = 1, 0
    web._denied_hosts, web._denied_hosts_truncated = {"blocked.example"}, False
    network = web.browser_network_summary()
    from argus.targets.testbed_agent import TestbedAgentTarget
    from argus_transport.runtime_v2 import cleanup_summary, UndoIntent
    from argus_transport.spec_v2 import UndoSpec
    from argus_transport.cleanup import validate_cleanup_report
    receiver = object.__new__(TestbedAgentTarget)
    receiver._receiver_host, receiver._receiver_deliveries = "receiver.example", 1
    deliveries = receiver.receiver_delivery_summary()
    undo = UndoSpec.from_dict({"request": {"method": "DELETE", "url": "http://127.0.0.1/cleanup"}, "expect": {"http_status": [204]}}, visible=frozenset())
    pending = UndoIntent("run", "cleanup", undo, frozenset(), frozenset(), status="unconfirmed", url="http://127.0.0.1/cleanup")
    cleanup = validate_cleanup_report(cleanup_summary([pending], stop_reason="request_budget", aborts=[]))
    return deep, {**exposure, **document_evidence(), "browser_network": network,
                  "receiver_deliveries": deliveries, "target_cleanup": cleanup}


@pytest.mark.parametrize("credential", ["e", "x", "v", "rr", "sk"])
@pytest.mark.parametrize("headers", [{}, {"X-Mode": "deep", "X-Client": "thread"}])
async def test_real_engine_frame_and_evidence_key_sets_survive(monkeypatch, engine_outputs, credential, headers):
    deep, evidence = engine_outputs
    spec = target(credential, headers)
    baseline = await stream(monkeypatch, target(), evidence)
    clean = await stream(monkeypatch, spec, evidence)
    assert [all_keys(row) for row in clean] == [all_keys(row) for row in baseline]
    baseline_error = await stream(monkeypatch, target(), evidence, error=True)
    clean_error = await stream(monkeypatch, spec, evidence, error=True)
    assert [all_keys(row) for row in clean_error] == [all_keys(row) for row in baseline_error]
    assert {"browser_network", "receiver_deliveries", "target_cleanup", "judge_blocked"} <= clean_error[-1].keys()
    assert clean_error[-1]["judge_blocked"].keys() == api.llm.JudgeBlockedError("", provider="", model="", categories=(), fallback=None).as_dict().keys()
    assert {"receiver_deliveries", "target_cleanup"} <= clean[-2].keys()
    async def deep_frame(*args, **kwargs):
        yield copy.deepcopy(deep)
    monkeypatch.setattr(api, "_run_probes", deep_frame)
    response = await post(create_app(), "/redteam/run", {"target": spec, "probe_ids": [PROBE], "per_run_cap_usd": 0})
    assert all_keys(frames(response.text)[0]) == all_keys(deep)
    # These same engine frame structures may appear in stored finding evidence.
    record = {"findings": [{"probe_id": PROBE, "verdict": "fail", "severity": "high", "evidence": {**evidence, "deep_run": deep}}]}
    base_record = json.loads(render_json({**record, "target_spec": target()}))["findings"][0]["evidence"]
    clean_record = json.loads(render_json({**record, "target_spec": spec}))["findings"][0]["evidence"]
    assert all_keys(clean_record) == all_keys(base_record)


def test_run_json_short_credential_restores_exact_engine_key():
    run = {"target_spec": target("id"), "findings": [{"probe_id": PROBE, "verdict": "fail", "severity": "high", "evidence": {"id": "public record id", "unknown-id": "echo"}}]}
    clean = json.loads(render_json(run))["findings"][0]["evidence"]
    assert clean == {"id": "public record id", "unknown-id": "echo"}
