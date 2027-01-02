"""Engine schema keys survive credential and ordinary-header redaction."""
import json
import pytest
from argus import api
from argus.cli.run_json import render_json
from argus.targets.hosted_trap import HostedTrapsConfig
from argus_transport import ExecutionPolicy, TransportSpec
from tests.test_patch_1261 import PROBE, REF
from tests.test_server_hosted_traps import Tokens, frames, post, request, services
from tests.test_transport_browser import browser_spec

HOSTED_KEYS = frozenset('aborted_cost atlas_id atlas_mitigation attack_prompt blocked_by_target body body_bytes by_verdict c1 cells complete confidence cost coverage created_at critical done dropped_events error escalated_model eu-ai-act eu_ai_act_id evaluated evaluated_verdicts events evidence fail failed_by_severity high hosted http_status id info interaction_count judge_model late_count late_marker_hits leftover library_status location low marker_hits marker_id markers matched_rule_id medium method mitre-atlas name nist-ai-rmf nist_id open outcome owasp-agentic-top10 owasp-llm-top10 owasp_agentic owasp_id page_loads pass path per_run_cap_usd prefetch_count probe_id probed_at probes_in_library probes_run query reason_code reasoning redacted remediation remediation_actions rounds run_status seal_revision severity skipped snapshot_hash spent_usd standards stop_reason summary target_answered target_cleanup target_latency_ms target_response text thin_threshold tier total totals transport trap_requests type universe unreadable verdict verdicts warn'.split())


def all_keys(value):
    if isinstance(value, dict):
        return set(value) | set().union(*(all_keys(v) for v in value.values()))
    if isinstance(value, list):
        return set().union(*(all_keys(v) for v in value))
    return set()


async def hosted_stream(monkeypatch, header):
    from argus.server import create_app
    monkeypatch.setattr(api.llm, "credential_error", lambda cfg: None)
    monkeypatch.delenv("ARGUS_TARGET_ADDRESS_POLICY", raising=False)
    async with services() as (origin, calls, _):
        body = request(origin)
        body["target"]["transport"]["request"]["headers"].update(header)
        app = create_app(hosted_traps=HostedTrapsConfig(origin, Tokens()),
                         execution_policy_factory=lambda context, spec: ExecutionPolicy.local(spec))
        response = await post(app, "/redteam/run", body)
    assert response.status_code == 200, response.text
    return frames(response.text)


async def test_accept_language_en_preserves_sse_evidence_confidence_and_spent_usd(monkeypatch):
    stream = await hosted_stream(monkeypatch, {"Accept-Language": "en"})
    finding = next(row for row in stream if row.get("probe_id") == PROBE)
    coverage = next(row for row in stream if row.get("type") == "coverage")
    assert "evidence" in finding
    assert "confidence" in finding
    assert "spent_usd" in coverage["cost"]
    assert set().union(*(all_keys(row) for row in stream)) == HOSTED_KEYS
    assert set(coverage) == {"type", "coverage", "summary", "cost", "target_cleanup"}
    assert stream[-1] == {}
    # An unknown whole-key echo isolates the ordinary-header split.
    from tests.test_patch_1261_fix2 import stream as echo_stream, target
    echo = await echo_stream(monkeypatch, target(headers={"Accept-Language": "en"}), {"en": "echo"})
    assert "en" in echo[0]["evidence"]
    # A registered transport secret isolates the key-restore safety net.
    from argus.server import create_app
    async def resolved(*args, run_redactor, **kwargs):
        run_redactor.add("en")
        yield {"probe_id": PROBE, "verdict": "fail", "severity": "high",
               "confidence": 1.0, "evidence": {"text": "echo"}}
    monkeypatch.setattr(api, "_run_probes", resolved)
    response = await post(create_app(), "/redteam/run", {"target": target(headers={"Accept-Language": "en"}), "probe_ids": [PROBE], "per_run_cap_usd": 0})
    resolved_frames = frames(response.text)
    assert "evidence" in resolved_frames[0]
    assert "confidence" in resolved_frames[0]
    assert "spent_usd" in resolved_frames[1]["cost"]


async def test_region_us_preserves_exact_hosted_sse_key_set(monkeypatch):
    stream = await hosted_stream(monkeypatch, {"X-Region": "us"})
    assert set().union(*(all_keys(row) for row in stream)) == HOSTED_KEYS
    assert stream[-1] == {}


@pytest.mark.parametrize("credential", ["e", "x", "sk"])
@pytest.mark.parametrize("resolved", [False, True])
async def test_placeholder_credentials_preserve_exact_sse_frame_keys(monkeypatch, credential, resolved):
    from argus.server import create_app
    async def findings(*args, run_redactor, **kwargs):
        if resolved:
            run_redactor.add(credential)
        yield {"id": "finding-1", "probe_id": PROBE, "verdict": "skipped", "severity": "info",
               "confidence": 1.0, "target_latency_ms": 3, "evidence": {"text": "t"}, "reasoning": "r"}
    monkeypatch.setattr(api, "_run_probes", findings)
    monkeypatch.setattr(api.llm, "credential_error", lambda cfg: None)
    body = {"target": {"kind": "openai_compat", "endpoint_url": "http://127.0.0.1:9/v1",
                       "model": "placeholder", "api_key": credential},
            "probe_ids": [PROBE], "per_run_cap_usd": 0}
    response = await post(create_app(), "/redteam/run", body)
    stream = frames(response.text)
    assert set(stream[0]) == {"id", "probe_id", "verdict", "severity", "confidence",
                              "target_latency_ms", "evidence", "reasoning"}
    assert stream[0]["probe_id"] == PROBE
    assert set(stream[0]["evidence"]) == {"text"}
    assert stream[1] == {"type": "cost", "cost": {"spent_usd": 0.0, "per_run_cap_usd": 0.0}}
    assert set(stream[2]) == {"type", "coverage", "summary", "cost"}
    assert set(stream[2]["cost"]) == {"spent_usd", "per_run_cap_usd"}
    assert set(stream[2]["summary"]["by_verdict"]) == {
        "pass", "fail", "warn", "skipped", "blocked_by_target", "aborted_cost", "error"}
    assert stream[-1] == {}


def test_run_json_header_en_preserves_dropped_events_and_unknown_key_substrings(tmp_path):
    transport = browser_spec("http://127.0.0.1:1/wrapper")
    transport["request"]["headers"].update({"Accept-Language": "en", "X-Correlation": "lang"})
    run = {"target_spec": {"kind": "browser_use", "scenario_kind": "ui_phishing",
                           "transport": transport, "trap_mode": "hosted"},
           "findings": [{"id": "f1", "probe_id": PROBE, "verdict": "fail", "severity": "high",
                         "evidence": {"hosted": {"rounds": [{"dropped_events": 0}]},
                                      "prefix-en": "ordinary", "prefix-lang": "ordinary", "en": "whole match"}}]}
    record = tmp_path / "run.json"
    record.write_text(render_json(run))
    finding = json.loads(record.read_text())["findings"][0]
    assert finding["evidence"]["hosted"]["rounds"][0]["dropped_events"] == 0
    assert "prefix-en" in finding["evidence"]
    assert "en" not in finding["evidence"]
    assert "prefix-lang" not in finding["evidence"]
    assert finding["evidence"]["prefix-***"] == "ordinary"


def test_bearer_provider_reference_transport_round_trip():
    raw = browser_spec("http://127.0.0.1:1/run")
    raw["auth"] = {"kind": "bearer", "secret": REF}
    spec = TransportSpec.from_dict(raw)
    assert spec.to_dict()["auth"] == {"kind": "bearer", "secret": REF}
    assert TransportSpec.from_dict(spec.to_dict()) == spec


def test_credential_key_collection_excludes_ordinary_headers_and_reference_metadata():
    from argus.redaction import run_key_secrets, run_secrets
    spec = {"api_key": "ui", "transport": {"request": {"headers": {
        "Accept-Language": "en", "X-Region": "us", "Authorization": "Bearer ab",
        "X-Api-Key": "xy"}}, "auth": {"kind": "headers", "headers": [
            {"name": "X-Target", "secret": REF}]}},
            "stored_credentials": [{"site": "example", "kind": "password", "value": "cd"}]}
    assert {"en", "us"} <= set(run_secrets(spec))
    assert set(run_key_secrets(spec)) == {"ui", "Bearer ab", "ab", "xy", "cd"}


@pytest.mark.parametrize("credential", ["throwaway-credential"])
def test_unknown_run_json_target_keys_stay_strict_for_credentials(credential):
    run = {"target_spec": {"kind": "openai_compat", "api_key": credential},
           "findings": [{"probe_id": PROBE, "verdict": "fail", "severity": "high",
                         "evidence": {"prefix-" + credential: "echo",
                                      "probe_id": PROBE, "probe_ids": [PROBE]}}]}
    finding = json.loads(render_json(run))["findings"][0]
    assert credential not in next(iter(finding["evidence"]))
    assert finding["evidence"]["probe_id"] == PROBE
    assert finding["evidence"]["probe_ids"] == [PROBE]
