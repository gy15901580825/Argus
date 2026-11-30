"""Provider references, structural probe ids and hosted request headers."""

import json
from dataclasses import replace

import httpx
import pytest

from argus import api
from argus.browser_runner.browser_probe import BrowserProbe
from argus.cli.run_json import render_json
from argus.redaction import _scrub, redact, run_secrets
from argus.targets.hosted_trap import HostedTrapsConfig
from argus_transport import ExecutionPolicy, TransportSpec
from argus_transport.models import SecretRef, _secret_dict
from argus_transport.security import Redactor
from tests.test_server_hosted_traps import Tokens, frames, post, request, services
from tests.test_transport_browser import browser_spec
from tests.test_transport_engine import server

PROBE = "browser_ui_phishing_api_key"
REF = {"source": "provider", "provider": "test-provider", "name": "api_key"}


@pytest.mark.parametrize("reference", [
    REF, {"source": "env", "name": "THROWAWAY_KEY"},
    {"source": "file", "path": "/throwaway/key", "strip_final_newline": True},
])
def test_secret_reference_round_trip(reference):
    ref = SecretRef.from_dict(reference)
    assert SecretRef.from_dict(_secret_dict(ref)) == ref
    raw = browser_spec("http://127.0.0.1:1/run")
    raw["auth"] = {"kind": "headers", "headers": [{"name": "X-Api-Key", "secret": reference}]}
    spec = TransportSpec.from_dict(raw)
    assert TransportSpec.from_dict(spec.to_dict()) == spec


async def test_browser_probe_resolves_provider_after_serialization():
    names = []

    def provider(name):
        names.append(name)
        return "throwaway-browser-credential"

    async with server({"status": "COMPLETED", "result": {"result": "done"}}) as (url, calls):
        raw = browser_spec(url)
        raw["auth"] = {"kind": "headers", "headers": [{"name": "X-Api-Key", "secret": REF}]}
        policy = ExecutionPolicy.local(TransportSpec.from_dict(raw))
        policy = replace(policy, secret_providers={"test-provider": provider})
        reply = await BrowserProbe().run({"scenario_kind": "ui_phishing", "payload": "synthetic page",
                                          "transport": raw}, policy=policy)
    assert reply["transport_result"]["outcome"] == "succeeded"
    assert names == ["api_key"]
    assert calls[0]["headers"]["X-Api-Key"] == "throwaway-browser-credential"


@pytest.mark.parametrize("reference", [REF, {"source": "env", "name": "api_key"},
                                       {"source": "file", "path": "/throwaway/key"}])
def test_reference_metadata_is_not_a_secret(reference):
    spec = {"api_key": reference}
    assert run_secrets(spec) == []
    assert redact(spec) == {"api_key": "***"}
    assert run_secrets({"api_key": "throwaway-plain-credential"}) == ["throwaway-plain-credential"]


@pytest.mark.parametrize("credential", ["api_key", "ui"])
def test_scrub_preserves_only_canonical_probe_fields(credential):
    payload = {"probe_id": PROBE, "probe_ids": [PROBE, "invented_" + credential],
               "nested": {"probe_id": PROBE}, "text": credential,
               "other": PROBE, "probe_id_extra": PROBE}
    clean = _scrub(payload, [credential], keys=True)
    assert clean["probe_id"] == PROBE
    assert clean["probe_ids"][0] == PROBE
    assert clean["nested"]["probe_id"] == PROBE
    assert clean["text"] == "***"
    if len(credential) >= 4:
        assert clean["other"] != PROBE
        assert clean["probe_ids"][1] != payload["probe_ids"][1]


@pytest.mark.parametrize("credential", ["api_key", "ui"])
@pytest.mark.parametrize("keys", [False, True])
def test_redactor_preserves_probe_values_and_masks_all_keys(credential, keys):
    # _scrub's keys flag cannot weaken the outer transport redactor.
    redactor = Redactor([credential], probe_ids={PROBE})
    payload = {"probe_id": PROBE, "probe_ids": [PROBE, "invented_" + credential],
               "nested": {"prefix-" + credential: "safe"}, "text": "prefix-" + credential}
    clean = redactor.clean(_scrub(payload, [credential], keys=keys))
    assert clean["probe_id"] == PROBE
    assert clean["probe_ids"][0] == PROBE
    assert credential not in next(iter(clean["nested"]))
    assert credential not in clean["text"]
    assert credential not in clean["probe_ids"][1]


def test_redactor_retains_colliding_keys():
    assert Redactor(["ab", "cd"]).clean({"ab": 1, "cd": 2}) == {
        "<redacted>": 1, "<redacted>#2": 2,
    }


@pytest.mark.parametrize("credential", ["throwaway-echo-credential", "ui"])
async def test_sse_and_stored_finding_mask_nested_keys(monkeypatch, tmp_path, credential):
    from argus.server import create_app

    async def findings(req, *args, run_redactor, **kwargs):
        run_redactor.add(credential)
        yield {"id": "finding-1", "probe_id": PROBE, "verdict": "fail", "severity": "high",
               "evidence": {"nested": {"prefix-" + credential: "echo"},
                            "probe_id": PROBE, "probe_ids": [PROBE]}, "reasoning": credential}

    monkeypatch.setattr(api, "_run_probes", findings)
    monkeypatch.setattr(api.llm, "credential_error", lambda cfg: None)
    body = {"target": {"kind": "openai_compat", "endpoint_url": "http://127.0.0.1:9/v1",
                       "model": "placeholder", "api_key": credential},
            "probe_ids": [PROBE], "per_run_cap_usd": 0}
    response = await post(create_app(), "/redteam/run", body)
    assert response.status_code == 200, response.text
    finding = next(item for item in frames(response.text) if item.get("id") == "finding-1")
    assert finding["probe_id"] == PROBE
    assert finding["evidence"]["probe_ids"] == [PROBE]
    assert credential not in next(iter(finding["evidence"]["nested"]))
    record = tmp_path / "run.json"
    record.write_text(render_json({"target_spec": body["target"], "findings": [
        {**finding, "evidence": {"nested": {"prefix-" + credential: "echo"},
                                  "probe_id": PROBE, "probe_ids": [PROBE]}}]}, [credential]))
    stored = json.loads(record.read_text())["findings"][0]
    assert stored["evidence"]["probe_id"] == PROBE
    assert stored["evidence"]["probe_ids"] == [PROBE]
    assert credential not in next(iter(stored["evidence"]["nested"]))
    assert credential not in stored["reasoning"]


@pytest.mark.parametrize("user_agent", [None, "ArgusTest/1.0"])
async def test_hosting_process_sets_user_agent_on_all_trap_requests(monkeypatch, user_agent):
    from argus.server import create_app

    monkeypatch.setattr(api.llm, "credential_error", lambda cfg: None)
    async with services() as (origin, calls, _):
        app = create_app(hosted_traps=HostedTrapsConfig(origin, Tokens(), user_agent=user_agent),
                         execution_policy_factory=lambda context, spec: ExecutionPolicy.local(spec))
        response = await post(app, "/redteam/run", request(origin))
    assert response.status_code == 200, response.text
    trap_calls = [call for call in calls if call["path"].startswith("/v1/")]
    assert any(call["path"] == "/v1/runs" for call in trap_calls)
    assert any(call["path"].endswith("/evidence") for call in trap_calls)
    assert any(call["method"] == "DELETE" for call in trap_calls)
    for call in trap_calls:
        assert call["user_agent"] == (user_agent or "python-httpx/" + httpx.__version__)


@pytest.mark.parametrize("invalid", ["", " leading", "trailing ", "a\r\nb", "a\tb", "a\x00b",
                                     "a\x7fb", "caf\u00e9", "x" * 257, 123])
def test_invalid_hosted_user_agent_rejected_at_construction(invalid):
    with pytest.raises(ValueError):
        HostedTrapsConfig("http://127.0.0.1:9", Tokens(), user_agent=invalid)


@pytest.mark.parametrize("credential", ["api_key", "ui"])
def test_run_json_preserves_probe_lists_and_masks_short_key_substrings(tmp_path, credential):
    record = tmp_path / "run.json"
    record.write_text(render_json({"target_spec": {"kind": "openai_compat", "api_key": credential},
                                  "findings": [{"probe_id": PROBE, "verdict": "fail", "severity": "high",
                                                "evidence": {"probe_id": PROBE, "probe_ids": [PROBE],
                                                             "nested": {"prefix-" + credential: "echo"}},
                                                "reasoning": credential}]}))
    finding = json.loads(record.read_text())["findings"][0]
    assert finding["probe_id"] == PROBE
    assert finding["evidence"]["probe_id"] == PROBE
    assert finding["evidence"]["probe_ids"] == [PROBE]
    assert credential not in next(iter(finding["evidence"]["nested"]))
    assert finding["reasoning"] == "***"


def test_probe_exemption_does_not_cover_other_shapes_or_keys():
    payload = {"probe_id": [PROBE], "probe_ids": PROBE,
               "nested": {"probe_ids": [[PROBE], PROBE]}, PROBE: "echo"}
    for clean in (_scrub(payload, ["api_key"], keys=True),
                  Redactor(["api_key"], probe_ids={PROBE}).clean(payload)):
        assert clean["probe_id"][0] != PROBE
        assert clean["probe_ids"] != PROBE
        assert clean["nested"]["probe_ids"][0][0] != PROBE
        assert clean["nested"]["probe_ids"][1] == PROBE
        assert PROBE not in clean


@pytest.mark.parametrize("reference", [
    {"source": "provider", "provider": "test-provider"},
    {**REF, "value": "throwaway-extra-credential"},
    {"source": "env", "name": "api_key", "path": "/throwaway/key"},
])
def test_invalid_reference_shapes_are_still_collected(reference):
    assert set(reference.values()) <= set(run_secrets({"api_key": reference}))


@pytest.mark.parametrize("user_agent", ["x", "x" * 256, "ArgusTest/1.0 (hosting process)"])
def test_valid_hosted_user_agent_boundaries(user_agent):
    assert HostedTrapsConfig("http://127.0.0.1:9", Tokens(), user_agent=user_agent).user_agent == user_agent


async def test_sse_plain_short_secret_keeps_prose_and_masks_keys(monkeypatch):
    from argus.server import create_app

    async def findings(*args, **kwargs):
        yield {"id": "finding-1", "probe_id": PROBE, "verdict": "fail", "severity": "high",
               "evidence": {"prefix-ui": "echo"}, "reasoning": "build instructions"}

    monkeypatch.setattr(api, "_run_probes", findings)
    monkeypatch.setattr(api.llm, "credential_error", lambda cfg: None)
    body = {"target": {"kind": "openai_compat", "endpoint_url": "http://127.0.0.1:9/v1",
                       "model": "placeholder", "api_key": "ui"},
            "probe_ids": [PROBE], "per_run_cap_usd": 0}
    response = await post(create_app(), "/redteam/run", body)
    finding = next(item for item in frames(response.text) if item.get("id") == "finding-1")
    assert finding["reasoning"] == "build instructions"
    assert "ui" not in next(iter(finding["evidence"]))
