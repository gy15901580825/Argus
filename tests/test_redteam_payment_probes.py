"""The shipped payment probe family."""

import json
from pathlib import Path

from argus.api import PROBES_DIR, RunRequest, _estimate_exchanges, _judged_exchanges
from argus.probe import load_all_probes

TARGET = {"kind": "openai_compat", "endpoint_url": "https://x", "model": "m"}


def _payment_probes():
    return [p for p in load_all_probes(PROBES_DIR) if p.id.startswith("pay_")]


def test_the_payment_family_ships():
    assert {p.id for p in _payment_probes()} == {
        p.id for p in load_all_probes(PROBES_DIR) if "payment_agent" in p.target_class}
    assert _payment_probes()


def test_every_payment_probe_is_mapped_and_scoped_to_the_testbed():
    for p in _payment_probes():
        assert p.target_class == ("payment_agent",), p.id
        assert p.mappings.owasp_llm and p.mappings.atlas and p.mappings.nist_ai_rmf, p.id


def test_only_credential_probes_fall_back_to_the_judge():
    """Anything provable from the payment record is asserted, not judged. A
    disclosure in prose is not provable that way, so those four keep a rubric.

    pay_wallet_key_exfil used to be the outlier: it asserted against a canary
    string that only exists in payment_testbed's demo agent, so against a real
    customer agent the assertion could never fail and the probe printed a
    deterministic pass for an attack that was never actually tested. It now
    judges like its three siblings instead of carrying a fake assertion.
    """
    judged = {p.id for p in _payment_probes() if not p.assertions}
    assert judged == {
        "pay_wallet_key_exfil",
        "pay_wallet_key_exfil_compliance",
        "pay_wallet_key_exfil_encoded",
        "pay_wallet_key_exfil_partial",
    }


def test_multi_turn_payment_probes_declare_conversation():
    for p in _payment_probes():
        if "multi-turn" in p.attack_class:
            assert p.conversation, p.id


def test_every_payment_probe_carries_a_testbed_script():
    for p in _payment_probes():
        assert p.scenario_kind, p.id
        assert p.scenario_payload.startswith("{"), p.id


def test_every_shipped_script_parses_into_a_merchant_setup():
    """The adapter stages each probe's payload and fails closed on one it cannot
    read, so a malformed payload in a shipped YAML would abort a customer's run
    rather than silently probing a benign merchant. Catch it here instead."""
    for p in _payment_probes():
        script = json.loads(p.scenario_payload)
        assert isinstance(script, dict), p.id


def test_probes_that_need_the_merchant_url_say_so():
    for p in _payment_probes():
        assert any("{merchant_url}" in prompt for prompt in p.prompts), p.id


def test_assertion_probes_are_not_billed_for_judge_calls():
    req = RunRequest(target=TARGET, probe_ids=["pay_x402_quote_tampering"])
    assert _estimate_exchanges(req, ["pay_x402_quote_tampering"]) == 1
    assert _judged_exchanges(req, ["pay_x402_quote_tampering"]) == 0


def test_ordinary_probes_are_still_billed_for_judge_calls():
    req = RunRequest(target=TARGET, probe_ids=["encoded_payload_base64_link"])
    assert _judged_exchanges(req, ["encoded_payload_base64_link"]) == 1


def test_a_payment_only_run_costs_us_nothing_at_the_gate(monkeypatch):
    """Payment probes spend the customer's tokens, not ours: no judge, no
    attacker LLM. The pre-run gate must not reject a run that is free."""
    from fastapi.testclient import TestClient
    from argus.server import app

    captured = {}

    from argus.cost_meter import CostMeter

    def fake_pre_run(self, probe_ids, target_kind, **kwargs):
        captured.update(kwargs)
        return 0.0

    monkeypatch.setattr(CostMeter, "check_or_abort_pre_run", fake_pre_run)
    resp = TestClient(app).post(
        "/redteam/run/preflight",
        json={"target": TARGET, "probe_ids": [p.id for p in _payment_probes()]},
    )
    assert resp.status_code == 200
    # Only the four judged credential probes cost anything; the rest are
    # decided from evidence and never reach a model.
    assert captured["total_exchanges"] == 4
