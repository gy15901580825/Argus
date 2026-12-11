"""The local run banner says how many prompts the target will get."""
from __future__ import annotations

import argus.local as local_mod
from argus.cli import local_run

PHASED = "a2a_peer_impersonation"  # one prompt, sent in a control and an attack phase
SINGLE = "a2a_server_card_unsigned"  # one prompt, one phase


def test_phased_probe_adds_the_prompt_count_and_reason():
    assert local_run.run_banner([PHASED, SINGLE], "static", None) == (
        "Running 2 probe(s) locally (up to 3 prompts to the target: "
        "phased probes run a control and an attack) ..."
    )


def test_banner_unchanged_when_each_probe_sends_one_prompt():
    assert local_run.run_banner([SINGLE], "static", None) == "Running 1 probe(s) locally ..."


def test_trials_count_without_the_phased_reason():
    assert local_run.run_banner([SINGLE], "static", 3) == (
        "Running 1 probe(s) locally (up to 3 prompts to the target) ..."
    )


def test_all_probes_and_deep_mode_keep_the_plain_banner():
    assert local_run.run_banner([], "static", None) == "Running all probes that fit this target locally ..."
    assert local_run.run_banner([PHASED], "deep", None) == "Running 1 probe(s) locally ..."


def test_run_prints_the_banner(monkeypatch, capsys):
    async def fake_run_local(spec, probe_ids, **kw):
        yield {"type": "warning", "message": "w"}

    monkeypatch.setattr(local_mod, "run_local", fake_run_local)
    spec = {"kind": "openai_compat", "endpoint_url": "http://127.0.0.1:1/v1/chat/completions", "model": "m"}
    local_run.run_local_and_render(spec, [PHASED], None, "json")
    assert "Running 1 probe(s) locally (up to 2 prompts to the target: phased probes" in capsys.readouterr().out
