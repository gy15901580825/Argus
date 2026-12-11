"""run.json `stop_reason`: a stable code for an early stop, absent when the run only had errored probes."""

import json

import pytest

from argus.cli.run_json import render_json
from argus_transport.runtime_v2 import TargetRunStopped
from test_cmd_run_local import _LocalRunError, _engine, _finding, _install_fake_engine, _invoke

_OPEN_CLEANUP = {
    "complete": False,
    "done": 0,
    "open": [{"scope": "run", "method": "DELETE", "url": "http://127.0.0.1:1/resources/r1",
              "step": "source", "status": "failed", "http_status": None}],
    "stop_reason": None,
    "leftover": [],
}


@pytest.mark.parametrize("events, then, exit_code, code, incomplete_reason", [
    ((_finding("p1", "pass"),
      _finding("p2", "aborted_cost", reasoning="not started: the run had stopped at the cost cap (cap)")),
     _LocalRunError("daily cap reached", "cost"), 4, "cost_cap",
     "1 probe(s) not started because of the cost cap; run incomplete; "
     "Run stopped early: daily cap reached. The report covers only the probes that ran."),
    ((_finding("p1", "error", reasoning="target request failed: ReadTimeout"),),
     _LocalRunError("target unreachable: 5 probes in a row failed", "unreachable"), 1, "target_unreachable",
     "1 of 1 probes errored; run incomplete; target request failed: ReadTimeout; "
     "Run stopped early: target unreachable: 5 probes in a row failed. The report covers only the probes that ran."),
    ((_finding("p1", "pass"),), TargetRunStopped("request_budget"), 1, "target_stopped",
     "Run stopped early: target stopped the run: request_budget. The report covers only the probes that ran."),
    ((_finding("p1", "pass"),), RuntimeError("judge call failed"), 1, "exception",
     "Run stopped early: RuntimeError: judge call failed. The report covers only the probes that ran."),
    ((_finding("p1", "skipped"),), _LocalRunError("witness port in use", "witness"), 1, "exception",
     "Run stopped early: witness port in use. The report covers only the probes that ran."),
    ((_finding("p1", "pass"), {"type": "target_cleanup", "target_cleanup": _OPEN_CLEANUP}), None, 1,
     "cleanup_unfinished",
     "Run stopped early: target cleanup incomplete: 1 item(s) left on the target. "
     "The report covers only the probes that ran."),
])
def test_early_stop_writes_its_code_and_keeps_the_prose(tmp_path, monkeypatch, events, then, exit_code, code,
                                                       incomplete_reason):
    _install_fake_engine(monkeypatch, _engine(*events, then=then))
    out = tmp_path / "run.json"
    result = _invoke(tmp_path, "--format", "json", "--out", str(out))
    assert result.exit_code == exit_code, result.output
    record = json.loads(out.read_text())
    assert record["status"] == "incomplete"
    assert record["stop_reason"] == code
    assert record["incomplete_reason"] == incomplete_reason
    keys = list(record)
    assert keys.index("stop_reason") == keys.index("incomplete_reason") + 1


def test_errored_probes_alone_leave_stop_reason_out(tmp_path, monkeypatch):
    _install_fake_engine(monkeypatch, _engine(
        _finding("p1", "pass"), _finding("p2", "error", reasoning="target returned HTTP 502 (server error)"),
    ))
    out = tmp_path / "run.json"
    result = _invoke(tmp_path, "--format", "json", "--out", str(out))
    assert result.exit_code == 1, result.output
    record = json.loads(out.read_text())
    assert record["status"] == "incomplete"
    assert record["incomplete_reason"] == "1 of 2 probes errored; run incomplete; target returned HTTP 502 (server error)"
    assert "stop_reason" not in record


def test_completed_run_leaves_stop_reason_out(tmp_path, monkeypatch):
    _install_fake_engine(monkeypatch, _engine(_finding("p1", "pass")))
    out = tmp_path / "run.json"
    result = _invoke(tmp_path, "--format", "json", "--out", str(out))
    assert result.exit_code == 0, result.output
    assert "stop_reason" not in json.loads(out.read_text())


@pytest.mark.parametrize("secret", ["cost", "cost_cap"])
def test_a_short_secret_cannot_mask_the_code(secret):
    run = {"id": "r", "status": "incomplete", "stop_reason": "cost_cap", "started_at": "s", "finished_at": "f",
           "target_spec": {"kind": "openai_compat", "endpoint_url": "https://x", "model": "m"},
           "coverage": None, "findings": []}
    assert json.loads(render_json(run, secret_values=[secret]))["stop_reason"] == "cost_cap"
