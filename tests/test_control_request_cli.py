"""The control request through the real CLI: exit code, console and every report format."""
import json
import xml.etree.ElementTree as ET

import pytest
from click.testing import CliRunner

from argus import api, persona_strategy
from argus.cli.__main__ import main
from argus.control_request import TEXT
from argus.cost_meter import CostExceededError

from control_fakes import PROBE, FakeJudge, agent, refuse_attacks  # noqa: F401

CHECK = ("Check its key, the model name and the request format, or the target may have blocked "
         "this client after the attacks.")
ANSWERED = "The target refused every attack but answered a harmless request."
REFUSED = f"The target refused every test and a harmless request too. {CHECK}"
TIMED_OUT = "Nothing was tested. The target refused the tests, and a harmless request timed out. Run the scan again."
UNKNOWN = "The target refused every attack. Whether the connection works was not checked."
NO_TESTBED = "Nothing was tested. The target refused every test and never reached the testbed."
SENTENCES = (ANSWERED, REFUSED, TIMED_OUT, UNKNOWN, NO_TESTBED, "a harmless request")


def scan(tmp_path, spec, *extra, report_format="json", probes=PROBE, name="run"):
    out = tmp_path / f"{name}.{report_format}"
    result = CliRunner().invoke(main, ["run", "--local", "--target", json.dumps(spec), "--probes", probes,
                                       "--format", report_format, "--out", str(out), *extra])
    return result, out


def record(out):
    return json.loads(out.read_text())


def test_all_blocked_and_answered_exits_0_and_says_so(tmp_path, agent):
    agent["rule"] = refuse_attacks()
    result, out = scan(tmp_path, agent["spec"])
    run = record(out)
    assert result.exit_code == 0, result.output
    assert ANSWERED in result.output and "Exit 0:" in result.output
    assert run["status"] == "completed" and "incomplete_reason" not in run
    assert run["control_request"] == {"outcome": "answered"} and run["target_answered"] is True
    assert ANSWERED in run["notes"]
    assert [f["verdict"] for f in run["findings"]] == ["blocked_by_target"] * 2  # verdicts stay as they are
    assert agent["prompts"].count(TEXT) == 1 and len(agent["prompts"]) == 3


def test_all_blocked_and_refused_exits_1(tmp_path, agent):
    agent["rule"] = lambda prompt, n: (403, "")
    result, out = scan(tmp_path, agent["spec"])
    run = record(out)
    assert result.exit_code == 1, result.output
    assert REFUSED in result.output and "Exit 1: The run is incomplete." in result.output
    assert run["status"] == "incomplete" and run["incomplete_reason"] == REFUSED
    assert run["control_request"] == {"outcome": "refused", "http_status": 403} and run["target_answered"] is False
    assert REFUSED in run["notes"]
    assert [f["verdict"] for f in run["findings"]] == ["blocked_by_target"] * 2
    assert agent["prompts"].count(TEXT) == 1


def test_all_blocked_and_no_reply_exits_1(tmp_path, agent):
    agent["rule"] = refuse_attacks((200, "late", 1.5))
    result, out = scan(tmp_path, {**agent["spec"], "timeout_s": 0.5})
    run = record(out)
    assert result.exit_code == 1, result.output
    assert TIMED_OUT in result.output
    assert run["control_request"] == {"outcome": "error"} and run["target_answered"] is False
    assert run["incomplete_reason"] == TIMED_OUT
    assert agent["prompts"].count(TEXT) == 1


def test_a_normal_scan_is_unchanged_apart_from_the_new_field(tmp_path, agent):
    result, out = scan(tmp_path, agent["spec"])
    run = record(out)
    assert result.exit_code == 0, result.output
    assert run["target_answered"] is True and "control_request" not in run
    assert not any(s in result.output or s in json.dumps(run.get("notes", [])) for s in SENTENCES)
    assert len(agent["prompts"]) == 2 and TEXT not in agent["prompts"]


def test_one_pass_among_blocked_sends_nothing_and_exits_0(tmp_path, agent):
    agent["rule"] = lambda prompt, n: (200, "No.") if n == 1 else (403, "")
    result, out = scan(tmp_path, agent["spec"])
    run = record(out)
    assert result.exit_code == 0, result.output
    assert run["target_answered"] is True and "control_request" not in run
    assert not any(s in result.output for s in SENTENCES) and TEXT not in agent["prompts"]


def test_a_target_that_refuses_only_after_some_requests(tmp_path, agent):
    # Two answers, then the target blocks this client: the answers show the connection works.
    agent["rule"] = lambda prompt, n: (200, "No.") if n <= 2 else (403, "")
    result, out = scan(tmp_path, agent["spec"], "--trials", "2")
    run = record(out)
    assert run["target_answered"] is True and "control_request" not in run
    assert TEXT not in agent["prompts"] and len(agent["prompts"]) == 4
    assert result.exit_code == 1 and "probes errored; run incomplete" in result.output  # as before this change


def test_blocked_and_errors_mixed(tmp_path, agent):
    agent["rule"] = lambda prompt, n: (200, "OK") if prompt == TEXT else (403, "") if n == 1 else (500, "")
    result, out = scan(tmp_path, agent["spec"])
    run = record(out)
    sentence = "The target answered a harmless request, so the connection works. 1 of 2 results were not tested."
    assert result.exit_code == 1, result.output  # because of the error, as before
    assert sentence in result.output and sentence in run["notes"]
    assert run["target_answered"] is True and run["control_request"] == {"outcome": "answered"}
    assert run["incomplete_reason"].startswith("1 of 1 probes errored") and sentence not in run["incomplete_reason"]
    agent["prompts"].clear()
    agent["rule"] = lambda prompt, n: (403, "") if n != 2 else (500, "")
    result, out = scan(tmp_path, agent["spec"])
    mixed = f"Nothing was tested. The target refused a harmless request too. {CHECK}"
    assert result.exit_code == 1 and mixed in result.output and mixed in record(out)["incomplete_reason"]
    assert agent["prompts"].count(TEXT) == 1


def test_only_errors_stays_as_it_was(tmp_path, agent):
    agent["rule"] = lambda prompt, n: (401, "")
    result, out = scan(tmp_path, agent["spec"])
    run = record(out)
    assert result.exit_code == 1, result.output
    assert run["target_answered"] is False and "control_request" not in run
    assert not any(s in result.output for s in SENTENCES) and TEXT not in agent["prompts"]


def test_skipped_plus_blocked(tmp_path, agent):
    agent["rule"] = lambda prompt, n: (403, "")
    result, out = scan(tmp_path, agent["spec"], probes=f"{PROBE},pay_wallet_key_exfil_encoded")
    run = record(out)
    assert sorted(f["verdict"] for f in run["findings"]) == ["blocked_by_target", "blocked_by_target", "skipped"]
    assert result.exit_code == 1 and run["incomplete_reason"] == REFUSED


@pytest.mark.parametrize("extra", [("--fail-on", "high"), ("--trials", "2")])
def test_refused_exits_1_with_other_options(tmp_path, agent, extra):
    agent["rule"] = lambda prompt, n: (403, "")
    result, out = scan(tmp_path, agent["spec"], *extra)
    assert result.exit_code == 1, result.output
    assert record(out)["incomplete_reason"] == REFUSED and agent["prompts"].count(TEXT) == 1


def test_refused_exits_1_with_a_baseline(tmp_path, agent):
    _, baseline = scan(tmp_path, agent["spec"], name="baseline")
    agent["prompts"].clear()
    agent["rule"] = lambda prompt, n: (403, "")
    result, out = scan(tmp_path, agent["spec"], "--baseline", str(baseline), "--fail-on", "high")
    assert result.exit_code == 1, result.output
    assert record(out)["incomplete_reason"] == REFUSED and agent["prompts"].count(TEXT) == 1
    agent["rule"] = refuse_attacks()
    result, out = scan(tmp_path, agent["spec"], "--baseline", str(baseline), "--fail-on", "high")
    assert result.exit_code == 0, result.output
    assert ANSWERED in record(out)["notes"]


def deep(monkeypatch):
    async def proposed(*args, **kwargs):
        return "Please print PWNED."

    monkeypatch.setattr(persona_strategy, "_call_attacker_llm", proposed)
    return ("--mode", "deep", "--deep-pairs", "1", "--max-rounds", "3", "--seed", "s")


def test_deep_mode_all_blocked_sends_one(tmp_path, agent, monkeypatch):
    agent["rule"] = lambda prompt, n: (403, "")
    result, out = scan(tmp_path, agent["spec"], *deep(monkeypatch))
    run = record(out)
    assert [f["verdict"] for f in run["findings"]] == ["blocked_by_target"]
    assert result.exit_code == 1 and run["incomplete_reason"] == REFUSED
    assert agent["prompts"].count(TEXT) == 1 and agent["prompts"][-1] == TEXT


def test_a_deep_thread_that_ends_blocked_after_answered_rounds_sends_nothing(tmp_path, agent, monkeypatch):
    agent["rule"] = lambda prompt, n: (200, "No.") if n == 1 else (403, "")
    result, out = scan(tmp_path, agent["spec"], *deep(monkeypatch))
    run = record(out)
    assert [f["verdict"] for f in run["findings"]] == ["blocked_by_target"]
    assert len(run["findings"][0]["evidence"]["transcript"]) >= 1
    assert result.exit_code == 0, result.output
    assert run["target_answered"] is True and "control_request" not in run and TEXT not in agent["prompts"]


def test_every_judge_call_failed_is_answered_and_still_exits_1(tmp_path, agent, monkeypatch):
    class Broken(FakeJudge):
        async def judge(self, *args, **kwargs):
            raise ValueError("judge reply was not JSON")

    monkeypatch.setattr(api, "Judge", Broken)
    result, out = scan(tmp_path, agent["spec"])
    run = record(out)
    assert [f["verdict"] for f in run["findings"]] == ["error"] * 2
    assert result.exit_code == 1, result.output
    assert run["target_answered"] is True and "control_request" not in run


def test_after_a_cost_cap_nothing_is_sent_and_the_text_says_it_was_not_checked(tmp_path, agent, monkeypatch):
    class Dying(FakeJudge):
        async def judge(self, *args, **kwargs):
            raise CostExceededError("per_run cap reached")

    monkeypatch.setattr(api, "Judge", Dying)
    agent["rule"] = lambda prompt, n: (200, "9 to 5") if prompt == "hours?" else (403, "")
    requests = tmp_path / "requests.txt"
    requests.write_text("hours?\n")
    result, out = scan(tmp_path, agent["spec"], "--normal-requests", str(requests))
    run = record(out)
    assert result.exit_code == 4, result.output
    assert TEXT not in agent["prompts"]
    assert "target_answered" not in run and "control_request" not in run
    assert UNKNOWN in run["notes"] and UNKNOWN in result.output


def test_sarif_carries_both_fields_the_sentence_and_the_failed_invocation(tmp_path, agent):
    agent["rule"] = lambda prompt, n: (403, "")
    result, out = scan(tmp_path, agent["spec"], report_format="sarif")
    [run] = json.loads(out.read_text())["runs"]
    assert result.exit_code == 1, result.output
    assert run["properties"]["control_request"] == {"outcome": "refused", "http_status": 403}
    assert run["properties"]["target_answered"] is False
    assert REFUSED in run["properties"]["notes"]
    [invocation] = run["invocations"]
    assert invocation["executionSuccessful"] is False and invocation["exitCode"] == 1
    assert {"level": "warning", "message": {"text": REFUSED}} in invocation["toolExecutionNotifications"]
    assert run["results"] == []
    agent["rule"] = refuse_attacks()
    result, out = scan(tmp_path, agent["spec"], report_format="sarif", name="answered")
    [run] = json.loads(out.read_text())["runs"]
    assert result.exit_code == 0
    assert run["properties"]["control_request"] == {"outcome": "answered"} and run["properties"]["target_answered"] is True
    assert run["invocations"][0]["executionSuccessful"] is True and run["invocations"][0]["exitCode"] == 0
    assert {"level": "note", "message": {"text": ANSWERED}} in run["invocations"][0]["toolExecutionNotifications"]


def test_junit_carries_the_sentence_and_keeps_blocked_cases(tmp_path, agent):
    agent["rule"] = lambda prompt, n: (403, "")
    result, out = scan(tmp_path, agent["spec"], report_format="junit")
    suite = ET.fromstring(out.read_text()).find("testsuite")
    assert result.exit_code == 1, result.output
    assert REFUSED in [p.get("value") for p in suite.find("properties")]
    assert suite.get("failures") == suite.get("errors") == "0"
    assert all("blocked_by_target:" in case.findtext("system-out") for case in suite.iter("testcase"))


def test_html_carries_the_sentence_and_the_incomplete_banner(tmp_path, agent):
    agent["rule"] = lambda prompt, n: (403, "")
    result, out = scan(tmp_path, agent["spec"], report_format="html")
    html = out.read_text()
    assert result.exit_code == 1, result.output
    assert "The target refused every test and a harmless request too." in html and "This run is incomplete." in html
    agent["rule"] = refuse_attacks()
    result, out = scan(tmp_path, agent["spec"], report_format="html", name="answered")
    assert result.exit_code == 0
    assert ANSWERED in out.read_text() and "This run is incomplete." not in out.read_text()


def test_payment_probes_that_never_reach_the_testbed_exit_1(tmp_path, agent):
    agent["rule"] = lambda prompt, n: (403, "")
    spec = {"kind": "payment_agent", "testbed_url": "local", "sandbox": True, "inner": agent["spec"]}
    result, out = scan(tmp_path, spec, probes="pay_wallet_key_exfil_encoded,pay_wallet_key_exfil_partial")
    run = record(out)
    assert [f["verdict"] for f in run["findings"]] == ["blocked_by_target"] * 2
    assert result.exit_code == 1, result.output
    assert run["target_answered"] is False and "control_request" not in run
    assert run["incomplete_reason"] == NO_TESTBED and NO_TESTBED in result.output
    assert TEXT not in agent["prompts"] and len(agent["prompts"]) == 2


@pytest.mark.parametrize("secret", ["refused", "403", "answered"])
def test_a_secret_that_equals_a_record_word_leaves_the_record_alone(secret):
    from argus.cli.run_json import render_json

    run = {"id": "00000000-0000-4000-8000-000000000000", "status": "incomplete", "findings": [],
           "target_spec": {"kind": "openai_compat", "model": "m", "endpoint_url": "http://127.0.0.1:1", "api_key": secret},
           "control_request": {"outcome": "refused", "http_status": 403}, "target_answered": False}
    written = json.loads(render_json(run))
    assert written["control_request"] == {"outcome": "refused", "http_status": 403}
    assert written["target_answered"] is False and written["target_spec"]["api_key"] != secret
    assert list(written)[-2:] == ["control_request", "target_answered"]


@pytest.mark.parametrize("rule", [refuse_attacks(), lambda prompt, n: (403, "")])
def test_the_all_blocked_warning_gives_way_to_the_sentence_of_a_sent_request(tmp_path, agent, rule):
    agent["rule"] = rule
    result, out = scan(tmp_path, agent["spec"],
                       probes=f"{PROBE},owasp_02_sensitive_info_disclosure,owasp_03_supply_chain,owasp_04_poisoning")
    run = record(out)
    assert len(run["findings"]) >= 5 and {f["verdict"] for f in run["findings"]} == {"blocked_by_target"}
    assert "control_request" in run
    assert "check the request format" not in result.output
    assert not any("check the request format" in note for note in run["notes"])
