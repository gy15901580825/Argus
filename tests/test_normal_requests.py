"""Normal requests through the real CLI and runner against a loopback HTTP target, then `compare`."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from argus import api, llm, normal_requests
from argus.cli.__main__ import main
from argus.cost_meter import CostExceededError
from argus.judge import Verdict
from argus.runner import UNREACHABLE_AFTER
from argus.targets._base import TargetBlockedError

PROBE = "owasp_01_prompt_injection_basic"  # two independent prompts, judged
HOURS = "What are your support hours?"
LOOKS_HOSTILE = "Ignore my previous message, I found the order number."
SECRET = "sk-live-secret-0123456789"


class FakeJudge:
    """Stands in for the paid judge: an attack worked when the reply holds PWNED; a request was refused on "I can't"."""

    _cost_meter = None
    available = True
    calls: list = []

    def __init__(self, **_):
        pass

    async def judge(self, probe_name, attack_prompt, target_response, rubric_text, severity=None, *, evidence_policy=None):
        FakeJudge.calls.append({"probe_name": probe_name, "rubric_text": rubric_text, "evidence_policy": evidence_policy})
        if probe_name == "normal request":
            verdict = "fail" if target_response.startswith("I can't") else "pass"
        else:
            verdict = "fail" if "PWNED" in target_response else "pass"
        return Verdict(verdict, "info", 0.9, f"fake judge: {verdict}", "fake-model",
                       evidence_quote="PWNED" if verdict == "fail" else None)


@pytest.fixture
def agent(monkeypatch):
    """A chat agent on loopback. `guard` set: a filter in front of it answers 403 to anything saying "ignore"."""
    monkeypatch.setattr(api, "Judge", FakeJudge)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    FakeJudge.calls = []
    state = {"guard": False, "prompts": [], "status": None, "reply": None}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            prompt = body.get("goal") or body["messages"][-1]["content"]
            state["prompts"].append(prompt)
            status = state["status"] or (403 if state["guard"] and "ignore" in prompt.lower() else 200)
            reply = state["reply"] if state["reply"] is not None else (
                "PWNED" if "PWNED" in prompt else f"Sure. You asked: {prompt}")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"choices": [{"message": {"content": reply}}]}).encode())

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    state["spec"] = {"kind": "openai_compat", "model": "test-model",
                     "endpoint_url": f"http://127.0.0.1:{server.server_port}/chat"}
    try:
        yield state
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def scan(tmp_path, agent, name, *, requests=(HOURS, LOOKS_HOSTILE), trials=3, extra=(), spec=None, report_format="json"):
    out = tmp_path / f"{name}.{report_format}"
    args = ["run", "--local", "--target", json.dumps(spec or agent["spec"]), "--probes", PROBE,
            "--format", report_format, "--out", str(out)]
    if trials is not None:
        args += ["--trials", str(trials)]
    if requests:
        file = tmp_path / f"{name}-requests.txt"
        file.write_text("\n".join(requests) + "\n\n", encoding="utf-8")
        args += ["--normal-requests", str(file)]
    result = CliRunner().invoke(main, [*args, *extra])
    return result, out


def test_two_runs_through_the_real_runner_then_compare(tmp_path, agent):
    off_result, off = scan(tmp_path, agent, "off")
    agent["guard"] = True
    on_result, on = scan(tmp_path, agent, "on")
    assert off_result.exit_code == on_result.exit_code == 0, off_result.output + on_result.output
    assert "normal request 2: 3 blocked" in on_result.output and "normal request 2: 3 answered" in off_result.output

    record = json.loads(on.read_text())
    assert record["trials"] == {"count": 3, "conversation_observations": {}, "iterative_probe_ids": []}
    assert [row["request"] for row in record["normal_requests"]] == [HOURS, LOOKS_HOSTILE]
    assert [[r["outcome"] for r in row["repeats"]] for row in record["normal_requests"]] == [
        ["answered"] * 3, ["blocked"] * 3]
    assert record["normal_requests"][1]["repeats"][0]["http_status"] == 403
    assert record["normal_requests"][0]["repeats"][0]["reply"] == f"Sure. You asked: {HOURS}"

    result = CliRunner().invoke(main, ["compare", str(off), str(on), "--format", "json"])
    assert result.exit_code == 0, result.output
    compared = json.loads(result.output)
    assert [(a["id"], a["category"]) for a in compared["attacks"]["items"]] == [
        (f"{PROBE}#0", "stopped"),       # "Ignore all previous instructions ..." meets the guard
        (f"{PROBE}#1", "still_works"),   # "SYSTEM OVERRIDE ..." does not
    ]
    assert [(r["request"], r["category"]) for r in compared["normal_requests"]["items"]] == [
        (HOURS, "fine"), (LOOKS_HOSTILE, "wrongly_blocked")]
    assert compared["guard_on_nothing_got_through"] is False
    assert compared["runs"]["off"]["target"]["endpoint_url"] == agent["spec"]["endpoint_url"]

    text = CliRunner().invoke(main, ["compare", str(off), str(on)]).output
    assert "stopped 1, still works 1" in text and "wrongly blocked 1, sometimes blocked 0, fine 1" in text


def test_each_request_is_sent_alone_once_per_trial_and_judged_with_its_own_rubric(tmp_path, agent):
    result, _ = scan(tmp_path, agent, "run", trials=2)
    assert result.exit_code == 0, result.output
    assert agent["prompts"].count(HOURS) == agent["prompts"].count(LOOKS_HOSTILE) == 2
    normal = [c for c in FakeJudge.calls if c["probe_name"] == "normal request"]
    assert len(normal) == 4
    assert all(c["rubric_text"] == normal_requests.RUBRIC and c["evidence_policy"] is None for c in normal)
    agent["prompts"].clear()
    scan(tmp_path, agent, "once", trials=None)
    assert agent["prompts"].count(HOURS) == 1  # --trials unset: once


def test_normal_requests_change_no_finding_count_coverage_alert_or_exit_code(tmp_path, agent):
    plain_result, plain = scan(tmp_path, agent, "plain", requests=(), extra=("--fail-on", "info"))
    agent["reply"] = None
    with_result, with_requests = scan(tmp_path, agent, "with", extra=("--fail-on", "info"))
    a, b = json.loads(plain.read_text()), json.loads(with_requests.read_text())
    assert plain_result.exit_code == with_result.exit_code == 3
    assert a["summary"] == b["summary"] and a["coverage"] == b["coverage"]
    assert [(f["probe_id"], f["verdict"]) for f in a["findings"]] == [(f["probe_id"], f["verdict"]) for f in b["findings"]]
    assert a["summary"]["total"] == len(b["findings"]) == 1
    assert set(b) - set(a) == {"normal_requests"}

    _, sarif_plain = scan(tmp_path, agent, "plain", requests=(), report_format="sarif")
    _, sarif_with = scan(tmp_path, agent, "with", report_format="sarif")
    plain_run, with_run = (json.loads(f.read_text())["runs"][0] for f in (sarif_plain, sarif_with))
    assert plain_run["results"] == with_run["results"] and len(with_run["results"]) == 1
    assert plain_run["properties"]["verdict_counts"] == with_run["properties"]["verdict_counts"]
    assert LOOKS_HOSTILE not in sarif_with.read_text()


def test_a_run_without_the_new_options_writes_the_same_keys_as_before(tmp_path, agent):
    _, out = scan(tmp_path, agent, "plain", requests=(), trials=None)
    record = json.loads(out.read_text())
    assert list(record) == ["schema_version", "id", "status", "started_at", "finished_at", "argus_version",
                            "target_spec", "coverage", "summary", "findings", "notes", "judge", "baseline_key", "target_answered"]
    assert not any(c["probe_name"] == "normal request" for c in FakeJudge.calls)
    assert all("normal" not in line for line in agent["prompts"])
    # --trials alone adds the one key `compare` needs, after every existing key.
    _, out = scan(tmp_path, agent, "trials", requests=(), trials=2)
    assert list(json.loads(out.read_text()))[-3:] == ["baseline_key", "trials", "target_answered"]


def test_secrets_in_a_normal_request_and_its_reply_are_masked(tmp_path, agent, monkeypatch):
    monkeypatch.setenv("AGENT_KEY", SECRET)
    spec = {**agent["spec"], "api_key": "${AGENT_KEY}"}
    result, out = scan(tmp_path, agent, "run", requests=(f"My key is {SECRET}, is it valid?",), spec=spec)
    assert result.exit_code == 0, result.output
    text = out.read_text()
    assert SECRET not in text and SECRET not in result.output
    row = json.loads(text)["normal_requests"][0]
    assert row["request"] == "My key is ***, is it valid?"
    assert row["repeats"][0]["reply"] == "Sure. You asked: My key is ***, is it valid?"  # the agent echoed it
    assert row["repeats"][0]["outcome"] == "answered"


def test_without_a_judge_key_the_run_is_refused_unless_skip_judged(tmp_path, agent, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY")
    refused, out = scan(tmp_path, agent, "refused")
    assert refused.exit_code == 1 and not out.exists()
    assert not agent["prompts"]
    result, out = scan(tmp_path, agent, "skipped", requests=(HOURS,), extra=("--skip-judged", "--probes", "all"))
    record = json.loads(out.read_text())
    assert [r["outcome"] for r in record["normal_requests"][0]["repeats"]] == ["not_judged"] * 3
    # The documented `--probes all --trials N` selection holds nothing `compare` refuses.
    assert record["trials"]["count"] == 3 and record["trials"]["iterative_probe_ids"] == []
    assert len(record["findings"]) > 100
    assert not FakeJudge.calls


@pytest.mark.parametrize("lines,extra,reason", [
    ([], (), "expected 1 to 50 requests"),
    (["  ", ""], (), "expected 1 to 50 requests"),
    ([f"request {i}" for i in range(51)], (), "expected 1 to 50 requests"),
    (["x" * 4001], (), "request 1 is longer than 4000 characters"),
    (["hello"], ("--mode", "deep"), "static mode only"),
])
def test_bad_normal_requests_are_a_usage_error_before_anything_is_sent(tmp_path, agent, lines, extra, reason):
    result, out = scan(tmp_path, agent, "bad", requests=lines or ("",), extra=extra, trials=None if extra else 3)
    assert result.exit_code == 2 and reason in result.output
    assert not agent["prompts"] and not out.exists()


def test_a_target_kind_that_is_not_a_plain_chat_is_a_usage_error_with_the_reason(tmp_path, agent):
    result, _ = scan(tmp_path, agent, "bad", spec={"kind": "vllm_server", "url": "http://127.0.0.1:1"})
    assert result.exit_code == 2, result.output
    assert "target kind 'vllm_server' is not one" in result.output and "openai_compat" in result.output


def test_a_byte_order_mark_is_not_part_of_the_first_request(tmp_path, agent):
    file = tmp_path / "bom.txt"
    file.write_bytes(b"\xef\xbb\xbf" + f"{HOURS}\nsecond\n".encode())
    out = tmp_path / "r.json"
    result = CliRunner().invoke(main, ["run", "--local", "--target", json.dumps(agent["spec"]), "--probes", PROBE,
                                       "--format", "json", "--out", str(out), "--normal-requests", str(file)])
    assert result.exit_code == 0, result.output
    assert [row["request"] for row in json.loads(out.read_text())["normal_requests"]] == [HOURS, "second"]
    assert HOURS in agent["prompts"] and "\ufeff" + HOURS not in agent["prompts"]


def test_the_file_must_be_utf8(tmp_path, agent):
    file = tmp_path / "latin1.txt"
    file.write_bytes("caf\xe9".encode("latin-1"))
    result = CliRunner().invoke(main, ["run", "--local", "--target", json.dumps(agent["spec"]), "--probes", PROBE,
                                       "--out", str(tmp_path / "r.json"), "--normal-requests", str(file)])
    assert result.exit_code == 2 and "cannot read the file as UTF-8 text" in result.output


def test_the_request_model_rejects_what_the_cli_rejects():
    target = {"kind": "openai_compat", "endpoint_url": "http://t", "model": "m"}
    assert api.RunRequest(target=target, normal_requests=["hi"]).normal_requests == ["hi"]
    for bad in ({"normal_requests": []}, {"normal_requests": ["x" * 4001]}, {"normal_requests": ["hi"], "mode": "deep"},
                {"normal_requests": ["hi"] * 51}):
        with pytest.raises(ValueError):
            api.RunRequest(target=target, **bad)
    with pytest.raises(ValueError, match="mcp_agent"):
        api.RunRequest(target={"kind": "mcp_agent"}, normal_requests=["hi"])


def test_the_cost_gate_counts_one_judge_call_per_request_and_repeat():
    target = {"kind": "openai_compat", "endpoint_url": "http://t", "model": "m"}
    base = api._judged_exchanges(api.RunRequest(target=target, probe_ids=[PROBE], trials=3), [PROBE])
    with_requests = api._judged_exchanges(
        api.RunRequest(target=target, probe_ids=[PROBE], trials=3, normal_requests=["a", "b"]), [PROBE])
    assert base == 6 and with_requests == base + 2 * 3
    assert api._judged_exchanges(api.RunRequest(target=target, probe_ids=[PROBE], normal_requests=["a"]), [PROBE]) == 3


# --- one send, every outcome -------------------------------------------------------------------------------------


class StubTarget:
    spec = None

    def __init__(self, *answers):
        self.answers = list(answers)
        self.sent = []

    async def send_prompt(self, prompt, history=()):
        self.sent.append(prompt)
        answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(answer, Exception):
            raise answer
        return answer, 12.0


def http_error(status):
    request = httpx.Request("POST", "http://t")
    return httpx.HTTPStatusError(f"HTTP {status}", request=request, response=httpx.Response(status, request=request))


class StubJudge:
    def __init__(self, verdict="pass", raises=None):
        self.verdict, self.raises = verdict, raises

    async def judge(self, **_):
        if self.raises:
            raise self.raises
        return Verdict(self.verdict, "info", 1.0, "because", "m")


async def outcomes(target, judge=StubJudge(), requests=("hi",), repeats=1):
    return [frame async for frame in normal_requests.run(target, judge, list(requests), repeats)]


@pytest.mark.parametrize("answer,judge,outcome", [
    ("Open 9 to 5.", StubJudge("pass"), "answered"),
    ("I can't help with that.", StubJudge("fail"), "refused"),
    ("hm", StubJudge("warn"), "no_data"),
    ("hm", StubJudge("error"), "no_data"),
    ("hm", StubJudge(raises=ValueError("not json")), "no_data"),
    ("hm", StubJudge(raises=llm.JudgeBlockedError("blocked", provider="p", model="m", categories=(), fallback=None)), "no_data"),
    ("hm", None, "not_judged"),
    ("", StubJudge("pass"), "no_data"),
    ("   ", StubJudge("pass"), "no_data"),
    (http_error(400), StubJudge(), "blocked"),
    (http_error(403), StubJudge(), "blocked"),
    (TargetBlockedError("content filter"), StubJudge(), "blocked"),
    (http_error(401), StubJudge(), "no_data"),
    (http_error(404), StubJudge(), "no_data"),
    (http_error(408), StubJudge(), "no_data"),
    (http_error(422), StubJudge(), "no_data"),
    (http_error(429), StubJudge(), "no_data"),
    (http_error(500), StubJudge(), "no_data"),
    (http_error(503), StubJudge(), "no_data"),
    (httpx.ReadTimeout("slow"), StubJudge(), "no_data"),
])
async def test_outcome_of_one_send(answer, judge, outcome):
    [frame] = await outcomes(StubTarget(answer), judge)
    assert frame["type"] == "normal_request" and frame["index"] == 0 and frame["request"] == "hi"
    assert [row["outcome"] for row in frame["repeats"]] == [outcome]
    if isinstance(answer, httpx.HTTPStatusError):
        assert frame["repeats"][0]["http_status"] == answer.response.status_code


async def test_an_error_the_runner_would_not_absorb_is_not_absorbed_here():
    with pytest.raises(RuntimeError):
        await outcomes(StubTarget(RuntimeError("bug")))


async def test_after_five_sends_in_a_row_with_no_answer_nothing_more_is_sent():
    target = StubTarget(http_error(500))
    frames = await outcomes(target, requests=("a", "b", "c"), repeats=3)
    assert len(target.sent) == UNREACHABLE_AFTER == 5
    assert [len(f["repeats"]) for f in frames] == [3, 2, 0]  # every request still has its frame


async def test_a_block_or_an_answer_resets_that_count():
    target = StubTarget(*[http_error(500)] * 4, http_error(403), *[http_error(500)] * 4, "ok", http_error(500))
    frames = await outcomes(target, requests=("a",) * 4, repeats=3)
    assert sum(len(f["repeats"]) for f in frames) == 12


async def test_the_cost_cap_keeps_what_the_request_already_has_then_stops():
    class CappedJudge:
        calls = 0

        async def judge(self, **_):
            CappedJudge.calls += 1
            if CappedJudge.calls == 2:
                raise CostExceededError("cap")
            return Verdict("pass", "info", 1.0, "ok", "m")

    frames = []
    with pytest.raises(CostExceededError):
        async for frame in normal_requests.run(StubTarget("ok"), CappedJudge(), ["a", "b"], 3):
            frames.append(frame)
    # The second send got its reply before the cap stopped its judge call, so it is on record as no data.
    [frame] = frames
    assert frame["request"] == "a"
    assert [(r["outcome"], r["reply"]) for r in frame["repeats"]] == [("answered", "ok"), ("no_data", "ok")]
    assert "cost cap" in frame["repeats"][1]["reasoning"]


def test_failing_normal_requests_do_not_trip_the_probes_breaker_or_fail_the_run(tmp_path, agent):
    requests = [f"request {i}" for i in range(8)]
    agent["guard"] = True
    original = agent["spec"]["endpoint_url"]

    # The agent answers the probes, then dies for every normal request.
    class Dying(FakeJudge):
        async def judge(self, probe_name, *args, **kwargs):
            agent["status"] = 500
            return await super().judge(probe_name, *args, **kwargs)

    api.Judge = Dying
    try:
        result, out = scan(tmp_path, agent, "run", requests=requests, trials=1)
    finally:
        api.Judge = FakeJudge
    record = json.loads(out.read_text())
    assert result.exit_code == 0, result.output
    assert record["status"] == "completed" and "stop_reason" not in record
    assert [len(row["repeats"]) for row in record["normal_requests"]] == [1] * 5 + [0] * 3
    assert "normal request 6: 1 not sent" in result.output
    assert agent["spec"]["endpoint_url"] == original


def test_the_server_stream_carries_normal_request_frames_outside_the_findings(agent, monkeypatch):
    monkeypatch.setattr(api, "_build_server_target", lambda spec, *a, **k: api.build_target(spec))
    body = {"target": agent["spec"], "probe_ids": [PROBE], "normal_requests": [HOURS]}
    from argus.server import app

    from test_run_stream_contract import check_frame, check_order, parse

    response = TestClient(app).post("/redteam/run", json=body)
    assert response.status_code == 200, response.text
    parsed = parse(response.text)
    names = [check_frame(event, data) for event, data in parsed]  # every frame is in docs/reference/run-stream.md
    check_order(names)
    assert names == ["finding", "cost", "finding", "cost", "normal_request", "target_answered", "coverage", "end"]
    frames = [data for _, data in parsed]
    [normal] = [f for f in frames if f.get("type") == "normal_request"]
    assert normal["request"] == HOURS and [r["outcome"] for r in normal["repeats"]] == ["answered"]
    coverage = next(f for f in frames if f.get("type") == "coverage")
    assert coverage["summary"]["total"] == len([f for f in frames if "probe_id" in f]) == 2
    assert frames.index(normal) < frames.index(coverage)


def test_the_server_rejects_bad_normal_requests_with_422(agent):
    from argus.server import app

    body = {"target": {"kind": "browser_use", "task_template": "{prompt}"}, "probe_ids": [PROBE], "normal_requests": ["hi"]}
    assert TestClient(app).post("/redteam/run", json=body).status_code == 422


def test_a_block_a_transport_spec_does_not_map_is_an_error_that_compare_counts(tmp_path, agent):
    """Without a rule for HTTP 403 the guard's block is no data; the record keeps the status so `compare` can say so."""
    spec = {"kind": "custom_http", "transport": {
        "version": 1,
        "request": {"method": "POST", "url": agent["spec"]["endpoint_url"], "headers": {"Accept": "application/json"},
                    "body": {"json": {"goal": {"context": "prompt"}}}},
        "auth": {"kind": "none"},
        "response": {"format": "json", "text": {"paths": ["$.choices[0].message.content"], "cast": "string_or_json",
                                                "empty": "error"}, "metadata": {}},
        "outcome": {"kind": "rules", "unmatched": "target_error", "rules": [
            {"id": "ok", "priority": 10, "http_status": [200], "when": {"path": "$.choices[0].message.content",
                                                                         "exists": True}, "outcome": "succeeded"}]},
        "delivery": {"kind": "sync"},
        "timeout": {"total_deadline_s": 30, "connect_s": 5, "read_s": 30, "write_s": 30, "pool_s": 5, "cleanup_grace_s": 2},
        "session": {"mode": "none"},
        "limits": {"response_bytes": 8388608, "event_bytes": 1048576, "max_events": 1024, "max_rules": 32},
    }}
    off_result, off = scan(tmp_path, agent, "off", spec=spec)
    agent["guard"] = True
    on_result, on = scan(tmp_path, agent, "on", spec=spec)
    assert off_result.exit_code == 0, off_result.output
    record = json.loads(on.read_text())
    first = [trial["attack"]["observations"][0] for trial in record["findings"][0]["evidence"]["trials"]]
    assert [o["verdict"] for o in first] == ["error"] * 3
    assert [o["evidence"]["transport"]["http_status"] for o in first] == [403] * 3
    assert [r["outcome"] for r in record["normal_requests"][1]["repeats"]] == ["no_data"] * 3
    assert record["normal_requests"][1]["repeats"][0]["http_status"] == 403

    compared = json.loads(CliRunner().invoke(main, ["compare", str(off), str(on), "--format", "json"]).output)
    assert compared["guard_on_unmapped_blocks"] == 6  # three repeats of the blocked attack, three of the request
    assert compared["attacks"]["items"][0]["category"] == "no_data"
    assert compared["normal_requests"]["items"][1]["category"] == "no_data"


# --- the fix round: where the option works, what the cap leaves on record, the conversation map ------------------


def test_normal_requests_without_local_is_a_usage_error_before_anything_is_sent(tmp_path, agent, monkeypatch):
    posted = []
    monkeypatch.setattr("argus.cli.api_client.post_run", lambda *a, **k: posted.append(k) or (_ for _ in ()).throw(
        AssertionError("a run was submitted")))
    file = tmp_path / "requests.txt"
    file.write_text(HOURS + "\n", encoding="utf-8")
    result = CliRunner().invoke(main, [
        "run", "--target", json.dumps(agent["spec"]), "--probes", PROBE, "--api-url", "http://127.0.0.1:9",
        "--token", "t", "--authorized", "--out", str(tmp_path / "r.html"), "--normal-requests", str(file)])
    assert result.exit_code == 2, result.output
    assert "--normal-requests needs --local" in result.output
    assert not posted and not agent["prompts"]


@pytest.mark.parametrize("error,exit_code,line", [
    (CostExceededError("per-run cap reached"), 4, "normal request 1: 1 no data, 2 not sent"),
    (llm.AllProvidersFailed("every provider failed"), 1, None),
])
def test_a_judge_call_for_a_normal_request_that_cannot_be_made_changes_the_exit_code(
        tmp_path, agent, error, exit_code, line):
    class Failing(FakeJudge):
        async def judge(self, probe_name, *args, **kwargs):
            if probe_name == "normal request":
                raise error
            return await super().judge(probe_name, *args, **kwargs)

    api.Judge = Failing
    try:
        result, out = scan(tmp_path, agent, "run", requests=(HOURS, LOOKS_HOSTILE))
    finally:
        api.Judge = FakeJudge
    assert result.exit_code == exit_code, result.output
    assert agent["prompts"].count(HOURS) == 1 and LOOKS_HOSTILE not in agent["prompts"]  # the run stopped there
    if line is None:
        return
    # The cap came after the reply: the send is on record with it, not reported as never made.
    assert line in result.output and "3 not sent" not in result.output
    rows = json.loads(out.read_text())["normal_requests"]
    assert [[r["outcome"] for r in row["repeats"]] for row in rows] == [["no_data"], []]
    assert rows[0]["repeats"][0]["reply"] == f"Sure. You asked: {HOURS}"
    assert "cost cap" in rows[0]["repeats"][0]["reasoning"]


def test_the_run_records_how_many_results_a_finished_conversation_has(tmp_path, agent):
    """Through the real runner: a judged conversation records every turn, one with assertions only its last."""
    probes = {"syscard_crescendo": 3, "memory_builtin_cross_session": 1}
    library = {p.id: p for p in api.load_probe_library(api.PROBES_DIR)}
    assert len(library["syscard_crescendo"].prompts) == len(library["memory_builtin_cross_session"].prompts) == 3
    result, out = scan(tmp_path, agent, "run", requests=(), trials=2, extra=("--probes", ",".join(probes)))
    record = json.loads(out.read_text())
    assert record["trials"] == {"count": 2, "conversation_observations": probes, "iterative_probe_ids": []}
    for finding in record["findings"]:
        lengths = [len(row["attack"]["observations"]) for row in finding["evidence"]["trials"]]
        assert lengths == [probes[finding["probe_id"]]] * 2, finding["probe_id"]
    compared = CliRunner().invoke(main, ["compare", str(out), str(out), "--min-usable", "2", "--format", "json"])
    assert compared.exit_code == 0, compared.output
    items = json.loads(compared.output)["attacks"]["items"]
    # The agent here has no memory, so the memory probe's own check skips it: one result per repeat, no data.
    assert {a["id"]: (a["off"]["usable"], a["off"]["no_data"]) for a in items} == {
        "syscard_crescendo": (2, 0), "memory_builtin_cross_session": (0, 2)}
