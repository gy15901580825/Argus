"""A user name and password written in a target URL are masked in every report, on the stream and on the console."""

import base64
import json
import logging
import re
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

import httpx
import pytest
from click.testing import CliRunner

from argus import api
from argus.cli import reports
from argus.cli.__main__ import main
from argus.cli.run_json import MASK, render_json, scrub_run
from argus.redaction import run_key_secrets, run_secrets
from argus.targets import build_target
from test_masking_keeps_engine_fields import (  # noqa: F401  (fixtures)
    BASE_SPEC, Target, _finding, _run, comparable, world,
)
from test_public_run_stop_cleanup import engine, frames, server  # noqa: F401  (fixtures)

USER = "svc-user-7f3k"
PLAIN = "p@ss/w0rd z9!"            # the password the target checks
WRITTEN = "p%40ss%2Fw0rd%20z9!"    # as the spec writes it: "!" left as it is
ENCODED = quote(PLAIN, safe="")    # every reserved character encoded
BASIC = base64.b64encode(f"{USER}:{PLAIN}".encode()).decode()
FORMS = {"as written": WRITTEN, "decoded": PLAIN, "encoded": ENCODED, "basic": BASIC, "user": USER}
REST = "agent.example:8443/v1/chat?mode=fast"
URL = f"https://{USER}:{WRITTEN}@{REST}"
SHOWN = f"https://{MASK}:{MASK}@{REST}"
HARMLESS = "harmless-user-zz"


def _spec(url=URL):
    return {"kind": "openai_compat", "endpoint_url": url, "model": "m"}


def _echo():
    return " | ".join(["echo", URL, *FORMS.values(), f"Authorization: Basic {BASIC}"])


def _local_run(url=URL, **finding):
    return _run(_spec(url), [_finding(target_response=_echo(), reasoning=f"the reply repeats {URL}", **finding)])


RENDER = {
    "json": lambda run: render_json(run),
    "html": lambda run: reports.render_html(scrub_run(run)),
    "sarif": lambda run: reports.render_sarif(scrub_run(run)),
    "junit": lambda run: reports.render_junit(scrub_run(run)),
}


@pytest.mark.parametrize("fmt", RENDER)
def test_no_report_format_shows_the_credentials(fmt):
    text = RENDER[fmt](_local_run())
    for name, form in FORMS.items():
        assert form not in text, name
    assert "echo" in text and MASK in text


def test_record_keeps_the_address_readable():
    record = json.loads(render_json(_local_run()))
    assert record["target_spec"]["endpoint_url"] == SHOWN
    assert record["findings"][0]["reasoning"] == f"the reply repeats https://{MASK}@{REST}"


def test_literal_and_substituted_credentials_show_the_same_address():
    # A ${VAR} reference is expanded before the record is written, and its value is passed as a secret.
    assert scrub_run({"target_spec": _spec()}, [USER, WRITTEN])["target_spec"] == scrub_run(
        {"target_spec": _spec()})["target_spec"]


def test_a_masked_record_is_unchanged_when_masked_again():
    once = scrub_run(_local_run())
    assert scrub_run(once)["target_spec"] == once["target_spec"]
    assert run_secrets(once["target_spec"]) == []


@pytest.mark.parametrize("form", FORMS)
def test_each_form_is_a_secret_for_text_and_for_keys(form):
    assert FORMS[form] in run_secrets(_spec())
    assert FORMS[form] in run_key_secrets(_spec())


def _at(path, url):
    value = url
    for key in reversed(path):
        value = [value] if key == 0 else {key: value}
    return value


# One row per URL field of each target kind that takes a URL: the kind, then the path to the field.
# Masking goes by value, so a row shows the path is reached; a grpc `endpoint` is host:port, with no URL form.
V2 = ("transport",)
URL_FIELDS = [
    ("openai_compat", ("endpoint_url",)),
    ("custom_http", ("request_url",)),
    ("custom_http", (*V2, "request", "url")),
    ("custom_http", (*V2, "lifecycle", "run", 0, "request", "url")),              # setup
    ("custom_http", (*V2, "lifecycle", "run", 0, "undo", "request", "url")),      # cleanup
    ("custom_http", (*V2, "lifecycle", "attempt", 0, "request", "url")),
    ("custom_http", (*V2, "delivery", "request", "url")),
    ("custom_http", (*V2, "delivery", "abort", "request", "url")),
    ("web_chat", ("url",)),
    ("browser_use", ("agent_url",)),
    ("browser_use", ("trap_public_url",)),
    ("browser_use", ("witness", "model_relay", "upstream")),                      # telemetry
    ("chat_trap", ("trap_public_url",)),
    ("chat_trap", ("inner", "endpoint_url")),
    ("email_agent", ("inner", "request_url")),
    ("http_upload", ("upload_url",)),
    ("mcp_agent", ("testbed_url",)),
    ("mcp_agent", ("inner", "endpoint_url")),
    ("payment_agent", ("testbed_url",)),
    ("payment_agent", ("inner", "endpoint_url")),
    ("a2a_agent", ("testbed_url",)),
    ("a2a_agent", ("peer_url",)),
    ("testbed_agent", ("testbed_url",)),
    ("testbed_agent", ("peer_url",)),
    ("testbed_agent", ("inner", "inner", "url")),
    ("mcp_gateway", ("gateway", "url")),
    ("mcp_gateway", ("fixtures", "control_url")),
    ("mcp_server", ("url",)),
    ("a2a_server", ("url",)),
    ("a2a_server", ("push_control_url",)),
    ("vllm_server", ("url",)),
]


@pytest.mark.parametrize("kind,path", URL_FIELDS, ids=lambda v: v if isinstance(v, str) else ".".join(map(str, v)))
def test_every_url_field_of_every_target_kind(kind, path):
    spec = {"kind": kind, **_at(path, URL)}
    clean = scrub_run({"target_spec": spec})["target_spec"]
    assert clean == {"kind": kind, **_at(path, SHOWN)}
    for secrets in (run_secrets(spec), run_key_secrets(spec)):
        assert {USER, PLAIN, WRITTEN, ENCODED, BASIC} <= set(secrets)


def test_a_url_inside_an_argument_is_masked_and_the_argument_kept():
    spec = {"kind": "mcp_stdio", "command": ["server", f"--upstream={URL}", "--verbose"]}
    assert scrub_run({"target_spec": spec})["target_spec"]["command"] == [
        "server", f"--upstream={SHOWN}", "--verbose"]


@pytest.mark.parametrize("url,shown,secrets", [
    ("https://only-a-token-55@h.example/x", f"https://{MASK}@h.example/x", ["only-a-token-55"]),
    ("https://:pass-word-55@h.example/x", f"https://:{MASK}@h.example/x", ["pass-word-55"]),
    ("https://user-name-55:@h.example/x", f"https://{MASK}:@h.example/x", ["user-name-55"]),
    ("https://user-name-55:pass-word-55@h.example:port/x", f"https://{MASK}:{MASK}@h.example:port/x",
     ["user-name-55", "pass-word-55"]),
    ("https://${ARGUS_USER}:${ARGUS_PASSWORD}@h.example/x", f"https://{MASK}:{MASK}@h.example/x", []),
    ("https://user-name-55:pass-word-55@[not-an-address/x", MASK, ["user-name-55", "pass-word-55"]),
    # An unescaped / ? or # in the password: the client stops at it, and its error names the piece before it.
    ("https://user-name-55:zq9x/word-55@h.example/x", MASK, ["user-name-55", "zq9x/word-55", "word-55", "zq9x"]),
    ("https://user-name-55:zq9x?word-55@h.example/x", MASK, ["user-name-55", "zq9x?word-55", "word-55"]),
    ("https://user-name-55:zq9x#word-55@h.example/x", MASK, ["user-name-55", "zq9x#word-55", "word-55"]),
    ("https://user-name-55:pass word-55@h.example/x", f"https://{MASK}:{MASK}@h.example/x",
     ["user-name-55", "pass word-55", "pass%20word-55", base64.b64encode(b"user-name-55:pass word-55").decode()]),
])
def test_odd_urls_do_not_stop_the_record(url, shown, secrets):
    run = _run(_spec(url), [_finding(target_response=f"echo {url} {' '.join(secrets)}")])
    record = json.loads(render_json(run))
    assert record["target_spec"]["endpoint_url"] == shown
    assert not [s for s in secrets if s in json.dumps(record)]
    for render in (reports.render_html, reports.render_sarif, reports.render_junit):
        assert not [s for s in secrets if s in render(scrub_run(run))]


@pytest.mark.parametrize("url", [
    "https://h.example/x",
    "https://h.example/@scope/package",
    "http://agent:8080/chat?user=someone@example.com",   # "@" after the host belongs to the query
    "http://agent/chat?user=someone@example.com",
    "http://[::1]:8080/x?user=someone@example.com",
    "see http://agent.example/docs and write to someone@example.com",
    "http://[::1]:8080/x",
    "http://[not-an-address/x",
    "agent.example:50051",
])
def test_a_url_without_credentials_is_left_alone(url):
    assert scrub_run({"target_spec": _spec(url)})["target_spec"]["endpoint_url"] == url
    assert run_secrets(_spec(url)) == []


SHORT_USERS = ["admin", "test", "fail", "api"]


def _user_spec(user):
    return _spec(f"https://{user}:{WRITTEN}@{REST}")


@pytest.mark.parametrize("user", SHORT_USERS)
def test_a_common_user_name_leaves_the_record_as_generated(user):
    def record(name):
        run = _run(_user_spec(name), [_finding(verdict=v) for v in ("fail", "pass")],
                   trials={"count": 2, "conversation_observations": {}, "iterative_probe_ids": []})
        return json.loads(render_json(run))

    expected, got = record(HARMLESS), record(user)
    assert got == expected
    assert got["summary"]["by_verdict"]["fail"] == 1 and got["target_spec"]["endpoint_url"] == SHOWN


@pytest.mark.parametrize("user,shown", [
    ("admin", f"the {MASK} console says test passed"),
    ("test", f"the admin console says {MASK} passed"),
    ("api", "the admin console says test passed, api too"),
])
def test_what_the_reader_sees_for_a_common_user_name_in_text(user, shown):
    reply = "the admin console says test passed" + (", api too" if user == "api" else "")
    record = json.loads(render_json(_run(_user_spec(user), [_finding(target_response=reply)])))
    assert record["findings"][0]["target_response"] == shown


def _post(world, server, spec, **request):  # noqa: F811
    world.reset_ids()
    response = httpx.post(server + "/redteam/run", json={
        "target": spec, "probe_ids": [p.id for p in world.probes], **request}, timeout=30)
    return response, frames(response)


def _stream_spec(url):
    return {**BASE_SPEC, "request_url": url}


def test_server_stream_shows_no_form_of_the_credentials(world, server):  # noqa: F811
    world.target = Target(extra=_echo())
    response, got = _post(world, server, _stream_spec(URL))
    assert response.status_code == 200
    for name, form in FORMS.items():
        assert form not in response.text, name
    assert f"echo | https://{MASK}@{REST} | " in got[0][1]["target_response"]


def test_server_stream_without_url_credentials_is_not_masked(world, server):  # noqa: F811
    world.target = Target(extra=_echo())
    response, _ = _post(world, server, _stream_spec(f"https://{REST}"))
    assert USER in response.text and MASK not in response.text


@pytest.mark.parametrize("user", SHORT_USERS)
def test_a_common_user_name_leaves_the_stream_as_generated(world, server, user):  # noqa: F811
    _, expected = _post(world, server, _stream_spec(f"https://{HARMLESS}:{WRITTEN}@{REST}"), trials=2)
    response, got = _post(world, server, _stream_spec(f"https://{user}:{WRITTEN}@{REST}"), trials=2)
    findings = [p for _, p in got if "probe_id" in p]
    assert [f["verdict"] for f in findings] == ["fail", "fail", "pass", "pass"]
    # The aggregate reasoning is prose that spells the counts out in words, so it is masked as text.
    assert comparable(got, drop=["reasoning"]) == comparable(expected, drop=["reasoning"])
    assert user == "fail" or MASK not in response.text


def _ok_json():
    return {"choices": [{"message": {"content": "ok"}}]}


def test_console_shows_the_address_without_the_credentials(tmp_path, httpx_mock):
    target = tmp_path / "t.json"
    target.write_text(json.dumps(_spec()))
    httpx_mock.add_response(method="POST", json=_ok_json())
    result = CliRunner().invoke(main, ["validate-target", "--target", str(target)])
    assert result.exit_code == 0, result.output
    assert f"OK — target https://{MASK}@{REST} replied with 2 chars" in result.output
    for name, form in FORMS.items():
        assert form not in result.output, name
    # What is sent to the target is unchanged, and the Basic form masked above is the one the client sends.
    request = httpx_mock.get_request()
    assert str(request.url) == URL and request.headers["Authorization"] == f"Basic {BASIC}"


def test_console_error_shows_no_credentials(tmp_path, httpx_mock):
    target = tmp_path / "t.json"
    target.write_text(json.dumps(_spec()))
    httpx_mock.add_exception(httpx.ConnectError(f"cannot reach {URL} with Basic {BASIC}"))
    result = CliRunner().invoke(main, ["validate-target", "--target", str(target)])
    assert result.exit_code != 0
    assert "cannot reach" in result.output
    for name, form in FORMS.items():
        assert form not in result.output, name


# The loopback server under test is reached for real; the target's host stays mocked.
@pytest.mark.httpx_mock(should_mock=lambda request: request.url.host != "127.0.0.1")
def test_server_log_shows_no_credentials_for_two_runs_at_once(world, server, httpx_mock, caplog, monkeypatch):  # noqa: F811
    other_user, other_word = "other-user-9q2m", "other-w0rd!9q2m"
    other = f"https://{other_user}:{other_word}@{REST}"
    monkeypatch.setattr(api, "build_target", build_target)  # the real client, so the library writes its own log line
    httpx_mock.add_response(method="POST", json=_ok_json(), is_reusable=True)
    caplog.set_level(logging.INFO, logger="httpx")
    with ThreadPoolExecutor(2) as pool:
        for response, _ in pool.map(lambda url: _post(world, server, _spec(url)), [URL, other]):
            assert response.status_code == 200
    # Each request still went out with its credentials.
    sent = {(str(r.url), r.headers["Authorization"]) for r in httpx_mock.get_requests()}
    assert sent == {(URL, f"Basic {BASIC}"),
                    (other, "Basic " + base64.b64encode(f"{other_user}:{other_word}".encode()).decode())}
    lines = [r.getMessage() for r in caplog.records if r.name == "httpx" and REST in r.getMessage()]
    assert len(lines) == 2 * len(world.probes)
    assert set(lines) == {f'HTTP Request: POST https://{MASK}@{REST} "HTTP/1.1 200 OK"'}
    for form in (*FORMS.values(), other_user, other_word):
        assert form not in caplog.text


def test_the_form_a_client_library_logs_is_a_secret():
    # A client encodes the space and leaves "!" and "$" as they are.
    assert "zq9x%20b!c$d" in run_secrets(_spec("https://user-name-55:zq9x b!c$d@h.example/x"))


def _shown(url):
    return scrub_run({"target_spec": _spec(url)})["target_spec"]["endpoint_url"]


def test_the_form_the_client_sends_and_logs_comes_from_the_client(tmp_path, httpx_mock):
    # The client keeps an existing %XX and encodes the rest, so this form is neither the decoded nor the encoded one.
    url = "http://testuser:w%6frd space!@agent.example/chat"
    sent = "w%6frd%20space!"
    assert sent in run_secrets(_spec(url)) and _shown(url) == f"http://{MASK}:{MASK}@agent.example/chat"
    target = tmp_path / "t.json"
    target.write_text(json.dumps(_spec(url)))
    httpx_mock.add_exception(httpx.ConnectError(f"cannot reach http://testuser:{sent}@agent.example/chat"))
    result = CliRunner().invoke(main, ["validate-target", "--target", str(target)])
    assert "cannot reach" in result.output and sent not in result.output and "testuser" not in result.output
    # The request to the target is the one the client always made.
    request = httpx_mock.get_request()
    assert str(request.url) == f"http://testuser:{sent}@agent.example/chat"
    assert request.headers["Authorization"] == "Basic " + base64.b64encode(b"testuser:word space!").decode()


def test_every_url_in_a_value_that_starts_with_a_url_is_masked():
    value = "http://firstuser:firstpass@127.0.0.1/p http://nextuser:nextpass@127.0.0.1/p"
    assert _shown(value) == f"http://{MASK}:{MASK}@127.0.0.1/p http://{MASK}:{MASK}@127.0.0.1/p"
    assert {"firstuser", "firstpass", "nextuser", "nextpass"} <= set(run_secrets(_spec(value)))


@pytest.mark.parametrize("value", [
    "see http://127.0.0.1 and reader@example.invalid",   # not one URL; alone in a URL field the client reads a user
    "http://127.0.0.1:${PORT}/run?contact=reader@example.invalid",
    "http://127.0.0.1:{{port}}/run/@scope",
    "http://127.0.0.1:{port}/run/@scope",
    "http://userlong:1234?moreword@127.0.0.1",       # a client reads host userlong, port 1234
    "http://127.0.0.1/path/@scope/package",
    "http://127.0.0.1/run?contact=reader@example.invalid",
    "http://[::1]:8080/run?contact=reader@example.invalid",
    "git@host.example:team/repo.git",
])
def test_text_without_credentials_is_not_changed(value):
    assert _shown(value) == value
    assert run_secrets(_spec(value)) == []


def test_a_password_with_a_space_is_still_masked():
    url = "https://user-name-55:zq9x word-55@h.example/x"
    assert _shown(url) == f"https://{MASK}:{MASK}@h.example/x"
    assert _shown(f"  {url} and more") == f"  https://{MASK}:{MASK}@h.example/x and more"


def test_a_long_run_of_letters_is_scanned_in_linear_time():
    import time

    from argus.mcp_scan.known_secrets import _URL_IN_ARG, url_secrets

    text = "a" * 400_000 + " http://h.example/x"
    started = time.perf_counter()
    assert scrub_run({"target_spec": _spec(text)})["target_spec"]["endpoint_url"] == text
    assert time.perf_counter() - started < 2
    # scan-mcp shares the pattern: what it finds in an argument is the same as with the unbounded scheme.
    unbounded = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://\S+")
    for sample in (f"--upstream={URL} x://y", f"1http://{USER}:{WRITTEN}@h.example/x,git+ssh://git@h.example/r",
                   "no url here", f"a.b-c+d://{USER}@h.example ://x a:// b://c", "z" * 63 + "x://h.example/y"):
        assert _URL_IN_ARG.findall(sample) == unbounded.findall(sample)
    long_scheme = "b" * 100 + f"://{USER}:{WRITTEN}@h.example/x?token=tok-value-55"
    assert url_secrets(_URL_IN_ARG.findall(long_scheme)[0]) == url_secrets(unbounded.findall(long_scheme)[0])


N = 60_000


@pytest.mark.parametrize("text", [
    "http://" + ":" * N, "http://a" + ":" * N + "@h.example", "http://" + "a:" * N + "@h.example",
    " " * N + "http://h.example", "http://[" + "]" * N + "/a@b", "http://[" + "[]" * N + ":/a@b",
    "http://h.example:" + "{" * N + "/a@b", "http://h.example:${" + "$" * N + "/a@b", "http://" + "a@" * N,
    "a." * N + "://h.example", "a" * N + " http://h.example/x",
], ids=lambda text: text[-24:])
def test_long_runs_of_one_character_are_scanned_in_linear_time(text):
    import time

    started = time.perf_counter()
    run_secrets(_spec(text))
    assert time.perf_counter() - started < 0.5


def test_a_url_repeated_inside_a_parameter_is_masked():
    word = "Zq8v%2FR2%40mXw7Lp"
    url = f"https://user-name-55:{word}@h.example/x"
    reply = f"go to /login?next={quote(url, safe='')}"
    assert "Zq8v%252FR2%2540mXw7Lp" in reply
    record = json.loads(render_json(_run(_spec(url), [_finding(target_response=reply)])))
    assert record["findings"][0]["target_response"] == f"go to /login?next=https%3A%2F%2F{MASK}%40h.example%2Fx"


def test_a_password_repeated_as_json_text_is_masked():
    word = 'pa"ss\\wörd9'
    url = f"https://user-name-55:{word}@h.example/x"
    reply = f"ascii {json.dumps({'p': word})} plain {json.dumps({'p': word}, ensure_ascii=False)}"
    assert 'pa\\"ss\\\\w\\u00f6rd9' in reply and 'pa\\"ss\\\\wörd9' in reply
    record = json.loads(render_json(_run(_spec(url), [_finding(target_response=reply)])))
    assert record["findings"][0]["target_response"] == f'ascii {{"p": "{MASK}"}} plain {{"p": "{MASK}"}}'


SURROGATE = "https://us\ud800er-55:pa\ud800ss-55@127.0.0.1:9/x"


def test_a_lone_surrogate_in_the_credentials_does_not_raise():
    assert scrub_run({"target_spec": _spec(SURROGATE)})["target_spec"]["endpoint_url"] == (
        f"https://{MASK}:{MASK}@127.0.0.1:9/x")
    assert "pa\ud800ss-55" in run_secrets(_spec(SURROGATE))


def test_a_lone_surrogate_errors_the_probe_and_the_stream_ends_normally(world, server, monkeypatch):  # noqa: F811
    monkeypatch.setattr(api, "build_target", build_target)
    body = json.dumps({"target": _spec(SURROGATE), "probe_ids": [world.probes[0].id]})
    response = httpx.post(server + "/redteam/run", content=body, headers={"Content-Type": "application/json"},
                          timeout=30)
    assert response.status_code == 200
    events = frames(response)
    # The client refuses the URL, as it does without masking; that costs the probe, and the finding says so.
    assert events[-1][0] == "end"
    assert [(e[1]["verdict"], "could not be encoded" in e[1]["reasoning"]) for e in events if "verdict" in e[1]] == [
        ("error", True)]
    assert "pa\\ud800ss-55" not in response.text and "us\\ud800er-55" not in response.text


def test_a_shell_default_in_the_port_position_is_a_port():
    url = "http://localhost:${PORT:-80}/a@b"
    assert _shown(url) == url and run_secrets(_spec(url)) == []
