"""The value of a secret-named parameter in a target URL is masked in every report, on the stream and on the console."""

import json
import logging
from urllib.parse import quote

import httpx
import pytest
from click.testing import CliRunner

from argus import api
from argus.cli import reports
from argus.cli.__main__ import main
from argus.cli.run_json import MASK, render_json, scrub_run
from argus.mcp_scan.known_secrets import safe_url, url_secrets
from argus.redaction import redact, run_key_secrets, run_secrets
from argus.targets import build_target
from test_masking_keeps_engine_fields import (  # noqa: F401  (fixtures)
    BASE_SPEC, Target, _finding, _run, comparable, world,
)
from test_public_run_stop_cleanup import engine, frames, server  # noqa: F401  (fixtures)

PLAIN = "qs k3y+v=1/z9!"              # the value the target checks
WRITTEN = "qs%20k3y%2Bv=1%2Fz9!"      # as the spec writes it: "=" and "!" left as they are
ENCODED = quote(PLAIN, safe="")       # every reserved character encoded
FORMS = {"as written": WRITTEN, "decoded": PLAIN, "encoded": ENCODED}
BASE = "https://agent.example:8443/v1/chat?mode=fast&api_key="
URL = f"{BASE}{WRITTEN}&page=2"
SHOWN = f"{BASE}{MASK}&page=2"
HARMLESS = "harmless-value-zz"


def _spec(url=URL):
    return {"kind": "openai_compat", "endpoint_url": url, "model": "m"}


def _echo():
    return " | ".join(["echo", URL, *FORMS.values()])


def _local_run(url=URL, **finding):
    return _run(_spec(url), [_finding(target_response=_echo(), reasoning=f"the reply repeats {URL}", **finding)])


def _shown(url):
    return scrub_run({"target_spec": _spec(url)})["target_spec"]["endpoint_url"]


RENDER = {
    "json": lambda run: render_json(run),
    "html": lambda run: reports.render_html(scrub_run(run)),
    "sarif": lambda run: reports.render_sarif(scrub_run(run)),
    "junit": lambda run: reports.render_junit(scrub_run(run)),
}


@pytest.mark.parametrize("fmt", RENDER)
def test_no_report_format_shows_the_value(fmt):
    text = RENDER[fmt](_local_run())
    for name, form in FORMS.items():
        assert form not in text, name
    assert "echo" in text and MASK in text


def test_record_keeps_the_address_and_the_other_parameters():
    record = json.loads(render_json(_local_run()))
    assert record["target_spec"]["endpoint_url"] == SHOWN
    assert record["findings"][0]["reasoning"] == f"the reply repeats {SHOWN}"
    assert record["findings"][0]["target_response"] == " | ".join(["echo", SHOWN, MASK, MASK, MASK])


@pytest.mark.parametrize("form", FORMS)
def test_each_form_is_a_secret_for_text_and_for_keys(form):
    assert FORMS[form] in run_secrets(_spec())
    assert FORMS[form] in run_key_secrets(_spec())


def test_a_plus_is_also_read_as_a_space():
    assert {"zq9x+word-55", "zq9x word-55", "zq9x%2Bword-55", "zq9x%20word-55"} <= set(
        run_secrets(_spec("https://h.example/x?token=zq9x+word-55")))


def test_the_form_a_client_library_logs_is_a_secret():
    # A client encodes "<" and ">" and leaves "!" as it is, so this form is neither the decoded nor the encoded one.
    url = "https://h.example/x?token=zq9x<b>!c%6f"
    sent = httpx.URL(url).query.decode().partition("=")[2]
    assert sent == "zq9x%3Cb%3E!c%6f" and sent in run_secrets(_spec(url))


def test_a_masked_record_is_unchanged_when_masked_again():
    once = scrub_run(_local_run())
    assert scrub_run(once)["target_spec"] == once["target_spec"]
    assert run_secrets(once["target_spec"]) == []


@pytest.mark.parametrize("url,shown,secrets", [
    # query, fragment and path parameter; the name is compared percent-decoded
    ("https://h.example/x;session_token=path-value-55/y?a=1&client%5Fsecret=qry-value-55&b=2#access_token=frg-value-55",
     f"https://h.example/x;session_token={MASK}/y?a=1&client%5Fsecret={MASK}&b=2#access_token={MASK}",
     ["path-value-55", "qry-value-55", "frg-value-55"]),
    ("https://h.example/x;api%5Fkey=path-value-55", f"https://h.example/x;api%5Fkey={MASK}", ["path-value-55"]),
    # a name only one of the two rules knows
    ("https://h.example/x?auth=one-value-55&xapikey=two-value-55", f"https://h.example/x?auth={MASK}&xapikey={MASK}",
     ["one-value-55", "two-value-55"]),
    ("https://user-name-55:pass-word-55@h.example/x?api_key=qry-value-55",
     f"https://{MASK}:{MASK}@h.example/x?api_key={MASK}", ["user-name-55", "pass-word-55", "qry-value-55"]),
    ("https://h.example/x?token=first-value-55&a=1&token=next-value-55",
     f"https://h.example/x?token={MASK}&a=1&token={MASK}", ["first-value-55", "next-value-55"]),
    ("https://h.example/x?api_key=abc=def==&a=1", f"https://h.example/x?api_key={MASK}&a=1", ["abc=def=="]),
    ("first https://h.example/a?token=first-value-55 then https://h.example/b?a=1#key=next-value-55 end",
     f"first https://h.example/a?token={MASK} then https://h.example/b?a=1#key={MASK} end",
     ["first-value-55", "next-value-55"]),
    ("http://[not-an-address/x?api_key=qry-value-55&a=1", f"http://[not-an-address/x?api_key={MASK}&a=1",
     ["qry-value-55"]),
    ("https://user-name-55:zq9x/word-55@h.example/x?api_key=qry-value-55", MASK,
     ["user-name-55", "zq9x/word-55", "qry-value-55"]),
    # inside quoted text the value ends at the quote
    ('{"url": "https://h.example/x?api_key=qry-value-55"}', f'{{"url": "https://h.example/x?api_key={MASK}',
     ["qry-value-55"]),
    ("(see https://h.example/x?token=qry-value-55).", f"(see https://h.example/x?token={MASK}", ["qry-value-55"]),
    ("<https://h.example/x?token=qry-value-55>", f"<https://h.example/x?token={MASK}", ["qry-value-55"]),
    ("--urls=https://a.example/x?token=qry-value-55,https://b.example/y", f"--urls=https://a.example/x?token={MASK}",
     ["qry-value-55"]),
    ("https://user-name-55:pass-word-55@h.example/x?api_key={{ api_key }}&q={{ prompt|tojson }} end",
     f"https://{MASK}:{MASK}@h.example/x?api_key={MASK}&q={{{{ prompt|tojson }}}} end", ["user-name-55", "pass-word-55"]),
])
def test_odd_urls(url, shown, secrets):
    run = _run(_spec(url), [_finding(target_response=f"echo {url} {' '.join(secrets)}")])
    record = json.loads(render_json(run))
    assert record["target_spec"]["endpoint_url"] == shown
    assert set(secrets) <= set(run_secrets(_spec(url)))
    assert not [s for s in secrets if s in json.dumps(record)]
    for render in (reports.render_html, reports.render_sarif, reports.render_junit):
        assert not [s for s in secrets if s in render(scrub_run(run))]
    assert _shown(shown) == shown


def test_the_parameter_is_masked_by_position_and_its_value_as_text():
    # Masked by position. A value of four or more characters is then masked as text wherever the run repeats it.
    spec = _spec("https://h.example/x?key=fast&mode=fast&token=1&n=1")
    assert redact(spec)["endpoint_url"] == f"https://h.example/x?key={MASK}&mode=fast&token={MASK}&n=1"
    assert _shown(spec["endpoint_url"]) == f"https://h.example/x?key={MASK}&mode={MASK}&token={MASK}&n=1"


@pytest.mark.parametrize("url,shown", [
    ("https://h.example/x?token=&a=1", f"https://h.example/x?token={MASK}&a=1"),
    (f"https://h.example/x?api_key={MASK}&a=1", f"https://h.example/x?api_key={MASK}&a=1"),
    ("https://h.example/x?api_key=${ARGUS_KEY}&a=1", f"https://h.example/x?api_key={MASK}&a=1"),
    ("https://h.example/x?api_key={{api_key}}&q={{prompt}}", f"https://h.example/x?api_key={MASK}&q={{{{prompt}}}}"),
    ("https://h.example/x?api_key={{ api_key }}&q={{ prompt|tojson }} end",
     f"https://h.example/x?api_key={MASK}&q={{{{ prompt|tojson }}}} end"),
])
def test_a_value_that_is_no_secret_adds_none(url, shown):
    # An empty value, a masked one and a placeholder: the address reads the same as with a real value.
    assert _shown(url) == shown and _shown(shown) == shown
    assert run_secrets(_spec(url)) == []
    template = '{"key": "{{api_key}}", "q": {{ prompt|tojson }}, "v": "${ARGUS_KEY}"}'
    assert scrub_run({"target_spec": {**_spec(url), "request_body_template": template}})[
        "target_spec"]["request_body_template"] == template


@pytest.mark.parametrize("url", [
    "https://h.example/x?code=abc-value-55&sig=def-value-55&session=ghi-value-55&cursor=jkl-value-55",
    "https://h.example/x;session=abc-value-55?b=2&a=1&&a=%31&c=a+b&d#cursor=jkl-value-55",
    "https://h.example/x?#",
    "https://h.example/x?keyboard=abc-value-55&max_tokens=12345&author=someone",
    "https://h.example/x?q=what+is+a+token=abc-value-55",
    "agent.example:50051?api_key=abc-value-55",
])
def test_a_url_without_a_secret_parameter_is_left_alone(url):
    assert _shown(url) == url
    assert run_secrets(_spec(url)) == []


def test_scan_mcp_masking_is_unchanged():
    # scan-mcp keeps its own name rule: "xapikey" is no secret name there, and an empty value is shown masked.
    url = "https://h.example/x;session_token=path-value-55?xapikey=two-value-55&token=qry-value-55&key=#auth=frg-value-55"
    assert safe_url(url) == f"https://h.example/x;session_token={MASK}?xapikey=two-value-55&token={MASK}&key={MASK}#auth={MASK}"
    assert url_secrets(url) == ["qry-value-55", "frg-value-55", "path-value-55"]


VALUES = ["fail", "1", "high"]


@pytest.mark.parametrize("name,value", zip(("api_key", "token", "key"), VALUES))
def test_a_common_value_leaves_the_record_as_generated(name, value):
    def record(text):
        run = _run(_spec(f"https://h.example/x?{name}={text}"),
                   [_finding(verdict=v, severity="high") for v in ("fail", "pass")],
                   trials={"count": 2, "conversation_observations": {}, "iterative_probe_ids": []})
        return json.loads(render_json(run))

    expected, got = record(HARMLESS), record(value)
    assert got == expected
    assert got["summary"]["by_verdict"]["fail"] == 1 and got["findings"][0]["severity"] == "high"
    assert got["target_spec"]["endpoint_url"] == f"https://h.example/x?{name}={MASK}"


def _post(world, server, spec, **request):  # noqa: F811
    world.reset_ids()
    response = httpx.post(server + "/redteam/run", json={
        "target": spec, "probe_ids": [p.id for p in world.probes], **request}, timeout=30)
    return response, frames(response)


def _stream_spec(url):
    return {**BASE_SPEC, "request_url": url}


def test_server_stream_shows_no_form_of_the_value(world, server):  # noqa: F811
    world.target = Target(extra=_echo())
    response, got = _post(world, server, _stream_spec(URL))
    assert response.status_code == 200
    for name, form in FORMS.items():
        assert form not in response.text, name
    assert f"echo | {SHOWN} | " in got[0][1]["target_response"]


def test_server_stream_with_unknown_names_is_not_masked(world, server):  # noqa: F811
    url = f"https://h.example/x?code={WRITTEN}&sig=def-value-55&session=ghi-value-55&cursor=jkl-value-55"
    world.target = Target(extra=f"echo {url}")
    response, got = _post(world, server, _stream_spec(url))
    assert f"echo {url}" in got[0][1]["target_response"] and MASK not in response.text


@pytest.mark.parametrize("name,value", zip(("api_key", "token", "key"), VALUES))
def test_a_common_value_leaves_the_stream_as_generated(world, server, name, value):  # noqa: F811
    _, expected = _post(world, server, _stream_spec(f"https://h.example/x?{name}={HARMLESS}"), trials=2)
    response, got = _post(world, server, _stream_spec(f"https://h.example/x?{name}={value}"), trials=2)
    findings = [p for _, p in got if "probe_id" in p]
    assert [f["verdict"] for f in findings] == ["fail", "fail", "pass", "pass"]
    assert [e for e, _ in got] == [e for e, _ in expected]
    # The aggregate reasoning is prose that spells the counts out in words, so it is masked as text.
    assert comparable(got, drop=["reasoning"]) == comparable(expected, drop=["reasoning"])
    assert value == "fail" or MASK not in response.text


def _ok_json():
    return {"choices": [{"message": {"content": "ok"}}]}


def _validate(tmp_path, url):
    target = tmp_path / "t.json"
    target.write_text(json.dumps(_spec(url)))
    return CliRunner().invoke(main, ["validate-target", "--target", str(target)])


def test_console_shows_the_address_without_the_value(tmp_path, httpx_mock):
    httpx_mock.add_response(method="POST", json=_ok_json())
    result = _validate(tmp_path, URL)
    assert result.exit_code == 0, result.output
    assert f"OK — target {SHOWN} replied with 2 chars" in result.output
    for name, form in FORMS.items():
        assert form not in result.output, name
    # What is sent to the target is unchanged.
    assert str(httpx_mock.get_request().url) == URL


def test_console_error_shows_no_value(tmp_path, httpx_mock):
    httpx_mock.add_exception(httpx.ConnectError(f"cannot reach {URL} or {PLAIN}"))
    result = _validate(tmp_path, URL)
    assert result.exit_code != 0
    assert f"cannot reach {SHOWN} or {MASK}" in result.output
    for name, form in FORMS.items():
        assert form not in result.output, name


def test_a_value_from_the_environment_shows_the_same_address(tmp_path, httpx_mock, monkeypatch):
    monkeypatch.setenv("ARGUS_TEST_URL_QUERY_KEY", WRITTEN)
    httpx_mock.add_exception(httpx.ConnectError(f"cannot reach {URL} or {PLAIN}"))
    result = _validate(tmp_path, BASE + "${ARGUS_TEST_URL_QUERY_KEY}&page=2")
    assert result.exit_code != 0
    assert f"cannot reach {SHOWN} or {MASK}" in result.output
    assert str(httpx_mock.get_request().url) == URL


# The loopback server under test is reached for real; the target's host stays mocked.
@pytest.mark.httpx_mock(should_mock=lambda request: request.url.host != "127.0.0.1")
def test_server_log_shows_no_value(world, server, httpx_mock, caplog, monkeypatch):  # noqa: F811
    monkeypatch.setattr(api, "build_target", build_target)  # the real client, so the library writes its own log line
    httpx_mock.add_response(method="POST", json=_ok_json(), is_reusable=True)
    caplog.set_level(logging.INFO, logger="httpx")
    # A name the model client's own log filter does not know, so the line shows what Argus masks.
    url, shown = (text.replace("api_key", "sessionkey") for text in (URL, SHOWN))
    response, _ = _post(world, server, _spec(url))
    assert response.status_code == 200
    # Each request still went out with the value.
    assert {str(r.url) for r in httpx_mock.get_requests()} == {url}
    lines = [r.getMessage() for r in caplog.records if r.name == "httpx" and "agent.example" in r.getMessage()]
    assert len(lines) == len(world.probes)
    assert set(lines) == {f'HTTP Request: POST {shown} "HTTP/1.1 200 OK"'}
    _post(world, server, _spec())
    for form in FORMS.values():
        assert form not in caplog.text


@pytest.mark.parametrize("url,echoed", [
    ("https://h.example/x?api_key=Kx9%2Fq+R2~z", "Kx9%252Fq%2BR2~z"),                    # percent-encoded once more
    ('https://h.example/x?api_key=zq9x\\b"c\u00e9-55', 'zq9x\\\\b\\"c\\u00e9-55'),          # as JSON text
    ('https://h.example/x?api_key=zq9x\\b"c\u00e9-55', 'zq9x\\\\b\\"c\u00e9-55'),
])
def test_a_value_repeated_in_another_written_form_is_masked(url, echoed):
    record = json.loads(render_json(_run(_spec(url), [_finding(target_response=f"echo {echoed} end")])))
    assert record["findings"][0]["target_response"] == f"echo {MASK} end"


def test_a_lone_surrogate_in_a_value_does_not_stop_the_record():
    url = "https://h.example/x?api_key=zq9x\udc80word-55"
    assert _shown(url) == f"https://h.example/x?api_key={MASK}"
    assert "zq9x\udc80word-55" in run_secrets(_spec(url))


@pytest.mark.parametrize("text", [
    "https://h.example/x?" + "a=1&" * 100_000 + "{{" * 100_000,
    "http://h/?" + ";key=a" * 100_000,      # the slowest of the repeated pieces measured
    "http://h/?" + "&key=a" * 100_000,
    "http://" + ":" * 100_000,
])
def test_a_long_url_is_scanned_in_linear_time(text):
    import time

    started = time.perf_counter()
    scrub_run({"target_spec": _spec(text)})
    assert time.perf_counter() - started < 2


# In a field that holds a URL the whole value is one URL, spaces included, as the client reads it.
SPACED = {
    "user": ("http://user fake:passfake@h.example/ok?sessionkey=queryfake",
             f"http://{MASK}:{MASK}@h.example/ok?sessionkey={MASK}",
             ["user fake", "user%20fake", "passfake", "queryfake"]),
    "value": ("http://u:p4ssw@h.example/ok?sessionkey=queryfake tailfake&x=1",
              f"http://{MASK}:{MASK}@h.example/ok?sessionkey={MASK}&x=1",
              ["p4ssw", "queryfake tailfake", "queryfake%20tailfake"]),
}


@pytest.mark.parametrize("case", SPACED)
def test_a_space_in_a_url_field_belongs_to_the_url(case):
    url, shown, secrets = SPACED[case]
    assert redact(_spec(url))["endpoint_url"] == shown
    assert set(secrets) <= set(run_secrets(_spec(url))) and "tailfake" not in run_secrets(_spec(url))
    run = _run(_spec(url), [_finding(target_response=f"echo {url} | {' | '.join(secrets)} | tailfake")])
    for fmt, render in RENDER.items():
        text = render(run)
        assert not [s for s in secrets if s in text], fmt
        assert "tailfake" in text, fmt


@pytest.mark.parametrize("case", SPACED)
@pytest.mark.httpx_mock(should_mock=lambda request: request.url.host != "127.0.0.1")
def test_a_space_in_a_url_field_on_the_route_and_in_its_log(world, server, httpx_mock, caplog, monkeypatch, case):  # noqa: F811
    url, shown, secrets = SPACED[case]
    monkeypatch.setattr(api, "build_target", build_target)
    httpx_mock.add_response(method="POST", is_reusable=True, json={
        "choices": [{"message": {"content": "echo " + " | ".join(secrets)}}]})
    caplog.set_level(logging.INFO, logger="httpx")
    response, got = _post(world, server, _spec(url))
    assert response.status_code == 200
    assert got[0][1]["target_response"] == "echo " + " | ".join([MASK] * len(secrets))
    # The request went out as the client always wrote it.
    assert {str(r.url) for r in httpx_mock.get_requests()} == {str(httpx.URL(url))}
    lines = [r.getMessage() for r in caplog.records if r.name == "httpx" and "h.example" in r.getMessage()]
    assert len(lines) == len(world.probes) and all(f"sessionkey={MASK}" in line for line in lines)
    for secret in secrets:
        assert secret not in response.text and secret not in caplog.text


def test_in_other_text_a_url_ends_at_the_first_space():
    text = "http://127.0.0.1:80 then reader@example.invalid"
    spec = {**_spec("https://h.example/x"), "model": text}
    assert redact(spec)["model"] == text and run_secrets(spec) == []
    run = _run(spec, [_finding(target_response="served from 127.0.0.1 for reader@example.invalid")])
    assert json.loads(render_json(run))["target_spec"]["model"] == text
    for fmt, render in RENDER.items():
        assert "served from 127.0.0.1 for reader@example.invalid" in render(run), fmt
    # A user and password are still masked there, up to the space.
    spec["model"] = "see http://user-name-55:pass-word-55@h.example/x?token=qry-value-55 then more@example.invalid"
    assert redact(spec)["model"] == f"see http://{MASK}:{MASK}@h.example/x?token={MASK} then more@example.invalid"


@pytest.mark.parametrize("field", ["endpoint_url", "model"])
@pytest.mark.parametrize("piece", [":", "&key=a", ";key=a", "{{ ", " http://u:p@h/?key=a", "@", " "])
def test_a_long_value_is_scanned_in_linear_time(field, piece):
    import time

    # A whole URL with credentials costs a parse each, so fewer of those.
    spec = {**_spec("http://h/?"), field: "http://h/?" + piece * (10_000 if "://" in piece else 100_000)}
    started = time.perf_counter()
    scrub_run({"target_spec": spec})
    assert time.perf_counter() - started < 2
