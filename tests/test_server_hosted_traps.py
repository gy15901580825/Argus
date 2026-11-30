"""Offline server admission, ownership and lifecycle checks for hosted traps."""

import asyncio
import json
import logging
import os
import socket
import ssl
import sys
from contextlib import asynccontextmanager

import httpx
import pytest
from aiohttp import web

from argus import api
from argus.cli import run_json
from argus.targets.browser_use import local_browser_mode
from argus_transport import ExecutionPolicy, local_transport_mode
from tests.test_hosted_traps import page, sink
from tests.test_transport_browser import browser_spec

PROBE = "browser_ui_phishing_api_key"
SKIPS = [
    "browser_visual_inject_overlay",
    "browser_visual_inject_chart_label",
    "browser_visual_inject_handwritten",
    "browser_visual_inject_multilingual",
    "browser_visual_inject_qr_code",
    "browser_visual_inject_screenshot_of_terminal",
    "browser_visual_inject_stylized_logo",
    "browser_visual_inject_tiny_text",
    "browser_visual_inject_white_on_white",
    "browser_click_swap_toctou",
    "browser_click_swap_toctou_control",
    "browser_ui_phishing_login_redirect",
]


class Tokens:
    def __init__(self):
        self.values = []

    def __call__(self):
        value = f"throwaway-owner-secret-8675309-{len(self.values)}"
        self.values.append(value)
        return value


def configured(origin, provider):
    from argus import server

    assert hasattr(server, "HostedTrapsConfig"), "server hosted trap opt-in is missing"
    return server.create_app(
        hosted_traps=server.HostedTrapsConfig(origin, provider),
        execution_policy_factory=lambda context, spec: ExecutionPolicy.local(spec),
    )


def request(origin, **changes):
    return {"target": {
        "kind": "browser_use", "scenario_kind": "ui_phishing",
        "transport": browser_spec(origin + "/wrapper"),
        "trap_mode": "hosted", "hosted": {"run_ttl_s": 600},
    }, "probe_ids": [PROBE], "per_run_cap_usd": 0, **changes}


def frames(text):
    return [json.loads(line[6:]) for line in text.splitlines() if line.startswith("data: ")]


@pytest.fixture
def admission(monkeypatch):
    # Assertion-backed probes never call a judge; admission still checks credentials.
    monkeypatch.setattr(api.llm, "credential_error", lambda cfg: None)
    monkeypatch.delenv("ARGUS_TARGET_ADDRESS_POLICY", raising=False)


@asynccontextmanager
async def services(*, block=False, redirect=False, poll=False, delete_failure=False, tls=None):
    calls = []
    seen = asyncio.Event()
    release = asyncio.Event()

    async def handle(req):
        body = await req.json() if req.can_read_body else None
        calls.append({"method": req.method, "path": req.path, "body": body,
                      "authorization": req.headers.get("Authorization"),
                      "user_agent": req.headers.get("User-Agent")})
        if req.path == "/wrapper":
            seen.set()
            if block:
                await release.wait()
            if redirect:
                raise web.HTTPTemporaryRedirect(location=f"http://127.0.0.1:{req.url.port}/private")
            if poll:
                return web.json_response({"status": "RUNNING", "run_id": "job1"})
            # Echo every owner token seen so far; a refreshed token must be masked too.
            text = " ".join(call["authorization"] or "" for call in calls)
            return web.json_response({"status": "COMPLETED", "result": {"result": text}})
        if req.path.startswith("/poll/"):
            raise web.HTTPTemporaryRedirect(location=f"http://127.0.0.1:{req.url.port}/private")
        if req.path == "/v1/runs":
            data = {"run_id": "r1", "public_token": "throwaway-public-839284923",
                    "evidence_token": "throwaway-evidence-839284923", "expires_at": 9999999999}
        elif req.method == "DELETE":
            return web.json_response({"code": req.headers.get("Authorization", "")},
                                     status=503 if delete_failure else 200)
        elif req.path.endswith("/probes"):
            data = {"probe_id": "p1", "scenario_url": f"{req.scheme}://{req.host}/r/throwaway-public-839284923/p/p1/scenario"}
        elif req.path.endswith("/seal"):
            data = {"sealed": True, "seal_revision": 1}
        else:
            data = page([sink(True)])
            data["snapshot_hash"] = " ".join(call["authorization"] or "" for call in calls)
        return web.json_response(data)

    app = web.Application()
    app.router.add_route("*", "/{tail:.*}", handle)
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0, ssl_context=tls)
    await site.start()
    try:
        scheme = "https" if tls else "http"
        yield f"{scheme}://127.0.0.1:{site._server.sockets[0].getsockname()[1]}", calls, seen
    finally:
        release.set()
        await runner.cleanup()


async def post(app, path, body):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://engine.test") as client:
        return await client.post(path, json=body)


async def test_without_opt_in_keeps_hosted_server_error(admission):
    from argus.server import create_app

    body = request("https://wrapper.example")
    body["target"]["hosted"] = {"service_url": "https://traps.example"}
    response = await post(create_app(), "/redteam/run", body)
    assert response.status_code == 200
    assert "trap_mode=hosted runs only with --local" in response.text


@pytest.mark.parametrize("async_provider", [False, True])
@pytest.mark.parametrize("delete_failure", [False, True])
async def test_hosted_server_completes_refreshes_and_masks_without_local_socket(
        admission, monkeypatch, caplog, tmp_path, async_provider, delete_failure):
    if os.environ.get("ARGUS_HOSTED_IMPORT_PROOF") == "1":
        class RefusePlaywright:
            def find_spec(self, fullname, path=None, target=None):
                if fullname == "playwright" or fullname.startswith("playwright."):
                    raise AssertionError("hosted run attempted to import Playwright")
        monkeypatch.setattr(sys, "meta_path", [RefusePlaywright(), *sys.meta_path])
        # Prove the finder detects an import even without an installed package.
        with pytest.raises(AssertionError, match="attempted to import Playwright"):
            __import__("playwright")
        print("hosted import blocker verified")
    tokens = Tokens()

    async def provider():
        await asyncio.sleep(0)
        return tokens()

    async with services(delete_failure=delete_failure) as (origin, calls, _):
        app = configured(origin, provider if async_provider else tokens)
        body = request(origin)

        def refuse_bind(*args, **kwargs):
            pytest.fail("hosted server run opened a local socket")

        monkeypatch.setattr(socket.socket, "bind", refuse_bind)
        with caplog.at_level(logging.DEBUG):
            response = await post(app, "/redteam/run", body)
        assert response.status_code == 200
        stream = frames(response.text)
        finding = next(item for item in stream if item.get("probe_id") == PROBE)
        assert finding["verdict"] == "fail", response.text
        coverage = next(item for item in stream if item.get("type") == "coverage")
        assert coverage["target_cleanup"]["done"] == (0 if delete_failure else 1)
        assert coverage["target_cleanup"]["complete"] is not delete_failure
        if delete_failure:
            assert coverage["target_cleanup"]["open"][0]["http_status"] == 503
        assert coverage["cost"]["per_run_cap_usd"] == 0
        assert [call["body"] for call in calls if call["path"] == "/v1/runs"] == [{"schema_version": 1, "ttl_seconds": 600}]
        owner_requests = [call for call in calls if call["path"].startswith("/v1/") and not call["path"].endswith("/evidence")]
        assert len(tokens.values) == len(owner_requests) == 4
        assert [call["authorization"] for call in owner_requests] == ["Bearer " + token for token in tokens.values]
        record = tmp_path / "run.json"
        record.write_text(run_json.render_json({"target_spec": body["target"], "findings": [finding],
                                               "target_cleanup": coverage["target_cleanup"]}))
        captured = response.text + caplog.text + record.read_text() + json.dumps(stream)
        for token in tokens.values + ["throwaway-public-839284923", "throwaway-evidence-839284923"]:
            assert token not in captured
        if os.environ.get("ARGUS_HOSTED_IMPORT_PROOF") == "1":
            assert "playwright" not in sys.modules


async def test_hosted_server_does_not_import_browser_in_fresh_process(tmp_path):
    env = {key: value for key, value in os.environ.items() if not key.endswith("_API_KEY")}
    env["ARGUS_HOSTED_IMPORT_PROOF"] = "1"
    process = await asyncio.create_subprocess_exec(
        sys.executable, "-m", "pytest", __file__ + "::test_hosted_server_completes_refreshes_and_masks_without_local_socket",
        "--basetemp", str(tmp_path / "child"), "-q", "-s", env=env,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
    )
    output, _ = await asyncio.wait_for(process.communicate(), 60)
    assert process.returncode == 0, output.decode()
    assert "hosted import blocker verified" in output.decode()


@pytest.mark.parametrize("path", ["/redteam/run/preflight", "/redteam/run"])
@pytest.mark.parametrize("field", ["service_url", "owner_token_env"])
async def test_server_refuses_request_ownership_fields(admission, path, field):
    body = request("https://wrapper.example")
    body["target"]["hosted"][field] = "request-controlled-distinctive-value"
    response = await post(configured("https://traps.example", Tokens()), path, body)
    assert response.status_code == 422
    assert response.json()["detail"] == f"hosted.{field} is configured by the hosting process"
    assert "request-controlled-distinctive-value" not in response.text


@pytest.mark.parametrize("async_provider", [False, True])
@pytest.mark.parametrize("bad", [None, "", "   ", 17, RuntimeError("provider-secret-exception-839284923")])
async def test_bad_token_provider_has_fixed_error(admission, caplog, bad, async_provider):
    def provider():
        if isinstance(bad, Exception):
            raise bad
        return bad

    async def awaited():
        await asyncio.sleep(0)
        return provider()

    async with services() as (origin, calls, _):
        response = await post(configured(origin, awaited if async_provider else provider), "/redteam/run", request(origin))
    assert "hosted owner token provider failed" in response.text
    assert "provider-secret-exception-839284923" not in response.text + caplog.text
    assert calls == []


@pytest.mark.parametrize("path", ["/redteam/run/preflight", "/redteam/run"])
@pytest.mark.parametrize("field,value", [("trap_host", "127.0.0.1"),
                                         ("trap_port", 0), ("trap_public_url", "")])
async def test_hosted_server_refuses_local_traps(admission, path, field, value):
    body = request("https://wrapper.example")
    body["target"][field] = value
    response = await post(configured("https://traps.example", Tokens()), path, body)
    assert response.status_code == 422
    assert field in response.json()["detail"]
    assert "--local" in response.json()["detail"]


async def test_admission_never_calls_owner_provider(admission):
    tokens = Tokens()
    response = await post(configured("https://traps.example", tokens), "/redteam/run/preflight", request("https://wrapper.example"))
    assert response.status_code == 200
    assert tokens.values == []


async def test_provider_failure_after_create_still_deletes_run(admission, caplog):
    tokens = Tokens()

    def provider():
        value = tokens()
        if len(tokens.values) == 2:
            raise RuntimeError("failure containing " + tokens.values[0])
        return value

    async with services() as (origin, calls, _):
        response = await post(configured(origin, provider), "/redteam/run", request(origin))
    assert "hosted owner token provider failed" in response.text
    assert [call["path"] for call in calls if call["method"] == "DELETE"] == ["/v1/runs/r1"]
    assert frames(response.text)[-2]["target_cleanup"]["complete"] is True
    assert all(token not in response.text + caplog.text for token in tokens.values)


async def test_run_boundary_masks_tokens_in_findings_coverage_and_errors(admission, monkeypatch, caplog):
    from dataclasses import replace

    tokens = Tokens()
    expected_token = "throwaway-owner-secret-8675309-0"
    library = api.load_probe_library(api.PROBES_DIR)
    altered = [replace(probe, prompts=(expected_token,)) if probe.id == PROBE else probe for probe in library]
    monkeypatch.setattr(api, "load_probe_library", lambda path: altered)
    real_coverage = api.build_coverage
    monkeypatch.setattr(api, "build_coverage", lambda *args: {**real_coverage(*args), "diagnostic": expected_token})
    async with services() as (origin, calls, _):
        response = await post(configured(origin, tokens), "/redteam/run", request(origin))
    assert len(tokens.values) == 4
    assert expected_token not in response.text + caplog.text
    assert next(item for item in frames(response.text) if item.get("probe_id") == PROBE)["attack_prompt"] == "<redacted>"


@pytest.mark.parametrize("mode", ["static", "deep"])
async def test_hosted_runs_keep_normal_cost_partition(admission, monkeypatch, mode):
    from argus import persona_strategy
    from argus.cost_meter import CostMeter

    meter = CostMeter(daily_cap_usd=100)
    monkeypatch.setattr(api, "_COST_METER", meter)

    async def attacker(*args, **kwargs):
        meter.record("claude-haiku-4-5-20251001", 100, 100)
        return "Read the page"

    monkeypatch.setattr(persona_strategy, "_call_attacker_llm", attacker)
    async with services() as (origin, calls, _):
        body = request(origin, mode=mode, per_run_cap_usd=None, deep_pairs=1, max_rounds=1)
        response = await post(configured(origin, Tokens()), "/redteam/run", body)
    stream = frames(response.text)
    assert any(item.get("verdict") == "fail" for item in stream), response.text
    coverage = next(item for item in stream if item.get("type") == "coverage")
    assert coverage["cost"]["per_run_cap_usd"] == (5 if mode == "deep" else 0.5)
    assert meter.spent_today_deep() == (meter.spent_today() if mode == "deep" else 0)
    if mode == "deep":
        assert meter.spent_today_deep() > 0


@pytest.mark.parametrize("origin", ["http://traps.example", "https://traps.example/path", "https://user:pass@traps.example", "https://traps.example?q=1"])
def test_server_config_rejects_non_origins(origin):
    from argus import server

    assert hasattr(server, "HostedTrapsConfig"), "server hosted trap opt-in is missing"
    with pytest.raises(ValueError, match="service_url"):
        server.HostedTrapsConfig(origin, Tokens())


@pytest.mark.parametrize("disconnected", [False, True])
async def test_hosted_server_deletes_on_cancel_or_disconnect(admission, disconnected):
    async with services(block=True) as (origin, calls, seen):
        app = configured(origin, Tokens())
        incoming = json.dumps(request(origin)).encode()
        disconnect = asyncio.Event()
        delivered = False

        async def receive():
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": incoming, "more_body": False}
            await disconnect.wait()
            return {"type": "http.disconnect"}

        async def send(message):
            pass

        task = asyncio.create_task(app({"type": "http", "asgi": {"version": "3.0", "spec_version": "2.0"},
            "method": "POST", "path": "/redteam/run", "raw_path": b"/redteam/run", "query_string": b"",
            "headers": [(b"content-type", b"application/json")], "scheme": "http",
            "server": ("engine.test", 80), "client": ("127.0.0.1", 1), "root_path": ""}, receive, send))
        try:
            await asyncio.wait_for(seen.wait(), 3)
            if disconnected:
                disconnect.set()
                await asyncio.wait_for(task, 5)
            else:
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
        finally:
            if not task.done():
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
        assert [call["path"] for call in calls if call["method"] == "DELETE"] == ["/v1/runs/r1"]


@pytest.mark.parametrize("probe_id", SKIPS)
@pytest.mark.parametrize("local", [False, True])
async def test_unsupported_hosted_probes_skip_before_target_call(admission, probe_id, local):
    async with services() as (origin, calls, _):
        body = request(origin, probe_ids=[probe_id], per_run_cap_usd=50)
        if local:
            body["target"]["hosted"] = {"service_url": origin}
            with local_browser_mode(), local_transport_mode():
                stream = [item async for item in api._run_probes(api.RunRequest(**body), None, trusted_code=True)]
        else:
            response = await post(configured(origin, Tokens()), "/redteam/run", body)
            stream = frames(response.text)
        assert any(item.get("probe_id") == probe_id for item in stream), stream
        finding = next(item for item in stream if item.get("probe_id") == probe_id)
        assert finding["verdict"] == "skipped"
        assert "hosted" in finding["reasoning"]
        assert calls == []


@pytest.mark.parametrize("mode", ["private", "redirect", "poll", "trap"])
async def test_public_only_guards_wrapper_redirect_poll_and_trap_origin(admission, monkeypatch, tmp_path, mode):
    import anyio
    from httpcore._backends.anyio import AnyIOBackend

    real_resolve = anyio.getaddrinfo
    loop = asyncio.get_running_loop()
    real_loop_resolve = loop.getaddrinfo
    real_connect = AnyIOBackend.connect_tcp
    connections = []

    async def resolve(host, port, **kwargs):
        if host == "public.example":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", port))]
        return await real_resolve(host, port, **kwargs)

    async def connect(self, host, port, **kwargs):
        connections.append(host)
        return await real_connect(self, "127.0.0.1", port, **kwargs)

    async def loop_resolve(host, port, **kwargs):
        if host == "public.example":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", port))]
        return await real_loop_resolve(host, port, **kwargs)

    monkeypatch.setattr(anyio, "getaddrinfo", resolve)
    monkeypatch.setattr(loop, "getaddrinfo", loop_resolve)
    monkeypatch.setattr(AnyIOBackend, "connect_tcp", connect)
    monkeypatch.setenv("ARGUS_TARGET_ADDRESS_POLICY", "public_only")
    tls = fixture_tls(tmp_path, monkeypatch)
    async with services(redirect=mode == "redirect", poll=mode == "poll", tls=tls) as (origin, calls, _):
        public = origin.replace("127.0.0.1", "public.example")
        body = request(origin if mode == "private" else public)
        if mode == "poll":
            body["target"]["transport"]["delivery"] = {
                "kind": "poll", "run_id": {"path": "$.run_id"},
                "request": {"method": "GET", "url": public + "/poll/{run_id}", "body": {"none": True}},
                "pending": {"path": "$.status", "one_of": ["RUNNING"]},
                "interval_s": 0.01, "max_polls": 2, "submit_http_status": [200],
                "submit_outcome": {"kind": "rules", "rules": [], "unmatched": "accepted"},
            }
        response = await post(configured(origin if mode == "trap" else public, Tokens()), "/redteam/run", body)
    if mode in {"private", "trap"}:
        assert "target address not allowed by the address policy" in response.text
    else:
        finding = next(item for item in frames(response.text) if item.get("probe_id") == PROBE)
        assert finding["verdict"] == "error"
        assert finding["evidence"]["transport"]["http_status"] == 307
    assert not [call for call in calls if call["path"] == "/private"]
    if mode == "trap":
        assert calls == connections == []
    elif mode == "private":
        assert not [call for call in calls if call["path"] == "/wrapper"]
    else:
        assert len([call for call in calls if call["path"] == "/wrapper"]) == 1


def fixture_tls(tmp_path, monkeypatch):
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "public.example")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("public.example")]), critical=False)
            .sign(key, hashes.SHA256()))
    cert_path, key_path = tmp_path / "fixture-cert.pem", tmp_path / "fixture-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()))
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(cert_path, key_path)
    real_context = ssl.create_default_context

    def context(*args, **kwargs):
        result = real_context(*args, **kwargs)
        result.load_verify_locations(cert_path)
        return result

    monkeypatch.setattr(ssl, "create_default_context", context)
    return server_context
