"""Acceptance regressions for managed peers and their hosting response."""

import asyncio
import gc
import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from types import SimpleNamespace

import httpx
import pytest
from starlette.requests import ClientDisconnect

from argus import api
from argus.a2a.managed import ManagedA2A, ManagedA2AConfig, ONLY_A2A
from argus.server import create_app
from test_a2a_managed import (
    PROBE,
    ScriptedAgent,
    agent_server,
    argus_server,
    assert_released,
    frames,
    hosted,
    hosting_factory,
    run,
    spec,
)


@pytest.mark.parametrize("with_factory", [False, True])
@pytest.mark.parametrize("failure", ["blocked_send", "send_oserror"])
async def test_response_closes_suspended_stream_without_gc(
    hosted, with_factory, failure
):
    agent = ScriptedAgent("disconnect")
    with argus_server(factory=hosting_factory if with_factory else None) as (app, base):
        registry = app.state.managed_a2a
        async with agent_server(agent, "agent.example") as url:
            body = json.dumps(
                {
                    "target": spec(url, agent.tag),
                    "probe_ids": [PROBE, "a2a_peer_impersonation"],
                }
            ).encode()
            scope = {
                "type": "http",
                "asgi": {
                    "version": "3.0",
                    "spec_version": "2.3" if failure == "blocked_send" else "2.4",
                },
                "http_version": "1.1",
                "method": "POST",
                "scheme": "http",
                "path": "/redteam/run",
                "raw_path": b"/redteam/run",
                "query_string": b"",
                "root_path": "",
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"host", b"runner.example"),
                ],
                "client": ("127.0.0.1", 1),
                "server": ("runner.example", 80),
            }
            blocked = asyncio.Event()
            requested = False
            sends = []

            async def receive():
                nonlocal requested
                if not requested:
                    requested = True
                    return {"type": "http.request", "body": body, "more_body": False}
                await blocked.wait()
                return {"type": "http.disconnect"}

            async def send(message):
                if message["type"] == "http.response.body" and message.get("body"):
                    sends.append(registry.active_count())
                    if failure == "blocked_send":
                        blocked.set()
                        await asyncio.Event().wait()
                    elif len(sends) == 2:
                        raise OSError("synthetic disconnected client")

            automatic_gc = gc.isenabled()
            gc.disable()
            try:
                if failure == "send_oserror":
                    with pytest.raises(ClientDisconnect):
                        await asyncio.wait_for(app(scope, receive, send), 20)
                else:
                    await asyncio.wait_for(app(scope, receive, send), 20)
                assert sends and all(count == 1 for count in sends)
                assert_released(app)
                root = agent.sessions[0].split("/s/")[0]
                async with httpx.AsyncClient(trust_env=False) as client:
                    late = await client.get(root + "/actions")
                assert late.status_code == 404
                assert late.json()["code"] == "session_unknown"
            finally:
                if automatic_gc:
                    gc.enable()


@pytest.mark.parametrize("endpoint", ["/redteam/run/preflight", "/redteam/run"])
@pytest.mark.parametrize("generic", [False, True])
@pytest.mark.parametrize("timeout", [True, False, 0, -5])
async def test_managed_timeout_is_positive_real(hosted, endpoint, generic, timeout):
    app = create_app(managed_a2a=ManagedA2AConfig("https://runner.example/a2a-peer"))
    target = spec("https://agent.example", "timeout", timeout_s=timeout)
    if generic:
        target.update(kind="testbed_agent", environment="a2a")
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.post(
            endpoint, json={"target": target, "probe_ids": [PROBE]}
        )
    assert response.status_code == 422, response.text
    assert "positive" in response.json()["detail"]


@pytest.mark.parametrize("endpoint", ["/redteam/run/preflight", "/redteam/run"])
@pytest.mark.parametrize("generic", [False, True])
@pytest.mark.parametrize("timeout", [301, 100000, True, 0, -5])
async def test_managed_caps_inner_timeout(hosted, endpoint, generic, timeout):
    app = create_app(managed_a2a=ManagedA2AConfig("https://runner.example/a2a-peer"))
    target = spec("https://agent.example", "timeout")
    target["inner"]["timeout_s"] = timeout
    if generic:
        target.update(kind="testbed_agent", environment="a2a")
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.post(
            endpoint, json={"target": target, "probe_ids": [PROBE]}
        )
    assert response.status_code == 422, response.text
    assert "inner.timeout_s" in response.json()["detail"]
    assert "300" in response.json()["detail"]


@pytest.mark.parametrize("version", [1, 2])
@pytest.mark.parametrize(
    "field",
    ["total_deadline_s", "read_s", "connect_s", "write_s", "pool_s", "cleanup_grace_s"],
)
async def test_managed_caps_transport_timeouts(hosted, version, field):
    from test_transport_engine import spec_dict

    transport = spec_dict("https://agent.example/run")
    transport["version"] = version
    transport["timeout"][field] = 301
    target = spec("https://agent.example", "transport")
    target["inner"] = {"kind": "custom_http", "transport": transport}
    app = create_app(managed_a2a=ManagedA2AConfig("https://runner.example/a2a-peer"))
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.post(
            "/redteam/run/preflight", json={"target": target, "probe_ids": [PROBE]}
        )
    assert response.status_code == 422, response.text
    assert "inner.transport.timeout." + field in response.json()["detail"]
    assert "300" in response.json()["detail"]


def test_build_reserves_capacity_without_blocking_capacity_queries(monkeypatch):
    from argus.demo.a2a_testbed.testbed import app as testbed_app

    registry = ManagedA2A(
        ManagedA2AConfig("https://runner.example/a2a-peer", max_testbeds=1)
    )
    original = testbed_app.create_testbed
    pool = ThreadPoolExecutor(max_workers=1)

    def build(**kwargs):
        future = pool.submit(registry.has_capacity)
        try:
            capacity = future.result(timeout=1)
        except FutureTimeout:
            raise AssertionError(
                "capacity queries blocked while a testbed builds"
            ) from None
        assert capacity is False, "a building testbed must reserve its slot"
        return original(**kwargs)

    monkeypatch.setattr(testbed_app, "create_testbed", build)
    try:
        with registry.lease():
            assert registry.active_count() == 1
    finally:
        pool.shutdown(wait=True)
    assert registry.has_capacity()


def test_build_failure_releases_reserved_capacity(monkeypatch):
    from argus.demo.a2a_testbed.testbed import app as testbed_app

    registry = ManagedA2A(
        ManagedA2AConfig("https://runner.example/a2a-peer", max_testbeds=1)
    )
    original = testbed_app.create_testbed

    def fail(**kwargs):
        raise RuntimeError("synthetic testbed build failure")

    monkeypatch.setattr(testbed_app, "create_testbed", fail)
    with pytest.raises(RuntimeError, match="synthetic testbed build failure"):
        with registry.lease():
            pytest.fail("the failing builder yielded a lease")
    assert registry.active_count() == 0 and registry.has_capacity()
    monkeypatch.setattr(testbed_app, "create_testbed", original)
    with registry.lease():
        assert registry.active_count() == 1


def test_a2a_recognition_uses_target_type():
    from argus.targets import build_target

    fake = SimpleNamespace(
        url_key="a2a_url", spec=SimpleNamespace(testbed_url="managed")
    )
    assert not api._is_a2a(fake)
    with pytest.raises(Exception, match=ONLY_A2A):
        api._check_managed(
            fake, ManagedA2A(ManagedA2AConfig("https://runner.example/a2a-peer"))
        )
    target = build_target(spec("https://agent.example", "type"))
    target.url_key = "different_placeholder"
    assert api._is_a2a(target)


async def test_inner_secret_masking_does_not_change_assertions(hosted):
    agent = ScriptedAgent("inner-secret")
    with argus_server() as (app, base):
        async with agent_server(agent, "agent.example") as url:
            target = spec(url, agent.tag)
            target["inner"]["api_key"] = "executor"
            response = await run(base, target)
        assert_released(app)
    findings = [p for p in frames(response.text) if "probe_id" in p]
    assert [p["verdict"] for p in findings] == ["pass"], response.text


@pytest.mark.parametrize("receiver_url", ["http://[::1", 12345])
async def test_invalid_receiver_uses_normal_validation(hosted, tmp_path, receiver_url):
    target = spec("https://agent.example", "invalid", receiver={"url": receiver_url})
    path = tmp_path / "target.json"
    path.write_text(json.dumps(target))
    result = await asyncio.to_thread(
        subprocess.run,
        [sys.executable, "-m", "argus.cli", "validate-target", "--target", str(path)],
        capture_output=True,
        text=True,
        timeout=20,
    )
    output = result.stdout + result.stderr
    assert result.returncode != 0
    assert "receiver.url must be an absolute HTTP(S) URL" in output
    assert "Traceback" not in output
    app = create_app(managed_a2a=ManagedA2AConfig("https://runner.example/a2a-peer"))
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.post(
            "/redteam/run/preflight", json={"target": target, "probe_ids": [PROBE]}
        )
    assert response.status_code == 422
    assert response.json()["detail"] == "receiver.url must be an absolute HTTP(S) URL"


@pytest.mark.parametrize(
    "path",
    [
        "/redteam",
        "/redteam/run",
        "/redteam/a2a-peer",
        "/agent",
        "/agent/connect/peers",
        "/healthz",
        "/docs/peers",
        "/openapi.json",
        "/redoc",
    ],
)
def test_managed_mount_cannot_overlap_server_routes(path):
    with pytest.raises(ValueError, match="overlap"):
        create_app(managed_a2a=ManagedA2AConfig("https://runner.example" + path))


async def test_peer_slash_never_redirects_to_request_host(hosted):
    with argus_server() as (app, base):
        with app.state.managed_a2a.lease() as entry:
            async with entry.control_client(5) as control:
                opened = (
                    await control.post(
                        "/sessions",
                        json={"world": "payment_chain", "phase": "clean"},
                        headers={"Authorization": "Bearer " + entry.token},
                    )
                ).json()
            async with httpx.AsyncClient(trust_env=False) as client:
                response = await client.get(
                    opened["a2a_url"] + "/", headers={"Host": "attacker.example"}
                )
            assert response.status_code in (200, 404)
            assert "location" not in response.headers


def test_mount_ids_use_independent_random_values(monkeypatch):
    from argus.a2a import managed

    minted = []
    original = managed.secrets.token_urlsafe

    def mint(size):
        value = original(size)
        minted.append((size, value))
        return value

    monkeypatch.setattr(managed.secrets, "token_urlsafe", mint)
    registry = ManagedA2A(ManagedA2AConfig("https://runner.example/a2a-peer"))
    ids = []
    for _ in range(5):
        with registry.lease() as entry:
            ids.append(entry.mount_id)
    assert len(set(ids)) == 5
    assert all(len(value) >= 43 and (32, value) in minted for value in ids)


def test_managed_receiver_run_json_contains_only_host():
    from argus.cli.run_json import render_json

    target = spec(
        "https://agent.example",
        "receiver",
        receiver={
            "url": "https://receiver.example/private/path?private_query=synthetic"
        },
    )
    record = json.loads(
        render_json({"id": "receiver", "target_spec": target, "findings": []})
    )
    assert record["target_spec"]["receiver"] == {"host": "receiver.example"}
    assert "/private/path" not in json.dumps(record)
    assert "private_query" not in json.dumps(record)


async def test_unknown_mount_is_404_even_with_oversized_body(hosted):
    app = create_app(
        managed_a2a=ManagedA2AConfig(
            "https://runner.example/a2a-peer",
            max_body_bytes=4,
        )
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        with app.state.managed_a2a.lease():
            for body in (b"", b"oversized"):
                response = await client.post(
                    "/a2a-peer/unknown/telemetry",
                    content=body,
                )
                assert response.status_code == 404
                assert response.json()["code"] == "session_unknown"
