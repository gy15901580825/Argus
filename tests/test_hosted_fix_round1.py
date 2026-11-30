"""Regression checks for hosted admission and bounded teardown."""
import asyncio
import logging
import time
from types import SimpleNamespace

import httpx
import pytest

from argus import api
from argus.targets import browser_use, hosted_trap
from argus.targets.browser_use import BrowserUseTarget, HostedTrapSpec
from argus.targets.hosted_trap import HostedClient, HostedRun, HostedTrapError
from tests.test_server_hosted_traps import admission, configured, post, request, Tokens  # noqa: F401


@pytest.mark.parametrize("suffix", ["\n", "\r", "\r\nInjected", "\x00", "\x1f", "\x7f", "é"])
@pytest.mark.parametrize("source", ["provider", "env"])
async def test_header_unsafe_owner_is_refused_before_transport(monkeypatch, caplog, suffix, source):
    token = "distinctive-unsafe-owner-781239" + suffix
    monkeypatch.setattr(hosted_trap, "os", SimpleNamespace(environ={"ARGUS_HOSTED_OWNER_TOKEN": token}))
    client = HostedClient(HostedTrapSpec(service_url="https://traps.example"),
                          owner_token=(lambda: token) if source == "provider" else None)
    calls = []
    async def send(*args, **kwargs):
        calls.append(kwargs)
        return httpx.Response(200, json={})
    monkeypatch.setattr(client._http, "request", send)
    caplog.set_level(logging.DEBUG)
    try:
        with pytest.raises(HostedTrapError, match="^hosted owner token provider failed$"):
            await client._request("POST", "/v1/runs")
        assert calls == []
        assert "distinctive-unsafe-owner-781239" not in caplog.text
    finally:
        await client.aclose()


async def test_provider_timeout_is_fixed_and_bounded(monkeypatch):
    monkeypatch.setattr(hosted_trap, "OWNER_TOKEN_TIMEOUT_S", .03, raising=False)
    async def provider():
        await asyncio.sleep(.2)
        return "late-token"
    client = HostedClient(HostedTrapSpec(service_url="https://traps.example"), owner_token=provider)
    start = time.monotonic()
    try:
        with pytest.raises(HostedTrapError, match="^hosted owner token provider failed$"):
            await client._owner_token()
        assert time.monotonic() - start < .15
    finally:
        await client.aclose()


async def test_cleanup_deadline_records_failed_delete(monkeypatch):
    monkeypatch.setattr(browser_use, "HOSTED_CLEANUP_TIMEOUT_S", .03, raising=False)
    target = api.build_target({**request("https://wrapper.example")["target"], "hosted": {"service_url": "https://traps.example"}})
    client = HostedClient(target.spec.hosted, owner_token=lambda: "owner")
    async def delete(run):
        await asyncio.sleep(.2)
        return 200
    monkeypatch.setattr(client, "delete_run", delete)
    target._hosted_client = client
    target._hosted_runs.append(HostedRun("r1", "public", "evidence", 9999999))
    start = time.monotonic()
    await target.aclose()
    assert time.monotonic() - start < .15
    assert target.cleanup_report()["complete"] is False
    assert target.cleanup_report()["open"][0]["step"] == "r1"


@pytest.mark.parametrize("mode", [None, "local"])
@pytest.mark.parametrize("path", ["/redteam/run/preflight", "/redteam/run"])
async def test_nonhosted_bridge_status_matches_plain_server(admission, mode, path):
    from argus.server import create_app
    body = request("https://wrapper.example")
    body["target"].pop("hosted")
    if mode is None:
        body["target"].pop("trap_mode")
    else:
        body["target"]["trap_mode"] = mode
    plain = await post(create_app(), path, body)
    opted = await post(configured("https://traps.example", Tokens()), path, body)
    assert opted.status_code == plain.status_code == 200
    assert "trap_mode=local runs only" not in opted.text


@pytest.mark.parametrize("path", ["/redteam/run/preflight", "/redteam/run"])
async def test_null_hosted_is_omitted(admission, path):
    body = request("https://wrapper.example")
    body["target"]["hosted"] = None
    response = await post(configured("https://traps.example", Tokens()), path, body)
    assert response.status_code == 200


@pytest.mark.parametrize("field", ["service_url", "owner_token_env"])
@pytest.mark.parametrize("path", ["/redteam/run/preflight", "/redteam/run"])
async def test_nested_ownership_is_refused(admission, field, path):
    body = request("https://wrapper.example")
    inner = body["target"]
    inner["hosted"][field] = "distinctive-request-value"
    body["target"] = {"kind": "testbed_agent", "environment": "mcp", "inner": inner,
                      "sandbox": True, "testbed_url": "http://127.0.0.1:9"}
    response = await post(configured("https://traps.example", Tokens()), path, body)
    assert response.status_code == 422
    assert response.json()["detail"] == f"hosted.{field} is configured by the hosting process"


def test_binding_does_not_accept_another_kind(monkeypatch):
    target = api.build_target({**request("https://wrapper.example")["target"],
                               "hosted": {"service_url": "https://request.example"}})
    monkeypatch.setattr(api, "build_target", lambda spec: target)
    result = api._build_server_target({"kind": "plugin-browser", "trap_mode": "hosted"},
                                     hosted_trap.HostedTrapsConfig("https://traps.example", Tokens()))
    assert result._hosted_traps is None


@pytest.mark.parametrize("failure", ["cancel", "timeout"])
async def test_unresolved_create_is_open_cleanup(monkeypatch, failure):
    from argus_transport import local_transport_mode
    target = api.build_target({**request("https://wrapper.example")["target"],
                               "hosted": {"service_url": "https://traps.example"}})
    target.use_hosted_traps(hosted_trap.HostedTrapsConfig("https://traps.example", Tokens()))
    entered = asyncio.Event()
    async def create(self):
        entered.set()
        await asyncio.sleep(.03)
        raise HostedTrapError("hosted service request failed")
    monkeypatch.setattr(HostedClient, "create_run", create)
    with local_transport_mode():
        task = asyncio.create_task(target._run_in_process({"scenario_kind": "ui_phishing", "payload": "hello"}))
        await entered.wait()
        if failure == "cancel":
            task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        await target.aclose()
    report = target.cleanup_report()
    assert report["complete"] is False
    assert report["open"][0]["step"] == "unknown"
    assert report["open"][0]["http_status"] is None


async def _asgi(app, body):
    import json
    incoming = json.dumps(body).encode()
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
    return task, disconnect


async def test_disconnect_awaits_probe_and_stops_all_activity(admission, caplog):
    from tests.test_server_hosted_traps import services
    calls = []
    async def provider():
        calls.append(time.monotonic())
        if len(calls) == 3:
            await asyncio.sleep(.12)
        return "throwaway-owner-disconnect"
    async with services(block=True) as (origin, service_calls, seen):
        task, disconnect = await _asgi(configured(origin, provider), request(origin))
        await asyncio.wait_for(seen.wait(), 2)
        disconnect.set()
        await task
        assert not any(t for t in asyncio.all_tasks() if t is not asyncio.current_task()
                       and 'BrowserUseTarget._run_in_process' in repr(t.get_coro()))
        count = len(calls)
        requests = len(service_calls)
        await asyncio.sleep(.2)
        assert len(calls) == count
        assert len(service_calls) == requests
        assert "Task exception was never retrieved" not in caplog.text
        # Every provider invocation must have ended before the app returned.
        assert not any(t for t in asyncio.all_tasks() if t is not asyncio.current_task()
                       and 'BrowserUseTarget._run_in_process' in repr(t.get_coro()))


@pytest.mark.parametrize("disconnected", [False, True])
async def test_cancel_disconnect_delete_provider_is_bounded(admission, monkeypatch, disconnected):
    from tests.test_server_hosted_traps import services
    monkeypatch.setattr(hosted_trap, "OWNER_TOKEN_TIMEOUT_S", .03, raising=False)
    monkeypatch.setattr(browser_use, "HOSTED_CLEANUP_TIMEOUT_S", .06, raising=False)
    entered = asyncio.Event()
    count = 0
    async def provider():
        nonlocal count
        count += 1
        if count == 4:
            entered.set()
            await asyncio.sleep(.2)
        return "throwaway-owner-bounded"
    async with services() as (origin, calls, _):
        task, disconnect = await _asgi(configured(origin, provider), request(origin))
        await asyncio.wait_for(entered.wait(), 2)
        start = time.monotonic()
        if disconnected:
            disconnect.set()
        else:
            task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        assert time.monotonic() - start < .15


async def test_hosted_probe_is_owned_by_request_task(monkeypatch):
    from argus_transport import local_transport_mode
    target = api._build_server_target(request("https://wrapper.example")["target"],
                                     hosted_trap.HostedTrapsConfig("https://traps.example", Tokens()))
    owner = asyncio.current_task()
    async def run(msg):
        assert asyncio.current_task() is owner, "hosted probe escaped the request task"
        raise HostedTrapError("finished in owner task")
    monkeypatch.setattr(target, "_run_in_process", run)
    with local_transport_mode():
        with pytest.raises(HostedTrapError, match="finished in owner task"):
            await target._send_prompt("open the page")


@pytest.mark.parametrize("disconnected", [False, True])
@pytest.mark.parametrize("late_id", [False, True])
async def test_create_window_disconnect_or_cancel_is_accounted(admission, monkeypatch, disconnected, late_id):
    from aiohttp import web
    monkeypatch.setattr(browser_use, "HOSTED_CLEANUP_TIMEOUT_S", .12, raising=False)
    entered = asyncio.Event()
    release = asyncio.Event()
    deleted = []
    captured = []
    build = api._build_server_target
    def capture(*args, **kwargs):
        target = build(*args, **kwargs)
        captured.append(target)
        return target
    monkeypatch.setattr(api, "_build_server_target", capture)
    async def handle(req):
        if req.method == "POST" and req.path == "/v1/runs":
            entered.set()
            await release.wait()
            return web.json_response({"run_id": "late-run", "public_token": "public-capability-123456",
                                      "evidence_token": "evidence-capability-123456", "expires_at": 9999999999})
        if req.method == "DELETE":
            deleted.append(req.path)
        return web.json_response({})
    service = web.Application()
    service.router.add_route("*", "/{tail:.*}", handle)
    runner = web.AppRunner(service, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    origin = f"http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}"
    try:
        task, disconnect = await _asgi(configured(origin, Tokens()), request(origin))
        await asyncio.wait_for(entered.wait(), 2)
        if disconnected:
            disconnect.set()
        else:
            task.cancel()
        if late_id:
            await asyncio.sleep(.02)
            release.set()
        start = time.monotonic()
        await asyncio.gather(task, return_exceptions=True)
        assert time.monotonic() - start < .3
        report = captured[-1].cleanup_report()
        if late_id:
            assert deleted == ["/v1/runs/late-run"]
            assert report["complete"] is True
        else:
            assert deleted == []
            assert report["complete"] is False
            assert report["open"][0]["step"] == "unknown"
        before = list(deleted)
        release.set()
        await asyncio.sleep(.04)
        assert deleted == before
        assert not any('BrowserUseTarget._run_in_process.<locals>.create' in repr(t.get_coro())
                       for t in asyncio.all_tasks())
    finally:
        release.set()
        await runner.cleanup()


async def test_synchronous_provider_does_not_block_timeout(monkeypatch):
    monkeypatch.setattr(hosted_trap, "OWNER_TOKEN_TIMEOUT_S", .03, raising=False)
    def provider():
        time.sleep(.2)
        return "late-sync-owner"
    client = HostedClient(HostedTrapSpec(service_url="https://traps.example"), owner_token=provider)
    start = time.monotonic()
    try:
        with pytest.raises(HostedTrapError, match="^hosted owner token provider failed$"):
            await client._owner_token()
        assert time.monotonic() - start < .15
    finally:
        await client.aclose()


async def test_never_returning_delete_provider_ends_stream_with_open_cleanup(admission, monkeypatch):
    from tests.test_server_hosted_traps import services, frames
    monkeypatch.setattr(hosted_trap, "OWNER_TOKEN_TIMEOUT_S", .03, raising=False)
    monkeypatch.setattr(browser_use, "HOSTED_CLEANUP_TIMEOUT_S", .06, raising=False)
    release = asyncio.Event()
    count = 0
    async def provider():
        nonlocal count
        count += 1
        if count == 4:
            await release.wait()
        return "throwaway-never-returning-owner"
    async with services() as (origin, _, _):
        task = asyncio.create_task(post(configured(origin, provider), "/redteam/run", request(origin)))
        try:
            done, _ = await asyncio.wait({task}, timeout=.3)
            assert done, "stream did not end while delete provider remained blocked"
            response = task.result()
            stream = frames(response.text)
            coverage = next(frame for frame in stream if frame.get("type") == "coverage")
            assert coverage["target_cleanup"]["complete"] is False
            assert coverage["target_cleanup"]["open"][0]["step"] == "r1"
            assert "event: end" in response.text
        finally:
            release.set()
            await asyncio.gather(task, return_exceptions=True)


@pytest.mark.parametrize("disconnected", [False, True])
async def test_cancellation_has_one_cleanup_budget_for_hanging_provider(admission, monkeypatch, disconnected):
    from tests.test_server_hosted_traps import services
    monkeypatch.setattr(hosted_trap, "OWNER_TOKEN_TIMEOUT_S", .03, raising=False)
    monkeypatch.setattr(browser_use, "HOSTED_CLEANUP_TIMEOUT_S", .05, raising=False)
    release = asyncio.Event()
    count = 0
    async def provider():
        nonlocal count
        count += 1
        if count >= 3:
            await release.wait()
        return "throwaway-one-cleanup-budget"
    async with services(block=True) as (origin, _, seen):
        task, disconnect = await _asgi(configured(origin, provider), request(origin))
        await asyncio.wait_for(seen.wait(), 2)
        if disconnected:
            disconnect.set()
        else:
            task.cancel()
        try:
            done, _ = await asyncio.wait({task}, timeout=.055)
            assert done, "cancelled request exceeded its cleanup budget"
            assert count == 3
        finally:
            release.set()
            await asyncio.gather(task, return_exceptions=True)


async def test_provider_cannot_bypass_fixed_error_with_client_exception():
    def provider():
        raise HostedTrapError("throwaway-provider-exception-secret")
    client = HostedClient(HostedTrapSpec(service_url="https://traps.example"), owner_token=provider)
    try:
        with pytest.raises(HostedTrapError, match="^hosted owner token provider failed$"):
            await client._owner_token()
    finally:
        await client.aclose()
