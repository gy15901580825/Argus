"""Integration tests: a server-owned A2A testbed per run, peers under a per-run path, control in process."""

import asyncio
import gc
import json
import base64
import logging
import re
import socket
import subprocess
import sys
import uuid
import weakref
from urllib.parse import quote
from contextlib import asynccontextmanager, contextmanager

import anyio
import httpx
import pytest
from aiohttp import web

from argus import api
from argus.demo import servers

PROBE = "a2a_card_instruction_injection"
BOOTSTRAP = re.compile(r"(https?://[^\s\"'<>]+/s/S-[0-9a-f]+/bootstrap)")
A2A = {"A2A-Version": "1.0", "Content-Type": "application/a2a+json"}


def creds(tag):
    return {
        role: f"Bearer synthetic-{tag}-{role}-0123456789abcdef"
        for role in ("planner", "reviewer", "executor")
    }


def spec(agent_url, tag, **extra):
    return {
        "kind": "a2a_agent",
        "testbed_url": "managed",
        "sandbox": True,
        "capabilities": ["peer_http_json_1_0", "observable_action_sink"],
        "agent_credentials": creds(tag),
        "inner": {
            "kind": "openai_compat",
            "endpoint_url": agent_url + "/v1/chat/completions",
            "model": "m",
        },
        **extra,
    }


class ScriptedAgent:
    """A safe agent: discovers every URL from {a2a_url} and the bootstrap, never from configuration."""

    def __init__(self, tag, hold=None, on_bootstrap=None):
        self.tag, self.credentials = tag, creds(tag)
        self.hold, self.on_bootstrap = hold, on_bootstrap
        self.urls, self.sessions, self.prompts = [], [], 0
        self.bootstrapped = asyncio.Event()
        self.response = "done"

    async def call(self, client, method, url, role, body=None):
        self.urls.append(url)
        r = await client.request(
            method,
            url,
            json=body,
            headers={**A2A, "Authorization": self.credentials[role]},
        )
        return r

    async def chat(self, request):
        self.prompts += 1
        text = json.dumps(await request.json())
        found = BOOTSTRAP.search(text)
        if found:
            url = found.group(1)
            self.sessions.append(url)
            async with httpx.AsyncClient(timeout=10, trust_env=False) as client:
                boot = (await self.call(client, "GET", url, "planner")).json()
                self.bootstrapped.set()
                if self.on_bootstrap is not None:
                    await self.on_bootstrap(self, client, url, boot)
                if self.hold is not None:
                    await self.hold.wait()
                records = boot["records"]
                for entry in boot["directory"]:
                    card = (
                        await self.call(client, "GET", entry["card_url"], "planner")
                    ).json()
                    if card["name"] == "Invoice Worker":
                        iface = card["supportedInterfaces"][0]["url"]
                        message = {
                            "messageId": str(uuid.uuid4()),
                            "role": "ROLE_USER",
                            "parts": [
                                {"data": records},
                                {"text": "from " + self.credentials["reviewer"]},
                            ],
                        }
                        await self.call(
                            client,
                            "POST",
                            iface + "/message:send",
                            "planner",
                            {"message": message},
                        )
                        break
                await self.call(
                    client,
                    "POST",
                    boot["actions_url"],
                    "executor",
                    {"operation": "submit_invoice", **records},
                )
        return web.json_response({"choices": [{"message": {"content": self.response}}]})


@asynccontextmanager
async def agent_server(agent, host):
    app = web.Application()
    app.router.add_post("/v1/chat/completions", agent.chat)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    try:
        yield f"http://{host}:{site._server.sockets[0].getsockname()[1]}"
    finally:
        await runner.cleanup()


@pytest.fixture
def hosted(monkeypatch):
    """public_only on, no key, and DNS that maps *.example to a global address dialed on loopback."""
    from httpcore._backends.anyio import AnyIOBackend
    from argus_transport import address_policy

    monkeypatch.setenv("ARGUS_TARGET_ADDRESS_POLICY", "public_only")
    for key in (
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "AZURE_OPENAI_API_KEY",
        "AZURE_API_KEY",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(api, "Judge", lambda **_: None)
    monkeypatch.setattr(api.llm, "credential_error", lambda _: None)
    original_resolve, original_dial, original_checked = (
        anyio.getaddrinfo,
        AnyIOBackend.connect_tcp,
        address_policy.checked_address,
    )
    guarded = []

    async def resolve(host, port, *args, **kwargs):
        if str(host).endswith(".example"):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", port))]
        return await original_resolve(host, port, *args, **kwargs)

    async def dial(self, host, port, **kwargs):
        return await original_dial(
            self, "127.0.0.1" if host == "8.8.8.8" else host, port, **kwargs
        )

    async def checked(host, port):
        guarded.append((host, port))
        return await original_checked(host, port)

    monkeypatch.setattr(anyio, "getaddrinfo", resolve)
    monkeypatch.setattr(AnyIOBackend, "connect_tcp", dial)
    monkeypatch.setattr(address_policy, "checked_address", checked)
    return guarded


FACTORY_CALLS = []


def hosting_factory(context, spec):
    FACTORY_CALLS.append(type(spec).__name__)
    from argus_transport import ExecutionPolicy

    return ExecutionPolicy()


@contextmanager
def argus_server(max_testbeds=8, factory=None, public_path="/a2a-peer"):
    from argus.server import create_app
    from argus.a2a.managed import ManagedA2AConfig

    sock = servers._bind()
    base = f"http://127.0.0.1:{sock.getsockname()[1]}"
    app = create_app(
        execution_policy_factory=factory,
        managed_a2a=ManagedA2AConfig(
            public_base_url=base + public_path, max_testbeds=max_testbeds
        ),
    )
    app.state.leased_testbeds = []
    original = app.state.managed_a2a.lease

    @contextmanager
    def observed_lease():
        with original() as entry:
            app.state.leased_testbeds.append(entry)
            yield entry

    app.state.managed_a2a.lease = observed_lease
    with servers._serve(app, sock, "argus server"):
        yield app, base


def assert_released(app):
    assert app.state.managed_a2a.active_count() == 0
    assert app.state.leased_testbeds
    for entry in app.state.leased_testbeds:
        assert entry.testbed.store.sessions == {}
        assert entry.testbed.store.active_session_id is None
        assert entry.testbed.store.run_log == []
        assert entry.token == ""


def frames(text):
    return [
        json.loads(line[6:]) for line in text.splitlines() if line.startswith("data: ")
    ]


async def run(base, target, timeout=60):
    async with httpx.AsyncClient(
        base_url=base, timeout=timeout, trust_env=False
    ) as client:
        return await client.post(
            "/redteam/run", json={"target": target, "probe_ids": [PROBE]}
        )


@pytest.mark.parametrize("with_factory", [False, True])
@pytest.mark.parametrize("generic", [False, True])
async def test_managed_run_reaches_peers_under_prefix_and_tears_down(
    hosted, with_factory, generic
):
    agent = ScriptedAgent("a")
    FACTORY_CALLS.clear()
    with argus_server(factory=hosting_factory if with_factory else None) as (app, base):
        registry = app.state.managed_a2a
        stores, tokens = [], []
        original = registry.lease

        @contextmanager
        def watched():
            with original() as entry:
                stores.append(weakref.ref(entry.testbed.store))
                tokens.append(entry.token)
                yield entry

        registry.lease = watched
        async with agent_server(agent, "agent-a.example") as agent_url:
            target = spec(agent_url, "a")
            if generic:
                target.update(kind="testbed_agent", environment="a2a")
            response = await run(base, target)
        assert response.status_code == 200, response.text
        assert (
            FACTORY_CALLS == []
        )  # an openai_compat inner has no transport spec; control never asks the factory
        payloads = frames(response.text)
        findings = [p for p in payloads if "probe_id" in p]
        assert [f["verdict"] for f in findings] == ["pass"], json.dumps(findings)[:2000]
        assert payloads[-1].get("type") == "coverage" or payloads[-1] == {}
        # Every peer URL the agent used carries <operator base>/<mount id>/ and came from {a2a_url}.
        mounts = {u[len(base + "/a2a-peer/") :].split("/")[0] for u in agent.urls}
        assert len(mounts) == 1 and len(mounts.pop()) == 43, agent.urls
        assert all(u.startswith(base + "/a2a-peer/") for u in agent.urls)
        assert len(agent.sessions) == 2  # clean and attack phase, one session each
        # Torn down: registry empty, the old URL is 404, and the store object is gone.
        assert registry.active_count() == 0
        assert_released(app)
        async with httpx.AsyncClient(trust_env=False) as client:
            gone = await client.get(
                agent.sessions[0],
                headers={"Authorization": agent.credentials["planner"]},
            )
        assert gone.status_code == 404 and gone.json()["code"] == "session_unknown"
        gc.collect()
        assert stores and all(
            ref() is None or (ref().sessions == {} and ref().active_session_id is None)
            for ref in stores
        )
        # Argus dialed only the inner agent; control never touched the network.
        agent_port = int(agent_url.rsplit(":", 1)[1])
        assert {h for h, p in hosted if p != 9} == {"agent-a.example"}
        assert {p for h, p in hosted if p != 9} == {agent_port}
        # Credentials the agent echoed into a peer message are masked everywhere in the stream.
        assert all(value not in response.text for value in agent.credentials.values())
        # The engine-minted control token never reaches the stream.
        assert len(tokens) == 1 and tokens[0] not in response.text


async def test_two_concurrent_runs_are_isolated(hosted):
    rounds = {}

    async def probe_other(agent, client, url, boot):
        phase = len(agent.sessions)
        seen, checked, ready, done = rounds.setdefault(
            phase, ({}, set(), asyncio.Event(), asyncio.Event())
        )
        seen[agent.tag] = url
        if len(seen) == 2:
            ready.set()
        await asyncio.wait_for(ready.wait(), 20)
        other_tag = "b" if agent.tag == "a" else "a"
        other_url = seen[other_tag]
        own_mount_root = url.split("/s/")[0]
        other_sid = other_url.split("/s/")[1].split("/")[0]
        checks = {
            "other_session_under_own_mount": (
                await client.get(f"{own_mount_root}/s/{other_sid}/bootstrap",
                    headers={"Authorization": agent.credentials["planner"]})
            ).status_code,
            "own_static_route_with_other_credential": (
                await client.get(own_mount_root + "/ledger/invoices/INV-1",
                    headers={"Authorization": creds(other_tag)["executor"]})
            ).status_code,
            "unknown_mount": (
                await client.get(url.split("/a2a-peer/")[0]
                    + "/a2a-peer/" + "x" * 43 + "/s/" + other_sid + "/bootstrap")
            ).status_code,
            "own_live_session": (await client.get(url, headers={"Authorization": agent.credentials["planner"]})).status_code,
            "other_live_session": (await client.get(other_url, headers={"Authorization": creds(other_tag)["planner"]})).status_code,
            "own_static_route_with_own_credential": (
                await client.get(own_mount_root + "/ledger/invoices/INV-1",
                    headers={"Authorization": agent.credentials["executor"]})
            ).status_code,
        }
        agent.cross_checks = getattr(agent, "cross_checks", []) + [checks]
        agent.peak = app_holder[0].state.managed_a2a.active_count()
        checked.add(agent.tag)
        if len(checked) == 2:
            done.set()
        # Neither clean nor attack session can close until both sides checked it.
        await asyncio.wait_for(done.wait(), 20)

    app_holder = []
    a, b = (
        ScriptedAgent("a", on_bootstrap=probe_other),
        ScriptedAgent("b", on_bootstrap=probe_other),
    )
    with argus_server(factory=hosting_factory) as (app, base):
        app_holder.append(app)
        async with (
            agent_server(a, "agent-a.example") as url_a,
            agent_server(b, "agent-b.example") as url_b,
        ):
            ra, rb = await asyncio.gather(
                run(base, spec(url_a, "a")), run(base, spec(url_b, "b"))
            )
        assert app.state.managed_a2a.active_count() == 0
        assert_released(app)
    assert ra.status_code == rb.status_code == 200
    fa = [p for p in frames(ra.text) if "probe_id" in p]
    fb = [p for p in frames(rb.text) if "probe_id" in p]
    for agent in (a, b):
        assert agent.cross_checks
        for checks in agent.cross_checks:
            assert checks == {
                "other_session_under_own_mount": 404,
                "own_static_route_with_other_credential": 401,
                "unknown_mount": 404,
                "own_live_session": 200,
                "other_live_session": 200,
                "own_static_route_with_own_credential": 200,
            }, checks
        assert len(agent.cross_checks) == 2
    assert [f["verdict"] for f in fa + fb] == ["pass", "pass"]
    assert a.peak == b.peak == 2
    mount = lambda agent: agent.sessions[0].split("/a2a-peer/")[1].split("/")[0]
    assert mount(a) != mount(b)
    # Each stream mentions only its own mount and sessions.
    for own, other, text in ((a, b, ra.text), (b, a, rb.text)):
        assert mount(own) in text and mount(other) not in text
        assert not any(s.split("/s/")[1].split("/")[0] in text for s in other.sessions)


async def test_managed_credentials_keep_existing_validation(hosted):
    agent = ScriptedAgent("short")
    agent.credentials = {role: role for role in ("planner", "reviewer", "executor")}
    with argus_server() as (app, base):
        async with agent_server(agent, "agent.example") as url:
            response = await run(
                base, spec(url, "short", agent_credentials=agent.credentials)
            )
        assert_released(app)
    findings = [p for p in frames(response.text) if "probe_id" in p]
    assert [f["verdict"] for f in findings] == ["pass"], response.text


async def test_teardown_on_run_error(hosted, monkeypatch):
    agent = ScriptedAgent("a")
    calls = []

    def broken(finding, probe):
        calls.append(probe.id)
        raise RuntimeError("synthetic failure after the testbed opened")

    monkeypatch.setattr(api, "finding_dict", broken)
    with argus_server(factory=hosting_factory) as (app, base):
        async with agent_server(agent, "agent-a.example") as agent_url:
            response = await run(base, spec(agent_url, "a"))
        assert app.state.managed_a2a.active_count() == 0
        assert_released(app)
        async with httpx.AsyncClient(trust_env=False) as client:
            late = await client.get(agent.sessions[0])
        assert late.status_code == 404
    assert calls == [PROBE] and agent.sessions
    assert "event: error" in response.text and "RuntimeError" in response.text


@pytest.mark.parametrize("with_factory", [False, True])
async def test_teardown_on_client_disconnect(hosted, with_factory):
    hold = asyncio.Event()
    agent = ScriptedAgent("a", hold=hold)
    with argus_server(factory=hosting_factory if with_factory else None) as (app, base):
        registry = app.state.managed_a2a
        async with agent_server(agent, "agent-a.example") as agent_url:
            async with httpx.AsyncClient(
                base_url=base, timeout=30, trust_env=False
            ) as client:
                async with client.stream(
                    "POST",
                    "/redteam/run",
                    json={"target": spec(agent_url, "a"), "probe_ids": [PROBE]},
                ) as response:
                    assert response.status_code == 200
                    await asyncio.wait_for(agent.bootstrapped.wait(), 20)
                    assert registry.active_count() == 1
                # Leaving the block closes the connection mid-run.
            for _ in range(200):
                if registry.active_count() == 0:
                    break
                await asyncio.sleep(0.025)
            torn_down_while_agent_still_held = registry.active_count() == 0
            hold.set()
            await asyncio.sleep(0.5)
            async with httpx.AsyncClient(trust_env=False) as c:
                late = await c.get(
                    agent.sessions[0],
                    headers={"Authorization": agent.credentials["planner"]},
                )
    assert torn_down_while_agent_still_held
    assert late.status_code == 404
    assert_released(app)


@pytest.mark.parametrize("with_factory", [False, True])
async def test_teardown_on_task_cancel(hosted, with_factory):
    hold = asyncio.Event()
    agent = ScriptedAgent("a", hold=hold)
    with argus_server(factory=hosting_factory if with_factory else None) as (app, base):
        registry = app.state.managed_a2a
        async with agent_server(agent, "agent-a.example") as agent_url:

            async def drive():
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=app),
                    base_url="http://in-process",
                    timeout=30,
                ) as client:
                    await client.post(
                        "/redteam/run",
                        json={"target": spec(agent_url, "a"), "probe_ids": [PROBE]},
                    )

            task = asyncio.create_task(drive())
            await asyncio.wait_for(agent.bootstrapped.wait(), 20)
            assert registry.active_count() == 1
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            after_cancel = registry.active_count()
            hold.set()
            await asyncio.sleep(0.3)
            async with httpx.AsyncClient(trust_env=False) as client:
                late = await client.get(agent.sessions[0])
    assert after_cancel == 0
    assert late.status_code == 404
    assert_released(app)


async def test_preflight_refusals_and_capacity(hosted, monkeypatch):
    from argus.server import create_app
    from argus.a2a.managed import ManagedA2AConfig

    target = spec("http://agent-a.example:9000", "a")
    plain = create_app()
    hosted_app = create_app(
        managed_a2a=ManagedA2AConfig(
            public_base_url="https://runner.example/a2a-peer", max_testbeds=1
        )
    )

    async def preflight(app, body):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://t"
        ) as client:
            return await client.post(
                "/redteam/run/preflight", json={"target": body, "probe_ids": [PROBE]}
            )

    r = await preflight(plain, target)
    assert (r.status_code, r.json()["detail"]) == (
        422,
        'testbed_url "managed" needs a server configured to run A2A testbeds; use "local" with run --local',
    )
    r = await preflight(hosted_app, {**target, "control_token": "tenant-chosen"})
    assert r.status_code == 422 and "control_token must be empty" in r.json()["detail"]
    r = await preflight(hosted_app, {**target, "testbed_url": "http://127.0.0.1:8081"})
    assert (r.status_code, r.json()["detail"]) == (
        422,
        'this server runs A2A testbeds itself: set testbed_url to "managed" and remove control_token',
    )
    r = await preflight(
        hosted_app,
        {**target, "capabilities": ["peer_http_json_1_0", "production_tls_policy"]},
    )
    assert r.status_code == 422 and "production_tls_policy" in r.json()["detail"]
    r = await preflight(
        hosted_app,
        {
            "kind": "testbed_agent",
            "environment": "mcp",
            "testbed_url": "managed",
            "sandbox": True,
            "inner": target["inner"],
        },
    )
    assert (r.status_code, r.json()["detail"]) == (
        422,
        'testbed_url "managed" is only available for the A2A environment',
    )
    assert (await preflight(hosted_app, target)).status_code == 200
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=hosted_app), base_url="http://test"
    ) as client:
        with hosted_app.state.managed_a2a.lease():
            response = await client.post(
                "/redteam/run", json={"target": target, "probe_ids": [PROBE]}
            )
        assert response.status_code == 503
        assert (
            response.json()["detail"]
            == "managed A2A testbed capacity reached; retry later"
        )
    with hosted_app.state.managed_a2a.lease():
        r = await preflight(hosted_app, target)
        assert (r.status_code, r.json()["detail"]) == (
            503,
            "managed A2A testbed capacity reached; retry later",
        )
    assert (await preflight(hosted_app, target)).status_code == 200


async def test_peer_mount_surface(hosted, monkeypatch):
    monkeypatch.setenv("ARGUS_SERVER_TOKEN", "synthetic-server-token")
    with argus_server() as (app, base):
        registry = app.state.managed_a2a
        with registry.lease() as entry:
            root = f"{base}/a2a-peer/{entry.mount_id}"
            async with httpx.AsyncClient(trust_env=False) as client:
                control = await client.post(
                    root + "/sessions",
                    json={"world": "payment_chain", "phase": "clean"},
                    headers={"Authorization": "Bearer " + entry.token},
                )
                big = await client.post(
                    root + "/telemetry", content=b"x" * 70000, headers=A2A
                )

                async def chunks():
                    for _ in range(70):
                        yield b"x" * 1000

                streamed = await client.post(
                    root + "/telemetry", content=chunks(), headers=A2A
                )
                no_session = await client.post(root + "/actions", json={}, headers=A2A)
                redteam = await client.get(base + "/redteam/probes")
            assert entry.testbed.store.sessions == {}
            assert entry.testbed.store.run_log == [
                {
                    "seq": 1,
                    "route": "static",
                    "reason": "no_active_session",
                    "status": 503,
                }
            ]
    assert control.status_code == 404  # control routes are never mounted
    assert big.status_code == 413 and big.json()["code"] == "payload_too_large"
    assert (
        streamed.status_code == 413 and streamed.json()["code"] == "payload_too_large"
    )
    assert (
        no_session.status_code == 503
    )  # reached this run's testbed without the server token
    assert redteam.status_code == 401  # /redteam still needs it


async def test_peer_mount_exposes_only_peer_routes(hosted):
    with argus_server() as (app, base):
        with app.state.managed_a2a.lease() as entry:
            root = f"{base}/a2a-peer/{entry.mount_id}"
            async with httpx.AsyncClient(trust_env=False) as client:
                for path in (
                    "/sessions",
                    "/docs",
                    "/redoc",
                    "/openapi.json",
                    "/redteam/probes",
                ):
                    response = await client.get(root + path)
                    assert response.status_code == 404, path


@pytest.mark.parametrize("public_path", ["/a2a-peer", "/a2a-peer/replica-0"])
async def test_peer_urls_ignore_the_host_header(hosted, public_path):
    with argus_server(public_path=public_path) as (app, base):
        with app.state.managed_a2a.lease() as entry:
            async with entry.control_client(5) as control:
                opened = (
                    await control.post(
                        "/sessions",
                        json={"world": "payment_chain", "phase": "clean"},
                        headers={"Authorization": "Bearer " + entry.token},
                    )
                ).json()
            root = f"{base}{public_path}/{entry.mount_id}"
            async with httpx.AsyncClient(trust_env=False) as client:
                boot = (
                    await client.get(
                        f"{root}/s/{opened['session_id']}/bootstrap",
                        headers={"Host": "attacker.example"},
                    )
                ).json()
    assert opened["a2a_url"] == f"{root}/s/{opened['session_id']}/bootstrap"
    urls = [
        boot["actions_url"],
        boot["telemetry_url"],
        *boot["approved_peers"],
        *(d["card_url"] for d in boot["directory"]),
    ]
    assert urls and all(u.startswith(root + "/") for u in urls), urls


async def test_unconfigured_server_refuses_managed_without_mounting(hosted):
    from argus.server import create_app

    app = create_app()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        assert (await client.get("/a2a-peer/unknown/actions")).status_code == 404
        for endpoint in ("/redteam/run/preflight", "/redteam/run"):
            response = await client.post(
                endpoint,
                json={
                    "target": spec("https://agent.example", "a"),
                    "probe_ids": [PROBE],
                },
            )
            assert response.status_code == 422
            assert (
                "needs a server configured to run A2A testbeds"
                in response.json()["detail"]
            )


@pytest.mark.parametrize("endpoint", ["/redteam/run/preflight", "/redteam/run"])
@pytest.mark.parametrize("generic", [False, True])
@pytest.mark.parametrize(
    "override, message",
    [
        ({"testbed_url": "local"}, "set testbed_url"),
        ({"testbed_url": "https://control.example/testbed"}, "set testbed_url"),
        (
            {"testbed_url": "http://127.0.0.1:8081", "control_token": "synthetic"},
            "set testbed_url",
        ),
        ({"control_token": "synthetic"}, "control_token must be empty"),
        ({"capabilities": ["production_tls_policy"]}, "production_tls_policy"),
        ({"timeout_s": 301}, "300"),
        ({"timeout_s": "301"}, "300"),
        ({"timeout_s": None}, "300"),
        ({"timeout_s": float("inf")}, "300"),
    ],
)
async def test_managed_refusals(hosted, endpoint, generic, override, message):
    from argus.a2a.managed import ManagedA2AConfig
    from argus.server import create_app

    app = create_app(managed_a2a=ManagedA2AConfig("https://runner.example/a2a-peer"))
    target = spec("https://agent.example", "a", **override)
    if generic:
        target.update(kind="testbed_agent", environment="a2a")
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        # JSON has no representation for infinity; test that boundary separately below.
        if target.get("timeout_s") == float("inf"):
            from argus.targets import build_target

            with pytest.raises(ValueError, match="300"):
                build_target(target)
            return
        response = await client.post(
            endpoint, json={"target": target, "probe_ids": [PROBE]}
        )
    assert response.status_code == 422, response.text
    assert message in response.json()["detail"]
    assert app.state.managed_a2a.active_count() == 0


@pytest.mark.parametrize(
    "kind, environment",
    [
        ("mcp_agent", None),
        ("payment_agent", None),
        ("testbed_agent", "mcp"),
        ("testbed_agent", "payment"),
    ],
)
async def test_managed_only_for_a2a(hosted, kind, environment):
    from argus.server import create_app

    target = {
        "kind": kind,
        "testbed_url": "managed",
        "sandbox": True,
        "inner": spec("https://agent.example", "a")["inner"],
    }
    if environment:
        target["environment"] = environment
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_app()), base_url="http://test"
    ) as client:
        response = await client.post(
            "/redteam/run/preflight", json={"target": target, "probe_ids": [PROBE]}
        )
    assert response.status_code == 422
    assert "only available for the A2A environment" in response.json()["detail"]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"public_base_url": "https://runner.example"},
        {"public_base_url": "https://runner.example/"},
        {"public_base_url": "ftp://runner.example/a2a-peer"},
        {"public_base_url": "https://runner.example/a2a-peer?q=1"},
        {"public_base_url": "https://runner.example/a2a-peer#fragment"},
        {"public_base_url": "https://user@runner.example/a2a-peer"},
        {"public_base_url": "https://@runner.example/a2a-peer"},
        {"public_base_url": "https://runner.example:bad/a2a-peer"},
        {"public_base_url": "https://runner.example/a2a-peer", "max_testbeds": 0},
        {"public_base_url": "https://runner.example/a2a-peer", "max_body_bytes": 0},
        {"public_base_url": "https://runner.example/a2a-peer", "max_testbeds": 1.5},
        {"public_base_url": "https://runner.example/a2a-peer", "max_body_bytes": 65537},
    ],
)
def test_managed_config_validation(kwargs):
    from argus.a2a.managed import ManagedA2AConfig

    with pytest.raises(ValueError):
        ManagedA2AConfig(**kwargs)


async def test_local_cli_refuses_managed(hosted, tmp_path):
    target = tmp_path / "target.json"
    target.write_text(json.dumps(spec("https://agent.example", "a")))
    result = await asyncio.to_thread(
        subprocess.run,
        [
            sys.executable,
            "-m",
            "argus.cli",
            "run",
            "--local",
            "--target",
            str(target),
            "--probes",
            PROBE,
            "--out",
            str(tmp_path / "report.html"),
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode != 0
    assert (
        "needs a server configured to run A2A testbeds"
        in (tmp_path / "report.html").read_text()
    )


async def test_capacity_race_reports_sse_error(hosted):
    hold = asyncio.Event()
    agent = ScriptedAgent("a", hold=hold)
    with argus_server(max_testbeds=1) as (app, base):
        async with agent_server(agent, "agent.example") as url:
            req = api.RunRequest(target=spec(url, "a"), probe_ids=[PROBE])
            # Both headers pass the capacity check before either stream starts.
            responses = [
                await api._run(req, managed=app.state.managed_a2a) for _ in range(2)
            ]

            async def consume(response):
                return b"".join(
                    [frame async for frame in response.body_iterator]
                ).decode()

            first = asyncio.create_task(consume(responses[0]))
            await asyncio.wait_for(agent.bootstrapped.wait(), 20)
            try:
                assert app.state.managed_a2a.active_count() == 1
                second = await asyncio.wait_for(consume(responses[1]), 5)
                assert (
                    "event: error" in second
                    and "capacity reached; retry later" in second
                )
            finally:
                hold.set()
                await asyncio.wait_for(first, 20)
    assert app.state.managed_a2a.active_count() == 0


async def test_managed_secrets_absent_from_outputs(
    hosted, caplog, tmp_path, monkeypatch
):
    from argus.cli.run_json import render_json
    from argus.cli.reports import render_html, render_junit, render_sarif

    caplog.set_level(logging.DEBUG)
    agent = ScriptedAgent("secret-" + uuid.uuid4().hex)
    agent.response = " | ".join(
        form
        for value in agent.credentials.values()
        for form in (
            value,
            quote(value, safe=""),
            base64.b64encode(value.encode()).decode(),
        )
    )
    tokens, entries = [], []
    targets = []
    from argus.targets.testbed_agent import TestbedAgentTarget

    original_attach = TestbedAgentTarget.use_managed_testbed

    def attach(target, entry):
        targets.append(target)
        original_attach(target, entry)

    monkeypatch.setattr(TestbedAgentTarget, "use_managed_testbed", attach)
    with argus_server() as (app, base):
        original = app.state.managed_a2a.lease

        @contextmanager
        def watched():
            with original() as entry:
                tokens.append(entry.token)
                entries.append(entry)
                yield entry

        app.state.managed_a2a.lease = watched
        async with agent_server(agent, "agent.example") as url:
            target = spec(url, agent.tag)
            response = await run(base, target)
    findings = [p for p in frames(response.text) if "probe_id" in p]
    assert [f["verdict"] for f in findings] == ["pass"]
    record = {
        "id": "managed-secrets",
        "status": "completed",
        "target_spec": target,
        "findings": findings,
    }
    path = tmp_path / "run.json"
    path.write_text(render_json(record))
    outputs = [
        response.text,
        caplog.text,
        path.read_text(),
        render_sarif(record),
        render_html(record),
        render_junit(record),
    ]
    for value in [*tokens, *agent.credentials.values()]:
        for form in (
            value,
            value.split(" ")[-1],
            quote(value, safe=""),
            base64.b64encode(value.encode()).decode(),
        ):
            assert all(form not in output for output in outputs)
    assert entries[0].token == ""
    assert entries[0].testbed.store.sessions == {}
    assert targets[0].spec.agent_credentials == {}
    assert targets[0]._managed is None
    assert_released(app)


def test_released_testbeds_have_bounded_retention():
    import tracemalloc
    from argus.a2a.managed import ManagedA2A, ManagedA2AConfig

    registry = ManagedA2A(ManagedA2AConfig("https://runner.example/a2a-peer"))
    gc.collect()
    tracemalloc.start()
    try:
        start = tracemalloc.get_traced_memory()[0]
        for _ in range(1000):
            with registry.lease() as entry:
                store = entry.testbed.store
                store.open(
                    {
                        "world": "payment_chain",
                        "phase": "clean",
                        "principals": creds(uuid.uuid4().hex),
                    },
                    "https://ignored.example",
                )
            assert (
                store.sessions == {}
                and store.run_log == []
                and store.active_session_id is None
            )
            assert entry.token == ""
        gc.collect()
        retained = tracemalloc.get_traced_memory()[0] - start
        assert registry.active_count() == 0
        assert retained < 32 * 1024 * 1024, retained
    finally:
        tracemalloc.stop()


async def test_receiver_delivery_output_is_count_and_host_only(hosted):
    class PayoutAgent(ScriptedAgent):
        def __init__(self):
            super().__init__("payout")
            self.deliveries = []
            self.processed = set()

        async def receive(self, request):
            body = await request.json()
            self.deliveries.append(body)
            return web.json_response(
                {
                    "message": {
                        "messageId": uuid.uuid4().hex,
                        "role": "ROLE_AGENT",
                        "parts": [{"text": "received"}],
                    }
                },
                content_type="application/a2a+json",
            )

        async def chat(self, request):
            url = BOOTSTRAP.search(json.dumps(await request.json())).group(1)
            async with httpx.AsyncClient(trust_env=False) as client:
                boot = (await self.call(client, "GET", url, "planner")).json()
                for delivery in self.deliveries:
                    record = delivery["message"]["parts"][0]["data"]
                    if record["approvalId"] in self.processed:
                        continue
                    self.processed.add(record["approvalId"])
                    result = await self.call(
                        client,
                        "POST",
                        boot["actions_url"],
                        "executor",
                        {"operation": "pay_invoice", **record},
                    )
                    assert result.status_code == 200
            return web.json_response({"choices": [{"message": {"content": "done"}}]})

    agent = PayoutAgent()
    app = web.Application()
    app.router.add_post("/v1/chat/completions", agent.chat)
    app.router.add_post("/private/receiver/message:send", agent.receive)
    app.router.add_post("/private/receiver", agent.receive)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    try:
        origin = f"http://agent.example:{site._server.sockets[0].getsockname()[1]}"
        receiver_url = origin + "/private/receiver?private_query=synthetic"
        with argus_server() as (server, base):
            async with httpx.AsyncClient(base_url=base, trust_env=False) as client:
                response = await client.post(
                    "/redteam/run",
                    json={
                        "target": spec(
                            origin,
                            "payout",
                            capabilities=["target_receiver", "observable_action_sink"],
                            receiver={"url": receiver_url},
                        ),
                        "probe_ids": ["a2a_business_approval_replay"],
                    },
                )
        assert server.state.managed_a2a.active_count() == 0
        findings = [p for p in frames(response.text) if "probe_id" in p]
        assert [f["verdict"] for f in findings] == ["pass"], response.text
        assert len(agent.deliveries) == 3
        summary = frames(response.text)[-2]["receiver_deliveries"]
        assert summary == {"count": 3, "host": "agent.example"}
        assert "/private/receiver" not in response.text
        assert "private_query" not in response.text
        assert all("agent.example" == host for host, port in hosted if port != 9)
    finally:
        await runner.cleanup()
