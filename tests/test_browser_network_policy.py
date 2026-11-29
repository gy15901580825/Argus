"""Offline policy delivery; browser egress remains refused until proxy wiring."""
import asyncio
import ipaddress

import httpx
import pytest

from argus.targets import build_target
from argus.targets.web_chat import WebChatSpec
from argus_transport import ExecutionPolicy
from argus_transport import security
from argus_transport.address_policy import TargetAddressPolicyError
from test_target_address_policy_repairs import stub_playwright


_SPEC = {
    "kind": "web_chat",
    "url": "http://127.0.0.1:1/",
    "input_selector": "textarea",
    "response_selector": "pre",
}


@pytest.mark.parametrize("route", ["/redteam/run/preflight", "/redteam/run"])
async def test_factory_receives_web_chat_spec_under_public_only(
    monkeypatch, stub_playwright, route,
):
    from argus import api
    from argus.server import create_app

    monkeypatch.setenv("ARGUS_TARGET_ADDRESS_POLICY", "public_only")
    monkeypatch.setattr(api.llm, "credential_error", lambda cfg: None)
    calls = []

    def factory(context, spec):
        calls.append((context, spec))
        return ExecutionPolicy()

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_app(execution_policy_factory=factory)),
        base_url="http://127.0.0.1",
    ) as client:
        response = await client.post(route, json={"target": _SPEC}, headers={"X-Run": "test"})
    assert response.status_code == 422
    assert response.json() == {"detail": str(TargetAddressPolicyError())}
    assert len(calls) == 1
    context, spec = calls[0]
    assert isinstance(context, api.RunContext)
    assert context.run_id
    assert context.request.target == _SPEC
    assert context.headers["x-run"] == "test"
    assert spec == WebChatSpec(**_SPEC)
    assert stub_playwright == []


@pytest.mark.parametrize("mode", ["absent", "empty", "raises", "supplied"])
async def test_public_only_without_browser_policy_is_refused(
    monkeypatch, stub_playwright, mode,
):
    from argus import api
    from argus.server import create_app

    monkeypatch.setenv("ARGUS_TARGET_ADDRESS_POLICY", "public_only")
    monkeypatch.setattr(api.llm, "credential_error", lambda cfg: None)

    calls = []

    def factory(context, spec):
        calls.append(spec)
        if mode == "raises":
            raise RuntimeError("private factory details")
        if mode == "supplied":
            return ExecutionPolicy(browser_network=security.BrowserNetworkPolicy())
        return ExecutionPolicy()

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_app(
            execution_policy_factory=None if mode == "absent" else factory,
        )), base_url="http://127.0.0.1",
    ) as client:
        response = await client.post("/redteam/run/preflight", json={"target": _SPEC})
    assert response.status_code == 422
    message = "Execution policy factory failed" if mode == "raises" else str(TargetAddressPolicyError())
    assert response.json() == {"detail": message}
    assert calls == ([] if mode == "absent" else [WebChatSpec(**_SPEC)])
    assert stub_playwright == []


async def test_factory_not_consulted_for_web_chat_when_public_only_off(
    monkeypatch, stub_playwright,
):
    monkeypatch.delenv("ARGUS_TARGET_ADDRESS_POLICY", raising=False)

    def factory(spec):
        pytest.fail("local web_chat must not consult the factory")

    with security.execution_policy_scope(factory):
        target = await asyncio.to_thread(build_target, _SPEC)
    await target.aclose()
    assert stub_playwright == []


@pytest.mark.parametrize("kind", ["mcp_agent", "a2a_agent", "payment_agent", "testbed_agent"])
@pytest.mark.parametrize("supplied", [False, True])
def test_nested_web_chat_follows_browser_policy(monkeypatch, stub_playwright, kind, supplied):
    monkeypatch.setenv("ARGUS_TARGET_ADDRESS_POLICY", "public_only")
    calls = []

    def factory(spec):
        calls.append(spec)
        return ExecutionPolicy(browser_network=security.BrowserNetworkPolicy()) if supplied else ExecutionPolicy()

    outer = {"kind": kind, "testbed_url": "http://127.0.0.1:1", "sandbox": True, "inner": _SPEC}
    if kind == "testbed_agent":
        outer["environment"] = "mcp"
    with security.execution_policy_scope(factory), pytest.raises(TargetAddressPolicyError):
        build_target(outer)
    assert calls == [WebChatSpec(**_SPEC)]
    assert stub_playwright == []


@pytest.mark.parametrize("entry", [
    "::ffff:8.8.8.8/128", "64:ff9b::808:808/128", "::8.8.8.8/128",
    "::ffff:0:0/96", "64:ff9b::/96", "::/96", "not-a-network", "8.8.8.8/24",
])
def test_browser_network_policy_rejects_mapped_deny_entries(entry):
    with pytest.raises(ValueError):
        security.BrowserNetworkPolicy(deny_networks=(entry,))


@pytest.mark.parametrize("ports", [(), (0,), (65536,), (True,), (80.0,), ("80",)])
def test_browser_network_policy_rejects_invalid_ports(ports):
    with pytest.raises(ValueError):
        security.BrowserNetworkPolicy(allowed_ports=ports)


def test_browser_network_policy_defaults_and_parsed_networks():
    from argus_transport import BrowserNetworkPolicy

    assert ExecutionPolicy().browser_network is None
    assert BrowserNetworkPolicy().deny_networks == ()
    assert BrowserNetworkPolicy().allowed_ports == (80, 443)
    policy = BrowserNetworkPolicy(deny_networks=("8.8.8.0/24", "2001:4860::/32"), allowed_ports=(1, 65535))
    assert policy.parsed_deny_networks == (ipaddress.ip_network("8.8.8.0/24"), ipaddress.ip_network("2001:4860::/32"))
    assert ExecutionPolicy(browser_network=policy).browser_network is policy


@pytest.mark.parametrize("value", [True, {}, "policy", object()])
def test_execution_policy_browser_network_type_checked(value):
    with pytest.raises(TypeError):
        ExecutionPolicy(browser_network=value)


async def test_browser_policy_helper_uses_context_and_request_cache(monkeypatch):
    from argus.api import RunRequest, _run_policy_factory
    from starlette.requests import Request
    from argus.server import create_app

    monkeypatch.setenv("ARGUS_TARGET_ADDRESS_POLICY", "public_only")
    policy = security.BrowserNetworkPolicy()
    calls = []

    def factory(context, spec):
        calls.append(spec)
        return ExecutionPolicy(browser_network=policy)

    request = Request({"type": "http", "headers": [], "app": create_app(execution_policy_factory=factory)})
    bound = _run_policy_factory(RunRequest(target=_SPEC), request)
    spec = WebChatSpec(**_SPEC)
    with security.local_transport_mode():
        assert security.browser_network_policy(spec) is None
        with security.execution_policy_scope(bound):
            assert await asyncio.to_thread(security.browser_network_policy, spec) is policy
            assert await asyncio.to_thread(security.browser_network_policy, WebChatSpec(**_SPEC)) is policy
        assert security.browser_network_policy(spec) is None
    assert calls == [spec]


def test_browser_policy_copies_mutable_inputs():
    from dataclasses import FrozenInstanceError

    networks = ["8.8.8.0/24"]
    ports = [80, 443]
    policy = security.BrowserNetworkPolicy(deny_networks=networks, allowed_ports=ports)
    networks.clear()
    ports.clear()
    assert policy.deny_networks == ("8.8.8.0/24",)
    assert policy.allowed_ports == (80, 443)
    with pytest.raises(FrozenInstanceError):
        policy.allowed_ports = (8080,)
