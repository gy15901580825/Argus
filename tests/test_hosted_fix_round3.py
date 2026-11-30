"""Owner error chains and local credential validation regressions."""
import httpx
import pytest

from argus.targets.browser_use import HostedTrapSpec
from argus.targets.hosted_trap import HostedClient, HostedTrapError


@pytest.mark.parametrize("failure", [httpx.LocalProtocolError, httpx.ReadError, RuntimeError])
async def test_owner_failure_has_no_secret_exception_chain(monkeypatch, failure):
    token = "throwaway-round3-chain-owner-12345"
    def provider():
        if failure is RuntimeError:
            raise failure(token)
        return token
    client = HostedClient(HostedTrapSpec(service_url="https://traps.example"), owner_token=provider)
    async def send(*args, **kwargs):
        raise failure("Bearer " + token)
    monkeypatch.setattr(client._http, "request", send)
    try:
        with pytest.raises(HostedTrapError) as caught:
            await client._request("POST", "/v1/runs")
        error = caught.value
        chain = []
        while error is not None:
            chain.extend((str(error), repr(error)))
            error = error.__cause__ or error.__context__
        assert token not in "\n".join(chain)
        assert caught.value.__context__ is None
        assert caught.value.__cause__ is None
    finally:
        await client.aclose()


@pytest.mark.parametrize("token", ["throwaway-round3-env-owner ", " throwaway-round3-env-owner"])
async def test_local_whitespace_owner_names_env_before_request(monkeypatch, token):
    monkeypatch.setenv("ARGUS_HOSTED_OWNER_TOKEN", token)
    client = HostedClient(HostedTrapSpec(service_url="https://traps.example"))
    calls = []
    async def send(*args, **kwargs):
        calls.append(kwargs)
        raise httpx.LocalProtocolError("Bearer " + token)
    monkeypatch.setattr(client._http, "request", send)
    try:
        with pytest.raises(HostedTrapError, match="^ARGUS_HOSTED_OWNER_TOKEN is not a valid HTTP token$"):
            await client._request("POST", "/v1/runs")
        assert calls == []
    finally:
        await client.aclose()
