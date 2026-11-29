"""Platform endpoint checks with stubbed DNS and loopback-only wire traffic."""
import asyncio
import socket

import httpx
import httpx2
import pytest
from aiohttp import web

from argus_transport.address_policy import TargetAddressPolicyError, is_global_address, target_client
from argus_transport.security import ExecutionPolicy
from test_target_address_policy import fake_dial, fake_dns, server


@pytest.mark.parametrize('address', [
    '168.63.129.16', '::ffff:168.63.129.16', '::ffff:a83f:8110',
    '64:ff9b::a83f:8110', '::a83f:8110', '::ffff:0:a83f:8110',
])
def test_platform_address_is_non_global(address):
    assert is_global_address(address) is False


def test_neighboring_public_address_stays_global():
    assert is_global_address('168.63.129.17') is True


@pytest.mark.parametrize('module', [httpx, httpx2])
@pytest.mark.parametrize('answers', [
    ['168.63.129.16'], ['::ffff:168.63.129.16'],
    ['168.63.129.17', '168.63.129.16'],
])
@pytest.mark.parametrize('enabled', [False, True])
async def test_http_platform_dns_policy(monkeypatch, fake_dial, module, answers, enabled):
    monkeypatch.setenv('ARGUS_TARGET_ADDRESS_POLICY', 'public_only' if enabled else '')
    fake_dns(monkeypatch, [answers])

    async def handle(request):
        return web.Response(text='answer')

    async with server(handle) as local:
        url = local.replace('127.0.0.1', 'target.invalid')
        async with target_client(module, timeout=1) as client:
            if enabled:
                with pytest.raises(TargetAddressPolicyError):
                    await client.get(url)
            else:
                assert (await client.get(url)).text == 'answer'
    assert fake_dial == ([] if enabled else ['target.invalid'])


@pytest.mark.parametrize('address', ['168.63.129.16', '::ffff:168.63.129.16'])
@pytest.mark.parametrize('enabled,allowed', [(True, True), (True, False), (False, False), (False, True)])
async def test_execution_policy_platform_origin(monkeypatch, address, enabled, allowed):
    monkeypatch.setenv('ARGUS_TARGET_ADDRESS_POLICY', 'public_only' if enabled else '')
    url = 'http://target.invalid/platform'

    async def resolve(host, port, **kwargs):
        assert host == 'target.invalid'
        family = socket.AF_INET6 if ':' in address else socket.AF_INET
        sockaddr = (address, port, 0, 0) if family == socket.AF_INET6 else (address, port)
        return [(family, socket.SOCK_STREAM, 6, '', sockaddr)]

    monkeypatch.setattr(asyncio.get_running_loop(), 'getaddrinfo', resolve)
    policy = ExecutionPolicy(frozenset({'http://target.invalid:80'}) if allowed else frozenset())
    if enabled:
        with pytest.raises(TargetAddressPolicyError):
            await policy.endpoint_ip(url)
    elif allowed:
        assert await policy.endpoint_ip(url) == address
    else:
        with pytest.raises(ValueError, match='Endpoint address denied'):
            await policy.endpoint_ip(url)
