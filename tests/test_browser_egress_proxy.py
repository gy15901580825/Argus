"""Proxy wire tests: DNS and public dials are redirected to loopback only."""
import asyncio
import base64
from contextlib import suppress
from contextlib import asynccontextmanager
from types import SimpleNamespace

import pytest


@pytest.fixture
def proxy_class():
    from argus_transport.browser_egress import BrowserEgressProxy
    return BrowserEgressProxy


@asynccontextmanager
async def running(proxy_class, **kwargs):
    policy = SimpleNamespace(deny_networks=kwargs.pop('deny_networks', ()),
                             allowed_ports=kwargs.pop('allowed_ports', (80, 443)))
    proxy = proxy_class(policy, **kwargs)
    await proxy.start()
    try:
        yield proxy
    finally:
        await proxy.aclose()


def auth(proxy):
    return b'Basic ' + base64.b64encode(f'{proxy.username}:{proxy.password}'.encode())


async def client(proxy, target='target.invalid:443', *, credential=None, method='CONNECT', headers=b''):
    reader, writer = await asyncio.open_connection('127.0.0.1', proxy.port)
    credential = auth(proxy) if credential is None else credential
    writer.write(method.encode() + b' ' + target.encode() + b' HTTP/1.1\r\n'
                 + b'Proxy-Authorization: ' + credential + b'\r\n' + headers + b'\r\n')
    await writer.drain()
    return reader, writer


async def close(writer):
    writer.close()
    with suppress(ConnectionResetError):
        await writer.wait_closed()


@pytest.fixture
def network(monkeypatch):
    import argus_transport.browser_egress as module
    original = asyncio.open_connection
    state = SimpleNamespace(answers=[['8.8.8.8']], resolutions=[], dials=[], port=None)
    async def resolve(host, port):
        state.resolutions.append((host, port))
        return state.answers[min(len(state.resolutions)-1, len(state.answers)-1)]
    async def dial(host, port, **kwargs):
        state.dials.append((host, port))
        assert state.port is not None, 'unexpected upstream connection'
        return await original('127.0.0.1', state.port, **kwargs)
    monkeypatch.setattr(module, 'resolve_addresses', resolve)
    monkeypatch.setattr(module, '_open_connection', dial)
    return state


@asynccontextmanager
async def upstream(network, handler):
    server = await asyncio.start_server(handler, '127.0.0.1', 0)
    network.port = server.sockets[0].getsockname()[1]
    try:
        yield
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.parametrize('credential', [b'', b'Basic wrong'])
async def test_proxy_requires_credentials(proxy_class, network, credential):
    async with running(proxy_class) as proxy:
        reader, writer = await client(proxy, credential=credential)
        reply = await reader.read()
        assert b'407 Proxy Authentication Required' in reply
        assert b'Proxy-Authenticate: Basic realm="argus"' in reply
        await close(writer)
    assert network.resolutions == network.dials == []


@pytest.mark.parametrize('host', [
    '127.0.0.1', '10.1.2.3', '172.16.0.1', '192.168.1.1', '100.64.0.1',
    '169.254.169.254', '0.0.0.0', '[::1]', '[fc00::1]', '[::ffff:127.0.0.1]',
    '[64:ff9b::7f00:1]', '[::127.0.0.1]', '2130706433', '0x7f000001',
    '0177.0.0.1', '127.1',
])
async def test_proxy_refuses_non_global_literals(proxy_class, monkeypatch, host):
    import argus_transport.browser_egress as module
    async def no_dial(*args, **kwargs):
        pytest.fail('denied address was dialed')
    monkeypatch.setattr(module, '_open_connection', no_dial)
    async with running(proxy_class) as proxy:
        reader, writer = await client(proxy, f'{host}:443')
        assert b'403 Forbidden' in await reader.read()
        assert proxy.denied_request_count == 1
        assert proxy.denied_hosts == frozenset({host.strip('[]')})
        await close(writer)


async def test_proxy_refuses_own_endpoint(proxy_class, network):
    async with running(proxy_class) as proxy:
        reader, writer = await client(proxy, f'127.0.0.1:{proxy.port}')
        assert b'403 Forbidden' in await reader.read()
        await close(writer)
    assert network.dials == []


async def test_proxy_pins_checked_address(proxy_class, network):
    network.answers = [['::ffff:8.8.8.8'], ['10.1.2.3']]
    async def echo(reader, writer):
        writer.write(await reader.read(4))
        await writer.drain()
        await close(writer)
    async with upstream(network, echo), running(proxy_class) as proxy:
        reader, writer = await client(proxy)
        assert b'200' in await reader.readuntil(b'\r\n\r\n')
        writer.write(b'ping')
        await writer.drain()
        assert await reader.readexactly(4) == b'ping'
        await close(writer)
        reader, writer = await client(proxy)
        assert b'403' in await reader.read()
        await close(writer)
    assert network.resolutions == [('target.invalid', 443)] * 2
    assert network.dials == [('8.8.8.8', 443)]


async def test_proxy_tunnel_outlives_connect_timeout(proxy_class, network):
    async def echo(reader, writer):
        writer.write(await reader.read(4))
        await writer.drain()
        await close(writer)
    async with upstream(network, echo), running(proxy_class, timeout_s=0.1) as proxy:
        reader, writer = await client(proxy)
        assert b'200' in await reader.readuntil(b'\r\n\r\n')
        await asyncio.sleep(0.2)
        writer.write(b'ping')
        await writer.drain()
        assert await reader.readexactly(4) == b'ping'
        await close(writer)


@pytest.mark.parametrize('answers', [[], ['8.8.8.8', '10.0.0.1'], ['10.0.0.1', '8.8.8.8']])
async def test_proxy_refuses_mixed_answers(proxy_class, network, answers):
    network.answers = [answers]
    async with running(proxy_class) as proxy:
        reader, writer = await client(proxy)
        assert b'403' in await reader.read()
        await close(writer)
    assert network.dials == []


@pytest.mark.parametrize('address,denied', [
    ('168.63.129.16', '168.63.129.16/32'), ('::ffff:168.63.129.16', '168.63.129.16/32'),
    ('64:ff9b::a83f:8110', '168.63.129.16/32'), ('::a83f:8110', '168.63.129.16/32'),
    ('8.8.8.8', '8.8.8.8/32'), ('::ffff:8.8.8.8', '8.8.8.8/32'),
    ('64:ff9b::808:808', '8.8.8.8/32'), ('::808:808', '8.8.8.8/32'),
])
async def test_proxy_deny_networks_match_canonical_forms(proxy_class, network, address, denied):
    network.answers = [[address]]
    async with running(proxy_class, deny_networks=(denied,)) as proxy:
        reader, writer = await client(proxy)
        assert b'403' in await reader.read()
        await close(writer)
    assert network.dials == []


async def test_proxy_frames_one_request_against_keepalive_upstream(proxy_class, network):
    received = []
    finished = asyncio.Event()
    async def hostile(reader, writer):
        received.append(await reader.readuntil(b'\r\n\r\n'))
        writer.write(b'HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nKeep-Alive: timeout=60\r\nContent-Length: 2\r\n\r\nok')
        await writer.drain()
        received.append(await reader.read())
        await close(writer)
        finished.set()
    async with upstream(network, hostile), running(proxy_class) as proxy:
        reader, writer = await client(proxy, 'http://target.invalid/first?x=1', method='GET',
                                      headers=b'Host: wrong.invalid\r\nProxy-Foo: secret\r\n')
        head = await reader.readuntil(b'\r\n\r\n')
        assert b'Connection: close' in head and b'keep-alive' not in head
        assert await reader.readexactly(2) == b'ok'
        writer.write(b'GET http://other.invalid/second HTTP/1.1\r\nProxy-Authorization: ' + auth(proxy) + b'\r\n\r\n')
        await writer.drain()
        assert await reader.read() == b''
        await asyncio.wait_for(finished.wait(), 2)
        await close(writer)
    assert received[0].startswith(b'GET /first?x=1 HTTP/1.1\r\n')
    assert b'Host: target.invalid' in received[0]
    assert b'Proxy-' not in received[0] and b'secret' not in received[0]
    assert received[1] == b''
    assert network.dials == [('8.8.8.8', 80)]


async def test_proxy_never_logs_credentials(proxy_class, network, caplog):
    async with running(proxy_class) as proxy:
        network.answers = [['10.0.0.1']]
        reader, writer = await client(proxy, 'http://target.invalid/private?secret=query', method='GET')
        assert b'403' in await reader.read()
        await close(writer)
        evidence = caplog.text + repr(proxy) + repr(proxy.denied_hosts) + repr(proxy.denied_endpoints)
        assert proxy.password not in evidence and auth(proxy).decode() not in evidence
        assert 'private' not in evidence and 'query' not in evidence
        assert proxy.denied_endpoints == frozenset({('target.invalid', 80)})


@pytest.mark.parametrize('port', [0, 22, 3478, 8080])
async def test_proxy_refuses_disallowed_ports_before_dns(proxy_class, network, port):
    async with running(proxy_class) as proxy:
        reader, writer = await client(proxy, f'target.invalid:{port}')
        assert b'403' in await reader.read()
        await close(writer)
    assert network.resolutions == network.dials == []


@pytest.mark.parametrize('headers,status', [(b'Transfer-Encoding: chunked\r\n', 411),
    (b'Content-Length: -1\r\n', 400), (b'Content-Length: 1\r\nContent-Length: 2\r\n', 400)])
async def test_proxy_refuses_ambiguous_body(proxy_class, network, headers, status):
    async with running(proxy_class) as proxy:
        reader, writer = await client(proxy, 'http://target.invalid/', method='POST', headers=headers)
        assert str(status).encode() in await reader.read()
        await close(writer)
    assert network.dials == []


@pytest.mark.parametrize('upgrade_headers', [b'Connection: Upgrade\r\nUpgrade: websocket\r\n',
    b'Connection: keep-alive, Upgrade\r\nUpgrade: WebSocket\r\n'])
async def test_proxy_websocket_upgrade(proxy_class, network, upgrade_headers):
    seen = []
    async def websocket(reader, writer):
        seen.append(await reader.readuntil(b'\r\n\r\n'))
        writer.write(b'HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n')
        await writer.drain()
        writer.write(await reader.readexactly(4))
        await writer.drain()
        await close(writer)
    async with upstream(network, websocket), running(proxy_class) as proxy:
        reader, writer = await client(proxy, 'http://target.invalid/socket', method='GET',
            headers=upgrade_headers)
        assert b'101' in await reader.readuntil(b'\r\n\r\n')
        writer.write(b'ping')
        await writer.drain()
        assert await reader.readexactly(4) == b'ping'
        await close(writer)
    assert b'Connection: Upgrade' in seen[0] and b'Proxy-Authorization' not in seen[0]


async def test_proxy_shutdown_closes_idle_clients(proxy_class):
    async with running(proxy_class) as proxy:
        reader, writer = await asyncio.open_connection('127.0.0.1', proxy.port)
        writer.write(b'GET ')
        await writer.drain()
        await proxy.aclose()
        try:
            assert await asyncio.wait_for(reader.read(), 1) == b''
        except ConnectionResetError:
            pass  # Closing a socket with an unread partial head can send RST.
        await close(writer)


async def test_proxy_credentials_unique_per_launch(proxy_class):
    async with running(proxy_class) as first, running(proxy_class) as second:
        assert first.password != second.password


async def test_proxy_forwards_only_content_length_body(proxy_class, network):
    seen = []
    async def receive(reader, writer):
        seen.append(await reader.readuntil(b'\r\n\r\n'))
        seen.append(await reader.readexactly(4))
        writer.write(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok')
        await writer.drain()
        await reader.read()
        await close(writer)
    async with upstream(network, receive), running(proxy_class) as proxy:
        reader, writer = await client(proxy, 'http://target.invalid/', method='POST',
            headers=b'Content-Length: 4\r\nConnection: content-length\r\n')
        writer.write(b'body')
        await writer.drain()
        assert (await reader.read()).endswith(b'ok')
        await close(writer)
    assert seen[1] == b'body' and b'Content-Length: 4' in seen[0]


async def test_proxy_bounds_header_and_idle_lifetime(proxy_class, network):
    async with running(proxy_class, timeout_s=0.1) as proxy:
        reader, writer = await asyncio.open_connection('127.0.0.1', proxy.port)
        assert await asyncio.wait_for(reader.read(), 1) == b''
        await close(writer)
        reader, writer = await client(proxy, headers=b'Long: ' + b'x' * 17000 + b'\r\n')
        with suppress(ConnectionResetError):
            assert await asyncio.wait_for(reader.read(), 1) == b''
        await close(writer)
    assert network.resolutions == network.dials == []


async def test_proxy_caps_connections(proxy_class, network):
    async with running(proxy_class, max_connections=1) as proxy:
        reader, writer = await asyncio.open_connection('127.0.0.1', proxy.port)
        extra, extra_writer = await asyncio.open_connection('127.0.0.1', proxy.port)
        assert await asyncio.wait_for(extra.read(), 1) == b''
        await close(extra_writer)
        await close(writer)
    assert network.resolutions == network.dials == []


async def test_proxy_shutdown_bounds_stalled_tunnel(proxy_class, network):
    release = asyncio.Event()
    finished = asyncio.Event()
    async def stalled(reader, writer):
        await release.wait()
        await reader.read()
        await close(writer)
        finished.set()
    async with upstream(network, stalled), running(proxy_class) as proxy:
        reader, writer = await client(proxy)
        assert b'200' in await reader.readuntil(b'\r\n\r\n')
        writer.write(b'x' * (8 * 1024 * 1024))
        await asyncio.sleep(0.1)
        try:
            await asyncio.wait_for(proxy.aclose(), 2)
        finally:
            writer.transport.abort()
            release.set()
            await asyncio.wait_for(finished.wait(), 2)
            await close(writer)


@pytest.mark.parametrize('target', ['http://user:password@target.invalid/',
    'http://target.invalid/#fragment', 'target.invalid', 'https://target.invalid/'])
async def test_proxy_refuses_invalid_absolute_targets(proxy_class, network, target):
    async with running(proxy_class) as proxy:
        reader, writer = await client(proxy, target, method='GET')
        assert b'400' in await reader.read()
        await close(writer)
    assert network.resolutions == network.dials == []
