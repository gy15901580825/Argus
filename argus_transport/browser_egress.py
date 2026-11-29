"""Authenticated, address-pinned loopback egress for one browser launch."""
from __future__ import annotations

import asyncio
import base64
import hmac
import ipaddress
import re
import secrets
from contextlib import suppress
from typing import Protocol
from urllib.parse import urlsplit

from .address_policy import canonical_address, is_global_address, resolve_addresses

_MAX_HEAD = 16 * 1024
_open_connection = asyncio.open_connection
_TOKEN = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")


class BrowserEgressPolicy(Protocol):
    """The network constraints supplied by a browser network policy."""

    @property
    def deny_networks(self) -> tuple[str, ...]: ...

    @property
    def allowed_ports(self) -> tuple[int, ...]: ...


class _BadRequest(Exception):
    def __init__(self, status=400):
        self.status = status


async def _head(reader):
    data = await reader.readuntil(b'\r\n\r\n')
    if len(data) > _MAX_HEAD:
        raise _BadRequest()
    lines = data[:-4].decode('latin-1').split('\r\n')
    headers = []
    for line in lines[1:]:
        name, sep, value = line.partition(':')
        if not sep or not _TOKEN.fullmatch(name) or any(ord(c) < 32 and c != '\t' for c in value):
            raise _BadRequest()
        headers.append((name, value.strip()))
    return lines[0], headers


def _values(headers, name):
    return [value for key, value in headers if key.lower() == name]


def _length(headers):
    lengths = _values(headers, 'content-length')
    if len(lengths) > 1 or (lengths and not re.fullmatch('[0-9]+', lengths[0])):
        raise _BadRequest()
    return int(lengths[0]) if lengths else 0


def _destination(method, target):
    parts = urlsplit('//' + target if method == 'CONNECT' else target)
    if (not parts.hostname or parts.username is not None or parts.password is not None
            or parts.fragment or '%' in parts.hostname):
        raise _BadRequest()
    if method == 'CONNECT':
        if parts.path or parts.query or parts.port is None:
            raise _BadRequest()
    elif parts.scheme != 'http':
        raise _BadRequest()
    return parts, parts.hostname, parts.port if parts.port is not None else 80


def _rewrite(line, headers, *, connection, host=None):
    nominated = {token.strip().lower() for value in _values(headers, 'connection')
                 for token in value.split(',')}
    drop = {'connection', 'keep-alive', 'proxy-connection', 'host'} if host else {
        'connection', 'keep-alive', 'proxy-connection'}
    nominated -= {'content-length', 'transfer-encoding'}
    nominated -= {'upgrade'} if connection == 'Upgrade' else set()
    out = [line]
    out.extend(f'{name}: {value}' for name, value in headers
               if name.lower() not in drop | nominated and not name.lower().startswith('proxy-'))
    if host:
        out.append(f'Host: {host}')
    out.append(f'Connection: {connection}')
    return ('\r\n'.join(out) + '\r\n\r\n').encode('latin-1')


async def _copy(reader, writer, length=None):
    while length is None or length:
        data = await reader.read(65536 if length is None else min(length, 65536))
        if not data:
            if length:
                raise asyncio.IncompleteReadError(b'', length)
            return
        writer.write(data)
        await writer.drain()
        if length is not None:
            length -= len(data)


async def _race(*coroutines):
    tasks = [asyncio.create_task(coroutine) for coroutine in coroutines]
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def _close(writer):
    writer.close()
    waiter = asyncio.create_task(writer.wait_closed())
    try:
        with suppress(OSError, TimeoutError):
            await asyncio.wait_for(asyncio.shield(waiter), 1)
    finally:
        # A peer that stops reading must not hold shutdown behind queued bytes.
        if not waiter.done():
            writer.transport.abort()
        await asyncio.gather(waiter, return_exceptions=True)


class BrowserEgressProxy:
    """One listener per launch; policy can narrow global addresses and ports.

    timeout_s bounds request setup, including DNS and connect, and should be no
    longer than the target deadline. Established tunnels live until shutdown or
    either peer closes. No client bytes are reused as another HTTP request.
    Only CONNECT and a validated WebSocket 101 tunnel.
    """

    username = 'argus'

    def __init__(self, policy: BrowserEgressPolicy, *, timeout_s=30.0, max_connections=32):
        if timeout_s <= 0 or max_connections < 1:
            raise ValueError('invalid browser proxy limits')
        self._deny = tuple(ipaddress.ip_network(entry, strict=True) for entry in policy.deny_networks)
        self._ports = frozenset(policy.allowed_ports)
        self._timeout = timeout_s
        self._cap = max_connections
        self._password = secrets.token_urlsafe(32)
        self._expected = b'Basic ' + base64.b64encode(f'{self.username}:{self._password}'.encode())
        self._server = None
        self._tasks = set()
        self._writers = set()
        self._closed = False
        self._denied_count = 0
        self._denied = set()

    @property
    def password(self) -> str:
        return self._password

    @property
    def port(self) -> int:
        if self._server is None or not self._server.sockets:
            raise RuntimeError('browser proxy is not running')
        return self._server.sockets[0].getsockname()[1]

    @property
    def server(self) -> str:
        return f'http://127.0.0.1:{self.port}'

    @property
    def denied_request_count(self) -> int:
        return self._denied_count

    @property
    def denied_endpoints(self) -> frozenset[tuple[str, int]]:
        return frozenset(self._denied)

    @property
    def denied_hosts(self) -> frozenset[str]:
        return frozenset(host for host, _ in self._denied)

    async def start(self) -> int:
        if self._closed:
            raise RuntimeError('browser proxy is closed')
        if self._server is None:
            self._server = await asyncio.start_server(self._accept, '127.0.0.1', 0, limit=_MAX_HEAD)
        return self.port

    async def aclose(self) -> None:
        self._closed = True
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
        writers = tuple(self._writers)
        for writer in writers:
            writer.transport.abort()
        tasks = tuple(self._tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await asyncio.gather(*(_close(writer) for writer in writers))
        self._writers.clear()

    def _accept(self, reader, writer):
        # Register synchronously so shutdown also owns clients not yet scheduled.
        if self._closed or len(self._tasks) >= self._cap:
            writer.close()
            return
        self._writers.add(writer)
        task = asyncio.create_task(self._handle(reader, writer))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _handle(self, reader, writer):
        try:
            async with asyncio.timeout(self._timeout) as setup_deadline:
                await self._serve(reader, writer, setup_deadline)
        except _BadRequest as exc:
            with suppress(OSError):
                await self._reply(writer, exc.status)
        except (OSError, ValueError, TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            pass
        finally:
            self._writers.discard(writer)
            await _close(writer)

    async def _reply(self, writer, status):
        reasons = {400: 'Bad Request', 403: 'Forbidden', 407: 'Proxy Authentication Required',
                   411: 'Length Required', 502: 'Bad Gateway'}
        body = b'blocked by the browser network policy' if status == 403 else b''
        extra = 'Proxy-Authenticate: Basic realm="argus"\r\n' if status == 407 else ''
        writer.write((f'HTTP/1.1 {status} {reasons[status]}\r\n{extra}'
                      f'Content-Length: {len(body)}\r\nConnection: close\r\n\r\n').encode() + body)
        await writer.drain()

    async def _serve(self, reader, writer, setup_deadline):
        line, headers = await _head(reader)
        credentials = _values(headers, 'proxy-authorization')
        supplied = credentials[0].encode('latin-1') if len(credentials) == 1 else b''
        if not hmac.compare_digest(supplied, self._expected):
            await self._reply(writer, 407)
            return
        try:
            method, target, version = line.split(' ')
            if not _TOKEN.fullmatch(method) or version not in ('HTTP/1.0', 'HTTP/1.1'):
                raise _BadRequest()
            parts, host, port = _destination(method, target)
        except ValueError:
            raise _BadRequest() from None
        if _values(headers, 'transfer-encoding'):
            raise _BadRequest(411)
        length = _length(headers)
        if method == 'CONNECT' and length:
            raise _BadRequest()
        addresses = []
        if port in self._ports:
            try:
                addresses = [canonical_address(ip) for ip in await resolve_addresses(host, port)]
            except (OSError, ValueError):
                await self._reply(writer, 502)
                return
        if not addresses or any(not is_global_address(str(ip)) or any(ip in net for net in self._deny)
                                for ip in addresses):
            self._denied_count += 1
            self._denied.add((host, port))
            await self._reply(writer, 403)
            return
        try:
            upstream, outbound = await _open_connection(str(addresses[0]), port, limit=_MAX_HEAD)
        except OSError:
            await self._reply(writer, 502)
            return
        setup_deadline.reschedule(None)
        try:
            if method == 'CONNECT':
                writer.write(b'HTTP/1.1 200 Connection established\r\n\r\n')
                await writer.drain()
                await _race(_copy(reader, outbound), _copy(upstream, writer))
                return
            upgrade = (method == 'GET' and not length
                       and [value.lower() for value in _values(headers, 'upgrade')] == ['websocket']
                       and any(token.strip().lower() == 'upgrade'
                               for value in _values(headers, 'connection') for token in value.split(',')))
            authority = f'[{host}]' if ':' in host else host
            if port != 80:
                authority += f':{port}'
            path = (parts.path or '/') + ('?' + parts.query if parts.query else '')
            outbound.write(_rewrite(f'{method} {path} {version}', headers,
                                    connection='Upgrade' if upgrade else 'close', host=authority))
            async with asyncio.timeout(self._timeout):
                await _copy(reader, outbound, length)
            await outbound.drain()
            await _race(self._response(upstream, writer, reader, outbound, method, upgrade),
                        self._extra_bytes(reader, upgrade))
        finally:
            await _close(outbound)

    async def _extra_bytes(self, reader, upgrade):
        if upgrade:
            # A valid 101 switches to duplex traffic; do not consume its frames.
            await asyncio.Future()
        else:
            await reader.read(1)

    async def _response(self, upstream, writer, reader, outbound, method, upgrade):
        while True:
            async with asyncio.timeout(self._timeout):
                line, headers = await _head(upstream)
            try:
                version, status, _ = line.split(' ', 2)
                status = int(status)
            except ValueError:
                raise _BadRequest(502) from None
            if version not in ('HTTP/1.0', 'HTTP/1.1') or not 100 <= status <= 599:
                raise _BadRequest(502)
            switched = status == 101
            if switched and not (upgrade and [value.lower() for value in _values(headers, 'upgrade')] == ['websocket']):
                raise _BadRequest(502)
            writer.write(_rewrite(line, headers, connection='Upgrade' if switched else 'close'))
            await writer.drain()
            if switched:
                await _race(_copy(reader, outbound), _copy(upstream, writer))
                return
            if status < 200:
                continue
            if method == 'HEAD' or status in (204, 304):
                return
            # Chunked and close-delimited responses remain opaque; a hostile
            # keep-alive peer cannot obtain any more browser request bytes.
            length = None if _values(headers, 'transfer-encoding') else (
                _length(headers) if _values(headers, 'content-length') else None)
            await _copy(upstream, writer, length)
            return
