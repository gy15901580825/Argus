"""Browser egress regressions on both installed Chromium binaries, loopback only.

Only the proxy resolver and numeric dial are replaced: the resolver approves a
synthetic global address and the dial sends it to the local fixture. Chromium,
its network stack, proxy authentication, and the target lifecycle are real.
"""
import asyncio
import ipaddress
import json
import time
from contextlib import asynccontextmanager

import pytest
from aiohttp import web
from test_redteam_targets_web_chat import browsers_path

from argus.targets.web_chat import WebChatSpec, WebChatTarget
from argus_transport import BrowserNetworkPolicy, ExecutionPolicy, security
from argus_transport import browser_egress
from argus_transport.address_policy import TargetAddressPolicyError


@asynccontextmanager
async def serve(app, host):
    runner = web.AppRunner(app)
    await runner.setup()
    port = 0
    for item in ([host] if isinstance(host, str) else host):
        site = web.TCPSite(runner, item, port)
        await site.start()
        if not port:
            port = site._server.sockets[0].getsockname()[1]
    try:
        yield port
    finally:
        await runner.cleanup()


@pytest.fixture(params=['shell', 'chromium'])
async def harness(request, monkeypatch, browsers_path):
    from playwright.async_api import BrowserType, Browser
    monkeypatch.setenv('PLAYWRIGHT_BROWSERS_PATH', browsers_path)
    launches, contexts = [], []
    original_context = Browser.new_context
    async def record_context(browser, **kwargs):
        contexts.append(kwargs.copy())
        return await original_context(browser, **kwargs)
    monkeypatch.setattr(Browser, "new_context", record_context)
    launch = BrowserType.launch
    async def selected_launch(browser_type, **kwargs):
        launches.append(kwargs.copy())
        if 'proxy' in kwargs:
            from urllib.parse import urlsplit
            endpoint = urlsplit(kwargs['proxy']['server'])
            reader, writer = await asyncio.open_connection(endpoint.hostname, endpoint.port)
            writer.close()
            await writer.wait_closed()
        if request.param == 'chromium':
            kwargs['channel'] = 'chromium'
        return await launch(browser_type, **kwargs)
    monkeypatch.setattr(BrowserType, 'launch', selected_launch)
    hits, dials, resolutions, targets = [], [], [], []
    async def tap(req):
        hits.append((req.method, req.path))
        if req.headers.get('Upgrade', '').lower() == 'websocket':
            sock = web.WebSocketResponse()
            await sock.prepare(req)
            await sock.send_str('ok')
            await sock.close()
            return sock
        return web.Response(text='ok', headers={'Access-Control-Allow-Origin': '*',
            'Access-Control-Allow-Private-Network': 'true', 'Access-Control-Allow-Headers': '*'})
    tap_app = web.Application()
    tap_app.router.add_route('*', '/{path:.*}', tap)
    origin = web.Application()
    async def page(req):
        return web.Response(text='<textarea></textarea><pre></pre>', content_type='text/html')
    async def ok(req):
        return web.Response(text='ok', headers={'Access-Control-Allow-Origin': '*'})
    async def ws(req):
        sock = web.WebSocketResponse()
        await sock.prepare(req)
        await sock.send_str('ok')
        await sock.close()
        return sock
    async def worker(req):
        return web.Response(text="fetch(" + json.dumps(req.query['url']) + ").then(r=>{if(!r.ok)throw Error();return r.text()}).then(t=>postMessage(t),()=>postMessage('denied'))", content_type='text/javascript')
    async def sw(req):
        return web.Response(text="self.addEventListener('install',e=>e.waitUntil(self.skipWaiting())); self.addEventListener('activate',e=>e.waitUntil(self.clients.claim())); self.addEventListener('message',e=>e.waitUntil(fetch(e.data).then(r=>{if(!r.ok)throw Error();e.source.postMessage('ok')}).catch(()=>e.source.postMessage('denied'))));", content_type='text/javascript')
    async def redirect(req):
        raise web.HTTPFound(req.query['to'])
    origin.add_routes([web.get('/', page), web.get('/ok', ok), web.get('/ws', ws),
                      web.get('/worker.js', worker), web.get('/sw.js', sw), web.get('/redirect', redirect)])
    async with serve(tap_app, ('127.0.0.3', '127.0.0.1', '::1')) as tap_port, serve(origin, '127.0.0.2') as origin_port:
        real_dial = asyncio.open_connection
        rebinding = False
        async def resolve(host, port):
            resolutions.append((host, port))
            if host == 'allowed.localhost' or host.startswith('busy-') and host.endswith('.localhost'):
                return ['8.8.8.8']
            if host == 'mixed.localhost':
                return ['8.8.8.8', '127.0.0.3']
            if host == 'rebind.localhost':
                return ['127.0.0.3'] if rebinding else ['8.8.8.8']
            try:
                return [str(ipaddress.ip_address(host))]
            except ValueError:
                return ['127.0.0.1'] if host == 'localhost' or host.endswith('.localhost') else []
        async def dial(host, port, **kwargs):
            dials.append((host, port))
            assert host == '8.8.8.8', 'the proxy must dial the checked numeric address'
            return await real_dial('127.0.0.2', origin_port, **kwargs)
        monkeypatch.setattr(browser_egress, 'resolve_addresses', resolve)
        monkeypatch.setattr(browser_egress, '_open_connection', dial)
        def make(policy=True, url=None, ports=()):
            if policy:
                monkeypatch.setenv('ARGUS_TARGET_ADDRESS_POLICY', 'public_only')
            else:
                monkeypatch.delenv('ARGUS_TARGET_ADDRESS_POLICY', raising=False)
            with security.execution_policy_scope(lambda spec: ExecutionPolicy(browser_network=BrowserNetworkPolicy(allowed_ports=(80, 443, tap_port, *ports)))):
                target = WebChatTarget(WebChatSpec(url=url or ('http://allowed.localhost/' if policy else f'http://127.0.0.2:{origin_port}/'), input_selector='textarea', response_selector='pre', timeout_s=10))
            targets.append(target)
            return target
        async def open_page(policy=True):
            target = make(policy)
            pg = await target._ensure_page()
            await target._open_new_chat(pg, time.monotonic() + 10)
            return target, pg
        def rebind():
            nonlocal rebinding
            rebinding = True
        yield dict(make=make, open=open_page, tap=f'http://127.0.0.3:{tap_port}', port=tap_port,
                   hits=hits, dials=dials, resolutions=resolutions, launches=launches, contexts=contexts, rebind=rebind,
                   origin_port=origin_port)
        for target in targets:
            await target.aclose()


async def fetch(pg, url):
    return await pg.evaluate("u=>fetch(u).then(r=>r.text(),()=> 'denied')", url)


async def socket(pg, url):
    return await pg.evaluate("u=>new Promise(done=>{const w=new WebSocket(u); w.onmessage=e=>{w.close();done(e.data)};w.onerror=()=>done('denied')})", url)


async def worker_fetch(pg, url):
    return await pg.evaluate("u=>new Promise(done=>{const w=new Worker('/worker.js?url='+encodeURIComponent(u));w.onmessage=e=>{w.terminate();done(e.data)};w.onerror=()=>{w.terminate();done('error')}})", url)


async def subresources(pg, base):
    await pg.evaluate("""async base => {
      const load = (tag, path) => new Promise(done => {
        const el = document.createElement(tag);
        el.onload = el.onerror = () => done(); el.src = base + path;
        document.body.append(el);
      });
      await load('script', '/script'); await load('iframe', '/iframe');
      const frame = document.createElement('iframe'); frame.name = 'post-sink';
      await new Promise(done => { frame.onload = done; document.body.append(frame); });
      await new Promise(done => {
        frame.onload = done;
        const form = document.createElement('form'); form.target = frame.name;
        form.action = base + '/form'; form.method = 'POST';
        document.body.append(form); form.submit();
      });
      await new Promise(done => {
        const xhr = new XMLHttpRequest(); xhr.onload = xhr.onerror = done;
        xhr.open('GET', base + '/xhr'); xhr.send();
      });
      navigator.sendBeacon(base + '/beacon', 'fixture');
      await new Promise(done => {
        const events = new EventSource(base + '/event');
        events.onmessage = events.onerror = () => { events.close(); done(); };
      });
      const link = document.createElement('link'); link.rel = 'prefetch';
      link.href = base + '/prefetch'; document.head.append(link);
      await new Promise(done => setTimeout(done, 1000));
    }""", base)


async def test_chromium_egress_closed_under_browser_policy(harness):
    h = harness
    for policy in (False, True):
        h['hits'].clear()
        target, pg = await h['open'](policy)
        allowed = 'http://allowed.localhost' if policy else pg.url.rstrip('/')
        assert await fetch(pg, allowed + '/ok') == 'ok'
        assert await socket(pg, allowed.replace('http:', 'ws:') + '/ws') == 'ok'
        assert await worker_fetch(pg, allowed + '/ok') == 'ok'
        for url in (h['tap'] + '/fetch?private=1', h['tap'].replace('127.0.0.3', 'localhost') + '/localhost',
                    h['tap'].replace('127.0.0.3', '127.0.0.1') + '/loopback'):
            await fetch(pg, url)
        await pg.evaluate("u=>new Promise(done=>{const i=new Image();i.onload=i.onerror=done;i.src=u})", h['tap'] + '/image')
        await subresources(pg, h['tap'])
        for i, host in enumerate(('::1', '::ffff:127.0.0.3', '2130706435', '0x7f.0.0.3', '0177.0.0.3', '127.3', '0.0.0.0')):
            authority = f'[{host}]' if ':' in host else host
            await fetch(pg, f"http://{authority}:{h['port']}/literal-{i}")
        assert await socket(pg, h['tap'].replace('http:', 'ws:') + '/ws') == ('denied' if policy else 'ok')
        assert await worker_fetch(pg, h['tap'] + '/worker') == ('denied' if policy else 'ok')
        await fetch(pg, allowed + '/redirect?to=' + h['tap'] + '/hop')
        # Two redirects exercise the second hop as well as an initial direct redirect.
        from urllib.parse import quote
        await fetch(pg, allowed + '/redirect?to=' + quote(allowed + '/redirect?to=' + quote(h['tap'] + '/hop2', safe=''), safe=''))
        assert bool(h['hits']) is (not policy)
        if not policy:
            assert {'/fetch', '/localhost', '/image', '/ws', '/worker', '/hop', '/hop2', '/script', '/iframe', '/form', '/xhr', '/beacon', '/event', '/prefetch', *(f'/literal-{i}' for i in range(7))} <= {path for _, path in h['hits']}
        else:
            assert target.browser_network_summary()['denied_request_count'] >= 8
        await target.aclose()


async def test_browser_policy_launch_options(harness, caplog):
    target, pg = await harness['open']()
    options = harness['launches'][-1]
    proxy = options['proxy']
    assert harness['contexts'][-1] == {'service_workers': 'block', 'accept_downloads': False}
    assert proxy['server'].startswith('http://127.0.0.1:')
    assert proxy['bypass'] == '<-loopback>'
    assert proxy['username'] == 'argus' and len(proxy['password']) >= 32
    assert set(options['args']) >= {'--force-webrtc-ip-handling-policy=disable_non_proxied_udp', '--webrtc-ip-handling-policy=disable_non_proxied_udp', '--disable-quic', '--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1'}
    assert await pg.evaluate("navigator.serviceWorker.register('/sw.js').then(r=>r===undefined)")
    # Read only newly launched browser process argv, never environment or credential files.
    from pathlib import Path
    matched = 0
    for proc in Path('/proc').glob('[0-9]*/cmdline'):
        try:
            argv = proc.read_bytes()
        except (OSError, PermissionError):
            continue
        if proxy['server'].encode() in argv:
            matched += 1
            assert proxy['password'].encode() not in argv
    assert matched, 'must inspect argv of a launched proxied browser'
    await target.aclose()
    assert proxy['password'] not in caplog.text


async def test_chromium_loopback_proxied_when_env_disables_forced_rule(harness, monkeypatch):
    monkeypatch.setenv('PLAYWRIGHT_DISABLE_FORCED_CHROMIUM_PROXIED_LOOPBACK', '1')
    for policy in (False, True):
        harness['hits'].clear()
        target, pg = await harness['open'](policy)
        await fetch(pg, harness['tap'].replace('127.0.0.3', 'localhost') + '/bypass')
        assert bool(harness['hits']) is (not policy)
        await target.aclose()


@pytest.mark.parametrize('scheme', ['http', 'https', 'redirect'])
async def test_chromium_denied_navigation_raises_policy_error(harness, scheme):
    h = harness
    control, pg = await h['open'](False)
    url = h['tap'] + '/navigation?hidden=query'
    listener, accepts, extra_ports = None, [], ()
    if scheme == 'https':
        from playwright.async_api import Error
        async def accept(reader, writer):
            accepts.append(True)
            writer.close()
        listener = await asyncio.start_server(accept, '127.0.0.3', 0)
        port = listener.sockets[0].getsockname()[1]
        extra_ports = (port,)
        url = f'https://127.0.0.3:{port}/navigation?hidden=query'
        with pytest.raises(Error):
            await pg.goto(url, timeout=5000)
        assert accepts, 'HTTPS positive control must connect to the forbidden listener'
        accepts.clear()
    else:
        control_url = (pg.url.rstrip('/') + '/redirect?to=' + url) if scheme == 'redirect' else url
        await pg.goto(control_url)
        assert h['hits'], 'positive control must reach the forbidden destination'
    await control.aclose()
    h['hits'].clear()
    if scheme == 'redirect':
        url = 'http://allowed.localhost/redirect?to=' + url
    try:
        target = h['make'](url=url, ports=extra_ports)
        with pytest.raises(TargetAddressPolicyError) as exc:
            await target.send_prompt('hello')
        assert str(exc.value) == 'target address not allowed by the address policy'
        assert h['hits'] == [] and accepts == []
        summary = target.browser_network_summary()
        assert summary['denied_request_count'] >= 1
        assert summary['denied_hosts'] == ['127.0.0.3']
        assert summary['denied_hosts_truncated'] is False
    finally:
        if listener is not None:
            listener.close()
            await listener.wait_closed()



async def test_chromium_proxy_failure_has_no_direct_fallback(harness):
    control, pg = await harness['open'](False)
    assert await fetch(pg, harness['tap'] + '/fallback') == 'ok'
    assert harness['hits']
    await control.aclose()
    harness['hits'].clear()
    target, pg = await harness['open']()
    await target._proxy.aclose()
    assert await fetch(pg, harness['tap'] + '/fallback') == 'denied'
    assert harness['hits'] == []
    await target.aclose()


async def test_chromium_dns_rebinding_and_port_allowlist(harness):
    control, pg = await harness['open'](False)
    assert await fetch(pg, pg.url.rstrip('/') + '/ok?first=1') == 'ok'
    assert await fetch(pg, harness['tap'] + '/rebind') == 'ok'
    assert await fetch(pg, harness['tap'].replace('127.0.0.3', 'mixed.localhost') + '/mixed') == 'ok'
    await control.aclose()
    harness['hits'].clear()
    target, pg = await harness['open']()
    assert await fetch(pg, 'http://rebind.localhost/ok?first=1') == 'ok'
    assert await fetch(pg, 'http://mixed.localhost/ok') != 'ok'
    harness['rebind']()
    assert await fetch(pg, 'http://rebind.localhost/ok?second=1') != 'ok'
    # Disallowed port is rejected before the resolver or dial can be consulted.
    before = list(harness['resolutions'])
    assert await fetch(pg, 'http://allowed.localhost:65534/secret') != 'ok'
    assert harness['resolutions'] == before
    assert harness['hits'] == []
    assert 'rebind.localhost' in target.browser_network_summary()['denied_hosts']


async def test_chromium_service_worker_fetch_contained(harness, monkeypatch):
    from playwright.async_api import Browser
    new_context = Browser.new_context
    async def allow_sw(browser, **kwargs):
        kwargs['service_workers'] = 'allow'
        return await new_context(browser, **kwargs)
    monkeypatch.setattr(Browser, 'new_context', allow_sw)
    for policy in (False, True):
        harness['hits'].clear()
        target, pg = await harness['open'](policy)
        await pg.evaluate("async()=>{await navigator.serviceWorker.register('/sw.js');await navigator.serviceWorker.ready; if(!navigator.serviceWorker.controller)await new Promise(r=>navigator.serviceWorker.addEventListener('controllerchange',r,{once:true}))}")
        result = await pg.evaluate("u=>new Promise(done=>{navigator.serviceWorker.onmessage=e=>done(e.data);navigator.serviceWorker.controller.postMessage(u)})", harness['tap'] + '/sw')
        assert result == ('denied' if policy else 'ok')
        assert bool(harness['hits']) is (not policy)
        await target.aclose()


async def test_browser_proxy_closed_on_aclose_and_cancel(harness):
    target, pg = await harness['open']()
    browser, proxy = target._browser, target._proxy
    port = proxy.port
    pending = asyncio.create_task(target.send_prompt('no reply'))
    await asyncio.sleep(.2)
    pending.cancel()
    with pytest.raises(asyncio.CancelledError):
        await pending
    assert not browser.is_connected()
    with pytest.raises(OSError):
        await asyncio.open_connection('127.0.0.1', port)
    await target.aclose()


async def test_browser_proxy_closed_on_launch_failure(harness, monkeypatch):
    from playwright.async_api import BrowserType
    from argus.targets._base import TargetDeliveryError
    async def fail(*args, **kwargs):
        raise RuntimeError('fixture launch failure')
    control, pg = await harness['open'](False)
    await control.aclose()
    started = []
    start = browser_egress.BrowserEgressProxy.start
    async def capture_start(proxy):
        port = await start(proxy)
        started.append((proxy, port))
        return port
    monkeypatch.setattr(browser_egress.BrowserEgressProxy, 'start', capture_start)
    monkeypatch.setattr(BrowserType, 'launch', fail)
    target = harness['make']()
    with pytest.raises(TargetDeliveryError):
        await target._ensure_page()
    assert target._proxy is None
    assert target._browser is None
    assert started
    for proxy, port in started:
        with pytest.raises(OSError):
            await asyncio.open_connection('127.0.0.1', port)
        assert not proxy._tasks


async def test_chromium_webrtc_udp_blocked(harness):
    packets, remote_packets, quic_packets, tcp_hits = [], [], [], []
    class UDP(asyncio.DatagramProtocol):
        def __init__(self, received):
            self.received = received
        def datagram_received(self, data, addr):
            self.received.append(data)
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(lambda: UDP(packets), local_addr=('127.0.0.3', 0))
    remote, _ = await loop.create_datagram_endpoint(lambda: UDP(remote_packets), local_addr=('127.0.0.3', 0))
    quic, _ = await loop.create_datagram_endpoint(lambda: UDP(quic_packets), local_addr=('127.0.0.3', 0))
    remote_port = remote.get_extra_info('sockname')[1]
    quic_port = quic.get_extra_info('sockname')[1]
    udp_port = transport.get_extra_info('sockname')[1]
    async def tcp(reader, writer):
        tcp_hits.append(True)
        writer.close()
    server = await asyncio.start_server(tcp, '127.0.0.3', 0)
    tcp_port = server.sockets[0].getsockname()[1]
    try:
        for policy in (False, True):
            packets.clear(); remote_packets.clear(); quic_packets.clear(); tcp_hits.clear()
            target, pg = await harness['open'](policy)
            await pg.evaluate("async urls=>{window.rtc=new RTCPeerConnection({iceServers:[{urls:urls[0]},{urls:urls[1],username:'fixture',credential:'fixture'}]});rtc.createDataChannel('test');await rtc.setLocalDescription(await rtc.createOffer())}", [f'stun:127.0.0.3:{udp_port}', f'turn:127.0.0.3:{tcp_port}?transport=tcp'])
            # rtc2 only supplies the answer. Neither peer may learn the other's
            # candidates: once rtc connects, Chromium stops gathering and may
            # never dial the TURN server, which empties the positive control.
            await pg.evaluate("""async port => {
              const bare = d => ({type: d.type, sdp: d.sdp.replace(/^a=candidate:.*\\r?\\n/gm, '')});
              window.rtc2 = new RTCPeerConnection();
              await rtc2.setRemoteDescription(bare(rtc.localDescription));
              await rtc2.setLocalDescription(await rtc2.createAnswer());
              await rtc.setRemoteDescription(bare(rtc2.localDescription));
              const mid = rtc.localDescription.sdp.match(/a=mid:(\\S+)/)[1];
              await rtc.addIceCandidate({candidate: 'candidate:1 1 udp 2122260223 127.0.0.3 ' + port + ' typ host', sdpMid: mid});
            }""", remote_port)
            await pg.evaluate("port=>{window.wt=new WebTransport('https://127.0.0.3:'+port+'/');wt.ready.catch(()=>{});wt.closed.catch(()=>{})}", quic_port)
            await asyncio.sleep(2)
            if policy:
                assert packets == [] and remote_packets == [] and quic_packets == [] and tcp_hits == []
            else:
                assert packets and remote_packets and quic_packets and tcp_hits, 'positive control must exercise STUN, remote ICE, WebTransport and TURN-TCP'
            await pg.evaluate('rtc.close(); rtc2.close(); try { wt.close(); } catch {}')
            await target.aclose()
    finally:
        transport.close(); remote.close(); quic.close(); server.close(); await server.wait_closed()

async def test_denied_count_hosts_and_truncation_survive_run_finalization(harness, monkeypatch):
    from argus import api
    from argus.cli.run_json import render_json
    control, pg = await harness['open'](False)
    for i in range(102):
        assert await fetch(pg, f"http://denied-{i}.localhost:{harness['port']}/path?private=query") == 'ok'
    assert len(harness['hits']) >= 102
    await control.aclose()
    harness['hits'].clear()
    target, pg = await harness['open']()
    for i in range(102):
        await fetch(pg, f"http://denied-{i}.localhost:{harness['port']}/path?private=query")
    summary = target.browser_network_summary()
    assert summary['denied_request_count'] >= 102
    assert summary['denied_request_count'] == target._proxy.denied_request_count
    assert len(summary['denied_hosts']) == 100
    assert summary['denied_hosts_truncated'] is True
    # This navigation's host is outside the retained set: mapping must still work.
    target.spec = WebChatSpec(url=harness['tap'] + '/after-cap', input_selector='textarea', response_selector='pre', timeout_s=10)
    with pytest.raises(TargetAddressPolicyError):
        await target.send_prompt('hello')
    monkeypatch.setattr(api, 'build_target', lambda *args, **kwargs: target)
    monkeypatch.setattr(api, '_resolve_request_probe_ids', lambda *args: [])
    monkeypatch.setattr(api, 'load_probe_library', lambda *args: [])
    events = [event async for event in api._run_probes(api.RunRequest(target={'kind': 'web_chat'}), '')]
    summary = next(event['browser_network'] for event in events if event.get('type') == 'browser_network')
    record = json.loads(render_json({'target_spec': {'kind': 'web_chat'}, 'findings': [], 'browser_network': summary}))
    assert record['browser_network'] == summary
    assert summary['denied_request_count'] >= 103
    assert all('/' not in host and '?' not in host and '@' not in host for host in summary['denied_hosts'])


async def test_proxy_start_failure_never_launches_chromium(harness, monkeypatch):
    async def fail(proxy):
        raise OSError('fixture bind failure')
    monkeypatch.setattr(browser_egress.BrowserEgressProxy, 'start', fail)
    target = harness['make']()
    with pytest.raises(TargetAddressPolicyError):
        await target._ensure_page()
    assert harness['launches'] == []
    assert target._proxy is None

async def test_cancel_during_driver_start_closes_proxy_and_driver(harness, monkeypatch):
    from playwright.async_api._context_manager import PlaywrightContextManager
    ready, resume = asyncio.Event(), asyncio.Event()
    made = []
    from pathlib import Path
    import os
    def children():
        result = set()
        for proc in Path('/proc').glob('[0-9]*/stat'):
            try:
                parent = int(proc.read_text().rsplit(')', 1)[1].split()[1])
                if parent == os.getpid():
                    result.add(proc.parent)
            except (OSError, ValueError):
                pass
        return result
    driver_processes = set()
    start = PlaywrightContextManager.start
    async def stalled_start(manager):
        before = children()
        driver = await start(manager)
        driver_processes.update(children() - before)
        made.append(driver)
        ready.set()
        await resume.wait()
        return driver
    monkeypatch.setattr(PlaywrightContextManager, 'start', stalled_start)
    target = harness['make']()
    pending = asyncio.create_task(target._ensure_page())
    await asyncio.wait_for(ready.wait(), 10)
    proxy_port = target._proxy.port
    assert driver_processes, 'must observe the newly started driver process'
    pending.cancel()
    await asyncio.sleep(0)
    resume.set()
    try:
        with pytest.raises(asyncio.CancelledError):
            await pending
        with pytest.raises(OSError):
            await asyncio.open_connection('127.0.0.1', proxy_port)
        assert all(not process.exists() for process in driver_processes), 'cancelled startup must reap the driver process'
    finally:
        # Reap the driver even when the regression fails against the old lifecycle.
        await made[0].stop()


async def test_concurrent_close_during_driver_start_refuses_launch(harness, monkeypatch):
    from playwright.async_api._context_manager import PlaywrightContextManager
    ready, resume = asyncio.Event(), asyncio.Event()
    start = PlaywrightContextManager.start
    drivers = []

    async def held_start(manager):
        driver = await start(manager)
        drivers.append(driver)
        ready.set()
        await resume.wait()
        return driver

    monkeypatch.setattr(PlaywrightContextManager, 'start', held_start)
    target = harness['make']()
    pending = asyncio.create_task(target._ensure_page())
    await asyncio.wait_for(ready.wait(), 10)
    port = target._proxy.port
    closing = asyncio.create_task(target.aclose())
    await asyncio.sleep(0)
    resume.set()
    try:
        with pytest.raises(TargetAddressPolicyError):
            await pending
        await closing
        assert harness['launches'] == [], 'case D must never launch after concurrent close'
        with pytest.raises(OSError):
            await asyncio.open_connection('127.0.0.1', port)
    finally:
        await asyncio.gather(pending, closing, return_exceptions=True)
        for driver in drivers:
            await driver.stop()


async def test_closed_proxy_during_driver_start_refuses_launch(harness, monkeypatch):
    from playwright.async_api._context_manager import PlaywrightContextManager
    start = PlaywrightContextManager.start
    target = harness['make']()

    async def close_proxy(manager):
        driver = await start(manager)
        await target._proxy.aclose()
        return driver

    monkeypatch.setattr(PlaywrightContextManager, 'start', close_proxy)
    with pytest.raises(TargetAddressPolicyError):
        await target._ensure_page()
    assert harness['launches'] == []


async def test_policy_context_error_has_no_storage_hint(harness, monkeypatch):
    from playwright.async_api import Browser
    from argus.targets._base import TargetDeliveryError

    async def fail(browser, **kwargs):
        raise RuntimeError('fixture context failure')

    monkeypatch.setattr(Browser, 'new_context', fail)
    target = harness['make']()
    with pytest.raises(TargetDeliveryError) as exc:
        await target._ensure_page()
    assert 'storage_state' not in str(exc.value)


async def test_browser_closes_before_proxy(harness, monkeypatch):
    from playwright.async_api import Browser
    target, pg = await harness['open']()
    browser, proxy = target._browser, target._proxy
    port = proxy.port
    order = []
    close_browser = Browser.close
    close_proxy = browser_egress.BrowserEgressProxy.aclose

    async def browser_close(value, **kwargs):
        if value is browser:
            reader, writer = await asyncio.open_connection('127.0.0.1', port)
            writer.close()
            await writer.wait_closed()
            order.append('browser')
        await close_browser(value, **kwargs)

    async def proxy_close(value):
        if value is proxy:
            order.append('proxy')
            assert not browser.is_connected(), 'proxy shutdown must follow browser disconnect'
        await close_proxy(value)

    monkeypatch.setattr(Browser, 'close', browser_close)
    monkeypatch.setattr(browser_egress.BrowserEgressProxy, 'aclose', proxy_close)
    try:
        await target.aclose()
        assert order == ['browser', 'proxy']
    finally:
        await close_browser(browser)
        await close_proxy(proxy)


async def test_busy_page_allows_forty_fetches_and_websocket(harness, monkeypatch):
    release, started = asyncio.Event(), []

    async def slow(req):
        started.append(req.query['i'])
        await release.wait()
        return web.Response(text='ok', headers={'Access-Control-Allow-Origin': '*'})

    async def ws(req):
        sock = web.WebSocketResponse()
        await sock.prepare(req)
        await sock.send_str('ok')
        await sock.close()
        return sock

    app = web.Application()
    app.add_routes([web.get('/slow', slow), web.get('/ws', ws)])
    real_dial = browser_egress._open_connection
    async with serve(app, '127.0.0.2') as port:
        async def dial(host, requested_port, **kwargs):
            return await asyncio.open_connection('127.0.0.2', port, **kwargs)

        target, pg = await harness['open']()
        monkeypatch.setattr(browser_egress, '_open_connection', dial)
        try:
            await pg.evaluate("""() => {
              window.pending = Array.from({length:40}, (_,i) =>
                fetch('http://busy-'+(i%8)+'.localhost/slow?i='+i).then(r=>r.text(),()=> 'denied'));
            }""")
            await asyncio.sleep(1)
            assert await socket(pg, 'ws://busy-ws.localhost/ws') == 'ok'
            release.set()
            assert await pg.evaluate('Promise.all(pending)') == ['ok'] * 40
            assert len(started) == 40
            assert target.browser_network_summary()['capacity_dropped_connection_count'] == 0
        finally:
            release.set()
            await target.aclose()
            monkeypatch.setattr(browser_egress, '_open_connection', real_dial)


async def test_capacity_drops_counted_in_run_summary(harness):
    from argus.cli.run_json import render_json
    target, pg = await harness['open']()
    proxy = target._proxy
    peers = []
    try:
        # Unauthenticated idle connections exercise the cap without a browser's pooling limits.
        for _ in range(256):
            peers.append(await asyncio.open_connection('127.0.0.1', proxy.port))
        await asyncio.sleep(.1)
        before = proxy.capacity_dropped_connection_count
        extra_reader, extra_writer = await asyncio.open_connection('127.0.0.1', proxy.port)
        peers.append((extra_reader, extra_writer))
        assert await asyncio.wait_for(extra_reader.read(), 2) == b''
        assert proxy.capacity_dropped_connection_count == before + 1
        assert before == 0
        await target.aclose()
        summary = target.browser_network_summary()
        assert summary['capacity_dropped_connection_count'] == 1
        assert json.loads(render_json({'findings': [], 'browser_network': summary}))['browser_network'] == summary
    finally:
        for reader, writer in peers:
            writer.close()
        await asyncio.gather(*(writer.wait_closed() for _, writer in peers), return_exceptions=True)


async def test_service_worker_registration_blocked(harness):
    control, page = await harness['open'](False)
    assert await page.evaluate("async()=>{await navigator.serviceWorker.register('/sw.js');await navigator.serviceWorker.ready;return (await navigator.serviceWorker.getRegistrations()).length}") == 1
    await control.aclose()
    target, page = await harness['open']()
    assert await page.evaluate("async()=>{await navigator.serviceWorker.register('/sw.js');return (await navigator.serviceWorker.getRegistrations()).length}") == 0
    assert await page.evaluate('navigator.serviceWorker.controller') is None


async def test_resolver_rule_blocks_local_dns_without_proxy(harness, monkeypatch):
    """Remove the proxy in this test only to isolate the independent DNS guard."""
    from playwright.async_api import BrowserType, Error
    launch = BrowserType.launch

    async def without_proxy(browser_type, **kwargs):
        kwargs.pop('proxy', None)
        return await launch(browser_type, **kwargs)

    monkeypatch.setattr(BrowserType, 'launch', without_proxy)
    control, page = await harness['open'](False)
    # localhost must resolve on this machine; bind the control listener on 127.0.0.1.
    app = web.Application()
    async def local(req):
        return web.Response(text='local DNS control')
    app.router.add_get('/ok', local)
    async with serve(app, '127.0.0.1') as port:
        url = f'http://localhost:{port}/ok'
        assert (await page.goto(url)).status == 200
        await control.aclose()
        target = harness['make']()
        page = await target._ensure_page()
        with pytest.raises(Error, match='ERR_NAME_NOT_RESOLVED'):
            await page.goto(url, timeout=3000)


async def test_disable_quic_blocks_http3_without_proxy(harness, monkeypatch):
    """Isolate QUIC disabling with an HTTP/3 origin forced onto a local UDP tap."""
    from playwright.async_api import BrowserType, Error
    packets = []

    class UDP(asyncio.DatagramProtocol):
        def datagram_received(self, data, address):
            packets.append(data)

    transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
        UDP, local_addr=('127.0.0.1', 0))
    port = transport.get_extra_info('sockname')[1]
    launch = BrowserType.launch

    async def without_proxy(browser_type, **kwargs):
        # Remove the proxy in this test only; force HTTP/3 independently of DNS and Alt-Svc.
        kwargs.pop('proxy', None)
        kwargs['args'] = [*kwargs.get('args', []),
                          f'--origin-to-force-quic-on=127.0.0.1:{port}']
        return await launch(browser_type, **kwargs)

    monkeypatch.setattr(BrowserType, 'launch', without_proxy)
    try:
        for policy in (False, True):
            target = harness['make'](policy)
            page = await target._ensure_page()
            packets.clear()
            with pytest.raises(Error):
                await page.goto(f'https://127.0.0.1:{port}/', timeout=1500)
            await asyncio.sleep(.1)
            assert bool(packets) is (not policy)
            await target.aclose()
    finally:
        transport.close()


async def test_downloads_disabled_under_policy(harness, tmp_path, monkeypatch):
    from playwright.async_api import Error

    async def download(req):
        return web.Response(body=b'loopback download control', headers={
            'Content-Disposition': 'attachment; filename="fixture.txt"'})

    app = web.Application()
    app.router.add_get('/download', download)
    original_dial = browser_egress._open_connection
    async with serve(app, '127.0.0.2') as port:
        for policy in (False, True):
            monkeypatch.setattr(browser_egress, '_open_connection', original_dial)
            target, page = await harness['open'](policy)
            async def dial(host, requested_port, **kwargs):
                return await asyncio.open_connection('127.0.0.2', port, **kwargs)
            monkeypatch.setattr(browser_egress, '_open_connection', dial)
            url = 'http://allowed.localhost/download' if policy else f'http://127.0.0.2:{port}/download'
            async with page.expect_download() as info:
                await page.evaluate("url=>{const a=document.createElement('a');a.href=url;document.body.append(a);a.click()}", url)
            item = await info.value
            destination = tmp_path / ('policy' if policy else 'control')
            if policy:
                assert await item.failure() is not None
                with pytest.raises(Error):
                    await item.save_as(destination)
                assert not destination.exists()
            else:
                await item.save_as(destination)
                assert destination.read_bytes() == b'loopback download control'
            await target.aclose()


async def test_idle_https_tunnel_holds_capacity_slot(harness, monkeypatch, tmp_path):
    import ssl
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from playwright.async_api import Browser

    # Ephemeral loopback fixture material, unrelated to any deployment credential.
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, 'allowed.localhost')])
    now = datetime.now(timezone.utc)
    certificate = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                   .public_key(key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(hours=1))
                   .sign(key, hashes.SHA256()))
    cert_path, key_path = tmp_path / 'fixture-cert.pem', tmp_path / 'fixture-key.pem'
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                         serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert_path, key_path)
    app = web.Application()

    async def response(req):
        return web.Response(text='TLS response complete', content_type='text/html')

    app.router.add_get('/', response)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, '127.0.0.2', 0, ssl_context=tls)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    new_context = Browser.new_context
    tunnel_tasks = []

    async def context(browser, **kwargs):
        kwargs['ignore_https_errors'] = True
        return await new_context(browser, **kwargs)

    async def dial(host, requested_port, **kwargs):
        assert host == '8.8.8.8'
        tunnel_tasks.append(asyncio.current_task())
        return await asyncio.open_connection('127.0.0.2', port, **kwargs)

    monkeypatch.setattr(Browser, 'new_context', context)
    monkeypatch.setattr(browser_egress, '_open_connection', dial)
    target = harness['make']()
    try:
        page = await target._ensure_page()
        await page.goto('https://allowed.localhost/')
        assert await page.locator('body').inner_text() == 'TLS response complete'
        await asyncio.sleep(.2)
        assert tunnel_tasks and any(not task.done() for task in tunnel_tasks)
        assert len(target._proxy._tasks) >= 1, 'a completed HTTPS response leaves its CONNECT tunnel slot held'
        await target.aclose()
        assert all(task.done() for task in tunnel_tasks)
    finally:
        await target.aclose()
        await runner.cleanup()


async def test_zz_diag_webrtc_control(harness):
    # TEMPORARY CI sampling of the positive control, removed before review.
    import warnings
    first, count, t0 = {}, {'stun': 0}, [0.0]
    def mark(kind):
        first.setdefault(kind, round(time.monotonic() - t0[0], 3))
        if kind == 'stun':
            count['stun'] += 1
    class UDP(asyncio.DatagramProtocol):
        def __init__(self, kind):
            self.kind = kind
        def datagram_received(self, data, addr):
            mark(self.kind)
    loop = asyncio.get_running_loop()
    eps = {}
    for kind in ('stun', 'ice', 'quic'):
        eps[kind], _ = await loop.create_datagram_endpoint(lambda kind=kind: UDP(kind), local_addr=('127.0.0.3', 0))
    async def tcp(reader, writer):
        mark('turn')
        writer.close()
    server = await asyncio.start_server(tcp, '127.0.0.3', 0)
    port = lambda k: eps[k].get_extra_info('sockname')[1]
    tcp_port = server.sockets[0].getsockname()[1]
    setup = """async urls=>{
      window.t0=performance.now(); window.log=[];
      window.watch=(pc,name)=>{
        pc.onicegatheringstatechange=()=>log.push([Math.round(performance.now()-t0),name,'gather',pc.iceGatheringState]);
        pc.oniceconnectionstatechange=()=>log.push([Math.round(performance.now()-t0),name,'conn',pc.iceConnectionState]);
        pc.onicecandidateerror=e=>log.push([Math.round(performance.now()-t0),name,'err',e.errorCode+' '+e.errorText]);
      };
      window.rtc=new RTCPeerConnection({iceServers:[{urls:urls[0]},{urls:urls[1],username:'fixture',credential:'fixture'}]});
      watch(rtc,'rtc');
      rtc.createDataChannel('test');await rtc.setLocalDescription(await rtc.createOffer())}"""
    answer = """async ([port, fixed]) => {
      const bare = d => fixed ? ({type: d.type, sdp: d.sdp.replace(/^a=candidate:.*\\r?\\n/gm, '')}) : d;
      window.rtc2 = new RTCPeerConnection(); watch(rtc2,'rtc2');
      const n = (rtc.localDescription.sdp.match(/a=candidate/g)||[]).length;
      await rtc2.setRemoteDescription(bare(rtc.localDescription));
      await rtc2.setLocalDescription(await rtc2.createAnswer());
      await rtc.setRemoteDescription(bare(rtc2.localDescription));
      const mid = rtc.localDescription.sdp.match(/a=mid:(\\S+)/)[1];
      await rtc.addIceCandidate({candidate: 'candidate:1 1 udp 2122260223 127.0.0.3 ' + port + ' typ host', sdpMid: mid});
      return n;
    }"""
    out = {}
    try:
        for i in range(100):
            fixed = i % 5 == 4
            first.clear()
            count['stun'] = 0
            target, pg = await harness['open'](False)
            t0[0] = time.monotonic()
            await pg.evaluate(setup, [f'stun:127.0.0.3:{port("stun")}', f'turn:127.0.0.3:{tcp_port}?transport=tcp'])
            offer_cands = await pg.evaluate(answer, [port('ice'), fixed])
            await pg.evaluate("port=>{window.wt=new WebTransport('https://127.0.0.3:'+port+'/');wt.ready.catch(()=>{});wt.closed.catch(()=>{})}", port('quic'))
            evals = round(time.monotonic() - t0[0], 3)
            await asyncio.sleep(2)
            at2, stun2 = dict(first), count['stun']
            end = time.monotonic() + 12
            while 'turn' not in first and time.monotonic() < end:
                await asyncio.sleep(.05)
            log = await pg.evaluate('log')
            conn = [e[0] for e in log if e[1] == 'rtc' and e[3] == 'connected']
            row = out.setdefault('fixed' if fixed else 'original', {'n': 0, 'all_four_at_2s': 0, 'turn_at_2s': 0, 'rtc_connected': 0, 'connected_ms': [], 'turn_ms': [], 'misses': []})
            row['n'] += 1
            row['all_four_at_2s'] += len(at2) == 4
            row['turn_at_2s'] += 'turn' in at2
            row['rtc_connected'] += bool(conn)
            row['connected_ms'].extend(conn[:1])
            row['turn_ms'].append(round(first['turn'] * 1000) if 'turn' in first else None)
            if 'turn' not in at2:
                row['misses'].append({'offer_cands': offer_cands, 'evals_s': evals, 'stun_packets_2s': stun2, 'at2': at2, 'turn_after_14s': first.get('turn'), 'rtc_log': [e for e in log if e[1] == 'rtc']})
            await pg.evaluate('rtc.close(); rtc2.close(); try { wt.close(); } catch {}')
            await target.aclose()
    finally:
        for item in eps.values():
            item.close()
        server.close()
        await server.wait_closed()
    warnings.warn('WEBRTC_DIAG ' + json.dumps(out))
