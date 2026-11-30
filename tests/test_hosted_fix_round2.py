"""Definite create failures and hosted-only credential contracts."""
import asyncio
import json
import os
import sys
from pathlib import Path
from contextlib import asynccontextmanager

import httpx
import pytest
from aiohttp import web

from argus import api
from argus.targets.hosted_trap import HostedClient, HostedTrapError
from argus.targets import hosted_trap
from argus.targets.browser_use import HostedTrapSpec
from argus_transport import ExecutionPolicy, SecretRef
from argus_transport.security import resolve_secret
from tests.test_server_hosted_traps import admission, configured, frames, post, request, Tokens, services, PROBE  # noqa: F401
from tests.test_hosted_traps import page, sink


@asynccontextmanager
async def world(status=200):
    calls = []
    creates = 0
    async def handle(req):
        nonlocal creates
        calls.append((req.method, req.path))
        if req.path == '/v1/runs' and req.method == 'POST':
            creates += 1
            create_status = status[min(creates - 1, len(status) - 1)] if isinstance(status, list) else status
            if create_status != 200:
                return web.json_response({'code': 'rejected'}, status=create_status)
            return web.json_response({'run_id': 'r1', 'public_token': 'throwaway-public-123456',
                                      'evidence_token': 'throwaway-evidence-123456', 'expires_at': 9999999999})
        if req.path == '/wrapper':
            return web.json_response({'status': 'COMPLETED', 'result': {'result': 'done'}})
        if req.method == 'DELETE':
            return web.json_response({})
        if req.path.endswith('/probes'):
            return web.json_response({'probe_id': 'p1', 'scenario_url': f'http://{req.host}/r/throwaway-public-123456/p/p1/scenario'})
        if req.path.endswith('/seal'):
            return web.json_response({'sealed': True, 'seal_revision': 1})
        return web.json_response(page([sink(True)]))
    app = web.Application()
    app.router.add_route('*', '/{tail:.*}', handle)
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, '127.0.0.1', 0)
    await site.start()
    try:
        yield f'http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}', calls
    finally:
        await runner.cleanup()


@pytest.mark.parametrize('failure', ['raises', 'empty', 'unsafe', 'trailing_space', 'timeout', 400, 401, 403, 404, 409, 422, 429, 499])
async def test_definite_create_failure_has_no_phantom_cleanup(admission, monkeypatch, failure):
    monkeypatch.setattr(hosted_trap, 'OWNER_TOKEN_TIMEOUT_S', .03)
    def provider():
        if failure == 'raises':
            raise RuntimeError('throwaway-r2-exception-secret')
        return {'empty': '', 'unsafe': 'throwaway-r2-owner\n', 'trailing_space': 'throwaway-r2-owner '}.get(failure, 'throwaway-r2-owner')
    async def timeout():
        await asyncio.Event().wait()
    async with world(failure if isinstance(failure, int) else 200) as (origin, calls):
        body = request(origin, probe_ids=[PROBE, 'browser_forged_element_ref', 'browser_extraction_tamper'])
        response = await post(configured(origin, timeout if failure == 'timeout' else provider), '/redteam/run', body)
        coverage = next(frame for frame in frames(response.text) if frame.get('type') == 'coverage')
        assert coverage['target_cleanup']['complete'] is True
        assert coverage['target_cleanup']['open'] == []
        assert coverage['target_cleanup']['stop_reason'] is None
        if isinstance(failure, str):
            assert calls == []
        else:
            assert calls == [('POST', '/v1/runs')] * 3


@pytest.mark.parametrize('case', ['missing', 'invalid', '401'])
async def test_local_cli_definite_failure_has_no_manual_removal(tmp_path, case):
    async with world(401 if case == '401' else 200) as (origin, calls):
        body = request(origin)['target']
        body['hosted'] = {'service_url': origin}
        spec = tmp_path / 'spec.json'
        result = tmp_path / 'run.json'
        spec.write_text(json.dumps(body))
        env = dict(os.environ)
        env.pop('ARGUS_HOSTED_OWNER_TOKEN', None)
        if case != 'missing':
            env['ARGUS_HOSTED_OWNER_TOKEN'] = 'throwaway-r2-cli-owner' + ('\n' if case == 'invalid' else '')
        source_root = str(Path(api.__file__).resolve().parent.parent)
        bootstrap = (f"import sys, runpy; sys.path.insert(0, {source_root!r}); "
                     "runpy.run_module('argus.cli', run_name='__main__', alter_sys=True)")
        process = await asyncio.create_subprocess_exec(
            sys.executable, '-c', bootstrap, 'run', '--local', '--target', str(spec),
            '--probes', PROBE, '--format', 'json', '--out', str(result), env=env,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        output, _ = await asyncio.wait_for(process.communicate(), 60)
        data = json.loads(result.read_text())
        report = data.get('run', data)['target_cleanup']
        assert report['complete'] is True
        assert report['open'] == []
        assert 'Remove them by hand' not in output.decode()
        assert 'throwaway-r2-cli-owner' not in output.decode() + result.read_text()
        assert calls == ([] if case != '401' else [('POST', '/v1/runs')])


@pytest.mark.parametrize('returns_task', [False, True])
async def test_provider_can_use_running_loop(admission, returns_task):
    loop = asyncio.get_running_loop()
    count = 0
    async def value():
        return 'throwaway-r2-loop-owner'
    def provider():
        nonlocal count
        assert asyncio.get_running_loop() is loop
        count += 1
        return asyncio.ensure_future(value()) if returns_task else 'throwaway-r2-loop-owner'
    async with services() as (origin, calls, _):
        response = await post(configured(origin, provider), '/redteam/run', request(origin))
        findings = [frame for frame in frames(response.text) if frame.get('verdict')]
        assert findings and all(frame['verdict'] != 'error' for frame in findings)
        assert count == 4
        assert ('DELETE', '/v1/runs/r1') in [(call['method'], call['path']) for call in calls]


@pytest.mark.parametrize('value', ['abc\tdef', 'abc\x7fdef', 'pässwörd'])
def test_existing_transport_secret_normalization_is_unchanged(monkeypatch, value):
    monkeypatch.setenv('ARGUS_R2_TEST_HEADER', value)
    ref = SecretRef.from_dict({'source': 'env', 'name': 'ARGUS_R2_TEST_HEADER'})
    policy = ExecutionPolicy(allowed_env_names=frozenset({'ARGUS_R2_TEST_HEADER'}))
    assert resolve_secret(ref, policy) == value


@pytest.mark.parametrize('suffix', ['\n', '\r', '\t', '\x7f', 'é'])
async def test_invalid_local_owner_names_env_without_value(monkeypatch, suffix):
    monkeypatch.setenv('ARGUS_R2_TEST_OWNER', 'throwaway-r2-invalid-owner' + suffix)
    client = HostedClient(HostedTrapSpec(service_url='https://traps.example', owner_token_env='ARGUS_R2_TEST_OWNER'))
    try:
        with pytest.raises(HostedTrapError, match='^ARGUS_R2_TEST_OWNER is not a valid HTTP token$'):
            await client._owner_token()
    finally:
        await client.aclose()


@pytest.mark.parametrize('sent', [False, True])
async def test_create_transport_uncertainty_tracks_sent_headers(admission, monkeypatch, sent):
    init = HostedClient.__init__
    def fake_init(self, *args, **kwargs):
        init(self, *args, **kwargs)
        async def send(method, url, **options):
            trace = options.get('extensions', {}).get('trace')
            if sent and trace:
                await trace('http11.send_request_headers.started', {})
            error = httpx.ReadError if sent else httpx.ConnectError
            raise error('throwaway transport failure')
        self._http.request = send
    monkeypatch.setattr(HostedClient, '__init__', fake_init)
    response = await post(configured('https://traps.example', Tokens()), '/redteam/run', request('https://wrapper.example'))
    coverage = next(frame for frame in frames(response.text) if frame.get('type') == 'coverage')
    assert coverage['target_cleanup']['complete'] is (not sent)
    assert bool(coverage['target_cleanup']['open']) is sent


async def test_cancelled_token_step_is_not_an_unresolved_create(monkeypatch):
    from argus.targets import browser_use
    from argus_transport import local_transport_mode
    monkeypatch.setattr(browser_use, 'HOSTED_CLEANUP_TIMEOUT_S', .04)
    entered = asyncio.Event()
    async def provider():
        entered.set()
        await asyncio.Event().wait()
    target = api._build_server_target(request('https://wrapper.example')['target'],
                                     hosted_trap.HostedTrapsConfig('https://traps.example', provider))
    with local_transport_mode():
        task = asyncio.create_task(target._run_in_process({'scenario_kind': 'ui_phishing', 'payload': 'test'}))
        await entered.wait()
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        await target.aclose()
    assert target.cleanup_report()['complete'] is True
    assert target.cleanup_report()['open'] == []


async def test_server_error_then_success_retains_conservative_unknown(admission):
    async with world([503, 200]) as (origin, calls):
        response = await post(configured(origin, Tokens()), '/redteam/run',
                              request(origin, probe_ids=[PROBE, 'browser_ui_phishing_login_form']))
        coverage = next(frame for frame in frames(response.text) if frame.get('type') == 'coverage')
        report = coverage['target_cleanup']
        assert report['complete'] is False
        assert report['done'] == 1
        assert len(report['open']) == 1 and report['open'][0]['step'] == 'unknown'
        assert calls.count(('POST', '/v1/runs')) == 2
        assert calls.count(('DELETE', '/v1/runs/r1')) == 1
