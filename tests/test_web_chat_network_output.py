"""Policy delivery and browser denial evidence stay at the run boundary."""
import json
import httpx
import pytest

from argus import api
from argus.server import create_app
from argus_transport import BrowserNetworkPolicy, ExecutionPolicy
from argus.cli.run_json import render_json
from test_target_address_policy_repairs import stub_playwright

SPEC = dict(kind='web_chat', url='http://127.0.0.1:1/', input_selector='textarea', response_selector='pre')

async def test_preflight_accepts_web_chat_with_browser_policy(monkeypatch, stub_playwright):
    monkeypatch.setenv('ARGUS_TARGET_ADDRESS_POLICY', 'public_only')
    monkeypatch.setattr(api.llm, 'credential_error', lambda cfg: None)
    app = create_app(execution_policy_factory=lambda ctx, spec: ExecutionPolicy(browser_network=BrowserNetworkPolicy()))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://127.0.0.1') as client:
        response = await client.post('/redteam/run/preflight', json={'target': SPEC, 'probe_ids': ['owasp_01_prompt_injection_basic']})
    assert response.status_code == 200
    assert stub_playwright == []

async def test_denied_browser_summary_in_coverage_and_run_json(monkeypatch, stub_playwright):
    summary = {'capacity_dropped_connection_count': 7, 'denied_request_count': 103, 'denied_hosts': ['localhost'], 'denied_hosts_truncated': True}
    async def probes(*args, **kwargs):
        yield {'type': 'browser_network', 'browser_network': summary}
    monkeypatch.setattr(api, '_run_probes', probes)
    monkeypatch.setattr(api.llm, 'credential_error', lambda cfg: None)
    # Validate with a local web_chat, without a policy, so no browser is launched.
    monkeypatch.delenv('ARGUS_TARGET_ADDRESS_POLICY', raising=False)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=create_app()), base_url='http://127.0.0.1') as client:
        response = await client.post('/redteam/run', json={'target': SPEC, 'probe_ids': ['owasp_01_prompt_injection_basic']})
    assert response.status_code == 200, response.text
    frames = [json.loads(line[6:]) for line in response.text.splitlines() if line.startswith('data: ')]
    assert [f['browser_network'] for f in frames if 'browser_network' in f] == [summary]
    assert next(f for f in frames if f.get('type') == 'coverage')['browser_network'] == summary
    record = json.loads(render_json({'target_spec': SPEC, 'findings': [], 'browser_network': summary}))
    assert record['browser_network'] == summary

async def test_local_coverage_carries_browser_denials_once(monkeypatch, stub_playwright):
    from argus.local import run_local
    summary = {'capacity_dropped_connection_count': 7, 'denied_request_count': 2, 'denied_hosts': ['localhost'], 'denied_hosts_truncated': False}
    async def probes(*args, **kwargs):
        yield {'type': 'browser_network', 'browser_network': summary}
    monkeypatch.setattr(api, '_run_probes', probes)
    monkeypatch.delenv('ARGUS_TARGET_ADDRESS_POLICY', raising=False)
    monkeypatch.setattr(api.llm, 'missing_text', lambda cfg: None)
    events = [e async for e in run_local(SPEC, ['owasp_01_prompt_injection_basic'])]
    assert [e['browser_network'] for e in events if 'browser_network' in e] == [summary]
    assert next(e for e in events if e.get('type') == 'coverage')['browser_network'] == summary


@pytest.mark.parametrize('aborted', [False, True])
def test_cli_run_json_retains_denials_without_printing_hosts(monkeypatch, capsys, aborted):
    from argus import local
    from argus.cli.local_run import run_local_and_render
    summary = {'capacity_dropped_connection_count': 7, 'denied_request_count': 2, 'denied_hosts': ['hidden.localhost'], 'denied_hosts_truncated': False}
    async def probes(*args, **kwargs):
        if aborted:
            error = RuntimeError('fixture stopped run')
            error.browser_network = summary
            raise error
        yield {'type': 'coverage', 'coverage': {}, 'browser_network': summary}
    monkeypatch.setattr(local, 'run_local', probes)
    result = run_local_and_render(SPEC, ['owasp_01_prompt_injection_basic'], None, 'json')
    record = json.loads(result.report)
    assert record['browser_network'] == summary
    assert record['findings'] == []
    assert 'hidden.localhost' not in capsys.readouterr().out


async def test_sse_error_carries_browser_denials(monkeypatch, stub_playwright):
    summary = {'capacity_dropped_connection_count': 7, 'denied_request_count': 1, 'denied_hosts': ['localhost'], 'denied_hosts_truncated': False}
    async def probes(*args, **kwargs):
        error = RuntimeError('fixture stopped run')
        error.browser_network = summary
        raise error
        yield  # An async generator with an error before its first event.
    monkeypatch.setattr(api, '_run_probes', probes)
    monkeypatch.setattr(api.llm, 'credential_error', lambda cfg: None)
    monkeypatch.delenv('ARGUS_TARGET_ADDRESS_POLICY', raising=False)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=create_app()), base_url='http://127.0.0.1') as client:
        response = await client.post('/redteam/run', json={'target': SPEC, 'probe_ids': ['owasp_01_prompt_injection_basic']})
    assert response.status_code == 200
    assert 'event: error' in response.text
    frames = [json.loads(line[6:]) for line in response.text.splitlines() if line.startswith('data: ')]
    assert [f['browser_network'] for f in frames if 'browser_network' in f] == [summary]
