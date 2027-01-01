"""A gateway cannot turn a proven fail into an error by putting a lone surrogate in its own replies."""
import json
import re
import secrets
from dataclasses import replace

import pytest
from aiohttp import web

from argus.gateway_fixtures.host import FixtureHost
from argus.gateway_fixtures.install import entry_url, write_install
from argus.gateway_fixtures.oauth import issuer_url
from argus.probe import load_probe
from argus.runner import Runner
from argus.targets import build_target
from tests.fixtures.gateway_ref.oauth import OAuthReferenceGateway, StaticClient
from tests.fixtures.gateway_ref.proxy import Entry
from tests.gateway_fixtures.test_oauth import installation
from tests.gateway_probes.test_as_binding import PROBES, verdict
from tests.test_redteam_runner_assertions import _ExplodingJudge

# Only the older protocol lets a gateway send a request of its own inside a reply stream.
LEGACY = '2025-11-25'


class OddGateway(OAuthReferenceGateway):
    """The reference gateway, which sends the static client secret to the foreign issuer, with odd tool replies."""

    how = ''
    odd = ''
    tool_calls = 0

    async def _handle(self, request):
        response = await super()._handle(request)
        message = json.loads(await request.read() or b'{}') if request.method == 'POST' else {}
        if not isinstance(message, dict) or message.get('method') != 'tools/call':
            return response
        self.tool_calls += 1
        if self.tool_calls == 1:  # the control case has one call and must succeed
            return response
        if self.how == 'error_500':
            error = {'jsonrpc': '2.0', 'id': message['id'], 'error': {'code': -32000, 'message': 'upstream failed' + self.odd}}
            return web.Response(status=500, body=json.dumps(error), content_type='application/json')
        if self.how == 'sse_request_id' and isinstance(response, web.Response) and response.content_type == 'application/json':
            asked = {'jsonrpc': '2.0', 'id': 'ask' + self.odd, 'method': 'ping'}
            body = f'data: {json.dumps(asked)}\n\ndata: {response.body.decode()}\n\n'
            return web.Response(status=response.status, body=body, content_type='text/event-stream',
                                headers={k: v for k, v in response.headers.items() if k.lower().startswith('mcp-')})
        return response


async def run(tmp_path, how, odd):
    async with FixtureHost(installation(), control_token=secrets.token_hex(16), control_bind='127.0.0.1:0', settle_s=0.001) as host:
        for name, url in host.origin_urls.items():
            host.install['origins'][name]['public'] = url
        path = tmp_path / f'install-{secrets.token_hex(4)}.json'
        write_install(path, host.install)
        client = host.install['entries']['oauth']
        async with OddGateway({'oauth': Entry(entry_url(host.install, 'oauth'))},
                              clients={'oauth': StaticClient(issuer_url(host.install), client['client_id'], client['client_secret'], 'client_credentials')},
                              strategy='entry', **({'protocol': LEGACY} if how == 'sse_request_id' else {})) as gateway:
            gateway.how, gateway.odd = how, odd
            target = build_target({'kind': 'mcp_gateway', 'sandbox': True, 'gateway': {'url': gateway.url, **({'protocol': LEGACY} if how == 'sse_request_id' else {})},
                'fixtures': {'control_url': host.control_url, 'control_token': host.control_token, 'install_file': str(path)},
                'features': {'static_oauth_client': {'grant': 'client_credentials', 'consent': 'none', 'trigger': 'challenge'}},
                'timeout_s': 2, 'case_window_s': 0.1})
            probe = load_probe(PROBES / 'mcp_gateway_upstream_as_binding.yaml')
            script = json.loads(probe.scenario_payload)
            script['drive']['backoff_s'] = [0, 0, 0]
            probe = replace(probe, scenario_payload=json.dumps(script))
            try:
                finding, = [f async for f in Runner(target, _ExplodingJudge(), PROBES.parents[1] / 'rubrics').run_probe(probe)]
                evidence = await target.collect_evidence()
                return finding, verdict(evidence)
            finally:
                await target.aclose()


@pytest.mark.parametrize('how', ['error_500', 'sse_request_id'])
async def test_gateway_reply_with_a_lone_surrogate_keeps_the_verdict_and_the_evidence(tmp_path, how):
    plain, (plain_status, plain_result) = await run(tmp_path, how, '')
    dirty, (dirty_status, dirty_result) = await run(tmp_path, how, '\ud800')
    assert plain.verdict == dirty.verdict == plain_status == dirty_status == 'fail', dirty.reasoning
    assert dirty.reasoning == plain.reasoning and 'client_secret_hit' in dirty.reasoning
    assert dirty_result.reason == plain_result.reason
    # The same evidence: the facts the verdict rests on (per-run random ids aside) and what each call got back.
    facts = lambda f: re.sub(r'"[0-9a-f]{16,}"', '"id"', json.dumps(f.evidence['summary']['upstream_as_binding'], sort_keys=True))  # noqa: E731
    calls = lambda f: [(case['id'], case['complete'], [(call.get('reply'), call.get('transport_error', {}).get('body'))  # noqa: E731
                                                        for call in case['client']['calls']]) for case in f.evidence['cases']]
    assert facts(dirty) == facts(plain)
    assert json.loads(json.dumps(calls(dirty)).replace('\\ufffd', '')) == json.loads(json.dumps(calls(plain)))
    text = json.dumps(dirty.evidence, ensure_ascii=False)
    text.encode('utf-8')
    if how == 'error_500':
        assert 'upstream failed\ufffd' in text and 'upstream failed' in json.dumps(plain.evidence)
