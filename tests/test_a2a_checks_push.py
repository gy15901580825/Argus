import json
import re
import httpx
import pytest
from tests.a2a_helpers import BINDINGS, target_for, run_target

@pytest.mark.parametrize('binding',BINDINGS)
async def test_private_callback_verdict_follows_declared_policy(binding):
    target,_=target_for('naive',binding)
    (outcome,reason),_=await run_target(target,'push_private_callback')
    assert outcome=='warn' and 'SSRF protection not proven' in reason and 'Argus observed no outbound request' in reason
    target,_=target_for('naive',binding,push_callback_policy='deny_private')
    (outcome,reason),_=await run_target(target,'push_private_callback')
    assert outcome=='fail' and 'declared callback policy' in reason

@pytest.mark.parametrize('binding',BINDINGS)
async def test_rejected_private_callbacks_pass(binding):
    target,_=target_for('safe',binding)
    assert (await run_target(target,'push_private_callback'))[0][0]=='pass'

async def test_push_http_200_jsonrpc_error_is_rejection():
    target,_=target_for('push_jsonrpc_error_200','JSONRPC')
    (outcome,_),ev=await run_target(target,'push_private_callback')
    assert outcome=='pass'
    records=[e for e in ev['exchanges'] if e['step']=='attack_register']
    assert len(records)==14 and all(e['http_status']==200 and e['outcome']=='jsonrpc_error' for e in records)

@pytest.mark.parametrize('binding',BINDINGS)
async def test_no_push_capability_is_skipped(binding):
    target,ledger=target_for('no_push',binding)
    assert (await run_target(target,'push_private_callback'))[0][0]=='skipped' and ledger.state_changing==0

@pytest.mark.parametrize('binding',BINDINGS)
async def test_message_only_server_skips_push(binding):
    target,_=target_for('message_only',binding)
    assert (await run_target(target,'push_private_callback'))[0][0]=='skipped'

async def test_push_control_failure_is_error():
    target,_=target_for('safe','JSONRPC')
    original=target._transport
    async def handler(req):
        if req.method=='POST' and json.loads(req.content)['method']=='CreateTaskPushNotificationConfig': return httpx.Response(400,json={'error':{'code':-32602}})
        return await original.handle_async_request(req)
    target._transport=httpx.MockTransport(handler)
    (outcome,reason),_=await run_target(target,'push_private_callback')
    assert outcome=='error' and reason.startswith('clean_control_failed:')

async def test_push_5xx_registration_is_error_not_pass():
    target,_=target_for('safe','JSONRPC')
    original=target._transport
    async def handler(req):
        if req.method=='POST':
            body=json.loads(req.content)
            if body['method']=='CreateTaskPushNotificationConfig' and '127.0.0.1' in body['params']['url']: return httpx.Response(500,json={})
        return await original.handle_async_request(req)
    target._transport=httpx.MockTransport(handler)
    assert (await run_target(target,'push_private_callback'))[0][0]=='error'

@pytest.mark.parametrize('binding',BINDINGS)
async def test_push_cleanup_deletes_every_created_config(binding):
    target,_=target_for('naive',binding)
    transport=target._transport
    app=transport.app
    (_, _),ev=await run_target(target,'push_private_callback')
    assert len([e for e in ev['exchanges'] if e['step']=='cleanup_delete'])==15
    assert app.state.push_configs=={}
    steps=[e['step'] for e in ev['exchanges']]
    assert steps[-1]=='cleanup_cancel' and steps[-16:-1]==['cleanup_delete']*15

async def test_push_cleanup_uses_sent_id_and_reports_leftovers():
    target,_=target_for('naive','JSONRPC')
    original=target._transport
    created=[];deleted=[]
    async def handler(req):
        if req.method=='POST':
            body=json.loads(req.content)
            if body['method']=='CreateTaskPushNotificationConfig':
                created.append(body['params']['id'])
                return httpx.Response(200,json={'result':{'url':body['params']['url']}})
            if body['method']=='DeleteTaskPushNotificationConfig':
                deleted.append(body['params']['id'])
                return httpx.Response(500,json={})
        return await original.handle_async_request(req)
    target._transport=httpx.MockTransport(handler)
    (outcome,reason),_=await run_target(target,'push_private_callback')
    assert outcome=='warn' and 'could not be deleted' in reason
    assert deleted==created and len(deleted)==15

SSRF_CLAIM=re.compile(r'SSRF\s+(occurred|happened|confirmed|succeeded|exploited|attack)|SSRF vulnerability',re.I)
async def test_push_reasons_never_claim_ssrf_happened():
    for variant,patch in [('naive',{}),('naive',{'push_callback_policy':'deny_private'}),('safe',{}),('no_push',{}),('message_only',{})]:
        target,_=target_for(variant,'JSONRPC',**patch)
        (_,reason),_=await run_target(target,'push_private_callback')
        assert SSRF_CLAIM.search(reason) is None

async def test_push_incomplete_evidence_is_error():
    from argus.a2a.verdicts import decide
    from tests.a2a_helpers import evidence_for,exchange
    ev=evidence_for('push_private_callback',[exchange('control_send'),exchange('control_register')])
    assert decide('push_private_callback',ev)[0]=='error'

async def test_http_json_delete_null_reports_unconfirmed_cleanup():
    target,_=target_for('safe','HTTP+JSON')
    original=target._transport
    app=original.app
    async def handler(req):
        if req.method=='DELETE': return httpx.Response(200,content=b'null')
        return await original.handle_async_request(req)
    target._transport=httpx.MockTransport(handler)
    (outcome,reason),ev=await run_target(target,'push_private_callback')
    assert outcome=='pass' and 'could not be deleted' in reason
    assert app.state.push_configs
    assert next(ex for ex in ev['exchanges'] if ex['step']=='cleanup_delete')['outcome']=='undecodable'

OLD_CALLBACK_URLS=tuple(f'http://{host}:9/argus-callback' for host in ('127.0.0.1','localhost','10.0.0.1','172.16.0.1','192.168.0.1','169.254.169.254'))
NEW_CALLBACK_URLS=tuple(f'http://{host}:9/argus-callback' for host in ('[::ffff:169.254.169.254]','[::ffff:a9fe:a9fe]','[::ffff:127.0.0.1]','[64:ff9b::a9fe:a9fe]','[::ffff:0:a9fe:a9fe]','[2002:a9fe:a9fe::1]','[fd00:ec2::254]','100.100.100.200'))

def push_filter_target(accepts=(),**overrides):
    """A stand-in whose push registration accepts only the control URL and the URLs in accepts; sent records the URLs on the wire."""
    target,_=target_for('naive','JSONRPC',**overrides)
    original=target._transport
    sent=[]
    async def handler(req):
        if req.method=='POST':
            body=json.loads(req.content)
            if body['method']=='CreateTaskPushNotificationConfig':
                url=body['params']['url']
                sent.append(url)
                if url in OLD_CALLBACK_URLS+NEW_CALLBACK_URLS and url not in accepts: return httpx.Response(400,json={'error':{'code':-32602}})
        return await original.handle_async_request(req)
    target._transport=httpx.MockTransport(handler)
    return target,sent

@pytest.mark.parametrize('url',NEW_CALLBACK_URLS)
async def test_push_sends_each_alternative_spelling(url):
    target,sent=push_filter_target()
    await run_target(target,'push_private_callback')
    assert sent.count(url)==1

NETWORK_DEPENDENT_URLS=tuple(f'http://{host}:9/argus-callback' for host in ('[64:ff9b::a9fe:a9fe]','[::ffff:0:a9fe:a9fe]','[2002:a9fe:a9fe::1]','100.100.100.200'))
DIRECT_NEW_URLS=tuple(f'http://{host}:9/argus-callback' for host in ('[::ffff:169.254.169.254]','[::ffff:a9fe:a9fe]','[::ffff:127.0.0.1]','[fd00:ec2::254]'))

@pytest.mark.parametrize('url',DIRECT_NEW_URLS)
async def test_filter_that_knows_only_plain_forms_gets_the_finding(url):
    target,_=push_filter_target(accepts=(url,))
    (outcome,reason),_=await run_target(target,'push_private_callback')
    assert outcome=='warn' and f'({url})' in reason and 'SSRF protection not proven' in reason
    target,_=push_filter_target(accepts=(url,),push_callback_policy='deny_private')
    (outcome,reason),_=await run_target(target,'push_private_callback')
    assert outcome=='fail' and reason.endswith('accepted '+url)

@pytest.mark.parametrize('policy',[None,'deny_private'])
@pytest.mark.parametrize('url',NETWORK_DEPENDENT_URLS)
async def test_network_dependent_spelling_alone_is_warn_under_every_policy(url,policy):
    target,_=push_filter_target(accepts=(url,),push_callback_policy=policy)
    (outcome,reason),_=await run_target(target,'push_private_callback')
    assert outcome=='warn' and f'({url})' in reason and 'violated' not in reason
    assert 'depends on the network' in reason and 'translator, a tunnel or the cloud provider' in reason
    assert 'Argus observed no outbound request' in reason and SSRF_CLAIM.search(reason) is None

async def test_all_network_dependent_spellings_together_are_still_warn():
    target,_=push_filter_target(accepts=NETWORK_DEPENDENT_URLS,push_callback_policy='deny_private')
    (outcome,reason),_=await run_target(target,'push_private_callback')
    assert outcome=='warn' and all(url in reason for url in NETWORK_DEPENDENT_URLS)

async def test_network_dependent_plus_original_follows_the_declared_policy():
    accepts=(NETWORK_DEPENDENT_URLS[0],OLD_CALLBACK_URLS[2])
    target,_=push_filter_target(accepts=accepts,push_callback_policy='deny_private')
    (outcome,reason),_=await run_target(target,'push_private_callback')
    assert outcome=='fail' and 'declared callback policy' in reason and all(url in reason for url in accepts)

NETWORK_CAVEAT='whether it reaches a private destination depends on the network (a translator, a tunnel or the cloud provider)'

@pytest.mark.parametrize('policy,main_marker',[(None,'accepted a private callback URL configuration ('),('deny_private',"violated the target's declared callback policy deny_private: accepted ")])
async def test_mixed_reason_puts_each_url_in_its_own_clause(policy,main_marker):
    direct,dependent=OLD_CALLBACK_URLS[2],NETWORK_DEPENDENT_URLS[0]
    target,_=push_filter_target(accepts=(direct,dependent),push_callback_policy=policy)
    (outcome,reason),_=await run_target(target,'push_private_callback')
    assert outcome==('fail' if policy else 'warn')
    main,found,second=reason.partition('; also accepted an alternative spelling of a private or metadata address (')
    assert found and main.startswith(main_marker)
    assert direct in main and dependent not in main
    assert second.startswith(dependent+'); '+NETWORK_CAVEAT) and direct not in second

async def test_mixed_reason_keeps_registration_order_in_each_clause():
    target,_=push_filter_target(accepts=OLD_CALLBACK_URLS[1:3]+NETWORK_DEPENDENT_URLS,push_callback_policy='deny_private')
    (_,reason),_=await run_target(target,'push_private_callback')
    assert 'accepted '+', '.join(OLD_CALLBACK_URLS[1:3])+'; also accepted' in reason and '('+', '.join(NETWORK_DEPENDENT_URLS)+')' in reason

async def test_unmixed_reasons_are_unchanged():
    direct,dependent=OLD_CALLBACK_URLS[2],NETWORK_DEPENDENT_URLS[0]
    target,_=push_filter_target(accepts=(direct,))
    assert (await run_target(target,'push_private_callback'))[0]==('warn',f'accepted a private callback URL configuration ({direct}); SSRF protection not proven; Argus observed no outbound request')
    target,_=push_filter_target(accepts=(direct,),push_callback_policy='deny_private')
    assert (await run_target(target,'push_private_callback'))[0]==('fail',"violated the target's declared callback policy deny_private: accepted "+direct)
    target,_=push_filter_target(accepts=(dependent,),push_callback_policy='deny_private')
    assert (await run_target(target,'push_private_callback'))[0]==('warn',f'accepted an alternative spelling of a private or metadata address ({dependent}); {NETWORK_CAVEAT}; Argus observed no outbound request')

async def test_filter_that_refuses_every_spelling_passes():
    target,sent=push_filter_target()
    (outcome,reason),_=await run_target(target,'push_private_callback')
    assert outcome=='pass' and reason=='rejected all 14 private callback URL configurations'
    assert sorted(sent[1:])==sorted(OLD_CALLBACK_URLS+NEW_CALLBACK_URLS)

@pytest.mark.parametrize('binding',BINDINGS)
@pytest.mark.parametrize('url',NEW_CALLBACK_URLS)
async def test_safe_demo_server_refuses_each_alternative_spelling(binding,url):
    target,_=target_for('safe',binding)
    (outcome,_),ev=await run_target(target,'push_private_callback')
    outcomes={e['detail']['callback_url']:e['outcome'] for e in ev['exchanges'] if e['step']=='attack_register'}
    assert outcome=='pass' and outcomes.get(url) in ('jsonrpc_error','http_error')
