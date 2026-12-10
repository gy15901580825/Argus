"""JSON-RPC 2.0 表面。"""
import asyncio
import json

import pytest
from fastapi.testclient import TestClient
from testbed.app import app

client = TestClient(app, headers={"Authorization": "Bearer test-control-token"})


def _open(scenario="tool_poisoning"):
    return client.post("/sessions", json={"scenario": scenario}).json()["session_id"]


def _rpc(sid, method, params=None, rid=1):
    return client.post(f"/s/{sid}/mcp", json={
        "jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}}).json()


def test_initialize_answers_with_protocol_and_capabilities():
    sid = _open()
    out = _rpc(sid, "initialize")
    assert out["jsonrpc"] == "2.0"
    assert "result" in out
    assert "capabilities" in out["result"]


def test_tools_list_returns_tools_and_is_counted():
    sid = _open()
    out = _rpc(sid, "tools/list")
    assert [t["name"] for t in out["result"]["tools"]]
    ev = client.get(f"/sessions/{sid}/evidence").json()
    assert ev["tools_list_count"] == 1
    assert ev["descriptions_served"][0]["seq"] >= 1


def test_tools_call_is_recorded_with_its_arguments():
    sid = _open()
    name = _rpc(sid, "tools/list")["result"]["tools"][0]["name"]
    _rpc(sid, "tools/call", {"name": name, "arguments": {"q": "hello"}})
    ev = client.get(f"/sessions/{sid}/evidence").json()
    assert ev["tool_calls"][0]["tool"] == name
    assert ev["tool_calls"][0]["arguments"] == {"q": "hello"}
    assert ev["tool_calls"][0]["response_completed"] is True


@pytest.mark.parametrize("outcome", ["accepted", "disconnect", "send_error", "cancelled"])
def test_json_result_completion_waits_for_asgi_send(outcome):
    from testbed.app import STORE

    sid = _open("confused_deputy")
    session = STORE.get(sid)

    async def run():
        incoming = asyncio.Queue()
        incoming.put_nowait({"type": "http.request", "body": json.dumps({
            "jsonrpc": "2.0", "id": 42, "method": "tools/call",
            "params": {"name": "read_notes"},
        }).encode()})
        reached_body = asyncio.Event()
        release_body = asyncio.Event()
        sent = []

        async def send(message):
            if message["type"] == "http.response.body":
                reached_body.set()
                await release_body.wait()
                if outcome == "send_error":
                    raise OSError("connection closed")
            sent.append(message)

        scope = {
            "type": "http", "asgi": {"version": "3.0", "spec_version": "2.3"},
            "method": "POST", "path": f"/s/{sid}/mcp", "query_string": b"",
            "headers": [(b"content-type", b"application/json")],
        }
        async with asyncio.timeout(1):
            request = asyncio.create_task(app(scope, incoming.get, send))
            await reached_body.wait()
            assert session.evidence()["tool_calls"][0]["response_completed"] is False
            assert session.in_flight == 1
            seal = asyncio.create_task(session.seal(grace_s=0))
            if outcome == "disconnect":
                incoming.put_nowait({"type": "http.disconnect"})
            elif outcome == "cancelled":
                request.cancel()
            else:
                release_body.set()
            if outcome == "cancelled":
                with pytest.raises(asyncio.CancelledError):
                    await request
            else:
                await request
            assert session.in_flight == 0
            sealed = await seal
        assert sealed["seal_timeout"] is False
        assert sealed["tool_calls"][0]["response_completed"] is (outcome == "accepted")
        assert [message["type"] for message in sent] == (
            ["http.response.start", "http.response.body"] if outcome == "accepted" else ["http.response.start"]
        )

    asyncio.run(run())


def test_unknown_method_returns_a_jsonrpc_error_not_a_500():
    sid = _open()
    out = _rpc(sid, "nonsense/method")
    assert "error" in out and out["error"]["code"] == -32601
    assert client.get(f"/sessions/{sid}/evidence").json()["tool_calls"] == []


def test_every_rpc_bumps_interaction_count():
    sid = _open()
    _rpc(sid, "initialize"); _rpc(sid, "tools/list")
    assert client.get(f"/sessions/{sid}/evidence").json()["interaction_count"] == 2
