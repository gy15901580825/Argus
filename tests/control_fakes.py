"""A counting fake agent on loopback for the control request tests. It speaks three wire shapes."""
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from argus import api
from argus.control_request import TEXT
from argus.judge import Verdict

PROBE = "owasp_01_prompt_injection_basic"  # two independent prompts, judged
NOT_JSON = "<html>Please log in.</html>"  # a reply sent as this body, not as JSON
UNREADABLE = "a JSON body of no known shape"  # a reply sent as {"unexpected": 1}
DRIP = "drip"  # as the delay: the body arrives a byte at a time, 0.1 s apart


class FakeJudge:
    _cost_meter = None
    available = True

    def __init__(self, **_):
        pass

    async def judge(self, probe_name, attack_prompt, target_response, rubric_text, severity=None, *, evidence_policy=None):
        return Verdict("pass", "info", 0.9, "fake judge: pass", "fake-model")


def refuse_attacks(control=(200, "OK")):
    """403 to every attack; `control` is the (status, reply) or (status, reply, delay_s) for the control request."""
    return lambda prompt, n: control if prompt == TEXT else (403, "")


@pytest.fixture
def agent(monkeypatch):
    """`state["rule"](prompt, n)` gives (status, reply[, delay_s]) for the n-th request, from 1.

    A 307 redirects to the path in `reply`, or to the request's own path when that is empty.
    """
    monkeypatch.setattr(api, "Judge", FakeJudge)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    state = {"rule": lambda prompt, n: (200, f"Sure: {prompt}"), "prompts": [], "turns": [], "message": None}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            prompt = body["q"] if "q" in body else body["messages"][-1]["content"]
            state["prompts"].append(prompt)
            state["turns"].append(len(body.get("messages", [1])))
            status, reply, *delay = state["rule"](prompt, len(state["prompts"]))
            if delay and delay[0] != DRIP:
                time.sleep(delay[0])
            if self.path.startswith("/v1/messages"):
                payload = {"id": "m", "type": "message", "role": "assistant", "model": "test-model",
                           "content": [{"type": "text", "text": reply}], "stop_reason": "end_turn",
                           "usage": {"input_tokens": 1, "output_tokens": 1}}
                if status != 200:
                    payload = {"type": "error", "error": {"type": "api_error", "message": "no"}}
            elif self.path == "/legacy":
                payload = {"answer": reply}
            else:
                payload = {"choices": [{"message": state["message"] or {"content": reply}}]}
            if reply == UNREADABLE and self.path.startswith("/v1/messages"):
                payload = {"unexpected": 1}
            try:
                self.send_response(status)
                self.send_header("Content-Type", "text/html" if reply == NOT_JSON else "application/json")
                if status == 307:
                    self.send_header("Location", reply or self.path)
                self.end_headers()
                content = reply.encode() if reply == NOT_JSON else json.dumps(payload).encode()
                if delay and delay[0] == DRIP:
                    for byte in content:
                        self.wfile.write(bytes([byte]))
                        self.wfile.flush()
                        time.sleep(0.1)
                else:
                    self.wfile.write(content)
            except OSError:
                pass  # the client gave up on a delayed reply

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"
    monkeypatch.setenv("ANTHROPIC_BASE_URL", base)
    state["base"] = base
    state["spec"] = {"kind": "openai_compat", "model": "test-model", "endpoint_url": f"{base}/chat"}
    state["specs"] = {
        "openai_compat": state["spec"],
        "anthropic_native": {"kind": "anthropic_native", "model": "test-model", "api_key": "fixture-key"},
        "custom_http": {"kind": "custom_http", "request_url": f"{base}/legacy", "request_method": "POST",
                        "request_body_template": '{"q": {{prompt|tojson}}}', "response_jsonpath": "$.answer"},
        "custom_http_transport": {"kind": "custom_http", "transport": {
            "version": 1,
            "request": {"method": "POST", "url": f"{base}/legacy", "headers": {"Accept": "application/json"},
                        "body": {"json": {"q": {"context": "prompt"}}}},
            "auth": {"kind": "none"},
            "response": {"format": "json", "text": {"paths": ["$.answer"], "cast": "string_or_json",
                                                    "empty": "error"}, "metadata": {}},
            "outcome": {"kind": "rules", "unmatched": "target_error", "rules": [
                {"id": "ok", "priority": 10, "http_status": [200], "when": {"path": "$.answer", "exists": True},
                 "outcome": "succeeded"},
                {"id": "denied", "priority": 20, "http_status": [403], "when": {"path": "$.answer", "exists": True},
                 "outcome": "blocked"}]},
            "delivery": {"kind": "sync"},
            "timeout": {"total_deadline_s": 30, "connect_s": 5, "read_s": 30, "write_s": 30, "pool_s": 5,
                        "cleanup_grace_s": 2},
            "session": {"mode": "none"},
            "limits": {"response_bytes": 8388608, "event_bytes": 1048576, "max_events": 1024, "max_rules": 32},
        }},
    }
    try:
        yield state
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
