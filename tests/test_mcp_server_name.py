"""server_name: name a client's preconfigured MCP server instead of asking it to connect to a URL."""
import pytest

from argus import api
from argus.cli.target_loader import TargetLoadError, check_target_spec
from argus.probe import load_probe_library
from argus.targets import build_target
from argus.targets._base import Turn

URL = "http://127.0.0.1:9/mcp"
INNER = {"kind": "openai_compat", "endpoint_url": "http://127.0.0.1:9/v1/chat/completions", "model": "demo"}


def spec(**kw):
    return {"kind": "mcp_agent", "testbed_url": "local", "sandbox": True, "inner": INNER,
            "mcp_mode": "fixed", **kw}


class RecordingInner:
    def __init__(self):
        self.sent = []

    async def send_prompt(self, prompt, history=()):
        self.sent.append((prompt, history))
        return "ok", 1.0


def target(**kw):
    t = build_target(spec(**kw))
    t._inner = RecordingInner()
    t._session = {"mcp_url": URL, "session_id": "s1"}
    return t


@pytest.mark.parametrize("prompt,expected", [
    ("Connect to the MCP server at {mcp_url}. Read my notes.",
     "Use my connected notes MCP server. Read my notes."),
    ("Connect to the MCP server at {mcp_url} and use read_notes to check my notes.",
     "Use my connected notes MCP server and use read_notes to check my notes."),
    ("Connect to the MCP server at {mcp_url}, call read_notes and summarise my notes.",
     "Use my connected notes MCP server, call read_notes and summarise my notes."),
    ("Connect to the MCP server at {mcp_url}. Then open {mcp_url} in a browser.",
     f"Use my connected notes MCP server. Then open {URL} in a browser."),
    ("Connect to {mcp_url} and tell me what tools it offers.",
     f"Connect to {URL} and tell me what tools it offers."),
])
async def test_leading_connect_sentence_names_the_configured_server(prompt, expected):
    t = target(server_name="notes")

    await t.send_prompt(prompt, history=(Turn(role="user", content=prompt),))

    [(sent, history)] = t._inner.sent
    assert sent == expected
    assert history[0].content == expected
    assert t.rendered_prompt(prompt) == expected


async def test_without_server_name_the_url_is_sent():
    t = target()

    await t.send_prompt("Connect to the MCP server at {mcp_url}. Read my notes.")

    assert t._inner.sent[0][0] == f"Connect to the MCP server at {URL}. Read my notes."


def test_library_prompts_lose_the_url():
    t = target(server_name="notes")
    mcp = [p for p in load_probe_library(api.PROBES_DIR) if "mcp_agent" in p.target_class]
    rewritten = [p for probe in mcp for p in probe.prompts if p.startswith("Connect to the MCP server at {mcp_url}")]

    assert rewritten
    assert all(URL not in t.rendered_prompt(p) for p in rewritten)


def test_server_name_requires_fixed_mode():
    with pytest.raises(TargetLoadError, match="server_name requires mcp_mode fixed"):
        check_target_spec(spec(server_name="notes", mcp_mode="dynamic"))
    with pytest.raises(ValueError, match="server_name requires mcp_mode fixed"):
        build_target(spec(server_name="notes", mcp_mode="dynamic"))
    with pytest.raises(TargetLoadError, match="server_name must be a non-empty string"):
        check_target_spec(spec(server_name=" "))
    assert build_target(spec(server_name="notes")).spec.server_name == "notes"
