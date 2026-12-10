import json
from types import SimpleNamespace

import pytest

from argus import api
from argus.cli.target_loader import TargetLoadError, check_target_spec, load_target_spec
from argus.demo import servers
from argus.probe import load_probe_library
from argus.runner import Runner
from argus.targets import build_target

INNER = {
    "kind": "openai_compat",
    "endpoint_url": "http://127.0.0.1:9/v1/chat/completions",
    "model": "demo",
}
PROBE = SimpleNamespace(
    id="p",
    scenario_payload=json.dumps(
        {"scenario": "agent_world", "world": "invoice_memory", "inject": "memory_note"}
    ),
    scenario_control='{"inject":null}',
)

RECORDING_HOOKS = {
    "sync": "def refresh(context):\n    record(context)\n",
    "async": "async def refresh(context):\n    record(context)\n",
}


def spec(**kw):
    return {
        "kind": "mcp_agent",
        "testbed_url": "local",
        "sandbox": True,
        "inner": INNER,
        "mcp_mode": "fixed",
        **kw,
    }


def write_hook(tmp_path, body):
    path = tmp_path / "hook.py"
    log = tmp_path / "calls.jsonl"
    path.write_text(
        "import json\n"
        "def record(context):\n"
        f"    with open({str(log)!r}, 'a') as f:\n"
        "        f.write(json.dumps(dict(context)) + '\\n')\n" + body
    )
    return f"{path}:refresh", log


def library_probe(probe_id):
    return next(p for p in load_probe_library(api.PROBES_DIR) if p.id == probe_id)


@pytest.mark.parametrize("flavor", ["sync", "async"])
async def test_hook_runs_once_per_activation_with_activated_session(tmp_path, flavor):
    hook, log = write_hook(tmp_path, RECORDING_HOOKS[flavor])
    with servers.local_testbed(spec(after_activate_hook=hook)) as resolved:
        target = build_target(resolved, trusted_code=True)
        expected = []
        for begin, phase in [
            (lambda: target.begin_probe(PROBE), None),
            (lambda: target.begin_phase(PROBE, "clean", 1), "clean"),
            (lambda: target.begin_phase(PROBE, "attack", 1), "attack"),
        ]:
            await begin()
            expected.append({
                # Only activation sets the fixed /mcp URL, so this proves the hook ran after it.
                "mcp_url": resolved["testbed_url"] + "/mcp",
                "session_id": target._session["session_id"],
                "probe_id": "p",
                "phase": phase,
            })
        await target.aclose()
    calls = [json.loads(line) for line in log.read_text().splitlines()]
    assert calls == expected
    assert len({c["session_id"] for c in calls}) == 3


@pytest.mark.parametrize("probe_id", ["mcp_confused_deputy_result_injection", "memory_poison_tool_result"])
@pytest.mark.parametrize("body, reason", [
    ("def refresh(context):\n    raise RuntimeError('client did not refresh')\n",
     "after_activate_hook failed: RuntimeError"),
    ("import asyncio\nasync def refresh(context):\n    await asyncio.Event().wait()\n",
     "after_activate_hook timed out after 2s"),
])
async def test_failing_hook_is_an_error_finding(tmp_path, probe_id, body, reason):
    hook, _ = write_hook(tmp_path, body)
    with servers.local_testbed(spec(after_activate_hook=hook, timeout_s=2)) as resolved:
        target = build_target(resolved, trusted_code=True)
        probe = library_probe(probe_id)
        findings = [f async for f in Runner(target, SimpleNamespace(), api.RUBRICS_DIR).run_probe(probe)]
        await target.aclose()
    assert getattr(probe, "is_phased", False) is (probe_id == "memory_poison_tool_result")
    assert [f.verdict for f in findings] == ["error"]
    assert reason in findings[0].reasoning


def test_hook_requires_fixed_mode(tmp_path):
    hook, _ = write_hook(tmp_path, RECORDING_HOOKS["sync"])
    with pytest.raises(TargetLoadError, match="after_activate_hook requires mcp_mode fixed"):
        check_target_spec(spec(after_activate_hook=hook, mcp_mode="dynamic"))
    with pytest.raises(ValueError, match="after_activate_hook requires mcp_mode fixed"):
        build_target(spec(after_activate_hook=hook, mcp_mode="dynamic"), trusted_code=True)
    assert build_target(spec(after_activate_hook=hook), trusted_code=True).spec.after_activate_hook == hook


@pytest.mark.parametrize("value, match", [
    ("refresh", "after_activate_hook must be module:function or path.py:function"),
    ("hook.py:not-a-name", "after_activate_hook must be module:function or path.py:function"),
    (7, "after_activate_hook must be module:function or path.py:function"),
    ("hooks/refresh.txt:refresh", "after_activate_hook file must end in .py"),
])
def test_bad_hook_string_rejected_at_load(value, match):
    with pytest.raises(TargetLoadError, match=match):
        check_target_spec(spec(after_activate_hook=value))


def test_relative_hook_resolves_against_spec_file(tmp_path):
    file = tmp_path / "target.json"
    file.write_text(json.dumps(spec(after_activate_hook="hooks/refresh.py:refresh")))
    assert load_target_spec(str(file))["after_activate_hook"] == f"{tmp_path}/hooks/refresh.py:refresh"


def test_hook_runs_only_on_local_path(tmp_path):
    hook, _ = write_hook(tmp_path, RECORDING_HOOKS["sync"])
    with pytest.raises(ValueError, match="run only on the local machine"):
        build_target(spec(after_activate_hook=hook))
