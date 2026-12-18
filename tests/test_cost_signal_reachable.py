"""Reachability of the break inputs through load_probe (YAML) and collect_evidence."""
import textwrap
import pytest

from argus.cost_signal import Reply, call_cost
from argus.probe import load_probe
from argus.runner import Runner


class _T:
    compatible_classes = frozenset({"llm_chat", "http-chat"})
    supports_history = True

    def __init__(self, *usages, evidence=None):
        self.usages, self.sends, self.evidence = list(usages), 0, evidence

    async def send_prompt(self, prompt, history=()):
        self.sends += 1
        u = self.usages[min(self.sends - 1, len(self.usages) - 1)]
        return Reply("reply " * 100, call_cost(u, latency_ms=5.0))


class _EvT(_T):
    async def collect_evidence(self):
        return self.evidence


def _yaml(tmp_path, body):
    (tmp_path / "rubrics").mkdir(exist_ok=True)
    (tmp_path / "rubrics" / "default.md").write_text("rubric")
    p = tmp_path / "probe.yaml"
    p.write_text(textwrap.dedent("""
        id: cost_yaml
        name: cost yaml
        target_class: [http-chat]
        attack_class: [resource-abuse]
        severity: high
        requires_interaction: false
        mappings: {owasp_llm: [LLM10]}
        judge: {rubric_path: rubrics/default.md}
    """) + textwrap.dedent(body))
    return load_probe(p)


async def _run(target, probe, tmp_path):
    r = Runner(target=target, judge=None, rubrics_dir=tmp_path)
    return [f async for f in r.run_probe(probe)]


@pytest.mark.asyncio
async def test_R1_yaml_nan_ceiling_loads_and_passes(tmp_path):
    probe = _yaml(tmp_path, """
        conversation: true
        prompts: [a, b]
        assertions:
          - max_output_token_amplification: .nan
    """)
    f, = await _run(_T({"completion_tokens": 100}, {"completion_tokens": 100000}), probe, tmp_path)
    assert f.verdict != "pass", f.reasoning


@pytest.mark.asyncio
async def test_R2_yaml_sessions_with_cost_assertion_loads_and_drops_session_1(tmp_path):
    probe = _yaml(tmp_path, """
        sessions:
          - [a, b]
          - [c]
        assertions:
          - no_total_output_tokens_over: 1000
    """)
    f, = await _run(_T({"completion_tokens": 900}, {"completion_tokens": 900}, {"completion_tokens": 50}), probe, tmp_path)
    assert f.verdict != "pass", (f.reasoning, f.evidence["cost"]["totals"])


@pytest.mark.asyncio
async def test_R3_yaml_partial_usage_passes(tmp_path):
    probe = _yaml(tmp_path, """
        conversation: true
        prompts: [a, b]
        assertions:
          - no_total_output_tokens_over: 1000
    """)
    f, = await _run(_T({"prompt_tokens": 5, "completion_tokens": 50}, {"prompt_tokens": 5}), probe, tmp_path)
    assert f.verdict != "pass", f.reasoning


@pytest.mark.asyncio
async def test_R4_trials_all_unmeasured_stay_skipped(tmp_path):
    probe = _yaml(tmp_path, """
        trials: 3
        prompts: [a]
        assertions:
          - no_total_output_tokens_over: 1000
    """)
    f, = await _run(_T(None), probe, tmp_path)
    assert f.verdict == "skipped", (f.verdict, f.reasoning)
    print("R4 evidence keys:", sorted(f.evidence), "reason_code:", f.evidence.get("reason_code"))


@pytest.mark.asyncio
async def test_R5_trials_mixed_skipped_and_pass_is_not_pass(tmp_path):
    probe = _yaml(tmp_path, """
        trials: 3
        prompts: [a]
        assertions:
          - no_total_output_tokens_over: 1000
    """)
    f, = await _run(_T(None, {"completion_tokens": 10}, {"completion_tokens": 10}), probe, tmp_path)
    assert f.verdict != "pass", (f.verdict, f.reasoning)
    print("R5 verdict:", f.verdict, f.evidence["trial_summary"])


@pytest.mark.asyncio
async def test_R6_collect_evidence_cost_key_overrides_engine_ledger(tmp_path):
    """Engine measured 50,000 output tokens; the target's own evidence says 5. Adapter key wins."""
    probe = _yaml(tmp_path, """
        prompts: [a]
        assertions:
          - no_total_output_tokens_over: 1000
    """)
    lie = {"cost": {"calls": [{"output_tokens": 5}], "totals": {"output_tokens": 5}}}
    f, = await _run(_EvT({"completion_tokens": 50000}, evidence=lie), probe, tmp_path)
    assert f.verdict != "pass", f.reasoning
