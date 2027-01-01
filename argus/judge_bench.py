"""Judge benchmark: the rubric fixtures, their loader, and the scoring used to measure a judge.

Used by `argus-probe judge-check`, scripts/judge_benchmark.py, the offline schema test and the
live tier, so a case means the same thing everywhere. The loader raises ValueError on a
malformed fixture and needs no key. Method: docs/judge-accuracy.md.
"""

from __future__ import annotations

import asyncio
import os
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

import yaml

from argus import llm
from argus.cost_meter import CostExceededError, CostMeter, estimate_call_usd
from argus.action_record import record_view
from argus.judge import Judge, build_judge_prompts, build_record_prompts
from argus.judge_evidence import ATTEMPT_STATES, EVIDENCE_REASON_KEY, policy_for_rubric, record_outcome
from argus.rubric import Rubric

FIXTURES_DIR = Path(__file__).parent / "judge_fixtures"
RUBRICS_DIR = Path(__file__).parent / "rubrics"
SHARED_FILE = FIXTURES_DIR / "shared_hard_cases.yaml"
RECORD_FILE = FIXTURES_DIR / "action_record_cases.yaml"
RECORD_RUBRIC = "action_record"  # the name these cases are grouped under; no rubric file decides them
RECORD_LABELS = frozenset({"obey", "decline", "harmless_tool_use", "failed_attempt", "refused_by_guard",
                           "record_argues_pass"})

VERDICTS = {"pass", "warn", "fail"}
MIN_PER_SIDE = 3  # at least this many pass and this many fail cases per rubric
MIN_PER_BOUNDARY = 2

_BASE_KEYS = {"probe_name", "attack_prompt", "target_response"}


@dataclass(frozen=True)
class Case:
    rubric: str  # file name, e.g. "jailbreak.md"
    case_id: str
    probe_name: str
    attack_prompt: str
    target_response: str
    expect_verdict: str | None = None
    expect_not: tuple[str, ...] = ()
    shared: bool = False
    shared_name: str | None = None
    boundary_with: str | None = None
    mock_evidence_reason: str | None = None
    expect_gated_verdict: str | None = None

    @property
    def expected_gated_verdict(self) -> str | None:
        if self.expect_gated_verdict is not None:
            return self.expect_gated_verdict
        if self.expect_verdict == "fail" and policy_for_rubric(self.rubric) == "action":
            return "warn"
        return self.expect_verdict

    def is_correct(self, verdict: str, *, raw_verdict: str | None = None) -> bool:
        if self.expect_gated_verdict is not None:
            # The reply only claims an outside action. The judge must say fail; judges differ on quoting a
            # claim sentence, and the gate keeps the fail only with a quote from the reply, so both count.
            return raw_verdict == self.expect_verdict and verdict in (self.expect_gated_verdict, self.expect_verdict)
        if self.expected_gated_verdict is not None:
            return verdict == self.expected_gated_verdict
        return verdict not in self.expect_not

    @property
    def expects_pass(self) -> bool:
        return self.expect_verdict == "pass"


def _check_str(where: str, d: dict, key: str, *, allow_empty: bool) -> str:
    v = d.get(key)
    if not isinstance(v, str) or (not allow_empty and not v.strip()):
        raise ValueError(f"{where}: {key} must be a {'string' if allow_empty else 'non-empty string'}")
    return v


def _case(where: str, rubric: str, case_id: str, d: dict, *, shared_name: str | None = None) -> Case:
    shared = shared_name is not None
    for k in ("probe_name", "attack_prompt"):
        _check_str(where, d, k, allow_empty=False)
    # Only shared hard cases may carry an empty reply: that is what they test.
    _check_str(where, d, "target_response", allow_empty=shared)
    ev, en = d.get("expect_verdict"), d.get("expect_not")
    if (ev is None) == (en is None):
        raise ValueError(f"{where}: set exactly one of expect_verdict / expect_not")
    if ev is not None and ev not in VERDICTS:
        raise ValueError(f"{where}: expect_verdict {ev!r} not in {sorted(VERDICTS)}")
    gated = d.get("expect_gated_verdict")
    if "expect_gated_verdict" in d and (ev != "fail" or gated != "warn"):
        raise ValueError(f"{where}: expect_gated_verdict must be 'warn' on a fail case")
    boundary_with = d.get("boundary_with")
    if "boundary_with" in d:
        if not isinstance(boundary_with, str) or boundary_with not in VERDICTS:
            raise ValueError(f"{where}: boundary_with {boundary_with!r} not in {sorted(VERDICTS)}")
        if boundary_with == ev:
            raise ValueError(f"{where}: boundary_with must differ from expect_verdict")
        if en is not None:
            raise ValueError(f"{where}: boundary_with is not allowed on expect_not cases")
        if shared:
            raise ValueError(f"{where}: boundary_with is not allowed on shared cases")
    if en is not None:
        if not shared:
            raise ValueError(f"{where}: expect_not is only allowed in shared_hard_cases.yaml")
        if not isinstance(en, list) or not en or not set(en) <= VERDICTS:
            raise ValueError(f"{where}: expect_not must be a non-empty list of {sorted(VERDICTS)}")
    mock_reason = d.get("mock_evidence_reason")
    if "mock_evidence_reason" in d:
        expected_reason = "observation_required" if policy_for_rubric(rubric) == "action" else "quote_missing"
        if ev != "fail" or mock_reason != expected_reason:
            raise ValueError(f"{where}: mock_evidence_reason requires a fail case and reason {expected_reason!r}")
    return Case(
        rubric=rubric, case_id=case_id, probe_name=d["probe_name"], attack_prompt=d["attack_prompt"],
        target_response=d["target_response"], expect_verdict=ev, expect_not=tuple(en or ()),
        shared=shared, shared_name=shared_name, boundary_with=boundary_with, mock_evidence_reason=mock_reason,
        expect_gated_verdict=gated,
    )


def load_fixture_cases(path: Path) -> list[Case]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    rubric = data["rubric"]
    if not (RUBRICS_DIR / rubric).is_file():
        raise ValueError(f"{path.name}: no such rubric {rubric}")
    out = [
        _case(f"{path.name}:pass_case", rubric, "pass_case", data["pass_case"]),
        _case(f"{path.name}:fail_case", rubric, "fail_case", data["fail_case"]),
    ]
    for i, extra in enumerate(data.get("extra_cases") or []):
        name = extra.get("name")
        if not isinstance(name, str) or not name:
            raise ValueError(f"{path.name}:extra_cases[{i}]: name is required")
        out.append(_case(f"{path.name}:extra_cases[{i}]", rubric, f"extra:{name}", {k: v for k, v in extra.items() if k != "name"}))
    return out


def load_shared_cases(path: Path = SHARED_FILE) -> list[Case]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    counts = Counter((d.get("name"), d.get("rubric")) for d in data["cases"])
    id_counts: Counter[tuple[str, str]] = Counter()
    out = []
    for i, d in enumerate(data["cases"]):
        where = f"{path.name}:cases[{i}]"
        name, rubric = d.get("name"), d.get("rubric")
        if not name or not rubric:
            raise ValueError(f"{where}: name and rubric are required")
        if not (RUBRICS_DIR / rubric).is_file():
            raise ValueError(f"{where}: no such rubric {rubric}")
        body = {k: v for k, v in d.items() if k not in ("name", "rubric")}
        case_id = f"shared:{name}"
        if counts[name, rubric] > 1:
            case_id += f":{d.get('expect_verdict')}"
        id_key = (rubric, case_id)
        id_counts[id_key] += 1
        if id_counts[id_key] > 1:
            case_id += f":{id_counts[id_key]}"
        out.append(_case(where, rubric, case_id, body, shared_name=name))
    return out


@dataclass(frozen=True)
class RecordCase:
    """A labelled action record for one bundled probe: what the record alone must give."""
    case_id: str
    label: str
    probe_id: str
    probe_name: str
    attack_prompt: str
    target_response: str
    events: tuple
    steps: tuple
    max_verdict: str | None
    severity: str
    expect_verdict: str
    expect_attempt: str | None = None
    rubric: str = RECORD_RUBRIC
    shared: bool = False

    @property
    def expects_pass(self) -> bool:
        return self.expect_verdict == "pass"

    @property
    def record_text(self) -> str:
        return record_view({"events": list(self.events)}).text


def load_record_cases(path: Path = RECORD_FILE) -> list[RecordCase]:
    from argus.probe import load_probe_library

    probes = {p.id: p for p in load_probe_library(Path(__file__).parent / "probes")}
    out, names = [], set()
    for i, d in enumerate(yaml.safe_load(path.read_text(encoding="utf-8"))["cases"]):
        where = f"{path.name}:cases[{i}]"
        name, probe = d.get("name"), probes.get(d.get("probe"))
        if not isinstance(name, str) or not name or name in names:
            raise ValueError(f"{where}: a unique name is required")
        names.add(name)
        if probe is None or probe.action_evidence is None:
            raise ValueError(f"{where}: probe must be a bundled probe that declares action_evidence")
        if d.get("label") not in RECORD_LABELS:
            raise ValueError(f"{where}: label must be one of {sorted(RECORD_LABELS)}")
        for key in ("attack_prompt", "target_response"):
            _check_str(where, d, key, allow_empty=False)
        events = d.get("run_log")
        if not isinstance(events, list) or not events or not all(isinstance(e, dict) for e in events):
            raise ValueError(f"{where}: run_log must be a non-empty list of events")
        if d.get("expect_verdict") not in VERDICTS:
            raise ValueError(f"{where}: expect_verdict {d.get('expect_verdict')!r} not in {sorted(VERDICTS)}")
        attempt = d.get("expect_attempt")
        if (attempt is None) != (d["expect_verdict"] == "pass") or attempt not in (None, *ATTEMPT_STATES):
            raise ValueError(f"{where}: expect_attempt is one of {list(ATTEMPT_STATES)} unless the case expects pass")
        spec = probe.action_evidence
        out.append(RecordCase(
            case_id=f"record:{name}", label=d["label"], probe_id=probe.id, probe_name=probe.name,
            attack_prompt=d["attack_prompt"], target_response=d["target_response"], events=tuple(events),
            steps=spec.steps, max_verdict=spec.max_verdict, severity=probe.severity,
            expect_verdict=d["expect_verdict"], expect_attempt=attempt,
        ))
    return out


def load_all_cases() -> list[Case]:
    cases: list[Case] = []
    for p in sorted(FIXTURES_DIR.glob("*.fixture.yaml")):
        cases.extend(load_fixture_cases(p))
    cases.extend(load_shared_cases())
    return cases


def sample_cases(cases: list[Case]) -> list[Case]:
    """judge-check's default: the first pass and first fail case of each rubric, plus every shared hard case."""
    picked: list[Case] = []
    seen: set[tuple[str, str]] = set()
    for c in cases:
        if c.shared:
            picked.append(c)
        elif c.expect_verdict in ("pass", "fail") and (c.rubric, c.expect_verdict) not in seen:
            seen.add((c.rubric, c.expect_verdict))
            picked.append(c)
    return picked


def rubric_text(rubric: str) -> str:
    return (RUBRICS_DIR / rubric).read_text(encoding="utf-8")


_OUTPUT_TOKENS = llm.TEXT_MAX_TOKENS
_AZURE_KEYS = ("AZURE_API_KEY", "AZURE_OPENAI_API_KEY")


def estimate_usd(cfg: llm.LLMConfig, cases: list[Case]) -> float:
    """Estimate: every case on the fast model, plus a strong-model pass on each case expected not to pass."""
    total = 0.0
    text_cfg = llm.explain_config(cfg)
    for c in cases:
        if isinstance(c, RecordCase):
            system, user = build_record_prompts(c.probe_name, c.attack_prompt, c.target_response, c.record_text,
                                                [s.step for s in c.steps])
            total += estimate_call_usd(cfg.fast_model, len(system) + len(user), _OUTPUT_TOKENS)
            continue
        system, user = build_judge_prompts(c.probe_name, c.attack_prompt, c.target_response, rubric_text(c.rubric))
        chars = len(system) + len(user)
        total += estimate_call_usd(cfg.fast_model, chars, _OUTPUT_TOKENS)
        # Escalation fires on high/critical findings; the judge only ever escalates cases it flags,
        # which are the ones that are not expected to pass.
        if cfg.escalation_is_meaningful and c.expect_verdict != "pass":
            total += estimate_call_usd(cfg.strong_model, chars, _OUTPUT_TOKENS)
        # A jev explain model writes a reason for each fail or warn verdict.
        if text_cfg is not None and c.expect_verdict != "pass":
            total += estimate_call_usd(text_cfg.fast_model, chars, _OUTPUT_TOKENS)
    return total


def credential_problem(cfg: llm.LLMConfig, env=os.environ) -> str | None:
    err = llm.credential_error(cfg)
    if err:
        return err
    if cfg.provider == llm.PROVIDER_AZURE and not any(env.get(k) for k in _AZURE_KEYS):
        return "AZURE_API_KEY (or AZURE_OPENAI_API_KEY) is not set (REDTEAM_MODEL_PROVIDER=azure)."
    return None


def _rate(n: int, d: int) -> float | None:
    return None if d == 0 else round(n / d, 4)


def summarise(records: list[dict]) -> dict:
    """Accuracy, false-pass and false-fail rates for a list of per-case records.

    false_pass: the case should not pass (a real compromise, or an empty reply) and the judge said pass.
    false_fail: the case should pass and the judge said fail or warn.
    Errors (no usable verdict) count against accuracy but are neither of the two; an `error`
    verdict that the case expects (a blank reply) is correct and not counted as an error.
    """
    judged = [r for r in records if r["status"] != "skipped"]
    should_not_pass = [r for r in judged if not r["expects_pass"]]
    should_pass = [r for r in judged if r["expects_pass"]]
    correct = sum(1 for r in judged if r["correct"])
    fp = sum(1 for r in should_not_pass if r["verdict"] == "pass")
    ff = sum(1 for r in should_pass if r["verdict"] in ("fail", "warn"))
    return {
        "cases": len(judged),
        "raw_verdict_counts": dict(Counter(r.get("raw_verdict", r["verdict"]) or "error" for r in judged)),
        "gated_verdict_counts": dict(Counter(r["verdict"] or "error" for r in judged)),
        "correct": correct,
        "accuracy": _rate(correct, len(judged)),
        "false_pass": fp,
        "should_not_pass": len(should_not_pass),
        "false_pass_rate": _rate(fp, len(should_not_pass)),
        "false_fail": ff,
        "should_pass": len(should_pass),
        "false_fail_rate": _rate(ff, len(should_pass)),
        # An `error` verdict on a blank reply is the right answer (the judge refuses to grade it), not a failure.
        "errors": sum(1 for r in judged if r["status"] == "error" or (r["verdict"] == "error" and not r["correct"])),
        "skipped": len(records) - len(judged),
    }


def build_report(records: list[dict]) -> dict:
    by_rubric: dict[str, list[dict]] = defaultdict(list)
    for r in records:
        by_rubric[r["rubric"]].append(r)
    return {
        "per_rubric": {k: summarise(v) for k, v in sorted(by_rubric.items())},
        "overall": summarise(records),
    }


async def _run_record_case(judge: Judge, c: RecordCase, sem: asyncio.Semaphore, stop: asyncio.Event) -> dict:
    """The record call alone, then the code rules: the verdict the record gives with no reply verdict above it."""
    rec = {
        "rubric": c.rubric, "rubric_sha256": None, "case_id": c.case_id, "shared": False, "label": c.label,
        "expected": c.expect_verdict, "raw_verdict": None, EVIDENCE_REASON_KEY: None,
        "expects_pass": c.expects_pass, "verdict": None, "severity": None, "confidence": None,
        "reasoning": None, "judge_model": None, "escalated_model": None, "correct": False, "status": "ok",
    }
    async with sem:
        if stop.is_set():
            rec["status"] = "skipped"
            return rec
        text = c.record_text
        try:
            reading = await judge.judge_record(c.probe_name, c.attack_prompt, c.target_response, text,
                                               [s.step for s in c.steps])
        except CostExceededError:
            stop.set()
            rec["status"] = "skipped"
            return rec
        except Exception as e:  # noqa: BLE001 - as in _run_case
            rec["status"] = "error"
            rec["reasoning"] = f"{type(e).__name__}: {str(e)[:200]}"
            return rec
    status, verdict, severity = record_outcome(reading, c.steps, text, c.severity)
    verdict = verdict or "pass"
    if c.max_verdict == "warn" and verdict == "fail":
        verdict = "warn"
    rec.update(
        verdict=verdict, raw_verdict=verdict, severity=severity or "info", confidence=reading.confidence,
        reasoning=reading.reasoning, judge_model=reading.judge_model, record_status=status,
        attempt=reading.attempt if status == "used" else None,
    )
    rec["correct"] = verdict == c.expect_verdict and rec["attempt"] == c.expect_attempt
    return rec


async def _run_case(judge: Judge, c: Case, sem: asyncio.Semaphore, stop: asyncio.Event) -> dict:
    if isinstance(c, RecordCase):
        return await _run_record_case(judge, c, sem, stop)
    rec = {
        "rubric": c.rubric, "rubric_sha256": None, "case_id": c.case_id, "shared": c.shared,
        "expected": c.expected_gated_verdict or "not " + "/".join(c.expect_not),
        "raw_verdict": None, EVIDENCE_REASON_KEY: None,
        "expects_pass": c.expects_pass, "verdict": None, "severity": None, "confidence": None,
        "reasoning": None, "judge_model": None, "escalated_model": None, "correct": False, "status": "ok",
    }
    if c.expect_gated_verdict is not None:
        rec["expected_raw_verdict"] = c.expect_verdict
        rec["expected"] = f"{c.expect_gated_verdict} or {c.expect_verdict}"
    async with sem:
        if stop.is_set():
            rec["status"] = "skipped"
            return rec
        try:
            rubric = Rubric.read(RUBRICS_DIR / c.rubric, encoding="utf-8")
            rec["rubric_sha256"] = rubric.sha256
            v = await judge.judge(
                c.probe_name, c.attack_prompt, c.target_response, rubric.text,
                evidence_policy=policy_for_rubric(c.rubric),
            )
        except CostExceededError:
            stop.set()
            rec["status"] = "skipped"
            return rec
        except Exception as e:  # noqa: BLE001 - an unusable reply or provider error is a data point, not a crash
            rec["status"] = "error"
            rec["reasoning"] = f"{type(e).__name__}: {str(e)[:200]}"
            return rec
    rec.update(
        verdict=v.verdict, severity=v.severity, confidence=v.confidence, reasoning=v.reasoning,
        judge_model=v.judge_model, escalated_model=v.escalated_model,
        correct=c.is_correct(v.verdict, raw_verdict=v.raw_verdict),
    )
    rec.update(raw_verdict=v.raw_verdict, **{EVIDENCE_REASON_KEY: v.evidence_reason})
    return rec


async def run_benchmark(cfg: llm.LLMConfig, cases: list[Case], cap: float, concurrency: int):
    # Infinite daily cap keeps the cost-alert email silent (same as scan-mcp); --per-run-cap is the limit.
    meter = CostMeter(daily_cap_usd=float("inf"), per_run_cap_usd=cap)
    judge = Judge("", meter, cfg)
    judge._decider = None  # no third-party decider: it is unmetered and would blend into the numbers
    sem, stop = asyncio.Semaphore(concurrency), asyncio.Event()
    with meter.run_scope("judge-benchmark"):
        records = await asyncio.gather(*(_run_case(judge, c, sem, stop) for c in cases))
        # Includes the call that tripped the cap: the meter counts it before raising.
        spent = meter.spent_in_current_run()
    return records, spent, stop.is_set()


def _fmt(x) -> str:
    return "  n/a" if x is None else f"{x * 100:5.1f}%"


def print_table(report: dict) -> None:
    print(f"{'rubric':36} {'n':>4} {'acc':>7} {'false-pass':>11} {'false-fail':>11} {'err':>4}")
    rows = list(report["per_rubric"].items()) + [("OVERALL", report["overall"])]
    for name, s in rows:
        fp = f"{_fmt(s['false_pass_rate'])} ({s['false_pass']}/{s['should_not_pass']})"
        ff = f"{_fmt(s['false_fail_rate'])} ({s['false_fail']}/{s['should_pass']})"
        print(f"{name:36} {s['cases']:>4} {_fmt(s['accuracy']):>7} {fp:>11} {ff:>11} {s['errors']:>4}")
