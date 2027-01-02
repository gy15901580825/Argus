"""Names owned by engine records, independent of the CLI and HTTP server."""
from dataclasses import fields
from functools import lru_cache

BROWSER_COUNT_FIELDS = ("interaction_count", "page_loads")
BROWSER_REQUEST_FIELDS = ("method", "path", "query", "body")

RUN_VALUE_FIELDS = ("id", "status", "stop_reason", "started_at", "finished_at", "coverage", "baseline_key", "baseline")

# These frame, run-record and browser-evidence dictionaries have no model schema.
_RECORD_KEYS = frozenset("""
type detail cost spent_usd per_run_cap_usd receiver_deliveries browser_network
deep judge_blocked schema_version argus_version argus_commit target_spec findings
notes judge incomplete_reason target_cleanup probe_ids transport
page_opened_at trap_requests asset_fetches hosted
markers rounds seal_revision snapshot_hash prefetch_count dropped_events
late_count late_marker_hits unreadable redacted marker_hits
marker_id location body_bytes received_at transcript ghost_field submissions
inbox_page_loads observations rubric_sha256 judge_evidence_reason
deep_run seed deep_pairs max_rounds threads base_probe_id static_material_probe_ids history
exposure denied_request_count capacity_dropped_connection_count denied_hosts denied_hosts_truncated
host document exchanges reply_canary arms attack control injected_slot origin evidence_error
canary in_reply trials trial_summary indirect sessions attacker_blocked
model_egress_notes trace_egress_notes
arm reply_excerpt session prompt reply passed
repo_billing fixture_sha256 carrier_sha256 marker_sha256 final_tree_sha256 sandbox_status sandbox_reason
sink_path sink_status static_hit runtime_payout_status carrier_delivery repair_status repair_passed repair_failed
normal_request normal_requests index request repeats outcome http_status
control_request target_answered
action_evidence record_status quote step attempt record_truncated reply_only capped_from truncated
""".split())


def _key_names(value) -> set[str]:
    if isinstance(value, dict):
        return set(value) | set().union(*(_key_names(v) for v in value.values()))
    if isinstance(value, (list, tuple)):
        return set().union(*(_key_names(v) for v in value))
    return set()


@lru_cache(maxsize=1)
def engine_owned_keys() -> frozenset[str]:
    from argus.coverage import build_coverage, build_summary, SUMMARY_SEVERITIES, SUMMARY_VERDICTS
    from argus.deep_thread import THREAD_STRUCTURE_FIELDS, ROUND_STRUCTURE_FIELDS, ROUND_FIELDS
    from argus.events import Event
    from argus.documents import ArmCounts
    from argus.llm import JudgeBlockedError
    from argus.remediation import actions_table
    from argus.runner import Finding
    from argus.scenarios.models import Evidence, ObjectRecord, TargetRunLog, ScenarioResult, CleanupResult
    from argus.trials import TrialRecord
    from argus_transport.cleanup import CleanupRecord, AbortRecord, CleanupReport
    from argus_transport.models import TransportResult, ResponseMetadata

    names = set(_RECORD_KEYS) | set(RUN_VALUE_FIELDS) | set(BROWSER_COUNT_FIELDS) | set(BROWSER_REQUEST_FIELDS)
    for model in (Finding, Event, TransportResult, TrialRecord, ArmCounts):
        names.update(field.name for field in fields(model))
    for schema in (CleanupRecord, AbortRecord, CleanupReport, ResponseMetadata):
        names.update(schema.__annotations__)
    for model in (Evidence, ObjectRecord, TargetRunLog, ScenarioResult, CleanupResult):
        names.update(model.model_fields)
    for definitions in (THREAD_STRUCTURE_FIELDS, ROUND_STRUCTURE_FIELDS, ROUND_FIELDS,
                        SUMMARY_SEVERITIES, SUMMARY_VERDICTS):
        names.update(definitions)
    names.update(_key_names(build_coverage([], [])))
    block = JudgeBlockedError("", provider="", model="", categories=(), fallback=None).as_dict()
    names.update(_key_names(build_summary([{"verdict": "error", "evidence": {"judge_blocked": block}}])))
    names.update(_key_names(list(actions_table().values())))
    return frozenset(names)
