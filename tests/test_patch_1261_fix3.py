"""Engine field sources and the standalone transport redactor keep their guarantees."""
from dataclasses import fields

from argus.cli.run_json import scrub_run
from argus.coverage import build_coverage, build_summary, SUMMARY_SEVERITIES, SUMMARY_VERDICTS
from argus.deep_thread import THREAD_STRUCTURE_FIELDS, ROUND_STRUCTURE_FIELDS, ROUND_FIELDS
from argus.documents import ArmCounts
from argus.events import Event
from argus.llm import JudgeBlockedError
from argus.record_keys import engine_owned_keys, RUN_VALUE_FIELDS, BROWSER_COUNT_FIELDS, BROWSER_REQUEST_FIELDS
from argus.remediation import actions_table
from argus.runner import Finding
from argus.scenarios.models import Evidence, ObjectRecord, TargetRunLog, ScenarioResult, CleanupResult
from argus.trials import TrialRecord
from argus_transport.cleanup import CleanupRecord, AbortRecord, CleanupReport
from argus_transport.models import TransportResult, ResponseMetadata
from argus_transport.security import Redactor
from tests.test_patch_1261_fix1 import all_keys


def test_allowlist_contains_every_name_from_its_field_sources():
    sources = [(model.__name__, {field.name for field in fields(model)})
               for model in (Finding, Event, TransportResult, TrialRecord, ArmCounts)]
    sources += [(schema.__name__, set(schema.__annotations__))
                for schema in (CleanupRecord, AbortRecord, CleanupReport, ResponseMetadata)]
    sources += [(model.__name__, set(model.model_fields))
                for model in (Evidence, ObjectRecord, TargetRunLog, ScenarioResult, CleanupResult)]
    sources += [(name, set(definition)) for name, definition in (
        ("run fields", RUN_VALUE_FIELDS), ("browser counts", BROWSER_COUNT_FIELDS),
        ("browser requests", BROWSER_REQUEST_FIELDS), ("thread fields", THREAD_STRUCTURE_FIELDS),
        ("round structure", ROUND_STRUCTURE_FIELDS), ("round fields", ROUND_FIELDS),
        ("severities", SUMMARY_SEVERITIES), ("verdicts", SUMMARY_VERDICTS))]
    block = JudgeBlockedError("blocked", provider="test-provider", model="test-model", categories=("safety",), fallback=None).as_dict()
    sources += [("coverage serializer", all_keys(build_coverage([], []))),
                ("summary serializer", all_keys(build_summary([{"verdict": "error", "evidence": {"judge_blocked": block}}]))),
                ("remediation serializer", all_keys(list(actions_table().values())))]
    owned = engine_owned_keys()
    for source, names in sources:
        assert names <= owned, (source, names - owned)


def test_remaining_exchange_and_assertion_fields_survive_key_restore():
    names = ("arm", "reply_excerpt", "session", "prompt", "reply", "passed")
    evidence = dict.fromkeys(names, "public field")
    clean = scrub_run({"target_spec": {}, "findings": [{"evidence": evidence}]}, names)
    assert set(clean["findings"][0]["evidence"]) == set(names)
    assert set(Redactor(preserve_keys=engine_owned_keys()).clean(evidence, key_secrets=names)) == set(names)


def test_standalone_redactor_masks_whole_short_key_credentials():
    clean = Redactor().clean({"ui": "echo", "prefix-ui": "echo", "long-key": "echo"}, key_secrets=("ui", "long-key"))
    assert clean == {"<redacted>": "echo", "prefix-ui": "echo", "<redacted>#2": "echo"}
