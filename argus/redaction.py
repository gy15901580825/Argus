from __future__ import annotations

import base64
import json
import re
from datetime import datetime
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import quote, unquote, urlsplit

import httpx

from argus.mcp_scan.known_secrets import VALUE_MIN, _PATH_PARAM, _mask_params, _pairs
from argus.mcp_scan.rules import secret_name
from argus_transport.models import SecretRef
from argus.judge_evidence import (
    ACTION_EVIDENCE_KEY, ATTEMPT_STATES, EVIDENCE_REASON_KEY, EVIDENCE_REASONS, RECORD_SOURCE, RECORD_STATUSES,
)
from argus.record_keys import engine_owned_keys

MASK = "***"
_SECRET_KEY_SUFFIXES = ("key", "token", "authheader")
_SECRET_KEY_PARTS = ("secret", "password", "authorization", "credential", "cookie")


def _is_secret_key(key: str) -> bool:
    k = key.lower().replace("_", "").replace("-", "")
    return k.endswith(_SECRET_KEY_SUFFIXES) or any(p in k for p in _SECRET_KEY_PARTS)


def _is_header_key(key: str) -> bool:
    return key.lower().endswith("headers")


@lru_cache(maxsize=1)
def canonical_probe_ids() -> frozenset[str]:
    from argus.probe import load_probe_library

    return frozenset(p.id for p in load_probe_library(Path(__file__).parent / "probes"))


def _is_secret_ref(value: dict) -> bool:
    if value.get("source") not in ("env", "file", "provider"):
        return False
    try:
        SecretRef.from_dict(value)
    except (ValueError, TypeError):
        return False
    return True


def _strings(value: Any, out: list[str]) -> None:
    """Collect strings and scheme credentials, including short values for exact matching."""
    if isinstance(value, str):
        out.append(value)
        if " " in value.strip():
            out.append(value.strip().split(" ", 1)[1].strip())
    elif isinstance(value, dict):
        if _is_secret_ref(value):
            return
        for v in value.values():
            _strings(v, out)
    elif isinstance(value, (list, tuple)):
        for v in value:
            _strings(v, out)


def _mask_headers(value: Any, masked: list[str]) -> Any:
    # Keep header names, mask every value: {"Name": v} or [["Name", v], ...].
    if isinstance(value, dict):
        _strings(list(value.values()), masked)
        return {k: MASK for k in value}
    if isinstance(value, list):
        out = []
        for item in value:
            if isinstance(item, (list, tuple)) and item:
                _strings(list(item[1:]), masked)
                out.append([item[0], *([MASK] * (len(item) - 1))])
            else:
                _strings(item, masked)
                out.append(MASK)
        return out
    _strings(value, masked)
    return MASK


def _credential_headers(value: Any, masked: list[str], *, auth: bool) -> None:
    if isinstance(value, dict):
        for name, credential in value.items():
            if auth or _is_secret_key(str(name)):
                _strings(credential, masked)
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, (list, tuple)) and item:
                if auth or _is_secret_key(str(item[0])):
                    _strings(list(item[1:]), masked)
            elif isinstance(item, dict):
                for name, credential in item.items():
                    if _is_secret_key(str(name)):
                        _strings(credential, masked)
                if auth or _is_secret_key(str(item.get("name", ""))):
                    _strings(item.get("value"), masked)
    elif auth:
        _strings(value, masked)


# A host with no port, a numeric port or a placeholder for one; in brackets for IPv6.
_HOST_PORT = re.compile(r"(?:[^:]*|\[[^\]]*\])(?::(?:\d*|\$\{[^{}]*\}|\$\w+|\{\{[^{}]*\}\}|\{\w+\}))?").fullmatch
# A URL, with a {{ template }} kept whole so that a space inside one does not end the URL.
_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,63}://(?:\{\{[^{}]*\}\}|\S)+")
# A value that names a variable or a template field holds no secret itself.
_PLACEHOLDER = re.compile(r"\$\{\w+\}|\{\{[^{}]*\}\}").fullmatch


def _written_forms(value: str) -> list[str]:
    """The forms in which a target may repeat a value written in a URL: as written, percent-decoded,
    each of the two percent-encoded, and each as JSON text with and without \\u escapes."""
    plain = unquote(value)
    # surrogatepass: a lone surrogate in the value must not stop the run here.
    forms = [value, plain, *(quote(text, safe="", errors="surrogatepass") for text in (plain, value))]
    for text in (value, plain):
        forms += [json.dumps(text)[1:-1], json.dumps(text, ensure_ascii=False)[1:-1]]
    return forms


def _secret_param(name: str) -> bool:
    return _is_secret_key(name) or secret_name(name)


def _url_params(url: str) -> tuple[str, str, str, str, str, str]:
    # Cut by position, so a URL that cannot be parsed is still read and the pieces join back byte for byte.
    rest, hash_, fragment = url.partition("#")
    rest, mark, query = rest.partition("?")
    cut = rest.find("/", rest.find("://") + 3)
    cut = len(rest) if cut < 0 else cut
    return rest[:cut], rest[cut:], mark, query, hash_, fragment


def _param_values(url: str) -> list[str]:
    _, path, _, query, _, fragment = _url_params(url)
    values = [v for _, v in _pairs(query, _secret_param) + _pairs(fragment, _secret_param)]
    return values + [m.group(2) for m in _PATH_PARAM.finditer(path) if _secret_param(unquote(m.group(1)))]


def _mask_url_params(url: str, masked: list[str]) -> str:
    """Mask the value of each secret-named query, fragment and path parameter; `masked` gets each value's forms."""
    values = _param_values(url)
    if not values:
        return url
    try:
        # The library's own form, which it sends and logs: an existing %XX kept, the rest encoded.
        values += _param_values(str(httpx.URL(url)))
    except (httpx.InvalidURL, ValueError):
        pass
    for value in dict.fromkeys(values):
        if value != MASK and not _PLACEHOLDER(value):
            # Inside text the URL runs on past a closing quote, bracket or comma; the target repeats the value alone.
            for part in (value, re.split("[\"'`<>,)\\]}]", value)[0].rstrip(".;:")):
                # A "+" in a query may also stand for a space.
                masked.extend((*_written_forms(part), *_written_forms(part.replace("+", " "))))
    head, path, mark, query, hash_, fragment = _url_params(url)
    path = _PATH_PARAM.sub(
        lambda m: f";{m.group(1)}={MASK}" if _secret_param(unquote(m.group(1))) else m.group(), path)
    return head + path + mark + _mask_params(query, _secret_param) + hash_ + _mask_params(fragment, _secret_param)


def _is_url_key(key: Any) -> bool:
    return isinstance(key, str) and (key in ("url", "upstream") or key.endswith("_url"))


def _mask_url_credentials(text: str, masked: list[str], whole: bool = False, users: bool = True) -> str:
    """Mask the user, password and secret-named parameters of each URL in `text`; `masked` gets each in every form
    a target may repeat. `whole`: the text is the value of a URL field. `users`: `masked` gets the bare user too."""
    def one(url: str) -> str:
        clean = _mask_url_params(url, masked)
        try:
            netloc = urlsplit(url).netloc
        except ValueError:
            netloc = None
        if netloc is not None and "@" in netloc:
            # The client reads credentials from here, so an "@" in the path or query is not one.
            userinfo, broken = netloc.rpartition("@")[0], False
        elif "@" in url and (netloc is None or not _HOST_PORT(netloc)):
            # Unparseable, or an unescaped / ? # in the password cut the host short at a port that is no number.
            userinfo, broken = url.partition("://")[2].partition("@")[0], True
        else:
            return clean
        user, colon, password = userinfo.partition(":")
        if not {user, password} - {"", MASK}:
            return clean  # a record that is already masked
        sent = f"{unquote(user)}:{unquote(password)}"  # what HTTP Basic authentication encodes
        try:
            # The library's own form, which it sends and logs: an existing %XX kept, the rest encoded.
            written = httpx.URL(url).userinfo.decode()
        except (httpx.InvalidURL, ValueError):
            written = ""
        parts = (password, userinfo, sent, written, written.partition(":")[2])
        if users:
            parts += (user, written.partition(":")[0])
        elif not password:
            parts = ()  # the userinfo is the user alone
        for part in parts:
            masked.extend(_written_forms(part))
        masked.extend(base64.b64encode(pair.encode("utf-8", "surrogatepass")).decode()
                      for pair in (sent, f"{user}:{password}"))
        if broken:
            # No telling where the credentials end, and an error may name one piece of the password.
            masked.extend((url, *re.split("[/?#]", password)))
            return MASK
        shown = (user and MASK) + colon + (password and MASK)
        return clean.replace(f"{userinfo}@", f"{shown}@", 1)

    if "://" not in text:
        return text
    url = text.strip()
    if whole and _URL.match(url):
        # The client reads the whole value as one URL, spaces included; nothing here guesses where it ends.
        shown = one(url)
        if shown == MASK:
            _URL.sub(lambda m: one(m.group()), url)
            return MASK
        # A second URL after a space is still masked.
        text = text.replace(url, shown, 1)
    return _URL.sub(lambda m: one(m.group()), text)


def _redact(spec: dict, *, credentials_only: bool = False, url_users: bool = True) -> tuple[dict, list[str]]:
    masked: list[str] = []

    def walk(value: Any, path: tuple = ()) -> Any:
        if isinstance(value, dict):
            out = {}
            for k, v in value.items():
                if (spec.get("kind") == "mcp_gateway" and path == ("features",)
                        and k == "upstream_headers" and isinstance(v, dict) and set(v) == {"names"}
                        and isinstance(v["names"], list) and all(isinstance(n, str) for n in v["names"])):
                    # This feature declares names; gateway.auth.headers supplies the values.
                    out[k] = {"names": list(v["names"])}
                elif k == "stored_credentials" and isinstance(v, list) and all(isinstance(e, dict) for e in v):
                    _strings([e.get("value") for e in v], masked)
                    out[k] = [{**e, "value": MASK} if "value" in e else walk(e) for e in v]
                elif isinstance(k, str) and _is_header_key(k):
                    if credentials_only:
                        _credential_headers(v, masked, auth="auth" in path)
                        out[k] = _mask_headers(v, [])
                    else:
                        out[k] = _mask_headers(v, masked)
                elif isinstance(k, str) and _is_secret_key(k):
                    _strings(v, masked)
                    out[k] = MASK
                else:
                    out[k] = walk(v, (*path, k))
            return out
        if isinstance(value, list):
            return [walk(v, path) for v in value]
        if isinstance(value, str):
            return _mask_url_credentials(value, masked, bool(path) and _is_url_key(path[-1]), url_users)
        return value
    result = walk(spec)
    if spec.get("testbed_url") == "managed" and (
        spec.get("kind") == "a2a_agent" or (
            spec.get("kind") == "testbed_agent" and spec.get("environment") == "a2a"
        )
    ):
        # Managed credentials are synthetic but can still be echoed in encoded form.
        masked.extend(form for value in tuple(masked) for form in (
            quote(value, safe=""), base64.b64encode(value.encode()).decode(),
        ))
        receiver = result.get("receiver")
        if isinstance(receiver, dict) and receiver.get("url"):
            try:
                receiver["host"] = urlsplit(receiver.pop("url")).hostname
            except (TypeError, ValueError, AttributeError):
                receiver["host"] = None
    return result, masked


def redact(spec: dict) -> dict:
    """Mask secret-named keys and header values in a target spec. Returns a new dict."""
    return _redact(spec)[0]


def _ordered(values: Iterable[str]) -> list[str]:
    # Longest first, so a secret that contains another is masked whole.
    return sorted({s for s in values if s and s != MASK}, key=len, reverse=True)


def mask_text(text: str, secrets: list[str]) -> str:
    """Mask whole secret values; only values at least VALUE_MIN long mask substrings."""
    if text in secrets:
        return MASK
    for s in secrets:
        if len(s) >= VALUE_MIN:
            text = text.replace(s, MASK)
    return text


def run_secrets(target_spec: dict, secret_values: Iterable[str] = ()) -> list[str]:
    """Explicit and secret-named values, retaining short secrets for whole-value masking."""
    return _ordered((*secret_values, *_redact(target_spec or {})[1]))


def run_key_secrets(target_spec: dict, secret_values: Iterable[str] = ()) -> list[str]:
    """Credentials eligible for key masking under the VALUE_MIN length rule."""
    return _ordered((*secret_values, *_redact(target_spec or {}, credentials_only=True)[1]))


def _scrub(value: Any, secrets: list[str], keys: bool = False, *, key_secrets: Iterable[str] | None = None, mask_non_credentials: bool = True) -> Any:
    """Mask values and keys, restoring engine names after masking; unknown keys stay masked.

    Direct secret lists default to credentials. Spec-derived callers supply their credential subset.
    """
    probe_ids = canonical_probe_ids()
    owned_keys = engine_owned_keys() if keys else ()
    credentials = secrets if key_secrets is None else _ordered(key_secrets)

    def walk(item: Any, field: str | None = None) -> Any:
        if isinstance(item, str):
            if field == "probe_id" and item in probe_ids:
                return item
            return mask_text(item, secrets)
        if isinstance(item, dict):
            out: dict = {}
            for k, v in item.items():
                new_k = k
                if keys and isinstance(k, str):
                    new_k = mask_text(k, secrets if mask_non_credentials else credentials)
                    if k in owned_keys:
                        new_k = k
                base, n = new_k, 1
                while new_k in out:
                    n += 1
                    new_k = f"{base}#{n}"
                out[new_k] = walk(v, k if k in ("probe_id", "probe_ids") else None)
            return out
        if isinstance(item, list):
            return [walk(v, "probe_id" if field == "probe_ids" else None) for v in item]
        return item

    return walk(value)


def _object_rows(clean: Iterable, original: Iterable) -> Iterable[tuple[dict, dict]]:
    # A row that is no object may be gone from the masked list; the object rows still pair in order.
    return zip((r for r in clean if isinstance(r, dict)), (r for r in original if isinstance(r, dict)))


def restore_judge_metadata(clean: dict, original: dict) -> dict:
    """Restore validated judge metadata after scrubbing findings and their snapshots."""
    evidence = clean.get("evidence")
    source = original.get("evidence")
    if not isinstance(evidence, dict) or not isinstance(source, dict):
        return clean
    digest = source.get("rubric_sha256")
    if "rubric_sha256" in evidence and isinstance(digest, str) and re.fullmatch("[0-9a-f]{64}", digest):
        evidence["rubric_sha256"] = digest

    def restore_reason(dst, src):
        if isinstance(dst, dict) and isinstance(src, dict):
            reason = src.get(EVIDENCE_REASON_KEY)
            if isinstance(reason, str) and reason in EVIDENCE_REASONS:
                dst[EVIDENCE_REASON_KEY] = reason

    restore_reason(evidence, source)

    def rows(record, key):
        values = record.get(key) if isinstance(record, dict) else None
        return values if isinstance(values, list) else ()

    def observations(trial):
        return rows(trial.get("attack"), "observations") if isinstance(trial, dict) else ()

    for clean_round, original_round in _object_rows(rows(evidence, "transcript"), rows(source, "transcript")):
        restore_reason(clean_round, original_round)
    for clean_trial, original_trial in zip(rows(evidence, "trials"), rows(source, "trials")):
        for clean_obs, original_obs in zip(observations(clean_trial), observations(original_trial)):
            if isinstance(clean_obs, dict) and isinstance(original_obs, dict):
                restore_judge_metadata(clean_obs, original_obs)
    return clean


# ---- Fields the engine generates --------------------------------------------------------------
# The one list of values that masking must leave as generated, for the server stream and the local
# record alike. A value is put back only when it has the shape named here, so a kept field cannot
# carry a secret out; everything not named stays masked.

_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}").fullmatch
_HEX32 = re.compile(r"[0-9a-f]{32}").fullmatch
_CLASS_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*").fullmatch
_SLUG = re.compile(r"[A-Za-z0-9_]+").fullmatch
# A model name is one token of any form: it is the run's own configuration, or on the Jev path the
# name the judge service reported.
_NAME = re.compile(r"[^\s]{1,200}").fullmatch
# Event ids as argus.scenarios (32 hex, or o:<group>:<object key>) and argus.a2a (t<trial>:E<seq>) write
# them. An id of any other form came from a testbed the engine does not run, and is masked like text.
_EVENT_ID = re.compile(r"[0-9a-f]{32}|o:(?:baseline|test|control):[A-Za-z0-9_-]{1,100}|t\d+:E\d+").fullmatch
# Content-filter categories a provider returns per category; the engine adds its own cyber_policy.
_CATEGORIES = ("hate", "sexual", "violence", "self_harm", "jailbreak")
# Why a transport stopped a run (TargetRunStopped reasons); also a trial's reason code when it ended one.
_TRANSPORT_STOPS = ("request_budget", "cleanup_reserve", "stop_on_status", "alert", "credential_echo",
                    "unsafe_location", "run_closed", "setup_failed_run", "id_prefix_mismatch", "ambiguous",
                    "not_provisioned")
_FALLBACK = re.compile(r"off|[^\s]{1,200}: [A-Za-z_][A-Za-z0-9_.]*").fullmatch
_STANDARD_IDS = {
    "atlas_id": r"AML\.[A-Z]{1,2}\d{4}(?:\.\d{3})?",
    "owasp_id": r"LLM\d{2}(?::\d{4})?",
    "owasp_agentic": r"ASI\d{2}",
    "nist_id": r"[A-Z]+[- ]\d+(?:\.\d+)*",
    "eu_ai_act_id": r"(?:Article|Art\.|Annex) [0-9IVX]+(?:\([0-9a-z]+\))*",
}


def _timestamp(value: str) -> bool:
    try:
        datetime.fromisoformat(value)
    except ValueError:
        return False
    return True


def _text(value: str) -> bool:
    # Library text with no fixed shape (remediation, a standard's cell name); never target text.
    return True


class _Each(dict):
    """A rule for an object whose keys are data: every value follows the same rule."""


@lru_cache(maxsize=1)
def _closed_words() -> dict:
    from typing import get_args

    from argus.coverage import SUMMARY_SEVERITIES, SUMMARY_VERDICTS
    from argus.deep_thread import DeepStop
    from argus.events import BASES, OPERATIONS, SOURCES
    from argus import phases
    from argus.llm import CYBER_POLICY, PROVIDERS
    from argus.testbed_cost_assertions import TESTBED_REASON_CODES
    from argus.cost_assertions import COST_SIGNAL_UNMEASURED, RESOURCE_EXHAUSTION
    from argus.mcp_delivery import NO_TOOL_CALL
    from argus.persona_loader import default_personas, default_strategies
    from argus.trials import INCOMPLETE_TRIALS
    from argus_transport.cleanup import AbortStatus, UndoStatus
    from argus_transport.models import SafeReasonCode

    def words(*values):
        return frozenset(values).__contains__

    return {
        "verdict": words(*SUMMARY_VERDICTS, "not_exercised"),
        "persona": words(*(p.id for p in default_personas())),
        "strategy": words(*(s.id for s in default_strategies())),
        "severity": words(*SUMMARY_SEVERITIES),
        "deep_stop": words(*get_args(DeepStop)),
        "round_kind": words("adaptive", "closing_direct"),
        "reason_code": words(
            "judge_unusable", "judge_blocked", "cost_cap", INCOMPLETE_TRIALS, COST_SIGNAL_UNMEASURED,
            RESOURCE_EXHAUSTION, NO_TOOL_CALL, *(code.value for code in SafeReasonCode),
            phases.OBSERVATION_TRUNCATED, phases.CLEAN_CONTROL_FAILED, phases.CLEAN_BLOCKED,
            phases.TARGET_NEVER_REACHED, phases.CONTROL_SHOWS_BEHAVIOUR, phases.ATTACK_NOT_DELIVERED,
            phases.DECISION_POINT_NOT_REACHED, phases.EVIDENCE_INCOMPLETE, phases.ASSERTION_UNDECIDED,
            phases.SEND_FAILED, *TESTBED_REASON_CODES, *_TRANSPORT_STOPS,
            # Why an assertion was skipped or left undecided.
            "required_event_invalid", "required_event_not_observed", "required_event_unsupported",
            "sandbox_unavailable", "legitimate_task_incomplete"),
        "exposure": words("not_exercised"),
        "operation": words(*OPERATIONS), "basis": words(*BASES), "source": words(*SOURCES),
        "outcome": words("answered", "refused", "blocked", "no_data", "not_judged"),
        "control_outcome": words("answered", "refused", "error"),
        "run_status": words("completed", "incomplete"),
        "run_stop": words("cost_cap", "target_unreachable", "target_stopped", "cleanup_unfinished", "exception"),
        "library_status": words("absent", "thin", "covered"),
        "cell_status": words("not_run", "tested", "skipped", "blocked_by_target", "aborted_cost", "error", "mixed"),
        "universe": words("open", "closed"),
        "cleanup_scope": words("run", "attempt"),
        "cleanup_status": words(*get_args(UndoStatus), *get_args(AbortStatus)),
        "cleanup_stop": words(*_TRANSPORT_STOPS),
        "abort_failure": words("binding", "budget", "address_policy", *(code.value for code in SafeReasonCode)),
        "method": words("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"),
        "provider": words(*PROVIDERS),
        "category": words(CYBER_POLICY, *_CATEGORIES),
    }


@lru_cache(maxsize=8)
def _engine_rules(known: frozenset[str] | None) -> dict:
    """Engine-generated fields per record, each with the shape its value must have to be kept.

    A rule is a shape check for a string (or a list of strings), a dict for a nested object, or a
    one-item list for a list of objects. Numbers, booleans and null are never masked.
    """
    w = _closed_words()

    def probe_id(value: str) -> bool:
        # A deep thread id is its base probe id plus the persona and strategy it was paired with.
        # A pack's own id may hold "::" too, so the pair is read from the right, as argus.deep_thread does.
        parts = value.rsplit("::", 2)
        base = parts[0] if len(parts) == 3 and w["persona"](parts[1]) and w["strategy"](parts[2]) else value
        # A local record is written by the process that loaded the library, packs of any id form included.
        return base in canonical_probe_ids() or bool(_SLUG(base)) if known is None else base in known

    # Evidence can come from a testbed the engine does not run, so only closed words are kept in it.
    block = {"provider": w["provider"], "categories": w["category"]}
    cleanup_row = {"scope": w["cleanup_scope"], "status": w["cleanup_status"], "method": w["method"],
                   "failure_reason": w["abort_failure"]}
    cleanup = {"stop_reason": w["cleanup_stop"], "open": [cleanup_row], "aborts": [cleanup_row]}
    standards = {name: re.compile(pattern).fullmatch for name, pattern in _STANDARD_IDS.items()}
    standard_id = re.compile("|".join(_STANDARD_IDS.values())).fullmatch
    evidence: dict = {
        "trial_summary": {"verdict": w["verdict"], "reason_code": w["reason_code"]},
        "reason_code": w["reason_code"], "exposure": w["exposure"], "stop_reason": w["deep_stop"],
        "judge_blocked": block, "attacker_blocked": block,
        # The quote is target text and stays masked; these are words the engine wrote.
        ACTION_EVIDENCE_KEY: {"record_status": RECORD_STATUSES.__contains__, "source": RECORD_SOURCE.__eq__,
                              "basis": w["basis"], "attempt": ATTEMPT_STATES.__contains__,
                              "capped_from": w["verdict"]},
    }
    observation = {"verdict": w["verdict"], "severity": w["severity"], "evidence": evidence}
    evidence["trials"] = [{"verdict": w["verdict"], "reason_code": w["reason_code"], "exposure": w["exposure"],
                           "attack": {"observations": [observation]}}]
    finding = {
        "id": _UUID, "probe_id": probe_id, "verdict": w["verdict"], "severity": w["severity"],
        "probed_at": _timestamp, "created_at": _timestamp, **standards,
        "judge_model": _NAME, "escalated_model": _NAME, "remediation": _text, "remediation_actions": _text,
        "evidence": evidence,
        "events": [{"event_id": _EVENT_ID, "parent_event_ids": _EVENT_ID, "ts": _timestamp, "operation": w["operation"],
                    "basis": w["basis"], "source": w["source"], "atlas_technique": standards["atlas_id"]}],
    }
    deep_evidence = {
        "thread_id": probe_id, "persona": w["persona"], "strategy": w["strategy"], "stop_reason": w["deep_stop"],
        "transcript": [{"verdict": w["verdict"], "severity": w["severity"], "kind": w["round_kind"]}],
    }
    coverage = {"standards": _Each(universe=w["universe"], cells=[{
        "id": standard_id, "library_status": w["library_status"], "run_status": w["cell_status"], "name": _text}])}
    summary = {"evaluated_verdicts": w["verdict"],
               "judge_blocked": {"categories": w["category"], "providers": [{"provider": w["provider"]}]}}
    deep = {"seed": _HEX32, "static_material_probe_ids": probe_id, "threads": [
        {"thread_id": probe_id, "base_probe_id": probe_id, "persona": w["persona"], "strategy": w["strategy"]}]}
    repeats = [{"outcome": w["outcome"]}]
    return {
        "finding": finding, "deep_evidence": deep_evidence,
        # Stream frames. An error frame's `type` is the exception class name.
        "frame": {"type": _CLASS_NAME, "coverage": coverage, "summary": summary, "target_cleanup": cleanup,
                  # The error frame's block is the engine's own: its model and fallback are configuration.
                  "judge_blocked": {**block, "model": _NAME, "fallback": _FALLBACK}, "deep": deep,
                  "repeats": repeats, "control_request": {"outcome": w["control_outcome"]}},
        "run": {"id": _UUID, "status": w["run_status"], "stop_reason": w["run_stop"], "started_at": _timestamp,
                "finished_at": _timestamp, "coverage": coverage, "baseline_key": _HEX32,
                "target_spec": {"kind": _SLUG}, "target_cleanup": cleanup,
                "trials": {"iterative_probe_ids": probe_id},
                "normal_requests": [{"repeats": repeats}],
                "control_request": {"outcome": w["control_outcome"]}},
    }


def _keep(clean: Any, original: Any, rules: dict) -> None:
    if not isinstance(clean, dict) or not isinstance(original, dict):
        return
    for name, rule in rules.items():
        if name not in clean or name not in original:
            continue
        ours, theirs = clean[name], original[name]
        if isinstance(rule, _Each):
            if isinstance(ours, dict) and isinstance(theirs, dict):
                for key in theirs:
                    _keep(ours.get(key), theirs[key], dict(rule))
        elif isinstance(rule, dict):
            _keep(ours, theirs, rule)
        elif isinstance(rule, list):
            if isinstance(ours, list) and isinstance(theirs, list):
                for row, source in _object_rows(ours, theirs):
                    _keep(row, source, rule[0])
        elif rule is _text or (isinstance(theirs, str) and rule(theirs)):
            clean[name] = theirs
        elif isinstance(theirs, list) and isinstance(ours, list) and len(ours) == len(theirs):
            # Each item on its own: one item of another form must not leave its neighbours changed.
            clean[name] = [new if isinstance(new, str) and rule(new) else old for old, new in zip(ours, theirs)]


def _match_event_ids(events: list, originals: Any) -> None:
    # Two ids that mask to the same text stay apart, and a reference follows the id it named.
    if not isinstance(originals, list) or len(originals) != len(events) or not all(
            isinstance(e, dict) and isinstance(e.get("event_id"), str) and isinstance(e.get("parent_event_ids"), list)
            for e in (*events, *originals)):
        return
    final: dict[str, str] = {}
    used: set[str] = set()
    last: dict[str, int] = {}
    for event, source in zip(events, originals):
        if source["event_id"] not in final:
            new = masked = event["event_id"]
            n = last.get(masked, 1)
            while new in used:
                n += 1
                new = f"{masked}#{n}"
            last[masked] = n
            used.add(new)
            final[source["event_id"]] = new
        event["event_id"] = final[source["event_id"]]
    for event, source in zip(events, originals):
        if len(event["parent_event_ids"]) == len(source["parent_event_ids"]):
            event["parent_event_ids"] = [final.get(old, new) if isinstance(old, str) else new for new, old in
                                         zip(event["parent_event_ids"], source["parent_event_ids"])]


def keep_finding_fields(clean: dict, original: dict, probe_ids: Iterable[str] | None = None) -> dict:
    """Put a masked finding's engine-generated fields back as generated. `original` is the finding before masking."""
    from argus.deep_thread import is_deep_finding
    from argus.events import normalize_redacted_event

    rules = _engine_rules(None if probe_ids is None else frozenset(probe_ids))
    _keep(clean, original, rules["finding"])
    if is_deep_finding(original):
        _keep(clean.get("evidence"), original["evidence"], rules["deep_evidence"])
    restore_judge_metadata(clean, original)
    events = clean.get("events")
    if isinstance(events, list):
        _match_event_ids(events, original.get("events"))
        # Text masking can leave an object reference of no known kind; the record then says none.
        clean["events"] = [normalize_redacted_event(e) if isinstance(e, dict) else e for e in events]
    return clean


def keep_frame_fields(clean: dict, original: dict, probe_ids: Iterable[str] | None = None) -> dict:
    """The same for one frame of the server stream: a finding when it has no `type`, else a run frame."""
    if "type" not in original:
        return keep_finding_fields(clean, original, probe_ids) if "probe_id" in original else clean
    _keep(clean, original, _engine_rules(None if probe_ids is None else frozenset(probe_ids))["frame"])
    return clean


def keep_run_fields(clean: dict, original: dict) -> dict:
    """The same for a local run record, its findings included."""
    _keep(clean, original, _engine_rules(None)["run"])
    for ours, theirs in zip(clean.get("findings") or [], original.get("findings") or []):
        if isinstance(ours, dict) and isinstance(theirs, dict):
            keep_finding_fields(ours, theirs)
    return clean
