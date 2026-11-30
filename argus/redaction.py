from __future__ import annotations

import base64
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import quote, urlsplit

from argus.mcp_scan.known_secrets import VALUE_MIN
from argus_transport.models import SecretRef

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


def _redact(spec: dict) -> tuple[dict, list[str]]:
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
                    out[k] = _mask_headers(v, masked)
                elif isinstance(k, str) and _is_secret_key(k):
                    _strings(v, masked)
                    out[k] = MASK
                else:
                    out[k] = walk(v, (*path, k))
            return out
        if isinstance(value, list):
            return [walk(v, path) for v in value]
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


def _scrub(value: Any, secrets: list[str], keys: bool = False) -> Any:
    """Mask values, preserving catalog ids in probe fields; mask key substrings strictly."""
    probe_ids = canonical_probe_ids()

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
                    for secret in secrets:
                        new_k = new_k.replace(secret, MASK)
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
