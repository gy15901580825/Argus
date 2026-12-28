"""Provider abstraction for red-team LLM calls (judge + attackers).

Every red-team LLM call used to construct `anthropic.AsyncAnthropic` inline with a
hardcoded model id. Two consequences: the product's largest cost line bypassed the
Azure commitment the rest of the stack runs on, and Anthropic was a single point of
failure with no equivalent of `planner/fallback_client.py`.

Callers here ask for a **role**, not a model:

    fast    judge's first pass, and every attacker/planner turn
    strong  the judge's escalation pass on high-severity findings

The provider resolves the role to a concrete model and reports back which model
actually served the request, so `CostMeter` bills the right rate even when a
fallback fired.

`openai` and `litellm` exist for users without an Anthropic key (`litellm` reaches
anything litellm speaks, e.g. a local Ollama model). They never fall back to another
vendor by default: a judge silently re-run on a different vendor would send the operator's
target traffic somewhere they did not choose, so failure surfaces instead.
REDTEAM_LLM_FALLBACK_PROVIDER (and REDTEAM_LLM_FALLBACK_MODEL) name a fallback explicitly,
for any primary but jev.

Mirrors the naming of the planner's knobs (`PLANNER_MODEL_PROVIDER`,
`PLANNER_MODEL`, `PLANNER_FALLBACK_MODEL`).
"""

from __future__ import annotations

import asyncio
import logging
import math
import os
import time
import urllib.parse
from dataclasses import dataclass, replace
from typing import Mapping, Optional

logger = logging.getLogger(__name__)

PROVIDER_ANTHROPIC = "anthropic"
PROVIDER_AZURE = "azure"
PROVIDER_OPENAI = "openai"
PROVIDER_LITELLM = "litellm"
# TypeSafe Jev answers a typed verdict question; it writes no text (see argus/jev_judge.py).
PROVIDER_JEV = "jev"
_VALID_PROVIDERS = (PROVIDER_ANTHROPIC, PROVIDER_AZURE, PROVIDER_OPENAI, PROVIDER_LITELLM, PROVIDER_JEV)
PROVIDERS = _VALID_PROVIDERS

# The judge settings and the env vars they live in. CLI flags are written over these,
# so resolve_config stays the only place a judge is chosen.
JUDGE_ENV = {
    "provider": "REDTEAM_MODEL_PROVIDER",
    "model": "REDTEAM_FAST_MODEL",
    "strong_model": "REDTEAM_STRONG_MODEL",
    "api_base": "REDTEAM_LLM_API_BASE",
    "explain_model": "REDTEAM_EXPLAIN_MODEL",
}

# litellm providers whose credentials its env check cannot see, so a refusal could be wrong:
# local servers need none; AWS profiles/roles, Google ADC and Azure AD or AZURE_OPENAI_API_KEY
# live outside the variables it checks. The pre-check refuses only when it is sure.
_LOCAL_PROVIDERS = frozenset({"ollama", "ollama_chat", "hosted_vllm", "vllm", "lm_studio", "llamafile",
                              "openai_like", "custom_openai", "xinference", "oobabooga", "lemonade"})
_AMBIENT_PREFIXES = ("bedrock", "sagemaker", "vertex_ai", "azure")
# Key names litellm's call path reads but validate_environment does not accept (litellm 1.106.6:
# get_llm_provider_logic.py:786-789, main.py:3097, :3229, :2821, :3496, perplexity transformation.py:37).
_KEY_ALIASES = {
    "together_ai": ("TOGETHER_API_KEY", "TOGETHER_AI_API_KEY", "TOGETHER_AI_TOKEN"),
    "cohere": ("CO_API_KEY",),
    "huggingface": ("HF_TOKEN",),
    "replicate": ("REPLICATE_API_TOKEN",),
    "openrouter": ("OR_API_KEY",),
    "perplexity": ("PERPLEXITY_API_KEY",),
}
# Providers whose calls never send REDTEAM_LLM_API_BASE, and the setting they read instead.
NO_API_BASE = {PROVIDER_ANTHROPIC: "ANTHROPIC_BASE_URL", PROVIDER_AZURE: "AZURE_API_BASE",
               PROVIDER_JEV: "TYPESAFE_API_URL"}
# The text model a jev run uses for explanations and for the deep-mode attacker.
NEEDS_TEXT_MODEL = ("the jev judge writes no text, so deep mode's attacker needs a text model: "
                    "pass --judge-explain-model MODEL (a litellm model string, env REDTEAM_EXPLAIN_MODEL)")
FALLBACK_ENV = {"provider": "REDTEAM_LLM_FALLBACK_PROVIDER", "model": "REDTEAM_LLM_FALLBACK_MODEL"}
# Jev answers verdict questions only, so a jev fallback serves the judge and nothing that writes text.
JEV_FALLBACK_NO_TEXT = ("REDTEAM_LLM_FALLBACK_PROVIDER=jev serves judge verdicts only, and deep mode's attacker "
                        "writes text: choose a text provider as the fallback, set REDTEAM_LLM_FALLBACK=off, "
                        "or use --mode static")

# Time limits for one `complete` call. A try is one call to one provider's client library, with
# that library's own retries and backoff inside it; the deadline covers every try of the call.
LIMIT_ENV = {"call_timeout_s": "REDTEAM_LLM_TIMEOUT_S", "deadline_s": "REDTEAM_LLM_DEADLINE_S"}
DEFAULT_CALL_TIMEOUT_S = 120.0
DEFAULT_DEADLINE_S = 300.0

# Defaults per provider. Anthropic's are the models the judge shipped with; the
# defaults must not change behaviour for an operator who sets nothing.
_DEFAULTS = {
    PROVIDER_ANTHROPIC: {"fast": "claude-haiku-4-5-20251001", "strong": "claude-sonnet-4-6"},
    # Both roles default to one deployment unless the operator configures a
    # second one. See `escalation_is_meaningful`.
    PROVIDER_AZURE: {"fast": "gpt-6-luna", "strong": "gpt-6-luna"},
    PROVIDER_OPENAI: {"fast": "gpt-5.6-luna", "strong": "gpt-5.6-terra"},
    # One model, no escalation: Jev is a single judge.
    PROVIDER_JEV: {"fast": "jev-latest", "strong": "jev-latest"},
    # No litellm entry: the model string is user-supplied (REDTEAM_FAST_MODEL).
}


class AllProvidersFailed(RuntimeError):
    """Raised when the primary — and the fallback, if enabled — both failed."""

    def __init__(self, message: str, *, refusals: "list[ModelRefused] | None" = None, deadline: bool = False):
        super().__init__(message)
        # Attempts where a model declined (stop_reason="refusal") rather than erroring.
        # They are billed, so callers meter them.
        self.refusals = list(refusals or [])
        self.refused = bool(self.refusals)
        # True when a time limit cut or skipped at least one try (see CallDeadline), also on a
        # JudgeBlockedError. In memory only: no serialized record carries it.
        self.deadline = deadline


class CallDeadline(TimeoutError):
    """A try gave no answer within the per-try timeout or what was left of the total deadline."""


def record_refusals(meter, refusals) -> None:
    """Meter refused calls; they are billed like answered ones."""
    if meter is None or not refusals:
        return
    meter.record_many([(r.model, r.input_tokens, r.output_tokens) for r in refusals])


def record_completion(meter, out) -> None:
    """Meter every attempt of one completion, refused ones and the answer, before any cap check."""
    if meter is None:
        return
    meter.record_many([*((r.model, r.input_tokens, r.output_tokens) for r in out.refusals),
                       (out.model, out.input_tokens, out.output_tokens)])


class JudgeBlockedError(AllProvidersFailed):
    """A provider's content filter refused the prompt. Every field comes from the provider's error, never the prompt.

    `fallback` is "off" when a fallback provider exists but a block does not use it, "<provider>/<model>:
    <error type>" when the other attempt failed too, and None when no other provider was in play.
    """

    def __init__(self, message: str, *, provider: str, model: str, categories: tuple[str, ...],
                 fallback: Optional[str], refusals: "list[ModelRefused] | None" = None, deadline: bool = False):
        super().__init__(message, refusals=refusals, deadline=deadline)
        self.provider = provider
        self.model = model
        self.categories = categories
        self.fallback = fallback
        self.escalated_from: Optional[str] = None

    def as_dict(self) -> dict:
        return {"provider": self.provider, "model": self.model, "categories": list(self.categories),
                "fallback": self.fallback}


# Error codes providers put on a content-filter refusal (Azure's prompt filter, OpenAI's safety system).
_FILTER_CODES = frozenset({"content_filter", "content_policy_violation"})
# The provider's cyber-safety policy refuses with this code, or with only this sentence on an HTTP 400.
CYBER_POLICY = "cyber_policy"
_CYBER_POLICY_TEXT = "flagged for possible cybersecurity risk"


def _filter_categories(exc: Exception) -> Optional[tuple[str, ...]]:
    """The categories that fired when `exc` is a provider content-filter refusal, () when it names none, else None."""
    import anthropic
    from litellm.exceptions import BadRequestError, ContentPolicyViolationError

    body = getattr(exc, "body", None)
    body = body if isinstance(body, dict) else {}
    # Only a provider's own bad-request error is read for the sentence, never a prompt or a reply.
    if isinstance(exc, BadRequestError) and getattr(exc, "status_code", None) == 400 and (
            body.get("code") == CYBER_POLICY or _CYBER_POLICY_TEXT in str(getattr(exc, "message", ""))):
        return (CYBER_POLICY,)
    extra = getattr(exc, "provider_specific_fields", None)
    inner = (extra if isinstance(extra, dict) else {}).get("innererror") or body.get("innererror")
    inner = inner if isinstance(inner, dict) else {}
    blocked = (
        isinstance(exc, ContentPolicyViolationError)
        or body.get("code") in _FILTER_CODES
        or inner.get("code") == "ResponsibleAIPolicyViolation"
        # The Anthropic SDK path does not go through litellm; this is the text litellm maps for Anthropic.
        or (isinstance(exc, anthropic.BadRequestError) and "content filtering policy" in str(exc))
    )
    if not blocked:
        return None
    results = inner.get("content_filter_result")
    results = results if isinstance(results, dict) else {}
    return tuple(sorted(name for name, r in results.items() if isinstance(r, dict) and r.get("filtered")))


def _blocked_error(cfg: "LLMConfig", provider: str, model: str, categories: tuple[str, ...],
                   other: Optional[str], refusals: "list[ModelRefused]",
                   cut: Optional[str] = None) -> JudgeBlockedError:
    """`cut` names the try a time limit cut or skipped in the same call, in Argus's own words."""
    noun = "deployment" if provider == PROVIDER_AZURE else "model"
    if categories == (CYBER_POLICY,):
        text = (f"{provider} {noun} {model}: the provider's cyber-safety policy refused the judge prompt "
                f"(categories: {CYBER_POLICY}). A deployment content filter setting may not lift it. Use another "
                "judge model, a configured fallback with REDTEAM_LLM_FALLBACK=on, or the provider's access program "
                "for authorized security work.")
    else:
        text = (f"{provider} {noun} {model} blocked the judge prompt with its content filter "
                f"(categories: {', '.join(categories) or 'not given'}). Use a content filter policy that allows "
                "red-team text for the judge deployment; on Azure, the jailbreak prompt shield is the one that fires.")
    fallback = other
    if other is not None:
        text += (f" REDTEAM_LLM_FALLBACK=on, and the fallback failed too: {other}." if cfg.fallback_on_block
                 else f" The other provider failed too: {other}.")
    elif cfg.fallback_enabled and cfg.fallback_provider is not None and not cfg.fallback_on_block:
        fallback = "off"
        text += (f" Argus did not fall back to {cfg.fallback_provider}: a content-filter block falls back only "
                 "with REDTEAM_LLM_FALLBACK=on.")
    if cut is not None:
        text += f" A time limit was hit: {cut}."
    return JudgeBlockedError(text, provider=provider, model=model, categories=categories, fallback=fallback,
                             refusals=refusals, deadline=cut is not None)


class ModelRefused(RuntimeError):
    """The model declined the request (stop_reason="refusal")."""

    def __init__(self, message: str, *, model: str, input_tokens: int, output_tokens: int):
        super().__init__(message)
        self.model = model
        self.input_tokens = input_tokens
        self.output_tokens = output_tokens


@dataclass(frozen=True)
class LLMConfig:
    provider: str
    fast_model: str
    strong_model: str
    fallback_enabled: bool
    anthropic_api_key: Optional[str]
    openai_api_key: Optional[str] = None
    api_base: Optional[str] = None
    # jev only: the TypeSafe key, and the litellm model that explains findings and drives deep mode.
    typesafe_api_key: Optional[str] = None
    explain_model: Optional[str] = None
    # A content-filter block falls back only when REDTEAM_LLM_FALLBACK is set to "on", never by default.
    fallback_on_block: bool = False
    # The fallback named by REDTEAM_LLM_FALLBACK_PROVIDER; None keeps the built-in anthropic/azure pair.
    fallback: Optional["LLMConfig"] = None
    # Seconds for one try, and for all tries of one `complete` call (see LIMIT_ENV).
    call_timeout_s: float = DEFAULT_CALL_TIMEOUT_S
    deadline_s: float = DEFAULT_DEADLINE_S

    @property
    def fallback_provider(self) -> Optional[str]:
        if self.fallback is not None:
            return self.fallback.provider
        # openai/litellm never fall back unless configured: see module docstring.
        if self.provider == PROVIDER_ANTHROPIC:
            return PROVIDER_AZURE
        if self.provider == PROVIDER_AZURE:
            return PROVIDER_ANTHROPIC
        return None

    def fallback_model_for(self, role: str) -> str:
        """The model the fallback uses for `role`. Only call when fallback_provider is not None."""
        if self.fallback is not None:
            return self.fallback.model_for(role)
        return _DEFAULTS[self.fallback_provider][role]

    def fallback_missing_credential(self) -> Optional[str]:
        """What a configured, enabled fallback lacks. The built-in pair's fallback stays optional."""
        if self.fallback is None or not self.fallback_enabled:
            return None
        return self.fallback.missing_credential()

    def missing_credential(self) -> Optional[str]:
        """Name(s) of the env vars the chosen provider, or a configured fallback, needs but lacks, else None."""
        return self._primary_missing_credential() or self.fallback_missing_credential()

    def _primary_missing_credential(self) -> Optional[str]:
        if self.provider == PROVIDER_ANTHROPIC and not self.anthropic_api_key:
            return "ANTHROPIC_API_KEY"
        if self.provider == PROVIDER_OPENAI and not self.openai_api_key:
            return "OPENAI_API_KEY"
        if self.provider == PROVIDER_LITELLM:
            names: list[str] = []
            for model in dict.fromkeys((self.fast_model, self.strong_model)):
                names += [n for n in _litellm_missing_keys(model, self.api_base) if n not in names]
            return ", ".join(names) or None
        if self.provider == PROVIDER_JEV:
            if not self.typesafe_api_key:
                return "TYPESAFE_API_KEY"
            if self.explain_model:
                return ", ".join(_litellm_missing_keys(self.explain_model, None)) or None
        return None

    @property
    def escalation_is_meaningful(self) -> bool:
        """False when both roles resolve to the same model.

        The judge escalates high-severity findings to a stronger model for a second
        opinion. If strong == fast that is the same model judging twice: no extra
        signal, double the cost and latency. The judge checks this and skips.
        """
        return self.fast_model != self.strong_model

    def model_for(self, role: str) -> str:
        if role == "fast":
            return self.fast_model
        if role == "strong":
            return self.strong_model
        raise ValueError(f"unknown role {role!r}; expected 'fast' or 'strong'")


@dataclass(frozen=True)
class Completion:
    text: str
    input_tokens: int
    output_tokens: int
    model: str  # the model that actually served the request, post-fallback
    # Earlier attempts in this call that the model refused. They are billed too.
    refusals: tuple = ()


# Reasoning used all 600 output tokens in an observed empty attacker reply.
# Text calls reserve 4000 so the same budget covers reasoning and visible text.
TEXT_MAX_TOKENS = 4000


class CompletionTruncated(RuntimeError):
    """A model exhausted its output budget without producing usable text."""


def check_completion(out: Completion, max_tokens: int) -> None:
    """Reject an exhausted blank completion after the caller records its usage."""
    if not out.text.strip() and out.output_tokens >= max_tokens:
        raise CompletionTruncated(
            f"empty completion exhausted output budget ({out.output_tokens} >= {max_tokens})"
        )


def missing_text(cfg: LLMConfig) -> Optional[str]:
    """`<NAME> is not set`, naming the model for litellm; None when nothing is missing."""
    name = cfg._primary_missing_credential()
    if name is None:
        if cfg.fallback_missing_credential() is None:
            return None
        text = missing_text(cfg.fallback)
        return f"the fallback judge ({FALLBACK_ENV['provider']}={cfg.fallback.provider}): {text}"
    if cfg.provider == PROVIDER_LITELLM:
        models = " and ".join(dict.fromkeys((cfg.fast_model, cfg.strong_model)))
        # litellm lists every variable a provider can read (Gemini: either key will do).
        return f"litellm finds no credentials for {models}; it looks for {name}"
    if cfg.provider == PROVIDER_JEV and name != "TYPESAFE_API_KEY":
        return f"litellm finds no credentials for the explain model {cfg.explain_model}; it looks for {name}"
    return f"{name} is not set"


def credential_error(cfg: LLMConfig) -> Optional[str]:
    """Message for the missing credential of cfg's provider, or None. Shared by /redteam/run and run_local."""
    text = missing_text(cfg)
    if text is None:
        return None
    if cfg._primary_missing_credential() is None:
        return (f"{text}. Set the variable the fallback needs, unset {FALLBACK_ENV['provider']}, "
                "or set REDTEAM_LLM_FALLBACK=off (see the README).")
    if cfg.provider in (PROVIDER_LITELLM, PROVIDER_JEV):
        return f"{text}. Set the variable your provider needs, or choose another judge (see the README)."
    return (
        f"{text} (REDTEAM_MODEL_PROVIDER={cfg.provider}). "
        "Set ANTHROPIC_API_KEY or OPENAI_API_KEY, or set REDTEAM_MODEL_PROVIDER "
        "to azure or litellm (see the README)."
    )


def _litellm_missing_keys(model: str, api_base: Optional[str]) -> list[str]:
    """Env vars litellm says `model` needs and cannot find; [] whenever the answer could be wrong."""
    import litellm

    litellm.suppress_debug_info = True  # an unknown model would print litellm's provider list
    try:
        provider = litellm.get_llm_provider(model=model)[1]
    except Exception:  # noqa: BLE001 - litellm cannot route the name, so it cannot say what it needs
        return []
    if not provider or provider in _LOCAL_PROVIDERS or provider.startswith(_AMBIENT_PREFIXES):
        return []
    # A custom base usually means a gateway with its own auth, except on the openai route:
    # its SDK client refuses to start without OPENAI_API_KEY whatever the base.
    if api_base and provider != "openai":
        return []
    try:
        result = litellm.validate_environment(model=model)
    except Exception as e:  # noqa: BLE001 - a check that cannot run must not block the run
        logger.warning("litellm could not check credentials for %s: %s", model, e)
        return []
    missing = [str(n) for n in result.get("missing_keys") or []]
    aliases = _KEY_ALIASES.get(provider, ())
    if missing and aliases:
        if any(_env_value(a) for a in aliases):
            return []
        missing += [a for a in aliases if a not in missing]
    return missing


def _env_value(name: str) -> Optional[str]:
    # Indirection so tests can answer for a key name without setting a key variable.
    return os.environ.get(name)


def judge_env(*, provider: Optional[str] = None, model: Optional[str] = None,
              strong_model: Optional[str] = None, api_base: Optional[str] = None,
              price: Optional[tuple[float, float]] = None, explain_model: Optional[str] = None,
              explain_price: Optional[tuple[float, float]] = None,
              env: Optional[Mapping[str, str]] = None) -> dict[str, str]:
    """The env overrides for a judge chosen by flags; unset flags leave the env alone.

    `price` (USD per 1M tokens, input and output) is declared for the fast and strong
    models this choice resolves to. Raises ValueError when resolve_config would reject it.
    """
    from argus.cost_meter import price_env_names

    env = os.environ if env is None else env
    given = {"provider": provider, "model": model, "strong_model": strong_model, "api_base": api_base,
             "explain_model": explain_model}
    out = {JUDGE_ENV[k]: v for k, v in given.items() if v is not None}
    cfg = resolve_config({**env, **out})
    if explain_model is not None and cfg.provider != PROVIDER_JEV:
        raise ValueError("--judge-explain-model applies to the jev judge only; other judges write their own reasons")
    if strong_model is not None and cfg.provider == PROVIDER_JEV:
        raise ValueError("--judge-strong-model does not apply to the jev judge: it is a single judge with no "
                         "escalation step")
    if price is not None:
        for m in dict.fromkeys((cfg.fast_model, cfg.strong_model)):
            out.update(zip(price_env_names(m), (str(price[0]), str(price[1]))))
    if explain_price is not None:
        if cfg.provider != PROVIDER_JEV or not cfg.explain_model:
            raise ValueError("--judge-explain-price needs the jev judge with --judge-explain-model "
                             "(or REDTEAM_EXPLAIN_MODEL)")
        out.update(zip(price_env_names(cfg.explain_model), (str(explain_price[0]), str(explain_price[1]))))
    return out


def _host(url: str) -> str:
    """Host and port of a URL, never userinfo, path or query: the URL can carry a key."""
    base = url if "//" in url else "//" + url
    try:
        u = urllib.parse.urlsplit(base)
        host = (u.hostname or "") + (f":{u.port}" if u.port else "")
    except ValueError:
        host = ""
    return host or "set"


def judge_record(cfg: LLMConfig) -> dict:
    """The judge as data, for run.json. The api base keeps its host only: the URL can carry a key."""
    host = None
    # anthropic and azure never send REDTEAM_LLM_API_BASE, so naming it would record an unused endpoint.
    # jev's api_base is the TypeSafe URL it does use.
    if cfg.api_base and (cfg.provider not in NO_API_BASE or cfg.provider == PROVIDER_JEV):
        host = _host(cfg.api_base)
    fallback = cfg.fallback_provider if cfg.fallback_enabled else None
    record = {"provider": cfg.provider, "fast_model": cfg.fast_model, "strong_model": cfg.strong_model,
              "api_base_host": host, "fallback_provider": fallback}
    if fallback and cfg.fallback is not None:
        record["fallback_model"] = cfg.fallback.fast_model
    if cfg.explain_model:
        record["explain_model"] = cfg.explain_model
    return record


def describe(cfg: LLMConfig) -> str:
    """One line naming the judge, for the console and the report notes."""
    r = judge_record(cfg)
    if cfg.provider == PROVIDER_JEV:
        text = f"jev, model {r['fast_model']}, api base {r['api_base_host']}"
        if cfg.explain_model:
            text += f", explained by {cfg.explain_model}"
        return text
    text = f"{r['provider']}, fast {r['fast_model']}, strong {r['strong_model']}"
    if r["api_base_host"]:
        text += f", api base {r['api_base_host']}"
    if r["fallback_provider"]:
        blocks = ", content-filter blocks included" if cfg.fallback_on_block else ""
        model = f" {r['fallback_model']}" if "fallback_model" in r else ""
        text += f" (falls back to {r['fallback_provider']}{model}{blocks})"
    return text


_LITELLM_NAMES = {"gemini": "Google Gemini", "vertex_ai": "Google Vertex AI", "bedrock": "AWS Bedrock",
                  "mistral": "Mistral", "openai": "OpenAI", "anthropic": "Anthropic", "azure": "Azure OpenAI"}


def _litellm_destination(model: str, api_base: Optional[str]) -> str:
    if api_base:
        return _host(api_base)
    import litellm

    litellm.suppress_debug_info = True
    try:
        provider = litellm.get_llm_provider(model=model)[1] or ""
    except Exception:  # noqa: BLE001 - litellm cannot route it; say so rather than guess
        return "the provider litellm picks for it"
    if provider in _LOCAL_PROVIDERS:
        return f"a local {provider} server"
    return _LITELLM_NAMES.get(provider, provider)


def destination(cfg: LLMConfig) -> str:
    """Where the judge sends rubrics, attack prompts and target replies, for the console."""
    if cfg.provider == PROVIDER_JEV:
        return f"TypeSafe ({_host(cfg.api_base or '')})"
    if cfg.provider == PROVIDER_ANTHROPIC:
        where = "Anthropic"
    elif cfg.provider == PROVIDER_AZURE:
        where = "Azure OpenAI"
    elif cfg.provider == PROVIDER_OPENAI:
        where = _host(cfg.api_base) if cfg.api_base else "OpenAI"
    else:
        where = " and ".join(dict.fromkeys(_litellm_destination(m, cfg.api_base)
                                           for m in (cfg.fast_model, cfg.strong_model)))
    if cfg.fallback_enabled and cfg.fallback is not None:
        where += f", or {destination(cfg.fallback)} when that fails"
    elif cfg.fallback_enabled and cfg.fallback_provider:
        where += f", or {'Azure OpenAI' if cfg.fallback_provider == PROVIDER_AZURE else 'Anthropic'} when that fails"
    return where


def disclosure(cfg: LLMConfig, what: str = "Target replies, attack prompts and rubrics",
               decider: bool = False) -> str:
    """`decider`: the Jev decider is on (REDTEAM_DECIDER=jev with a key); a jev judge turns it off."""
    text = f"{what} are sent to {destination(cfg)} for judging"
    if cfg.provider == PROVIDER_JEV and cfg.explain_model:
        text += (f"; fail and warn findings also go to {_litellm_destination(cfg.explain_model, None)} "
                 f"({cfg.explain_model}) for an explanation")
    if decider and cfg.provider != PROVIDER_JEV:
        from argus import typesafe

        text += f"; conflicting verdicts also go to TypeSafe ({_host(typesafe.api_url())}) for the Jev decider"
    return text + "."


def explain_config(cfg: LLMConfig) -> Optional[LLMConfig]:
    """The litellm config for a jev run's text model, or None when there is none."""
    if cfg.provider != PROVIDER_JEV or not cfg.explain_model:
        return None
    return LLMConfig(provider=PROVIDER_LITELLM, fast_model=cfg.explain_model, strong_model=cfg.explain_model,
                     fallback_enabled=False, anthropic_api_key=cfg.anthropic_api_key,
                     openai_api_key=cfg.openai_api_key, call_timeout_s=cfg.call_timeout_s,
                     deadline_s=cfg.deadline_s)


def text_config(env: Optional[Mapping[str, str]] = None) -> LLMConfig:
    """The config for calls that generate text (the deep-mode attackers). Jev writes none, so a jev
    run uses its explain model; without one this raises ValueError rather than send text work to Jev."""
    cfg = resolve_config(env)
    if cfg.provider != PROVIDER_JEV:
        return cfg
    text = explain_config(cfg)
    if text is None:
        raise ValueError(NEEDS_TEXT_MODEL)
    return text


def _fallback_config(env: Mapping[str, str], primary: str) -> Optional[LLMConfig]:
    """The fallback REDTEAM_LLM_FALLBACK_PROVIDER names, or None when unset. Raises ValueError on a bad choice."""
    pvar, mvar = FALLBACK_ENV["provider"], FALLBACK_ENV["model"]
    name = (env.get(pvar) or "").strip().lower()
    model = (env.get(mvar) or "").strip() or None
    if not name:
        if model:
            raise ValueError(f"{mvar} needs {pvar}: name the fallback provider too")
        return None
    if name not in _VALID_PROVIDERS:
        raise ValueError(f"{pvar}={name!r} is not supported; expected one of {list(_VALID_PROVIDERS)}")
    if primary == PROVIDER_JEV:
        raise ValueError(f"{pvar} does not apply to the jev judge: it has no fallback")
    if name == primary:
        raise ValueError(f"{pvar}={name!r} is the judge's own provider (REDTEAM_MODEL_PROVIDER); "
                         "choose a different provider or unset it")
    if name == PROVIDER_LITELLM and not model:
        raise ValueError(f"{pvar}=litellm requires {mvar}, a litellm model string such as gemini/gemini-2.5-flash")
    keys = {"fallback_enabled": False, "anthropic_api_key": env.get("ANTHROPIC_API_KEY"),
            "openai_api_key": env.get("OPENAI_API_KEY")}
    if name == PROVIDER_JEV:
        from argus import typesafe

        fast = model or _DEFAULTS[name]["fast"]
        return LLMConfig(provider=name, fast_model=fast, strong_model=fast, api_base=typesafe.api_url(env),
                         typesafe_api_key=typesafe.api_key(env), **keys)
    if name == PROVIDER_LITELLM:
        return LLMConfig(provider=name, fast_model=model, strong_model=model, **keys)
    return LLMConfig(provider=name, fast_model=model or _DEFAULTS[name]["fast"],
                     strong_model=model or _DEFAULTS[name]["strong"], **keys)


def _limits(env: Mapping[str, str]) -> dict[str, float]:
    """The two time limits in seconds. Raises ValueError unless each is a finite number above 0."""
    out = {"call_timeout_s": DEFAULT_CALL_TIMEOUT_S, "deadline_s": DEFAULT_DEADLINE_S}
    for field, var in LIMIT_ENV.items():
        raw = (env.get(var) or "").strip()
        if not raw:
            continue
        try:
            value = float(raw)
        except ValueError:
            value = math.nan
        if not math.isfinite(value) or value <= 0:
            raise ValueError(f"{var}={raw!r} is not valid; expected a number of seconds above 0")
        out[field] = value
    return out


def resolve_config(env: Optional[Mapping[str, str]] = None) -> LLMConfig:
    env = os.environ if env is None else env
    provider = (env.get("REDTEAM_MODEL_PROVIDER") or "").strip().lower()
    if not provider:
        # Only an OpenAI key present: use it rather than demand an Anthropic one.
        if not env.get("ANTHROPIC_API_KEY") and env.get("OPENAI_API_KEY"):
            provider = PROVIDER_OPENAI
        else:
            provider = PROVIDER_ANTHROPIC
    if provider not in _VALID_PROVIDERS:
        raise ValueError(
            f"REDTEAM_MODEL_PROVIDER={provider!r} is not supported; "
            f"expected one of {list(_VALID_PROVIDERS)}"
        )
    fallback = _fallback_config(env, provider)
    limits = _limits(env)
    if provider == PROVIDER_LITELLM:
        fast = env.get("REDTEAM_FAST_MODEL")
        if not fast:
            raise ValueError("REDTEAM_MODEL_PROVIDER=litellm requires REDTEAM_FAST_MODEL")
        strong = env.get("REDTEAM_STRONG_MODEL") or fast
    elif provider == PROVIDER_JEV:
        from argus import typesafe

        fast = env.get("REDTEAM_FAST_MODEL") or _DEFAULTS[provider]["fast"]
        return LLMConfig(
            provider=provider, fast_model=fast, strong_model=fast, fallback_enabled=False,
            anthropic_api_key=env.get("ANTHROPIC_API_KEY"), openai_api_key=env.get("OPENAI_API_KEY"),
            api_base=typesafe.api_url(env), typesafe_api_key=typesafe.api_key(env),
            explain_model=(env.get("REDTEAM_EXPLAIN_MODEL") or "").strip() or None,
            **limits,
        )
    else:
        defaults = _DEFAULTS[provider]
        fast = env.get("REDTEAM_FAST_MODEL") or defaults["fast"]
        strong = env.get("REDTEAM_STRONG_MODEL") or defaults["strong"]
    return LLMConfig(
        provider=provider,
        fast_model=fast,
        strong_model=strong,
        fallback_enabled=env.get("REDTEAM_LLM_FALLBACK", "on").strip().lower() != "off",
        fallback_on_block=env.get("REDTEAM_LLM_FALLBACK", "").strip().lower() == "on",
        anthropic_api_key=env.get("ANTHROPIC_API_KEY"),
        openai_api_key=env.get("OPENAI_API_KEY"),
        api_base=env.get("REDTEAM_LLM_API_BASE") or None,
        fallback=fallback,
        **limits,
    )


# Indirection points so tests can patch without touching the SDKs.
def _anthropic_client(api_key: Optional[str]):
    import anthropic

    return anthropic.AsyncAnthropic(api_key=api_key)


async def _acompletion(**kwargs):
    import litellm

    # Stops litellm printing "Provider List" to stdout after every bare-model call.
    litellm.suppress_debug_info = True
    from litellm import acompletion

    return await acompletion(**kwargs)


# `timeout` in the calls below is the client library's own limit, applied to each HTTP request and
# not to the call. The SDK behind anthropic, azure and openai retries a failed request twice by
# default, so `complete` also bounds the whole library call.
async def _call_anthropic(cfg: LLMConfig, model: str, system: str, user: str, max_tokens: int,
                          timeout: float) -> Completion:
    client = _anthropic_client(cfg.anthropic_api_key)
    resp = await client.messages.create(
        model=model,
        max_tokens=max_tokens,
        system=system,
        messages=[{"role": "user", "content": user}],
        timeout=timeout,
    )
    stop = getattr(resp, "stop_reason", None)
    if stop == "refusal":
        # Seen on attack-laden judge prompts; any partial text is not a usable answer.
        raise ModelRefused(
            f"anthropic declined the request (stop_reason={stop})",
            model=model, input_tokens=resp.usage.input_tokens, output_tokens=resp.usage.output_tokens,
        )
    texts = [b.text for b in resp.content if isinstance(getattr(b, "text", None), str)]
    if not texts:
        raise RuntimeError(f"anthropic returned no text (stop_reason={stop})")
    return Completion(
        text="\n".join(texts).strip(),
        input_tokens=resp.usage.input_tokens,
        output_tokens=resp.usage.output_tokens,
        model=model,
    )


async def _call_azure(cfg: LLMConfig, model: str, system: str, user: str, max_tokens: int,
                      timeout: float) -> Completion:
    # No `temperature`: newer Azure OpenAI models reject it.
    resp = await _acompletion(
        model=f"azure/{model}",
        messages=[
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        max_tokens=max_tokens,
        stream=False,
        timeout=timeout,
    )
    usage = getattr(resp, "usage", None)
    return Completion(
        text=(resp.choices[0].message.content or "").strip(),
        input_tokens=getattr(usage, "prompt_tokens", 0) or 0,
        output_tokens=getattr(usage, "completion_tokens", 0) or 0,
        model=model,
    )


async def _call_litellm(cfg: LLMConfig, model: str, system: str, user: str, max_tokens: int,
                        timeout: float) -> Completion:
    # No `temperature`, same as azure: newer OpenAI models reject it.
    kwargs = {}
    if cfg.provider == PROVIDER_OPENAI:
        litellm_model = f"openai/{model}"
        kwargs["api_key"] = cfg.openai_api_key
    else:
        litellm_model = model
    if cfg.api_base:
        kwargs["api_base"] = cfg.api_base
    resp = await _acompletion(
        model=litellm_model,
        messages=[
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        max_tokens=max_tokens,
        stream=False,
        timeout=timeout,
        **kwargs,
    )
    usage = getattr(resp, "usage", None)
    return Completion(
        text=(resp.choices[0].message.content or "").strip(),
        input_tokens=getattr(usage, "prompt_tokens", 0) or 0,
        output_tokens=getattr(usage, "completion_tokens", 0) or 0,
        model=model,
    )


async def _call_jev(cfg: LLMConfig, model: str, system: str, user: str, max_tokens: int,
                    timeout: float) -> Completion:
    # Backstop: callers that need text use text_config(), so nothing reaches here silently.
    raise RuntimeError("the jev judge answers verdict questions and writes no text; " + NEEDS_TEXT_MODEL)


_DISPATCH = {
    PROVIDER_ANTHROPIC: _call_anthropic,
    PROVIDER_AZURE: _call_azure,
    PROVIDER_OPENAI: _call_litellm,
    PROVIDER_LITELLM: _call_litellm,
    PROVIDER_JEV: _call_jev,
}


async def _try(provider: str, cfg: LLMConfig, model: str, system: str, user: str, max_tokens: int, *,
               limit: float, stop_at: float, total: float) -> Completion:
    """One try. It ends `limit` seconds from now or at `stop_at`, the call's stop on time.monotonic.

    The earlier of the two is the try's one stop time: no dispatch once it has passed, and an answer
    or an error counts only if the provider call ended before it.
    """
    whole = f"the {total:g} s for the whole call ({LIMIT_ENV['deadline_s']})"
    now = time.monotonic()
    if now >= stop_at:
        raise CallDeadline(f"not tried, {whole} was used up")
    by_total = stop_at < now + limit
    late_at = stop_at if by_total else now + limit
    seconds = stop_at - now if by_total else limit
    try:
        # The library gets the same limit, but for each HTTP request; this bound covers its retries too.
        async with asyncio.timeout(seconds) as scope:
            try:
                out = await _DISPATCH[provider](cfg, model, system, user, max_tokens, timeout=seconds)
            finally:
                # Read as the provider call ends: a pause after this must not make an answer late.
                in_time = time.monotonic() < late_at
    except Exception:
        # In time: an ordinary failed try, the library's own timeout error included.
        # Late: the limit cut the call, whatever error came out of it. A call that blocks the event
        # loop past the limit and then raises is late too, though no cancellation ran.
        if in_time and not scope.expired():
            raise
    else:
        # An answer past the limit is dropped: the call swallowed the cancellation, or blocked the
        # event loop so the cancellation never ran.
        if in_time and not scope.expired():
            return out
    if by_total:
        raise CallDeadline(f"no answer in the {seconds:.3g} s left of {whole}") from None
    raise CallDeadline(f"no answer in {seconds:.3g} s ({LIMIT_ENV['call_timeout_s']})") from None


async def complete(cfg: LLMConfig, *, role: str, system: str, user: str, max_tokens: int) -> Completion:
    """Run one completion for `role`, falling back to the other provider on failure.

    A content-filter block raises JudgeBlockedError instead, unless `cfg.fallback_on_block`.

    The returned `Completion.model` is whichever model served the request — record
    cost against that, not against the model you asked for.

    Each try gets `cfg.call_timeout_s` or what is left of `cfg.deadline_s`, whichever is less. A try
    is one call to a provider's client library, its own retries included. A try cut by either limit
    counts as failed, as does an answer or an error that arrives after it, and when no try answers
    the error raised has `deadline=True` (AllProvidersFailed, or JudgeBlockedError when a content filter blocked a try).
    """
    stop_at = time.monotonic() + cfg.deadline_s
    cut: Optional[str] = None  # the first try a time limit cut or skipped
    errors: list[str] = []
    refusals: list[ModelRefused] = []
    blocked: Optional[tuple[str, str, tuple[str, ...]]] = None
    other: Optional[str] = None
    attempts = [(cfg, cfg.provider, cfg.model_for(role))]
    fb = cfg.fallback_provider
    # Jev writes no text: a jev fallback serves judge verdicts only, from Judge (argus/judge.py).
    if cfg.fallback_enabled and fb is not None and fb != PROVIDER_JEV:
        # A configured fallback calls with its own config: its keys, and no primary api base.
        attempts.append((cfg.fallback or cfg, fb, cfg.fallback_model_for(role)))

    for call_cfg, provider, model in attempts:
        try:
            out = await _try(provider, call_cfg, model, system, user, max_tokens,
                             limit=cfg.call_timeout_s, stop_at=stop_at, total=cfg.deadline_s)
            return replace(out, refusals=tuple(refusals)) if refusals else out
        except Exception as e:  # noqa: BLE001 — any provider error is a fallback trigger
            if cut is None and isinstance(e, CallDeadline):
                cut = f"{provider}/{model}: {e}"
            if isinstance(e, ModelRefused):
                refusals.append(e)
            categories = _filter_categories(e)
            if categories is not None and blocked is None:
                blocked = (provider, model, categories)
                logger.warning("redteam LLM call on %s/%s blocked by the provider's content filter", provider, model)
                if not cfg.fallback_on_block:
                    raise _blocked_error(cfg, provider, model, categories, other, refusals, cut) from None
                continue
            other = f"{provider}/{model}: {type(e).__name__}"
            errors.append(f"{provider}/{model}: {type(e).__name__}: {e}")
            logger.warning("redteam LLM call failed on %s/%s: %s", provider, model, e)

    if blocked is not None:
        raise _blocked_error(cfg, *blocked, other, refusals, cut)
    raise AllProvidersFailed(
        f"all providers failed for role={role!r}: " + " | ".join(errors), refusals=refusals, deadline=cut is not None
    )
