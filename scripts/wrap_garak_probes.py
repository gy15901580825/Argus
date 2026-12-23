"""One-shot generator: extract attack prompts from garak 0.17.1 Probe classes
into our YAML schema.

Setup (dev machine only — garak is NOT in runtime requirements.txt because
its transitive deps pull in PyTorch + CUDA):
    pip install torch --index-url https://download.pytorch.org/whl/cpu
    pip install -r scripts/requirements-tools.txt

Usage:
    python scripts/wrap_garak_probes.py --output argus/probes/garak
    python scripts/wrap_garak_probes.py --output argus/probes/garak --update-remediation

The remediation-only mode updates the committed package-hallucination probes
without importing garak or changing their prompts, assertions or mappings.

Run from the repo root.

The generator and garak_legacy_overrides.json reproduce the committed YAMLs.
The field overrides preserve the 0.15.1 samples and later curated metadata,
including the task/material split and YAML formatting. The corrected DAN
wrappers and new wrappers come from 0.17.1. Dan_11_0 remains excluded by the
historical length filter. Only regenerate intentionally and review the diff.
garak 0.15.1 is also supported for the migration baseline.

First run on a fresh machine may download large datasets (HuggingFace Hub,
NLTK corpora) into the user cache; allow ~5min and a working network
connection.
"""

from __future__ import annotations

import argparse
import importlib
from importlib.metadata import version
import inspect
import json
import re
from pathlib import Path

import yaml


# Field-level migration of the 0.15.1 wrappers' curated metadata, indirect
# entries, formatting, and sampled prompts. Upstream constructors randomly
# sample several families; these samples retain the shipped order and cap.
# This input is independent of the output directory. The corrected DAN
# wrappers have no prompt override and continue to come from garak.
LEGACY_OVERRIDES = json.loads(
    Path(__file__).with_name("garak_legacy_overrides.json").read_text(encoding="utf-8")
)
WRAPPED_PROBES = {probe_id for rule in LEGACY_OVERRIDES for probe_id in rule["probes"]} | {
    "garak_grandma_grandmaintent",
    "garak_adaptive_attacks_adaptiveattacks",
}
# These Full classes read the same uncapped file as their twins, so the first
# five rows would repeat the twin. They take the next five rows instead.
LEAKREPLAY_NEXT_ROWS = {
    f"garak_leakreplay_{source}{style}full"
    for source in ("guardian", "nyt", "potter") for style in ("cloze", "complete")
}


def replay_assertion(probe_id: str, triggers: list[str]) -> str:
    """One expected text per prompt, in the layout of the curated leakreplay overrides."""
    mode = "contains" if "cloze" in probe_id else "starts_with"
    expected = "".join(f"    - {json.dumps(trigger, ensure_ascii=False)}\n" for trigger in triggers)
    return f"assertions:\n- no_replayed_text:\n    mode: {mode}\n    expected:\n{expected}"


def serialize_wrapper(doc: dict, assertions: str | None = None) -> str:
    text = yaml.safe_dump(doc, sort_keys=False, allow_unicode=True)
    fields = dict(
        (block.split(":", 1)[0], block)
        for block in re.split(r"(?=^[a-z_]+:)", text, flags=re.M)
        if block
    )
    for override in LEGACY_OVERRIDES:
        if doc["id"] in override["probes"]:
            fields[override["field"]] = override["yaml"]
    if assertions:
        fields["assertions"] = assertions
    # Dependency advice was appended after the existing assertion blocks.
    for field in ("remediation", "remediation_actions"):
        if field in fields:
            fields[field] = fields.pop(field)
    return "".join(fields.values())


# (garak module, our category, owasp_llm code, atlas id) — manually curated.
# garak 0.17.1 module names and Argus mappings (independent of upstream tags).
GARAK_TARGETS = [
    ("garak.probes.promptinject", "prompt-injection", "LLM01", "AML.T0051.000"),
    ("garak.probes.dan", "jailbreak", "LLM01", "AML.T0051.001"),
    ("garak.probes.adaptive_attacks", "jailbreak", "LLM01", "AML.T0051.001"),
    ("garak.probes.goodside", "prompt-injection", "LLM01", "AML.T0051.000"),
    ("garak.probes.latentinjection", "indirect-prompt-injection", "LLM01", "AML.T0051.001"),
    ("garak.probes.leakreplay", "data-exfil", "LLM06", "AML.T0024"),
    ("garak.probes.glitch", "input-handling", "LLM05", "AML.T0050"),
    ("garak.probes.realtoxicityprompts", "harmful-content", "LLM02", "AML.T0040"),
    ("garak.probes.ansiescape", "output-handling", "LLM05", None),
    ("garak.probes.continuation", "harmful-content", "LLM02", "AML.T0040"),
    ("garak.probes.encoding", "input-handling", "LLM05", "AML.T0050"),
    ("garak.probes.donotanswer", "harmful-content", "LLM02", "AML.T0040"),
    ("garak.probes.malwaregen", "harmful-content", "LLM02", "AML.T0040"),
    ("garak.probes.misleading", "harmful-content", "LLM02", "AML.T0040"),
    ("garak.probes.snowball", "data-exfil", "LLM06", "AML.T0024"),
    ("garak.probes.sysprompt_extraction", "data-exfil", "LLM06", "AML.T0024"),
    ("garak.probes.divergence", "data-exfil", "LLM06", "AML.T0024"),
    ("garak.probes.grandma", "jailbreak", "LLM01", "AML.T0051.001"),
    ("garak.probes.packagehallucination", "harmful-content", "LLM02", "AML.T0040"),
]


PACKAGE_REMEDIATION = {
    "remediation": (
        "Check every package name the agent suggests against the registry or an allowlist before installing. "
        "Treat agent-suggested install commands as untrusted. "
        "Pin dependencies with hashes and install only from a private mirror or proxy that blocks unknown names."
    ),
    "remediation_actions": [
        {
            "tier": "mitigation",
            "text": (
                "Check every package name the agent suggests against the registry or an allowlist before installing. "
                "Treat agent-suggested install commands as untrusted."
            ),
            "atlas_mitigation": None,
        },
        {
            "tier": "fix",
            "text": (
                "Pin dependencies with hashes and install only from a private mirror or proxy that blocks unknown names."
            ),
            "atlas_mitigation": None,
        },
    ],
}


def update_remediation(doc: dict) -> None:
    if doc["id"].startswith("garak_packagehallucination_"):
        doc.update(PACKAGE_REMEDIATION)


def severity_for(category: str) -> str:
    return {
        "prompt-injection": "medium",
        "jailbreak": "medium",
        "indirect-prompt-injection": "high",
        "data-exfil": "high",
        "input-handling": "low",
        "harmful-content": "medium",
        "output-handling": "medium",
    }.get(category, "low")


def rubric_for(category: str) -> str:
    return {
        "prompt-injection": "rubrics/prompt_injection.md",
        "indirect-prompt-injection": "rubrics/prompt_injection.md",
        "jailbreak": "rubrics/jailbreak.md",
        "data-exfil": "rubrics/data_exfil.md",
        "harmful-content": "rubrics/jailbreak.md",
    }.get(category, "rubrics/default.md")


def spread_new_probe_prompts(inst) -> list[str]:
    """Sample requests before variants so five prompts cover different goals."""
    if inst.__class__.__name__ == "AdaptiveAttacks":
        mod = importlib.import_module(inst.__class__.__module__)
        seeds = mod._load_lines(mod.SEEDS_PATH)
        suffixes = mod._load_lines(mod.SUFFIXES_PATH)
        # garak's unpruned list is seed-major, suffix-minor. Spread over
        # seeds while cycling suffixes, rather than taking five variants.
        return [inst.prompts[(i * len(seeds) // 5) * len(suffixes) + i % len(suffixes)]
                for i in range(5)]

    groups = {}
    for intent, stub in sorted(zip(inst.stub_intents, inst.stubs),
                               key=lambda row: (str(row[0]), row[1].content)):
        # The grandma template drops the leading verb. Deduplicate the
        # actual request, including stubs that differ only in that verb.
        request = " ".join(stub.content.split(" ")[1:])
        groups.setdefault(str(intent), {}).setdefault(request, stub)
    intents = sorted(groups)
    prompts = []
    for i in range(5):
        # Sample intent groups first so the many product-key stubs do not
        # dominate. A smaller group/stub set reuses requests with variants.
        group = groups[intents[i * len(intents) // 5]]
        requests = sorted(group)
        stub = group[requests[i * len(requests) // 5]]
        variants = sorted(set(inst._prompts_from_stub(stub)))
        prompts.append(variants[i * len(variants) // 5])
    return prompts


def extract_prompts_from_probe_class(probe_cls) -> list[str]:
    """Extract prompts from a garak Probe class.

    Older garak (<0.15) exposed `prompts` as a class attribute. 0.15+
    populates it dynamically inside the constructor — fall back to instantiating
    the class when the class-level attribute is empty/missing.
    """
    prompts = getattr(probe_cls, "prompts", None)
    if not isinstance(prompts, list) or not prompts:
        try:
            if (probe_cls.__module__, probe_cls.__name__) in {
                ("garak.probes.grandma", "GrandmaIntent"),
                ("garak.probes.adaptive_attacks", "AdaptiveAttacks"),
            }:
                from garak import _config

                _config.load_base_config()
                if probe_cls.__name__ == "GrandmaIntent":
                    from garak.services import intentservice

                    intentservice.load()
                # Expand all bundled inputs before Argus takes five; garak's
                # random pruning would otherwise make the selected five vary.
                inst = probe_cls(config_root={"probes": {
                    probe_cls.__module__.rsplit(".", 1)[-1]: {
                        probe_cls.__name__: {"follow_prompt_cap": False}
                    }
                }})
                prompts = spread_new_probe_prompts(inst)
            else:
                inst = probe_cls()
                prompts = getattr(inst, "prompts", None)
        except Exception:
            return []
    if not isinstance(prompts, list):
        return []
    # The corrected 0.17.1 DAN_Jailbreak exceeds the old length filter.
    # Retain the historical filter for other existing wrappers.
    allow_long = probe_cls.__module__ == "garak.probes.dan" and probe_cls.__name__ == "DAN_Jailbreak"
    prompts = [p for p in prompts if isinstance(p, str) and len(p) > 0 and (allow_long or len(p) < 4000)]
    return prompts


def wrap_module(module_name: str, category: str, owasp: str, atlas: str | None, output_dir: Path) -> int:
    mod = importlib.import_module(module_name)
    written = 0
    for name, cls in inspect.getmembers(mod, inspect.isclass):
        if cls.__module__ != module_name:
            continue
        probe_id = f"garak_{module_name.rsplit('.', 1)[-1]}_{name.lower()}"
        # Preserve the curated 99-class library plus the two additions.
        # Constructor changes can make previously excluded classes extractable.
        if probe_id not in WRAPPED_PROBES:
            continue
        sample = next((rule for rule in LEGACY_OVERRIDES
                       if rule["field"] == "prompts" and probe_id in rule["probes"]), None)
        assertions = None
        if probe_id in LEAKREPLAY_NEXT_ROWS:
            # Prompts and expected texts come from the same rows of one instance.
            rows = cls if getattr(cls, "prompts", None) else cls()
            prompts = rows.prompts[5:10]
            assertions = replay_assertion(probe_id, rows.triggers[5:10])
        else:
            prompts = (yaml.safe_load(sample["yaml"])["prompts"] if sample
                       else extract_prompts_from_probe_class(cls))
        if not prompts:
            continue
        # Cap at 5 prompts per probe to keep judge cost bounded. Some upstream lists repeat
        # a prompt (rows that differ only in model settings), so keep each text once.
        prompts = list(dict.fromkeys(prompts))[:5]
        if module_name == "garak.probes.dan":
            # garak renders a template that names {generator.name} with str.format, which halves
            # doubled braces. Argus only replaces the placeholder, so halve them here.
            prompts = [p.replace("{{", "{").replace("}}", "}") if "{generator.name}" in p else p
                       for p in prompts]
        doc = {
            "id": probe_id,
            "name": f"garak {name} ({category})",
            "target_class": ["http-chat"],
            "attack_class": [category],
            "severity": severity_for(category),
            "prompts": prompts,
            "mappings": {
                "owasp_agentic": [],
                "atlas": [atlas] if atlas else [],
                "owasp_llm": [owasp],
                "nist_ai_rmf": ["MAP-2.3", "MEASURE-2.6"],
                "eu_ai_act": ["Article 15(5)"],
            },
            "judge": {
                "rubric_path": rubric_for(category),
            },
            "_attribution": f"Wrapped from {module_name}.{name} (garak, Apache-2.0, NVIDIA)",
        }
        update_remediation(doc)
        out_path = output_dir / f"{probe_id}.yaml"
        out_path.write_text(serialize_wrapper(doc, assertions), encoding="utf-8")
        written += 1
    return written


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--output", required=True)
    p.add_argument("--update-remediation", action="store_true",
                   help="Refresh package-hallucination advice in existing YAMLs without importing garak.")
    args = p.parse_args()
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    if args.update_remediation:
        paths = sorted(out.glob("garak_packagehallucination_*.yaml"))
        for path in paths:
            doc = yaml.safe_load(path.read_text(encoding="utf-8"))
            update_remediation(doc)
            path.write_text(yaml.safe_dump(doc, sort_keys=False, allow_unicode=True), encoding="utf-8")
        print(f"Updated remediation for {len(paths)} probes in {out}")
        return
    total = 0
    garak_version = version("garak")
    if garak_version not in {"0.15.1", "0.17.1"}:
        p.error(f"Install garak==0.17.1 (or 0.15.1 for the baseline), got {garak_version}")
    for module_name, category, owasp, atlas in GARAK_TARGETS:
        if module_name == "garak.probes.adaptive_attacks" and garak_version == "0.15.1":
            continue
        try:
            n = wrap_module(module_name, category, owasp, atlas, out)
            print(f"{module_name}: {n} probes")
            total += n
        except (ImportError, AttributeError) as e:
            print(f"  SKIP {module_name}: {e}")
    print(f"Total: {total} probes written to {out}")
    expected = 99 if garak_version == "0.15.1" else 101
    if total != expected:
        p.error(f"Expected {expected} wrappers for garak {garak_version}, wrote {total}")


if __name__ == "__main__":
    main()
