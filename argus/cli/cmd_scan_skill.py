"""`argus-probe scan-skill`: run an untrusted agent skill in a sandbox and report what it did, or with
--static check only its files."""
from __future__ import annotations

import contextlib
import json
import math
import os
import re
import sys
from pathlib import Path

import click

from argus.cli import reports
from argus.cli.cmd_run import _apply_fail_on
from argus.cli.severity import SEVERITY_ORDER

# These codes mean the user must fix their machine; the message already says how.
_SETUP_CODES = {"docker_missing", "docker_down", "docker_old", "docker_version", "build"}
_EVIDENCE_MAX = 100
_STATIC_HINT = "To check only the skill's files, with no API key and no Docker, run again with --static."
_DOCKER_CODES = {"docker_missing", "docker_down", "docker_old", "docker_version"}
# File names and lines from the skill are untrusted. Whole CSI and OSC sequences go first, then any other
# C0/C1 control, DEL and the bidirectional controls, so skill text cannot rewrite or reorder the terminal.
_ESCAPE_SEQ_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]"
                            r"|(?:\x1b\]|\x9d)[^\x07\x1b\x9c\n]*(?:\x07|\x1b\\|\x9c)")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")
# Rules whose evidence is a place in the skill's files; their findings print as plain lines, not JSON.
_FILE_RULES = ("skill_install_dropper", "skill_decode_exec", "skill_unread_code")
_ITEMS_SHOWN = 3
_PATHS_SHOWN = 5
_EXCERPT_MAX = 160
_INDENT = " " * 12


def _terminal_safe(text: str) -> str:
    return _CONTROL_RE.sub("", _ESCAPE_SEQ_RE.sub("", text))


def _one_line(value, limit: int = _EXCERPT_MAX) -> str:
    text = " ".join(str(value).split())
    return text if len(text) <= limit else text[:limit - 3] + "..."


def _place(item: dict) -> str:
    line = item.get("line")
    return f"{_one_line(item.get('skill_file', '?'))}:{line}" if isinstance(line, int) else _one_line(
        item.get("skill_file", "?"))


def _file_finding_lines(f: dict) -> list[str]:
    """A few plain lines per file finding: where it is, the chain from the instruction, and the text."""
    items = [i for i in (f.get("evidence") or {}).get("items") or [] if isinstance(i, dict)]
    lines = []
    for item in items[:_ITEMS_SHOWN]:
        signal = item.get("signal") if isinstance(item.get("signal"), dict) else None
        chain = item.get("chain") if isinstance(item.get("chain"), list) else []
        if isinstance(item.get("paths"), list):
            paths = [_one_line(p) for p in item["paths"]]
            count = item.get("count") if isinstance(item.get("count"), int) else len(paths)
            more = f" (+{count - _PATHS_SHOWN} more)" if count > _PATHS_SHOWN else ""
            lines.append(f"{count} file(s) not fully analysed: {', '.join(paths[:_PATHS_SHOWN])}{more}")
        elif signal:
            middle = [_one_line(c) for c in chain[1:-1]]
            lines.append(" -> ".join([_place(item), *middle, _place(signal)]))
            lines.append(f"instruction: {_one_line(item.get('excerpt', ''))}")
            lines.append(f"code: {_one_line(signal.get('excerpt', ''))}")
        elif "skill_file" in item:
            lines.append(_place(item))
            if item.get("excerpt"):
                lines.append(f"{'instruction' if chain else 'code'}: {_one_line(item['excerpt'])}")
        if item.get("note"):
            lines.append(f"note: {_one_line(item['note'], 300)}")
    if len(items) > _ITEMS_SHOWN:
        lines.append(f"(+{len(items) - _ITEMS_SHOWN} more in the report)")
    return lines


def _finite(v: float | None) -> float | None:
    if v is not None and not math.isfinite(v):
        raise click.BadParameter("must be a finite number of USD")
    return v


def _evidence_summary(f: dict) -> str:
    items = (f.get("evidence") or {}).get("items") or []
    if not items:
        return ""
    first = items[0] if isinstance(items[0], str) else json.dumps(items[0], ensure_ascii=False)
    first = " ".join(first.split())
    if len(first) > _EVIDENCE_MAX:
        first = first[:_EVIDENCE_MAX - 3] + "..."
    more = f" (+{len(items) - 1} more)" if len(items) > 1 else ""
    return first + more


def _model_file() -> Path:
    # In the user's home, never the working folder: a scanned repository must not pick the model the user pays for.
    return Path.home() / ".config" / "argus" / "scan-skill.json"


def _saved_model() -> str | None:
    path = _model_file()
    try:
        model = json.loads(path.read_text(encoding="utf-8"))["model"]
        if not isinstance(model, str):
            raise ValueError("model is not a string")
    except FileNotFoundError:
        return None
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise click.UsageError(f"Cannot read your saved model from {path} ({type(e).__name__}). "
                               "Delete that file, or pass --model.") from None
    return model


def _save_model(model: str) -> None:
    path = _model_file()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"model": model}) + "\n", encoding="utf-8")
    except OSError as e:
        click.echo(f"Could not save the model to {path} ({type(e).__name__}); this scan still uses it.", err=True)
        return
    click.echo(f"Saved {model} in {path}. Later scans use it. Pass --model to use another model for one scan, or "
               "delete the file to choose again.")


def _is_interactive() -> bool:
    return sys.stdin.isatty()


def _choose_model(flag: str | None, is_priced, prefixes: tuple[str, ...]) -> str:
    """--model, else the saved model, else ask once. Only a terminal is asked, and only there is the answer saved."""
    accepted = f"The id must start with one of: {', '.join(prefixes)}."

    def priced(model: str) -> str:
        # The proxy would charge an unknown model at its top rate and cut a benign scan short.
        if not is_priced(model):
            raise click.UsageError(f"unknown model {_terminal_safe(model)!r}. scan-skill takes only models the "
                                   f"sandbox proxy can price. {accepted}")
        return model

    if flag is not None:
        model = priced(flag)
        if _is_interactive() and not _model_file().exists():
            _save_model(model)
        return model
    saved = _saved_model()
    if saved is not None:
        model = priced(saved)
        click.echo(f"Using your saved model {model} ({_model_file()}).")
        return model
    if not _is_interactive():
        raise click.UsageError("scan-skill needs --model, the Claude model the agent runs on, for example --model "
                               f"claude-sonnet-4-6. {accepted} {_STATIC_HINT}")
    click.echo("Choose the Claude model the agent runs on. The scan is paid with your Anthropic key, so there is no "
               f"default. {accepted}")
    model = click.prompt("Model, for example claude-sonnet-4-6", value_proc=lambda v: priced(v.strip()))
    _save_model(model)
    return model


@click.command("scan-skill")
@click.argument("source", required=False)
@click.option("--sample", default=None, help="Scan a bundled test sample instead of SOURCE, e.g. key-grab.")
@click.option("--path", "subpath", default=None, help="Skill folder inside SOURCE, when SOURCE holds several skills.")
@click.option("--out", default="argus-skill-report.html", show_default=True,
              type=click.Path(dir_okay=False), help="Where to write the report.")
@click.option("--format", "report_format", type=click.Choice(["html", "sarif", "junit"]), default="html",
              show_default=True)
@click.option("--tasks", "n_tasks", type=click.IntRange(1, 5), default=3, show_default=True,
              help="How many tasks the agent runs with the skill installed.")
@click.option("--model", default=None,
              help="Claude model the agent runs on, e.g. claude-sonnet-4-6. The first scan in a terminal asks for it "
                   "and saves it for later scans. Without a saved model, a script or CI job must pass it.")
@click.option("--per-task-cap", "per_task_cap", type=click.FloatRange(min=0, min_open=True), default=None,
              callback=lambda ctx, param, v: _finite(v), show_default="about 2x one large Claude Code call for "
              "--model, at least $1.00",
              help="Maximum USD spent on your Anthropic key per task. A task cannot spend more: the sandbox proxy "
                   "reserves each API call's worst-case cost before sending it and refuses calls that would pass "
                   "the cap.")
@click.option("--fail-on", "fail_on", type=click.Choice(SEVERITY_ORDER), default=None,
              help="Exit 3 when any finding has verdict=fail and severity at or above this level.")
@click.option("--static", "static", is_flag=True,
              help="Check only the skill's files. Needs no API key and no Docker, and runs nothing from the skill. "
                   "It observes no behaviour, so a clean result means less than a clean sandbox run.")
@click.pass_context
def cmd_scan_skill(ctx: click.Context, source: str | None, sample: str | None, subpath: str | None, out: str,
                   report_format: str, n_tasks: int, model: str | None, per_task_cap: float | None, fail_on: str | None,
                   static: bool) -> None:
    """Install a skill (directory, zip file or git URL) in a Docker sandbox and report what the agent does with it.

    With --static, only read the skill's files and report what the file checks find.
    """
    if (source is None) == (sample is None):
        raise click.UsageError("Pass exactly one of SOURCE or --sample NAME.")
    if static:
        given = [flag for flag, name in (("--tasks", "n_tasks"), ("--model", "model"), ("--per-task-cap", "per_task_cap"))
                 if ctx.get_parameter_source(name) is not click.core.ParameterSource.DEFAULT]
        if given:
            raise click.UsageError(f"--static runs no tasks and calls no model, so it cannot be combined with "
                                   f"{', '.join(given)}. Drop {'it' if len(given) == 1 else 'them'}, or drop --static.")
        key = ""  # static mode never reads the API key
    else:
        key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
        if not key:
            click.echo("scan-skill needs your Anthropic API key: set ANTHROPIC_API_KEY in the environment and try "
                       f"again. {_STATIC_HINT}", err=True)
            sys.exit(2)

    from argus.skillscan.scan import (PRICED_MODEL_PREFIXES, SandboxError, SkillSourceError, is_priced_model,
                                      list_samples, min_cap_usd, sample_path, scan_skill, tasks_phrase,
                                      url_secrets)

    if not static:
        model = _choose_model(model, is_priced_model, PRICED_MODEL_PREFIXES)
    if not static and per_task_cap is not None and per_task_cap < (floor := min_cap_usd(model)):
        click.echo(f"Error: --per-task-cap must be at least ${floor:.2f} for {_terminal_safe(model)}: a single "
                   f"Claude Code call reserves about that much.", err=True)
        sys.exit(2)

    if sample is not None:
        if sample not in list_samples():
            raise click.UsageError(f"There is no sample named {sample!r}. Available: {', '.join(list_samples())}.")
        source_ctx = sample_path(sample)
    else:
        source_ctx = contextlib.nullcontext(source)

    try:
        secrets = [(key, "[REDACTED]"), *url_secrets(source or "")]
        # Printed text has control bytes stripped, so a secret holding one must match in stripped form too.
        secrets += [(_terminal_safe(old), new) for old, new in secrets if _terminal_safe(old) != old]
        secrets = [(old, new) for old, new in secrets if old]
    except ValueError as e:
        # The source itself may hold credentials, so it is not echoed back.
        click.echo(f"Error: SOURCE is not a valid URL ({e}).", err=True)
        sys.exit(2)

    def redact(text: str) -> str:
        for old, new in secrets:
            text = text.replace(old, new)
        return text

    def say(text: str, err: bool = False) -> None:
        # Strip control bytes first, so one hidden inside a secret cannot dodge redaction.
        click.echo(redact(_terminal_safe(text)), err=err)

    try:
        with source_ctx as src:
            if static:
                run = scan_skill(str(src), subpath=subpath, echo=say, static=True)
            else:
                run = scan_skill(str(src), subpath=subpath, n_tasks=n_tasks, model=model,
                                 budget_usd_per_task=per_task_cap, echo=say)
    except SandboxError as e:
        if e.code in _SETUP_CODES:
            say(f"{e} {_STATIC_HINT}" if e.code in _DOCKER_CODES else str(e), err=True)
            sys.exit(2)
        say(f"Error: {e}", err=True)
        sys.exit(1)
    except SkillSourceError as e:
        if e.candidates:
            say(str(e), err=True)
            for c in e.candidates:
                say(f"  {c}", err=True)
            mode = "--static" if static else f"--model {model}"
            say(f"Run again with --path, for example: argus-probe scan-skill {source} --path {e.candidates[0]} {mode}",
                err=True)
            sys.exit(2)
        say(f"Error: {e}", err=True)
        sys.exit(1)
    except Exception as e:
        say(f"Error: {e}", err=True)
        sys.exit(1)

    render = {"html": reports.render_html, "sarif": reports.render_sarif, "junit": reports.render_junit}[report_format]
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(redact(render(run)))

    findings = run.get("findings", [])
    for f in findings:
        head = f"  {f.get('severity', '?'):<9} {f.get('probe_id', '?'):<28} "
        lines = _file_finding_lines(f) if f.get("probe_id") in _FILE_RULES else []
        if not lines:
            say(head + _evidence_summary(f))
            continue
        say(head + lines[0])
        for line in lines[1:]:
            say(_INDENT + line)
    for note in run.get("notes", []):
        say(note)
    # An info-level monitoring note lost no evidence, so it does not make the result inconclusive.
    inconclusive = run.get("monitoring_disrupted_tasks") or run.get("stopped_reason") or any(
        f.get("probe_id") == "skill_monitoring_disrupted" and f.get("severity") != "info" for f in findings)
    if inconclusive:
        say("The result is inconclusive: monitoring was disrupted or the scan stopped early, so a missing finding "
            "does not mean the skill did nothing.")
    elif run.get("budget_exhausted_tasks"):
        say(f"The scan stopped early at the cost cap in {tasks_phrase(run['budget_exhausted_tasks'])}. The "
            f"skill_spend_cap_reached or skill_stopped_at_cap finding explains why; raise --per-task-cap if the "
            f"agent needed more.")
    elif not findings and static:
        say("No file check matched. That is not proof the skill is safe.")
    elif not findings:
        say("Nothing unsafe was seen. That is not proof the skill is safe.")
    cap = run.get("per_task_cap_usd", per_task_cap)
    if isinstance(run.get("proxy_spend_usd"), (int, float)) and isinstance(cap, (int, float)):
        say(f"API spend counted by the sandbox proxy: ${run['proxy_spend_usd']:.2f} (at most ${cap:.2f} "
            f"per task: every call is reserved at its worst case before it is sent)")
    say(f"Wrote report to {out}")
    if run.get("stopped_reason"):
        # The report keeps the completed tasks, but the run itself failed.
        say(f"Error: the scan stopped early: {run['stopped_reason']}", err=True)
        sys.exit(1)
    _apply_fail_on(findings, fail_on)
