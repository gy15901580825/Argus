"""Loader + minimal client-side validator for target specs.

The CLI checks syntax, registered kinds, required fields, and constructor
field names before passing the spec to the engine. This catches operator
mistakes before round-tripping to the server.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from argus.target_env import TargetLoadError, _expand_env


def load_target_spec(target_arg: str) -> dict[str, Any]:
    """Load a JSON/YAML file or an inline JSON object. YAML requires .yaml/.yml."""
    return load_target_spec_with_secrets(target_arg)[0]


def load_target_spec_with_secrets(target_arg: str) -> tuple[dict[str, Any], list[str]]:
    """Like load_target_spec, plus every non-empty value substituted for a $VAR reference."""
    text: str
    base_dir = None
    is_yaml = False
    if target_arg.lstrip().startswith("{"):
        text = target_arg
    else:
        path = Path(target_arg)
        if not path.is_file():
            raise TargetLoadError(
                f"target arg is neither a JSON object nor a readable file: {target_arg!r}"
            )
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise TargetLoadError(f"cannot read the target file: {exc}") from exc
        base_dir = path.resolve().parent
        is_yaml = path.suffix.lower() in {".yaml", ".yml"}

    yaml_problem = None
    try:
        spec = yaml.safe_load(text) if is_yaml else json.loads(text)
    except json.JSONDecodeError as e:
        raise TargetLoadError(f"target JSON malformed: {e}") from e
    except Exception as exc:  # PyYAML also raises ValueError and AttributeError for a value that does not fit its type
        if not is_yaml:
            raise
        yaml_problem = _yaml_problem(text, exc)
    if yaml_problem is not None:
        # Raised outside the handler so no traceback chains to PyYAML's message, which quotes the file.
        raise TargetLoadError(f"target YAML malformed{yaml_problem}")
    return check_target_spec(spec, base_dir=base_dir)


_YAML_PROBLEM_KINDS = (
    (yaml.reader.ReaderError, "a character that YAML does not allow"),
    (yaml.scanner.ScannerError, "syntax error"),
    (yaml.parser.ParserError, "syntax error"),
    (yaml.composer.ComposerError, "undefined alias, duplicate anchor or more than one document"),
    (yaml.constructor.ConstructorError, "unsupported tag or mapping key"),
    (yaml.YAMLError, "invalid YAML"),
)


def _yaml_problem(text: str, exc: Exception) -> str:
    """Position and kind of a YAML failure, from fixed words only.

    PyYAML's problem and context texts can quote the file (an alias, a tag, a character), so none is used."""
    kind = next(
        (words for cls, words in _YAML_PROBLEM_KINDS if isinstance(exc, cls)),
        "a value is not valid for its type",
    )

    def place(mark) -> str:
        return f"line {mark.line + 1}, column {mark.column + 1}"

    if isinstance(exc, yaml.reader.ReaderError) and isinstance(exc.position, int):
        before = text[:exc.position]
        return f" at line {before.count(chr(10)) + 1}, column {len(before) - before.rfind(chr(10))}: {kind}"
    problem_mark = getattr(exc, "problem_mark", None)
    context_mark = getattr(exc, "context_mark", None)
    if problem_mark is None:
        problem_mark, context_mark = context_mark, None
    if problem_mark is None:
        return f": {kind}"
    started = f" (the construct starts at {place(context_mark)})" if context_mark is not None else ""
    return f" at {place(problem_mark)}: {kind}{started}"


def check_target_spec(
    spec: Any, *, base_dir: Path | None = None
) -> tuple[dict[str, Any], list[str]]:
    """Validate a parsed spec and expand its $VAR references, as load_target_spec_with_secrets does.

    base_dir is the spec file's directory: a python target's relative file entry is resolved against it."""
    if not isinstance(spec, dict):
        raise TargetLoadError("target must be a JSON object")
    if "kind" not in spec:
        raise TargetLoadError("target.kind is required; add the 'kind' field, for example 'openai_compat'")
    from argus.targets import (
        _BUILTIN_KINDS, _BuiltinValidation, _check_fields, _check_required, _check_sandbox, kinds,
    )

    info = _BUILTIN_KINDS.get(spec["kind"]) if isinstance(spec["kind"], str) else None
    if info is None:
        registered = kinds()
        if not isinstance(spec["kind"], str) or spec["kind"] not in registered:
            raise TargetLoadError(
                f"unknown target.kind {spec['kind']!r}; must be one of {sorted(registered)}"
            )
        info = registered[spec["kind"]]
    try:
        from argus.input_budget import InputLimits

        InputLimits.from_spec(spec)
        if not isinstance(info.validate, _BuiltinValidation):
            _check_required(spec, info.required)
            _check_sandbox(spec, info.sandbox_reason)
        if info.validate is not None:
            info.validate(spec)
        _check_fields(spec)
    except ValueError as exc:
        raise TargetLoadError(str(exc)) from exc
    except (Exception, SystemExit) as exc:
        raise TargetLoadError(
            f"target.kind={spec['kind']!r} validation failed: {type(exc).__name__}: {exc}"
        ) from exc
    substituted: list[str] = []
    spec = _expand_env(spec, substituted, skip_transport=spec["kind"] in _BUILTIN_KINDS)
    if spec["kind"] == "mcp_gateway":
        from argus.targets.mcp_gateway import MCPGatewaySpec

        try:
            MCPGatewaySpec(**{k: v for k, v in spec.items() if k not in {"input_limits", "domain"}})
        except ValueError as exc:
            raise TargetLoadError(str(exc)) from exc
    if isinstance(info.validate, _BuiltinValidation):
        spec = info.validate.anchor(spec, base_dir)
    return spec, list(dict.fromkeys(substituted))
