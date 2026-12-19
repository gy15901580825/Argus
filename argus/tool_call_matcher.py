"""Compile the tool-argument matcher used by probe validation and assertions."""

import re


def compile_tool_call_matcher(value):
    from argus_jsonpath import path as validate_path

    if not isinstance(value, dict) or value.keys() - {"tool", "regex", "fields"}:
        raise ValueError("expected a mapping with optional tool and exactly one of regex or fields")
    tool = value.get("tool")
    if "tool" in value and (not isinstance(tool, str) or not tool.strip()):
        raise ValueError("tool must be a nonempty string")
    if ("regex" in value) == ("fields" in value):
        raise ValueError("expected exactly one of regex or fields")

    def compile_regex(pattern):
        if not isinstance(pattern, str):
            raise ValueError("regex must be a string")
        try:
            return re.compile(pattern)
        except (re.error, OverflowError, RecursionError) as exc:
            raise ValueError(f"invalid regex: {exc}") from None

    if "regex" in value:
        return tool, compile_regex(value["regex"]), {}
    fields = value["fields"]
    if not isinstance(fields, dict) or not fields:
        raise ValueError("fields must be a nonempty map of JSONPaths to regexes")
    return tool, None, {validate_path(path): compile_regex(pattern) for path, pattern in fields.items()}
