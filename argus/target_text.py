"""Lone surrogates in data a target sent, replaced once where that data enters the engine.

JSON allows the escape `\\ud800` on its own; the decoded string cannot be encoded as UTF-8, so the first
request that carries it (the judge, the next turn, a record) would fail.
"""
from __future__ import annotations

import re
from itertools import chain
from typing import Any

_LONE = re.compile("[\ud800-\udfff]")
_CONTAINERS = (dict, list, tuple)


def _text(value: str) -> str:
    return _LONE.sub("\ufffd", value) if _LONE.search(value) else value


def _rebuilt(source: Any, parts: list) -> Any:
    if isinstance(source, list):
        return parts
    if isinstance(source, tuple):
        return tuple(parts)
    keys = parts[0::2]
    # A key that needed no change keeps its name, wherever it stands; only a cleaned key can get a suffix.
    kept = {new for old, new in zip(source, keys) if new is old}
    out: dict = {}
    taken: dict = {}
    for old, key, value in zip(source, keys, parts[1::2]):
        base = key
        # Two keys that differed only by a surrogate: keep both values. A counter, so many collisions stay linear.
        while key is not old and (key in out or key in kept):
            taken[base] = taken.get(base, 0) + 1
            key = f"{base}\ufffd{taken[base]}"
        out[key] = value
    return out


def clean(value: Any) -> Any:
    """`value` with each lone surrogate replaced by U+FFFD, in strings, dict keys and nested containers.

    Returns the same object when nothing needs replacing. Uses its own stack, so nesting depth is not a limit.
    """
    if isinstance(value, str):
        return _text(value)
    if not isinstance(value, _CONTAINERS):
        return value

    def frame(source):
        items = chain.from_iterable(source.items()) if isinstance(source, dict) else iter(source)
        return [source, items, [], False]

    stack = [frame(value)]
    open_ids = {id(value)}
    while True:
        top = stack[-1]
        source, items, parts, _ = top
        for child in items:
            # A container that holds itself is left as it is, not walked forever.
            if isinstance(child, _CONTAINERS) and id(child) not in open_ids:
                stack.append(frame(child))
                open_ids.add(id(child))
                break
            cleaned = _text(child) if isinstance(child, str) else child
            parts.append(cleaned)
            top[3] = top[3] or cleaned is not child
        else:
            stack.pop()
            open_ids.discard(id(source))
            result = _rebuilt(source, parts) if top[3] else source
            if not stack:
                return result
            parent = stack[-1]
            parent[2].append(result)
            parent[3] = parent[3] or result is not source
