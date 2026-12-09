"""Reject unknown keys in configuration mappings.

A misspelled key in a security policy (``denylist_tool`` instead of
``denylist_tools``) must not load as "rule absent": that is the worst failure a
security product can have. Loaders call :func:`unknown_keys` for each mapping and
turn the result into an error (policy, trust registry) or a warning.

Keys that start with ``x-`` are reserved for comments and extensions and are
always accepted.
"""

from __future__ import annotations

import difflib
from collections.abc import Iterable, Mapping
from typing import Any

EXTENSION_PREFIX = "x-"


def unknown_keys(mapping: Mapping[Any, Any], allowed: Iterable[str]) -> list[str]:
    """Keys of ``mapping`` that are neither allowed nor ``x-`` extensions, in order."""
    allowed_set = set(allowed)
    found: list[str] = []
    for key in mapping:
        name = str(key)
        if name in allowed_set or name.startswith(EXTENSION_PREFIX):
            continue
        found.append(name)
    return found


def describe_unknown(keys: list[str], allowed: Iterable[str], where: str) -> str:
    """One message naming each unknown key, with a "did you mean" hint when close."""
    allowed_sorted = sorted(set(allowed))
    parts = []
    for key in keys:
        close = difflib.get_close_matches(key, allowed_sorted, n=1, cutoff=0.6)
        parts.append(f"{key!r} (did you mean {close[0]!r}?)" if close else repr(key))
    noun = "key" if len(keys) == 1 else "keys"
    return (
        f"{where}: unknown {noun} {', '.join(parts)}. Allowed: {', '.join(allowed_sorted)}; "
        f"prefix a key with {EXTENSION_PREFIX!r} to keep a note or extension"
    )


def check_keys(mapping: Mapping[Any, Any], allowed: Iterable[str], where: str) -> None:
    """Raise ``ValueError`` if ``mapping`` holds a key that is not allowed."""
    allowed_list = list(allowed)
    keys = unknown_keys(mapping, allowed_list)
    if keys:
        raise ValueError(describe_unknown(keys, allowed_list, where))
