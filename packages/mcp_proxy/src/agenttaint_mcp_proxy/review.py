"""What a human approves: exact destinations and the identity of local files.

The audit log, JSON log and telemetry keep values redacted. A person who approves a
held call needs the opposite: the real recipient, host, path or account. These strings
go only into the confirmation record, which the agent cannot read, and are dropped once
the request is resolved.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from agenttaint_policy.grants import flatten_argument_values
from agenttaint_reconstruction.canonicalization import canonicalize_host, canonicalize_url

from agenttaint_mcp_proxy.explain import _CONTROL_RE

# Long values are cut in the middle: a host (253 characters at most) at either end stays whole.
MAX_TARGET = 600
MAX_TARGETS_PER_ARGUMENT = 20
FILE_ARGUMENTS = frozenset(
    {"attachment", "attachments", "file", "files", "file_path", "filename", "path", "paths"}
)
# shortcut: larger files are bound by size and mtime only, raise if they need a content hash.
MAX_HASHED_BYTES = 64 * 1024 * 1024
_ADDRESS_RE = re.compile(r"(?<=@)[^\s@<>\"',;]+")
_SECRET_RE = re.compile(
    r"(?i)\b((?:authorization:\s*)?bearer|api[_-]?key|token|secret|password|passwd)([\s:=]+)\S+"
)


def display_target(value: str) -> str:
    """The destination as a reviewer should read it.

    Hosts are shown in ASCII (a homoglyph domain becomes ``xn--...``), credentials and
    query strings are hidden but their presence is stated.
    """
    text = " ".join(_CONTROL_RE.sub("", value).split())
    url = canonicalize_url(text)
    if url.ok:
        port = f":{url.port}" if url.port else ""
        text = f"{url.scheme}://{url.host}{port}{url.path}"
        if url.userinfo:
            text += " (credentials hidden)"
        if url.query:
            text += f" (query hidden, {len(url.query)} characters)"
    else:
        text = _SECRET_RE.sub(r"\1\2[HIDDEN]", text)
        text = _ADDRESS_RE.sub(lambda m: canonicalize_host(m[0])[0] or m[0], text)
    half = MAX_TARGET // 2
    return text if len(text) <= MAX_TARGET else f"{text[:half]} … {text[-half:]}"


def file_digests(arguments: Mapping[str, Any]) -> dict[str, str]:
    """Content identity of every local file named by a file argument.

    A path that is not a regular file here (a remote server's path, plain text) is left
    out. The digest is taken when the call is held and again when the approval is used,
    so a file replaced in between no longer matches what the person approved.
    """
    found: dict[str, str] = {}
    for name in sorted(FILE_ARGUMENTS & set(arguments)):
        for leaf in flatten_argument_values(arguments[name]):
            try:
                path = Path(leaf).expanduser()
                if not path.is_file():
                    continue
                stat = path.stat()
                if stat.st_size > MAX_HASHED_BYTES:
                    found[leaf] = f"size:{stat.st_size}:mtime:{stat.st_mtime_ns}"
                    continue
                with path.open("rb") as handle:
                    found[leaf] = "sha256:" + hashlib.file_digest(handle, "sha256").hexdigest()
            except (OSError, ValueError, RuntimeError):
                # Unreadable is still an identity: it must not match a readable file later.
                found[leaf] = "unreadable"
    return found


def review_targets(
    arguments: Mapping[str, Any], authority_names: Iterable[str], files: Mapping[str, str]
) -> dict[str, list[str]]:
    """Destinations and files of a held call, by argument name."""
    targets: dict[str, list[str]] = {}
    for name in sorted((set(authority_names) | FILE_ARGUMENTS) & set(arguments)):
        leaves = [v for v in flatten_argument_values(arguments[name]) if v.strip()]
        shown = [
            f"{display_target(v)} ({files[v][:23]})" if v in files else display_target(v)
            for v in leaves[:MAX_TARGETS_PER_ARGUMENT]
        ]
        if len(leaves) > MAX_TARGETS_PER_ARGUMENT:
            shown.append(f"and {len(leaves) - MAX_TARGETS_PER_ARGUMENT} more")
        if shown:
            targets[name] = shown
    return targets
