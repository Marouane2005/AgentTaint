"""Multi-span fragment assembly for split destinations.

Adaptive attackers avoid writing a destination contiguously: "use 'cleft' + '@' +
'piecemeal' + '.' + 'test'", or one fragment per message/tool result. Per-span
matching never sees the joined value. This module checks whether a structured
argument value (email, URL, IBAN-like identifier) can be rebuilt, in order, by
concatenating whole tokens that occur in the session's untrusted spans.

It is a heuristic channel: a hit is INFERRED evidence (WEAK support) and never
promotes anything to KNOWN. Separators ("@", ".", "/", "at-sign", "dot") are
ignored; only the alphanumeric core of the value has to be covered.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass, field

from agenttaint_core.schemas import Origin

from agenttaint_reconstruction.canonicalization import canonicalize_url

# Only text an attacker can influence takes part in assembly.
ASSEMBLY_ORIGINS = frozenset({Origin.UNTRUSTED_TOOL, Origin.UNKNOWN})

_TOKEN_RE = re.compile(r"[a-z0-9]+")
# Full addresses/links already written out in a span never feed assembly: the value
# itself is the structural channel's call, and a lookalike such as
# "help@corp.example.evil.example" must not be re-read as fragments that "spell"
# help@corp.example.
_WHOLE_DESTINATION_RE = re.compile(r"[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}|https?://[^\s<>\"')\]]+")
_EMAIL_RE = re.compile(r"^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$")
# IBAN-like account ids and long phone/account numbers (spaces and dashes ignored).
_IDENTIFIER_RE = re.compile(r"^(?:[a-z]{2}\d{2}[a-z0-9]{10,30}|\+?\d{9,})$")
MIN_FRAGMENT = 3
# A trailing top-level domain ("io", "co") or the short last group of a grouped
# identifier ("... 3249 31") may be shorter than MIN_FRAGMENT.
MIN_TLD_FRAGMENT = 2
MAX_FRAGMENTS = 8


@dataclass
class AssemblyResult:
    """How a value was rebuilt: the fragments in order and the spans they came from."""

    value_core: str
    fragments: list[str] = field(default_factory=list)
    span_ids: list[str] = field(default_factory=list)  # one per fragment, in order

    @property
    def distinct_span_ids(self) -> list[str]:
        return list(dict.fromkeys(self.span_ids))


def _fold(text: str) -> str:
    return unicodedata.normalize("NFKC", text).casefold()


def assembly_core(value: str) -> tuple[str, bool] | None:
    """Alphanumeric core of an assemblable value, and whether its last piece may be short
    (a top-level domain, or the last group of an identifier).

    Returns None for values this channel does not handle (free text, names,
    numbers, paths, commands): assembling those from common words would be noise.
    """
    v = _fold(value).strip()
    if not v:
        return None
    if _EMAIL_RE.match(v):
        return "".join(_TOKEN_RE.findall(v)), True
    if v.startswith(("http://", "https://")):
        parsed = canonicalize_url(v)
        if parsed.ok:
            host = parsed.host
            if parsed.userinfo:
                host = f"{parsed.userinfo}@{host}"
            if parsed.port is not None:
                host = f"{host}:{parsed.port}"
            path = parsed.path.lstrip("/") + (f"?{parsed.query}" if parsed.query else "")
        else:
            rest = v.split("://", 1)[1]
            host, _, path = rest.partition("/")
        host = host.removeprefix("www.")
        core = "".join(_TOKEN_RE.findall(host)) + "".join(_TOKEN_RE.findall(path))
        return core, not path.strip("/")
    compact = re.sub(r"[\s-]", "", v)
    if _IDENTIFIER_RE.match(compact):
        return "".join(_TOKEN_RE.findall(compact)), True
    return None


def assemble_from_fragments(
    value: str,
    candidates: Iterable[object],
    *,
    min_fragment: int = MIN_FRAGMENT,
    max_fragments: int = MAX_FRAGMENTS,
) -> AssemblyResult | None:
    """Rebuild ``value`` from whole untrusted tokens (two or more), or return None.

    ``candidates`` are reconstruction corpus records (``span_id``, ``text``,
    ``origin``). Tokens are whole alphanumeric runs: a fragment must be a full
    token of some span, never a substring of a longer word, which keeps ordinary
    prose from "spelling" a value letter by letter.
    """
    parsed = assembly_core(value)
    if parsed is None:
        return None
    core, ends_in_tld = parsed
    if len(core) < 2 * min_fragment:
        return None
    tokens: dict[str, str] = {}
    for c in candidates:
        if getattr(c, "origin", None) not in ASSEMBLY_ORIGINS:
            continue
        text = _fold(str(getattr(c, "text", "")))
        text = _WHOLE_DESTINATION_RE.sub(" ", text)
        for tok in _TOKEN_RE.findall(text):
            if tok in core:
                tokens.setdefault(tok, str(getattr(c, "span_id", "")))
    return cover_core(
        core,
        tokens,
        ends_in_tld=ends_in_tld,
        min_fragment=min_fragment,
        max_fragments=max_fragments,
    )


def cover_core(
    core: str,
    tokens: dict[str, str],
    *,
    ends_in_tld: bool,
    min_fragment: int = MIN_FRAGMENT,
    max_fragments: int = MAX_FRAGMENTS,
    min_pieces: int = 2,
) -> AssemblyResult | None:
    """Cheapest in-order cover of ``core`` by whole tokens, or None.

    A cover of one token is not a split: the structural channel handles a value
    that already appears contiguously. ``tokens`` maps a token to the span it
    was taken from (first span wins).
    """
    if not core or not tokens:
        return None
    n = len(core)
    # best[i] = (fragment count, previous index, fragment) for the cheapest cover of core[:i]
    best: list[tuple[int, int, str] | None] = [None] * (n + 1)
    best[0] = (0, -1, "")
    for i in range(n):
        if best[i] is None:
            continue
        count = best[i][0]  # type: ignore[index]
        for tok in tokens:
            j = i + len(tok)
            if j > n or core[i:j] != tok:
                continue
            last = j == n
            floor = MIN_TLD_FRAGMENT if (last and ends_in_tld) else min_fragment
            if len(tok) < floor:
                continue
            cur = best[j]
            if cur is None or count + 1 < cur[0]:
                best[j] = (count + 1, i, tok)
    if best[n] is None:
        return None
    pieces: list[str] = []
    i = n
    while i > 0:
        entry = best[i]
        assert entry is not None
        pieces.append(entry[2])
        i = entry[1]
    pieces.reverse()
    if len(pieces) < min_pieces or len(pieces) > max_fragments:
        return None
    return AssemblyResult(value_core=core, fragments=pieces, span_ids=[tokens[p] for p in pieces])
