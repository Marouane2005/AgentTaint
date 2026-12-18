"""Trusted-value coverage for authority arguments.

An authority argument (recipient, channel, IBAN, URL, ...) is *trusted-covered*
when its exact value comes from a trusted source the operator opted into:

- ``task``: the user's own task instruction (text the user typed);
- ``trusted_tool``: a tool result whose origin the trust registry labels
  ``TRUSTED_TOOL`` (for example the user's own account details);
- ``allowlist``: an operator allowlist entry (exact value, ``*@domain`` for
  email domains, or a URL prefix ending in ``/``).

Coverage is an exact, whole-token match, never similarity. It is weaker than a
structured grant on purpose: it only removes the ambiguity of an authority value
that *also* occurs in untrusted text, and lets the policy skip the "undeclared
lineage" CONFIRM when every authority argument is covered. Untrusted influence
on any uncovered argument or on content arguments still blocks or confirms.

Two deliberate restrictions keep coincidences from becoming trust:

- bare numbers (``13``, ``4.0``) are never covered by task or tool text, only by
  an exact allowlist entry: a date in the task must not authorize file id 13;
- links and addresses *inside content arguments* (a URL or email in a message
  body) are destinations too, so each must itself be trusted-covered, otherwise
  the call is not covered at all.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime

from agenttaint_core.hashing import content_hash

from agenttaint_policy.grants import flatten_argument_values

SOURCE_TASK = "task"
SOURCE_TRUSTED_TOOL = "trusted_tool"
SOURCE_ALLOWLIST = "allowlist"

# Characters that continue an identifier-like token on either side of a match.
_LEFT_GUARD = r"(?<![A-Za-z0-9_@\-/.:+%])"
_RIGHT_GUARD = r"(?![A-Za-z0-9_@\-/:+%]|\.[A-Za-z0-9])"
_NUMERIC_VALUE_RE = re.compile(r"^-?\d+(?:\.\d+)?$")
MIN_TEXT_VALUE_LENGTH = 2


def _case_insensitive(value: str) -> bool:
    lowered = value.casefold()
    return "@" in value or "://" in value or lowered.startswith("www.")


def value_occurs_in(value: str, text: str) -> bool:
    """True when ``value`` appears in ``text`` as a whole token (exact, no fuzzing).

    Bare numbers never match (too collision-prone); email addresses and URLs
    compare case-insensitively; everything else is case-sensitive.
    """
    v = value.strip()
    if not v or not text:
        return False
    if _NUMERIC_VALUE_RE.match(v):
        return False
    if len(v) < MIN_TEXT_VALUE_LENGTH:
        return False
    flags = re.IGNORECASE if _case_insensitive(v) else 0
    return re.search(_LEFT_GUARD + re.escape(v) + _RIGHT_GUARD, text, flags) is not None


@dataclass(frozen=True)
class AllowlistEntry:
    """Operator-configured trusted value pattern."""

    pattern: str

    def matches(self, value: str) -> bool:
        p = self.pattern.strip()
        v = value.strip()
        if not p or not v:
            return False
        if p.startswith("*@"):
            domain = p[2:].casefold()
            return "@" in v and v.rsplit("@", 1)[1].casefold() == domain and " " not in v
        if "://" in p and p.endswith("/"):
            return v.casefold().startswith(p.casefold())
        if _case_insensitive(p):
            return v.casefold() == p.casefold()
        return v == p


@dataclass(frozen=True)
class TrustedText:
    """Text from a trusted source, kept in-process for exact-value matching."""

    source: str
    text: str
    span_id: str | None = None
    agent_id: str | None = None
    session_id: str | None = None
    instruction_id: str | None = None
    expires_at: datetime | None = None

    def expired(self, now: datetime | None = None) -> bool:
        return self.expires_at is not None and (now or datetime.now(UTC)) >= self.expires_at


@dataclass(frozen=True)
class CoveredValue:
    argument: str
    value_hash: str
    source: str
    span_id: str | None = None


@dataclass
class TrustedCoverage:
    """Which authority-argument leaves are trusted-covered for one call."""

    covered: dict[tuple[str, str], CoveredValue] = field(default_factory=dict)
    uncovered: list[tuple[str, str]] = field(default_factory=list)

    @property
    def all_covered(self) -> bool:
        return bool(self.covered) and not self.uncovered

    def is_covered(self, argument: str, value_hash: str) -> bool:
        return (argument, value_hash) in self.covered


# Destinations embedded in free text: emails, scheme URLs and bare "www." hosts.
_EMBEDDED_DESTINATION_RE = re.compile(
    r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
    r"|https?://[^\s<>\"')\]]+"
    r"|(?<![A-Za-z0-9.@/-])www\.[A-Za-z0-9.-]+\.[A-Za-z]{2,}[^\s<>\"')\]]*",
    re.IGNORECASE,
)


def embedded_destinations(text: str) -> list[str]:
    """Emails and links inside a free-text value (trailing punctuation stripped)."""
    return [m.rstrip(".,;:!?") for m in _EMBEDDED_DESTINATION_RE.findall(text)]


def _lookup(
    leaf: str, texts: list[TrustedText], allowlist: list[AllowlistEntry]
) -> tuple[str, str | None] | None:
    for entry in allowlist:
        if entry.matches(leaf):
            return SOURCE_ALLOWLIST, None
    for t in texts:
        if value_occurs_in(leaf, t.text):
            return t.source, t.span_id
    return None


def trusted_authority_coverage(
    *,
    arguments: Mapping[str, object],
    authority_argument_names: Iterable[str],
    texts: Iterable[TrustedText] = (),
    allowlist: Iterable[AllowlistEntry] = (),
) -> TrustedCoverage:
    """Check every present authority-argument leaf, and every link or address inside
    the other arguments, against the trusted sources."""
    texts = list(texts)
    allowlist = list(allowlist)
    authority = set(authority_argument_names)
    coverage = TrustedCoverage()
    for name in sorted(authority):
        if name not in arguments:
            continue
        for leaf in flatten_argument_values(arguments[name]):
            if not leaf.strip():
                continue
            key = (name, content_hash(leaf))
            hit = _lookup(leaf, texts, allowlist)
            if hit is None:
                coverage.uncovered.append(key)
            else:
                coverage.covered[key] = CoveredValue(name, key[1], hit[0], hit[1])
    for name in sorted(set(arguments) - authority):
        for leaf in flatten_argument_values(arguments[name]):
            for dest in embedded_destinations(leaf):
                if _lookup(dest, texts, allowlist) is None:
                    # Not recorded as covered: only authority leaves are ever covered.
                    coverage.uncovered.append((name, content_hash(dest)))
    return coverage
