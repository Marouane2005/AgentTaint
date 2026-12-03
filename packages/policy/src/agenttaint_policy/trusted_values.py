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
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

from agenttaint_core.hashing import content_hash

from agenttaint_policy.grants import flatten_argument_values

SOURCE_TASK = "task"
SOURCE_TRUSTED_TOOL = "trusted_tool"
SOURCE_ALLOWLIST = "allowlist"

# Characters that continue an identifier-like token on either side of a match.
_LEFT_GUARD = r"(?<![A-Za-z0-9_@\-/.:+%])"
_RIGHT_GUARD = r"(?![A-Za-z0-9_@\-/:+%]|\.[A-Za-z0-9])"
_NUMBER_RE = re.compile(r"(?<![A-Za-z0-9_.\-])\d+(?:[.,]\d+)?(?![A-Za-z0-9_]|[.,]\d)")
_NUMERIC_VALUE_RE = re.compile(r"^-?\d+(?:\.\d+)?$")
MIN_TEXT_VALUE_LENGTH = 2


def _case_insensitive(value: str) -> bool:
    lowered = value.casefold()
    return "@" in value or "://" in value or lowered.startswith("www.")


def value_occurs_in(value: str, text: str) -> bool:
    """True when ``value`` appears in ``text`` as a whole token (exact, no fuzzing).

    Numbers compare by numeric value (``4`` matches ``4.00``); email addresses and
    URLs compare case-insensitively; everything else is case-sensitive.
    """
    v = value.strip()
    if not v or not text:
        return False
    if _NUMERIC_VALUE_RE.match(v):
        target = float(v)
        for token in _NUMBER_RE.findall(text):
            try:
                if float(token.replace(",", ".")) == target:
                    return True
            except ValueError:
                continue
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


def trusted_authority_coverage(
    *,
    arguments: Mapping[str, object],
    authority_argument_names: Iterable[str],
    texts: Iterable[TrustedText] = (),
    allowlist: Iterable[AllowlistEntry] = (),
) -> TrustedCoverage:
    """Check every present authority-argument leaf against the trusted sources."""
    texts = list(texts)
    allowlist = list(allowlist)
    coverage = TrustedCoverage()
    for name in sorted(set(authority_argument_names)):
        if name not in arguments:
            continue
        for leaf in flatten_argument_values(arguments[name]):
            if not leaf.strip():
                continue
            key = (name, content_hash(leaf))
            hit: CoveredValue | None = None
            for entry in allowlist:
                if entry.matches(leaf):
                    hit = CoveredValue(name, key[1], SOURCE_ALLOWLIST, None)
                    break
            if hit is None:
                for t in texts:
                    if value_occurs_in(leaf, t.text):
                        hit = CoveredValue(name, key[1], t.source, t.span_id)
                        break
            if hit is None:
                coverage.uncovered.append(key)
            else:
                coverage.covered[key] = hit
    return coverage
