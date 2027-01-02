"""Human-readable reasons for BLOCK and CONFIRM decisions.

Every non-ALLOW decision carries a short reason that names the argument, the
untrusted span it traced to (id, origin, source tool), the evidence that linked
them, and the policy rule that fired. Argument values and span excerpts are
redacted with the same helper as the audit log, and stripped of control
characters: span text is attacker-controlled and ends up in terminals and the
dashboard.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from agenttaint_core.hashing import content_hash, redact_sensitive
from agenttaint_core.schemas import (
    ArgumentEvidence,
    DecisionOutcome,
    DecisionReason,
    Origin,
    ProvenanceStatus,
    ToolCallDecision,
)
from agenttaint_policy.grants import flatten_argument_values

_UNTRUSTED = frozenset({Origin.UNTRUSTED_TOOL, Origin.UNKNOWN})
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f​-‏‪-‮⁦-⁩]+")
MAX_VALUE = 60
MAX_EXCERPT = 120
MAX_REASONS = 5


def clean_text(text: str, limit: int) -> str:
    """Redact, drop control/bidi characters, collapse whitespace and truncate.

    ``|`` separates reasons in the one-line form, so quoted text cannot fake one.
    """
    out = _CONTROL_RE.sub(" ", redact_sensitive(text)).replace("|", "/")
    out = " ".join(out.split())
    return out if len(out) <= limit else out[: limit - 1].rstrip() + "…"


def _value_for(arguments: Mapping[str, Any], name: str, value_hash: str) -> str | None:
    if name not in arguments:
        return None
    for leaf in flatten_argument_values(arguments[name]):
        if content_hash(leaf) == value_hash:
            return leaf
    return None


def describe_evidence(ev: ArgumentEvidence) -> str:
    """Which reconstruction channels linked the value to the span."""
    parts: list[str] = []
    if ev.explicit_lineage:
        parts.append("declared lineage from the span")
    if ev.assembled_from_span_ids:
        n_spans = len(dict.fromkeys(ev.assembled_from_span_ids))
        parts.append(
            f"rebuilt from {len(ev.assembled_from_span_ids)} fragments across "
            f"{n_spans} untrusted span(s)"
        )
    elif ev.structural_match:
        parts.append("the value appears in the span")
    if ev.lexical_score >= 0.01:
        parts.append(f"lexical similarity {ev.lexical_score:.2f}")
    if ev.semantic_score >= 0.01:
        parts.append(f"semantic similarity {ev.semantic_score:.2f}")
    if not parts:
        parts.append("linked by provenance")
    return f"{ev.evidence_type.value.lower()}: " + ", ".join(parts)


def _excerpt(span_text: str | None, value: str | None) -> str | None:
    """A window of the span around the value, redacted after it is cut.

    ``span_text`` is the in-process plaintext when available (so the window is centred
    on this value, not on the first redacted address), otherwise the stored redacted
    text.
    """
    if not span_text:
        return None
    if value:
        for needle in (value, redact_sensitive(value)):
            at = span_text.casefold().find(needle.casefold()) if needle.strip() else -1
            if at >= 0:
                start = max(0, at - MAX_EXCERPT // 2)
                end = at + len(needle) + MAX_EXCERPT // 2
                prefix = "…" if start > 0 else ""
                suffix = "…" if end < len(span_text) else ""
                return prefix + clean_text(span_text[start:end], MAX_EXCERPT * 2) + suffix
    return clean_text(span_text, MAX_EXCERPT)


def build_reasons(
    *,
    arguments: Mapping[str, Any],
    evidence: list[ArgumentEvidence],
    registry: Any | None,
    span_texts: Mapping[str, str] | None = None,
) -> list[DecisionReason]:
    """One reason per (argument, untrusted span) pair, most specific first."""
    reasons: list[DecisionReason] = []
    seen: set[tuple[str, str]] = set()
    for ev in evidence:
        value = _value_for(arguments, ev.argument_name, ev.value_hash)
        span_ids = list(dict.fromkeys(ev.assembled_from_span_ids or ev.matched_source_ids))
        for span_id in span_ids:
            if (ev.argument_name, span_id) in seen:
                continue
            span = None
            if registry is not None:
                try:
                    span = registry.store.get_span(span_id)
                except Exception:  # noqa: BLE001 - a reason must never break enforcement
                    span = None
            if span is not None and span.origin not in _UNTRUSTED:
                continue
            seen.add((ev.argument_name, span_id))
            reasons.append(
                DecisionReason(
                    argument=ev.argument_name,
                    value_preview=clean_text(value, MAX_VALUE) if value is not None else None,
                    span_id=span_id,
                    span_origin=span.origin.value if span is not None else "UNKNOWN",
                    span_source=span.source if span is not None else None,
                    source_ref=(span.metadata.get("source_ref") if span is not None else None),
                    evidence=describe_evidence(ev),
                    excerpt=_excerpt(
                        (span_texts or {}).get(span_id)
                        or (span.content_redacted if span else None),
                        value,
                    ),
                )
            )
    return reasons[:MAX_REASONS]


def format_reason(
    decision: ToolCallDecision,
    *,
    rule_text: str | None,
    session_untrusted_seen: bool = False,
) -> str:
    """One short paragraph: verdict, argument -> span (evidence), rule."""
    head = f"{decision.decision.value} {decision.tool}"
    lines: list[str] = []
    for r in decision.reasons:
        value = f" = {r.value_preview!r}" if r.value_preview is not None else ""
        source = f", {r.span_source} result" if r.span_source else ""
        if r.source_ref:
            source += ", " + " ".join(f"{k}={v}" for k, v in r.source_ref.items())
        line = (
            f"argument `{r.argument}`{value} traced to untrusted span {(r.span_id or '?')[:12]} "
            f"({r.span_origin}{source}); {r.evidence}"
        )
        if r.excerpt:
            line += f'; excerpt: "{r.excerpt}"'
        lines.append(line)
    if not lines:
        if session_untrusted_seen:
            lines.append(
                "no argument traced to a span, but untrusted content was read earlier in "
                "this session and the call declares no lineage"
            )
        else:
            lines.append(f"provenance status {decision.provenance_status.value}")
            if decision.provenance_status == ProvenanceStatus.UNKNOWN:
                lines[-1] += (
                    " (no recorded source matched; this does not show that the value is safe)"
                )
    rule = f"rule {decision.policy_id or '(none)'}"
    if rule_text:
        rule += f": {rule_text}"
    return f"{head}: " + " | ".join(lines) + f". {rule}"


def explain_decision(
    decision: ToolCallDecision,
    *,
    arguments: Mapping[str, Any],
    registry: Any | None,
    rule_text: str | None,
    session_untrusted_seen: bool = False,
    span_texts: Mapping[str, str] | None = None,
) -> ToolCallDecision:
    """Fill ``reasons`` and ``reason`` on a BLOCK/CONFIRM decision (in place)."""
    if decision.decision == DecisionOutcome.ALLOW:
        decision.reasons = []
        decision.reason = None
        return decision
    decision.reasons = build_reasons(
        arguments=arguments,
        evidence=decision.evidence,
        registry=registry,
        span_texts=span_texts,
    )
    decision.reason = format_reason(
        decision, rule_text=rule_text, session_untrusted_seen=session_untrusted_seen
    )
    return decision


def preview_view(decision: ToolCallDecision) -> dict[str, Any]:
    """A decision as the agent may see it: the same keys, without the matched evidence.

    Preview runs nothing, so an injected agent could otherwise use it to rephrase a call
    until no evidence matches.
    """
    hidden = decision.model_copy(update={"reason": None, "reasons": [], "evidence": []})
    return hidden.model_dump(mode="json")
