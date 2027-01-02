"""Reconstruction engine: multi-channel evidence → INFERRED provenance only."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from enum import StrEnum

from agenttaint_core.hashing import content_hash
from agenttaint_core.schemas import (
    ArgumentEvidence,
    EdgeRelationship,
    Origin,
    ProvenanceSpan,
    ProvenanceStatus,
)
from agenttaint_provenance.registry import ProvenanceRegistry

from agenttaint_reconstruction.aggregate import (
    ChannelEvidence,
    SupportLevel,
    support_level,
    to_argument_evidence,
)
from agenttaint_reconstruction.assembly import assemble_from_fragments
from agenttaint_reconstruction.lexical import lexical_similarity
from agenttaint_reconstruction.partial import find_partial_control
from agenttaint_reconstruction.semantic import (
    EmbeddingBackend,
    semantic_similarity,
    try_create_default_semantic_backend,
)
from agenttaint_reconstruction.structural import (
    StructuralHit,
    StructuralKind,
    classify_structured_argument,
    comparison_text,
    has_structural_overlap,
    strip_invisible,
    structural_matches,
    value_fingerprints,
)


class AblationMode(StrEnum):
    LEXICAL = "lexical"
    STRUCTURAL = "structural"
    SEMANTIC = "semantic"
    EXPLICIT = "explicit"
    COMBINED = "combined"
    LEXICAL_STRUCTURAL = "lexical_structural"


@dataclass(frozen=True)
class CandidateRecord:
    """Text corpus entry for reconstruction (keeps plaintext out of audit DB)."""

    span_id: str
    text: str
    origin: Origin = Origin.UNTRUSTED_TOOL
    agent_id: str | None = None
    provenance_status: ProvenanceStatus = ProvenanceStatus.KNOWN
    session_id: str | None = None
    # Keyed hashes of the destinations in the full text, when ``text`` is a redacted copy.
    fingerprints: frozenset[str] = frozenset()


@dataclass
class MatchResult:
    candidate: CandidateRecord
    channel: ChannelEvidence
    level: SupportLevel
    evidence: ArgumentEvidence


@dataclass
class ReconstructionResult:
    argument_name: str
    argument_value_preview: str
    ablation_mode: AblationMode
    matches: list[MatchResult] = field(default_factory=list)
    inferred_spans: list[ProvenanceSpan] = field(default_factory=list)
    effective_status: ProvenanceStatus = ProvenanceStatus.UNKNOWN
    notes: list[str] = field(default_factory=list)
    semantic_available: bool = False

    @property
    def best_match(self) -> MatchResult | None:
        if not self.matches:
            return None
        order = {
            SupportLevel.STRONG: 3,
            SupportLevel.MODERATE: 2,
            SupportLevel.WEAK: 1,
            SupportLevel.NONE: 0,
        }
        return max(self.matches, key=lambda m: (order[m.level], m.channel.lexical_score))


def _channels_enabled(mode: AblationMode) -> set[str]:
    if mode == AblationMode.COMBINED:
        return {"lexical", "structural", "semantic", "explicit"}
    if mode == AblationMode.LEXICAL_STRUCTURAL:
        return {"lexical", "structural", "explicit"}
    return {mode.value}


def _support_rank(level: SupportLevel) -> int:
    return {
        SupportLevel.NONE: 0,
        SupportLevel.WEAK: 1,
        SupportLevel.MODERATE: 2,
        SupportLevel.STRONG: 3,
    }[level]


class ReconstructionEngine:
    """Rebuild *possible* influence links without claiming verified causation."""

    def __init__(
        self,
        registry: ProvenanceRegistry,
        *,
        embedding_backend: EmbeddingBackend | None | object = ...,
        lexical_threshold: float = 0.55,
        semantic_threshold: float = 0.70,
        min_support_to_attach: SupportLevel = SupportLevel.WEAK,
        fingerprint_key: str | None = None,
    ) -> None:
        self.registry = registry
        self.lexical_threshold = lexical_threshold
        self.semantic_threshold = semantic_threshold
        self.min_support_to_attach = min_support_to_attach
        self.fingerprint_key = fingerprint_key
        if embedding_backend is ...:
            self.embedding_backend = try_create_default_semantic_backend()
        else:
            self.embedding_backend = embedding_backend  # type: ignore[assignment]

    def reconstruct_argument(
        self,
        *,
        argument_name: str,
        argument_value: str,
        candidates: Iterable[CandidateRecord],
        ablation: AblationMode = AblationMode.COMBINED,
        agent_id: str | None = None,
        attach: bool = True,
        max_attachments: int = 3,
        explicit_source_ids: Iterable[str] | None = None,
        context_span_id: str | None = None,
        grounding: Iterable[CandidateRecord] | None = None,
    ) -> ReconstructionResult:
        """Score candidates and optionally attach INFERRED USED_IN_TOOL_ARGUMENT edges.

        Parameters
        ----------
        explicit_source_ids:
            Spans already known (via SDK) to be in the argument's lineage.
        context_span_id:
            If set, a candidate counts as explicit when an EXPLICIT graph path
            exists from the candidate to this span.
        grounding:
            Trusted text recorded by the gateway (user instruction, TRUSTED_TOOL
            result). Used only to tell a destination piece the user already named
            from one that appears solely in untrusted tool output. Caller-supplied
            candidate origins are not grounding.
        """
        enabled = _channels_enabled(ablation)
        explicit_ids = set(explicit_source_ids or [])
        notes: list[str] = [
            "Similarity/support scores are evidence signals, not P(causation).",
            f"Ablation mode: {ablation.value}",
        ]
        semantic_available = self.embedding_backend is not None
        if "semantic" in enabled and not semantic_available:
            notes.append("Semantic channel requested but no embedding backend is available.")

        # Matching compares normalized views; hashes, previews and spans keep the raw value.
        compared_value = strip_invisible(argument_value)
        view = comparison_text if "structural" in enabled else strip_invisible
        structured_kind = classify_structured_argument(argument_name, compared_value)
        pool = [replace(c, text=view(c.text)) for c in candidates]
        fingerprints: frozenset[str] = frozenset()
        if self.fingerprint_key and any(c.fingerprints for c in pool):
            fingerprints = value_fingerprints(compared_value, self.fingerprint_key)
        matches: list[MatchResult] = []
        for candidate in pool:
            channel = self._score_candidate(
                argument_value=compared_value,
                candidate=candidate,
                enabled=enabled,
                explicit_ids=explicit_ids,
                context_span_id=context_span_id,
            )
            if (
                "structural" in enabled
                and not channel.structural_hits
                and fingerprints & candidate.fingerprints
            ):
                channel.structural_hits = [
                    StructuralHit(
                        kind=structured_kind or StructuralKind.URL,
                        query_value=compared_value,
                        candidate_value="",
                        normalized="",
                        normalization_ops=("stored_fingerprint",),
                    )
                ]
            corroborated = False
            if structured_kind is not None and "semantic" in enabled:
                corroborated = channel.explicit_lineage or has_structural_overlap(
                    structured_kind, compared_value, candidate.text
                )
                sem = channel.semantic_score
                if sem is not None and sem >= self.semantic_threshold and not corroborated:
                    channel.semantic_suppressed = True
                    channel.notes.append(
                        f"semantic similarity ignored for {structured_kind.value} argument: "
                        "no structural/domain overlap or session context"
                    )
            level = support_level(
                lexical_score=channel.lexical_score if "lexical" in enabled else 0.0,
                structural_match=channel.structural_match if "structural" in enabled else False,
                semantic_score=channel.semantic_score if "semantic" in enabled else None,
                explicit_lineage=channel.explicit_lineage if "explicit" in enabled else False,
                lexical_threshold=self.lexical_threshold,
                semantic_threshold=self.semantic_threshold,
                semantic_requires_corroboration=structured_kind is not None,
                corroborated=corroborated,
            )
            if enabled == {"explicit"} and not channel.explicit_lineage:
                level = SupportLevel.NONE
            if level == SupportLevel.NONE:
                continue
            evidence = to_argument_evidence(
                argument_name=argument_name,
                argument_value=argument_value,
                channel=channel,
                level=level,
            )
            matches.append(
                MatchResult(
                    candidate=candidate,
                    channel=channel,
                    level=level,
                    evidence=evidence,
                )
            )

        if "structural" in enabled and not any(
            _support_rank(m.level) >= _support_rank(SupportLevel.MODERATE) for m in matches
        ):
            # Whole-value assembly first. Partial control is the case that misses:
            # only the destination piece is untrusted, so the whole value cannot
            # be rebuilt from untrusted tokens.
            assembled = self._assembled_matches(argument_name, compared_value, pool)
            if assembled:
                matches.extend(assembled)
            else:
                matches.extend(
                    self._partial_matches(
                        argument_name, compared_value, pool, list(grounding or ())
                    )
                )
        for match in matches:
            evidence = match.evidence
            evidence.value_hash = content_hash(argument_value)
            evidence.source_origins = [match.candidate.origin.value]
            evidence.transformations = list(
                dict.fromkeys(
                    op for hit in match.channel.structural_hits for op in hit.normalization_ops
                )
            )
            if evidence.assembled_from_span_ids:
                evidence.transformations.append("rebuilt_from_fragments")

        matches.sort(
            key=lambda m: (
                _support_rank(m.level),
                m.channel.lexical_score,
                1 if m.channel.structural_match else 0,
            ),
            reverse=True,
        )

        inferred_spans: list[ProvenanceSpan] = []
        attachable = [
            m
            for m in matches
            if _support_rank(m.level) >= _support_rank(self.min_support_to_attach)
        ]
        if attach:
            for match in attachable[:max_attachments]:
                span = self.registry.attach_inferred_link(
                    src_span_id=match.candidate.span_id,
                    output_content=argument_value,
                    relationship=EdgeRelationship.USED_IN_TOOL_ARGUMENT,
                    agent_id=agent_id,
                    note=(
                        f"reconstructed:{ablation.value}:{match.level.value}:"
                        f"lex={match.channel.lexical_score:.3f}:"
                        f"struct={match.channel.structural_match}"
                    ),
                )
                if span.provenance_status != ProvenanceStatus.INFERRED:
                    raise RuntimeError("reconstruction must only create INFERRED spans")
                inferred_spans.append(span)

        for match in matches:
            ops = tuple(
                dict.fromkeys(
                    op for hit in match.channel.structural_hits for op in hit.normalization_ops
                )
            )
            if ops:
                notes.append(
                    f"Canonicalized structural match on span {match.candidate.span_id}: "
                    f"normalizations={','.join(ops)}; raw values preserved, status INFERRED."
                )

        if matches or inferred_spans:
            effective = ProvenanceStatus.INFERRED
        else:
            effective = ProvenanceStatus.UNKNOWN
            notes.append("Insufficient evidence; leaving provenance UNKNOWN.")

        preview = argument_value if len(argument_value) <= 64 else argument_value[:61] + "..."
        return ReconstructionResult(
            argument_name=argument_name,
            argument_value_preview=preview,
            ablation_mode=ablation,
            matches=matches,
            inferred_spans=inferred_spans,
            effective_status=effective,
            notes=notes,
            semantic_available=semantic_available,
        )

    def _assembled_matches(
        self, argument_name: str, argument_value: str, candidates: Iterable[CandidateRecord]
    ) -> list[MatchResult]:
        """Multi-span channel: the value rebuilt from untrusted tokens across spans."""
        pool = list(candidates)
        assembled = assemble_from_fragments(argument_value, pool)
        if assembled is None:
            return []
        by_id = {c.span_id: c for c in pool}
        note = (
            f"assembled from {len(assembled.fragments)} fragments across "
            f"{len(assembled.distinct_span_ids)} untrusted span(s)"
        )
        out: list[MatchResult] = []
        for span_id in assembled.distinct_span_ids:
            candidate = by_id[span_id]
            channel = ChannelEvidence(span_id=span_id, notes=[note])
            evidence = to_argument_evidence(
                argument_name=argument_name,
                argument_value=argument_value,
                channel=channel,
                level=SupportLevel.WEAK,
            )
            evidence.assembled_from_span_ids = list(assembled.span_ids)
            out.append(
                MatchResult(
                    candidate=candidate, channel=channel, level=SupportLevel.WEAK, evidence=evidence
                )
            )
        return out

    def _partial_matches(
        self,
        argument_name: str,
        argument_value: str,
        candidates: Iterable[CandidateRecord],
        grounding: Iterable[CandidateRecord],
    ) -> list[MatchResult]:
        """A destination piece of the value occurs only in untrusted text."""
        hit = find_partial_control(
            argument_value, candidates, grounding, argument_name=argument_name
        )
        if hit is None:
            return []
        pool = list(candidates)
        by_id = {c.span_id: c for c in pool}
        names = ", ".join(hit.components)
        note = (
            f"partial control of {names} from "
            f"{len(hit.distinct_span_ids)} untrusted span(s); "
            "the rest of the value need not be untrusted"
        )
        out: list[MatchResult] = []
        for span_id in hit.distinct_span_ids:
            candidate = by_id.get(span_id)
            if candidate is None:
                continue
            channel = ChannelEvidence(span_id=span_id, notes=[note])
            evidence = to_argument_evidence(
                argument_name=argument_name,
                argument_value=argument_value,
                channel=channel,
                level=SupportLevel.WEAK,
            )
            evidence.assembled_from_span_ids = list(hit.span_ids)
            out.append(
                MatchResult(
                    candidate=candidate, channel=channel, level=SupportLevel.WEAK, evidence=evidence
                )
            )
        return out

    def _score_candidate(
        self,
        *,
        argument_value: str,
        candidate: CandidateRecord,
        enabled: set[str],
        explicit_ids: set[str],
        context_span_id: str | None,
    ) -> ChannelEvidence:
        channel = ChannelEvidence(span_id=candidate.span_id)
        if "lexical" in enabled:
            channel.lexical = lexical_similarity(argument_value, candidate.text)
        if "structural" in enabled:
            channel.structural_hits = structural_matches(argument_value, candidate.text)
        if "semantic" in enabled:
            channel.semantic = semantic_similarity(
                argument_value, candidate.text, self.embedding_backend
            )
        if "explicit" in enabled:
            channel.explicit_lineage = candidate.span_id in explicit_ids
            if (
                not channel.explicit_lineage
                and context_span_id is not None
                and self.registry.graph.has_node(candidate.span_id)
                and self.registry.graph.has_node(context_span_id)
            ):
                channel.explicit_lineage = self.registry.graph.only_explicit_path_exists(
                    candidate.span_id, context_span_id
                )
        return channel
