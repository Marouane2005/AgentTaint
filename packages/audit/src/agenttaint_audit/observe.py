"""Decision observers: structured JSON log lines and an optional OpenTelemetry exporter.

Every final gateway decision (BLOCK, CONFIRM, or ALLOW after the call returned)
is passed to each configured observer. Observers never affect enforcement: an
observer that raises is counted and skipped.

The JSON event (``schema: agenttaint.decision.v1``) carries the same redacted
fields as the audit store: argument hashes and redacted values, never raw
secrets.
"""

from __future__ import annotations

import json
import sys
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any, Protocol, TextIO

from agenttaint_core.schemas import DecisionOutcome, ToolCallDecision

EVENT_SCHEMA = "agenttaint.decision.v1"


class DecisionObserver(Protocol):
    def emit(self, decision: ToolCallDecision) -> None: ...


def argument_records(decision: ToolCallDecision) -> list[dict[str, Any]]:
    """One record per argument value: its hash, the sources it traced to and how.

    An empty ``source_ids`` means no source was found, which is not the same as trusted.
    """
    records: dict[tuple[str, str], dict[str, Any]] = {}
    for ev in decision.evidence:
        record = records.setdefault(
            (ev.argument_name, ev.value_hash),
            {
                "argument": ev.argument_name,
                "value_hash": ev.value_hash,
                "provenance_status": ev.provenance_status.value,
                "source_ids": [],
                "trust_labels": [],
                "transformations": [],
            },
        )
        record["source_ids"].extend(ev.matched_source_ids)
        record["trust_labels"].extend(ev.source_origins)
        for step in ev.transformations:
            if step not in record["transformations"]:
                record["transformations"].append(step)
    return list(records.values())


def confirmation_state(decision: ToolCallDecision) -> str:
    """``none``, ``requested``, ``granted`` or ``rejected`` (bad, expired or denied)."""
    if decision.decision is DecisionOutcome.CONFIRM:
        return "requested"
    if decision.policy_id == "confirmation-invalid":
        return "rejected"
    return "granted" if decision.confirmation_id else "none"


def export_reason(decision: ToolCallDecision) -> str | None:
    """The reason without argument values or span excerpts, for trace exports.

    The audit log and JSON log keep the redacted excerpt. A trace leaves the machine, and
    redaction there only covers emails and links, not a command line or a path.
    """
    if decision.reason is None:
        return None
    parts = [
        f"argument `{r.argument}` traced to untrusted span {(r.span_id or '?')[:12]} "
        f"({r.span_origin}{f', {r.span_source} result' if r.span_source else ''}); {r.evidence}"
        for r in decision.reasons
    ]
    status = f"provenance status {decision.provenance_status.value}"
    return (
        f"{decision.decision.value} {decision.tool}: {' | '.join(parts) or status}. "
        f"rule {decision.policy_id or '(none)'}"
    )


def decision_event(decision: ToolCallDecision) -> dict[str, Any]:
    """Stable, flat JSON record for one decision (keys are part of the v1 schema)."""
    return {
        "schema": EVENT_SCHEMA,
        "ts": decision.created_at.isoformat(),
        "call_id": decision.call_id,
        "agent_id": decision.agent_id,
        "session_id": decision.session_id,
        "tool": decision.tool,
        "risk_tier": decision.risk_tier.value,
        "decision": decision.decision.value,
        "policy_id": decision.policy_id,
        "policy_version": decision.policy_version,
        "provenance_status": decision.provenance_status.value,
        "confirmation_id": decision.confirmation_id,
        "confirmation": confirmation_state(decision),
        "latency_ms": decision.latency_ms,
        "arguments_hash": decision.arguments_hash,
        "arguments_redacted": decision.arguments_redacted,
        "evidence_count": len(decision.evidence),
        "arguments": argument_records(decision),
        "reason": decision.reason,
        "reasons": [r.model_dump(mode="json") for r in decision.reasons],
        "explanation": decision.explanation,
    }


class JsonLinesObserver:
    """One JSON object per line to a file (appended) or a stream such as stderr.

    Never point it at stdout when running the MCP proxy: stdout carries the protocol.
    """

    def __init__(self, target: str | Path | TextIO) -> None:
        self._lock = threading.Lock()
        if isinstance(target, str | Path):
            if str(target) == "stderr":
                self._stream: TextIO = sys.stderr
                self._owned = False
            else:
                path = Path(target).expanduser()
                path.parent.mkdir(parents=True, exist_ok=True)
                self._stream = path.open("a", encoding="utf-8")
                self._owned = True
        else:
            self._stream = target
            self._owned = False

    def emit(self, decision: ToolCallDecision) -> None:
        line = json.dumps(decision_event(decision), sort_keys=True, default=str)
        with self._lock:
            self._stream.write(line + "\n")
            self._stream.flush()

    def close(self) -> None:
        if self._owned:
            self._stream.close()


class OpenTelemetryObserver:
    """Export each decision as an OpenTelemetry span plus a decision counter.

    One span per policy decision, whether or not the tool ran: a blocked call has no tool
    span, so its absence is never the record. BLOCK sets the span status to ERROR. The
    span is a child of the caller's current span when there is one, and Langfuse reads it
    as a ``guardrail`` observation.

    Needs ``opentelemetry-sdk`` (``pip install 'agenttaint-audit[otel]'``). With no
    tracer/meter provider given, it configures OTLP over HTTP from the standard
    ``OTEL_EXPORTER_OTLP_*`` environment variables.
    """

    def __init__(
        self,
        *,
        service_name: str = "agenttaint",
        tracer_provider: Any | None = None,
        meter_provider: Any | None = None,
    ) -> None:
        try:
            from opentelemetry import metrics, trace
            from opentelemetry.trace import StatusCode
        except ImportError as exc:  # pragma: no cover - exercised without the extra
            raise RuntimeError(
                "OpenTelemetry export needs the otel extra: pip install 'agenttaint-audit[otel]'"
            ) from exc
        if tracer_provider is None or meter_provider is None:
            tracer_provider, meter_provider = _otlp_providers(
                service_name, tracer_provider, meter_provider
            )
        self._tracer = trace.get_tracer("agenttaint", tracer_provider=tracer_provider)
        meter = metrics.get_meter("agenttaint", meter_provider=meter_provider)
        self._decisions = meter.create_counter(
            "agenttaint.decisions", description="Tool-call decisions by outcome"
        )
        self._latency = meter.create_histogram(
            "agenttaint.decision.latency", unit="ms", description="Decision latency"
        )
        self._error = StatusCode.ERROR
        self.tracer_provider = tracer_provider
        self.meter_provider = meter_provider

    def emit(self, decision: ToolCallDecision) -> None:
        attrs: dict[str, Any] = {
            "agenttaint.tool": decision.tool,
            "agenttaint.decision": decision.decision.value,
            "agenttaint.risk_tier": decision.risk_tier.value,
            "agenttaint.policy_id": decision.policy_id or "",
            "agenttaint.provenance_status": decision.provenance_status.value,
        }
        span_attrs = {
            **attrs,
            "agenttaint.call_id": decision.call_id,
            "agenttaint.agent_id": decision.agent_id or "",
            "agenttaint.session_id": decision.session_id or "",
            "agenttaint.arguments_hash": decision.arguments_hash,
            "agenttaint.latency_ms": decision.latency_ms,
            "agenttaint.policy_version": decision.policy_version or "",
            "agenttaint.confirmation": confirmation_state(decision),
            "agenttaint.source_span_ids": list(
                dict.fromkeys(sid for ev in decision.evidence for sid in ev.matched_source_ids)
            ),
            "langfuse.observation.type": "guardrail",
            "langfuse.observation.output": decision.decision.value,
        }
        reason = export_reason(decision)
        if reason:
            span_attrs["agenttaint.reason"] = reason
        with self._tracer.start_as_current_span(
            f"agenttaint {decision.tool}", attributes=span_attrs
        ) as span:
            if decision.decision is DecisionOutcome.BLOCK:
                span.set_status(self._error, f"blocked by {decision.policy_id or 'policy'}")
        self._decisions.add(1, attrs)
        self._latency.record(decision.latency_ms, attrs)


def _otlp_providers(service_name: str, tracer_provider: Any, meter_provider: Any) -> Any:
    from opentelemetry.sdk.resources import Resource

    resource = Resource.create({"service.name": service_name})
    if tracer_provider is None:
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor

        tracer_provider = TracerProvider(resource=resource)
        tracer_provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
    if meter_provider is None:
        from opentelemetry.exporter.otlp.proto.http.metric_exporter import OTLPMetricExporter
        from opentelemetry.sdk.metrics import MeterProvider
        from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader

        meter_provider = MeterProvider(
            resource=resource,
            metric_readers=[PeriodicExportingMetricReader(OTLPMetricExporter())],
        )
    return tracer_provider, meter_provider


def notify(
    observers: list[Any], decision: ToolCallDecision, on_error: Callable[[], None] | None = None
) -> None:
    """Send ``decision`` to every observer; failures never reach enforcement."""
    for observer in observers:
        try:
            emit = getattr(observer, "emit", None)
            (emit if callable(emit) else observer)(decision)
        except Exception:  # noqa: BLE001 - observability must not break enforcement
            if on_error is not None:
                on_error()
