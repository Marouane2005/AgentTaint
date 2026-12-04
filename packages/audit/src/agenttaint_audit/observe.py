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

from agenttaint_core.schemas import ToolCallDecision

EVENT_SCHEMA = "agenttaint.decision.v1"


class DecisionObserver(Protocol):
    def emit(self, decision: ToolCallDecision) -> None: ...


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
        "provenance_status": decision.provenance_status.value,
        "confirmation_id": decision.confirmation_id,
        "latency_ms": decision.latency_ms,
        "arguments_hash": decision.arguments_hash,
        "arguments_redacted": decision.arguments_redacted,
        "evidence_count": len(decision.evidence),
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
        }
        if decision.reason:
            span_attrs["agenttaint.reason"] = decision.reason
        with self._tracer.start_as_current_span(
            f"agenttaint {decision.tool}", attributes=span_attrs
        ):
            pass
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
