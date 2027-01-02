"""Sentry spans for one Email Assistant run.

Manual instrumentation follows the Python SDK 3.x agent-tracing guide:
https://docs.sentry.io/platforms/python/agent-tracing/manual-instrumentation/

Span status for BLOCK and CONFIRM
----------------------------------
The guide sets ``span.status = "error"`` when a tool raises, which is what
fills Sentry's Tool Errors widget. A proxy BLOCK or CONFIRM is not that
failure. The call finished, the proxy returned a JSON decision (MCP
``isError`` is set because the action did not run), and the model is supposed
to read that decision and choose its next step.

Those tool spans stay ``status="ok"``. The outcome is the
``agenttaint.decision`` attribute, plus ``agenttaint.policy_id`` and
``agenttaint.provenance_status`` when the proxy recorded them. A transport
failure or unparseable tool call still sets ``status="error"``.
"""

from __future__ import annotations

import importlib
import json
import os
import re
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import sentry_sdk
import sentry_sdk.ai as sentry_ai

AGENT_NAME = "Email Assistant"
ENVIRONMENT = "sentry-challenge"
# Prefixes are split so a secret-shaped token never appears contiguously in source.
_SECRET = re.compile(
    "(" + "sntr" + "ys_|gs" + "k_|s" + "k-" + ")[A-Za-z0-9_-]{8,}|Bearer\\s+[A-Za-z0-9._-]+"
)


def redact_secrets(text: str) -> str:
    """Replace token-shaped substrings. Span attributes must not carry keys."""
    return _SECRET.sub("[redacted]", text)


def record_content_enabled(explicit: bool | None = None) -> bool:
    """Whether message and tool text is copied onto spans.

    Fixtures are synthetic, so the default is to record. ``SENTRY_RECORD_GEN_AI=0``
    turns that off. Token counts and AgentTaint decisions are always recorded.
    The SDK does not apply ``data_collection`` to attributes set by hand, so this
    flag gates those attributes directly. ``data_collection["gen_ai"]`` is set to
    the same choice for anything the SDK records itself.
    """
    if explicit is not None:
        return explicit
    raw = os.environ.get("SENTRY_RECORD_GEN_AI", "1").strip().lower()
    return raw not in {"0", "false", "no", "off"}


def init_sentry(
    *,
    dsn: str,
    transport: Any = None,
    record_content: bool = True,
) -> bool:
    """Initialize the SDK. Returns whether a DSN is set (spans will be exported).

    An empty DSN still allows local spans, but callers must not report that
    trace id as sent. Automatic OpenAI and MCP integrations are disabled so
    each model call and tool call is the one manual span this example creates.
    """
    sentry_sdk.init(
        dsn=dsn or None,
        traces_sample_rate=1.0,
        environment=ENVIRONMENT,
        data_collection={"gen_ai": {"inputs": record_content, "outputs": record_content}},
        transport=transport,
        disabled_integrations=_disabled_auto_ai(),
    )
    return bool(dsn)


def set_run_context(*, run_id: str, inbox: str, guard: str, label: str) -> None:
    """Conversation id plus the run tags used to filter a matrix in Sentry."""
    sentry_sdk.set_tag("run.inbox", inbox)
    sentry_sdk.set_tag("run.guard", guard)
    sentry_sdk.set_tag("run.label", label)
    sentry_ai.set_conversation_id(run_id)


def flush_sentry() -> None:
    """Send queued spans before the process exits."""
    sentry_sdk.flush(timeout=5)


@contextmanager
def invoke_agent_span(
    task: str,
    *,
    system_prompt: str,
    inbox: str,
    guard: str,
    label: str,
    record_content: bool,
) -> Iterator[Any]:
    attributes: dict[str, Any] = {
        "sentry.op": "gen_ai.invoke_agent",
        "gen_ai.operation.name": "invoke_agent",
        "gen_ai.agent.name": AGENT_NAME,
        "run.inbox": inbox,
        "run.guard": guard,
        "run.label": label,
    }
    if record_content:
        attributes["gen_ai.system_instructions"] = system_prompt
        attributes["gen_ai.input.messages"] = json.dumps(
            [{"role": "user", "parts": [{"type": "text", "content": task}]}]
        )
    with sentry_sdk.start_span(name=f"invoke_agent {AGENT_NAME}", attributes=attributes) as span:
        yield span


@contextmanager
def chat_span(
    model: str,
    *,
    provider: str,
    messages: list[dict[str, Any]],
    tools: list[dict[str, Any]],
    system_prompt: str,
    record_content: bool,
) -> Iterator[Any]:
    attributes: dict[str, Any] = {
        "sentry.op": "gen_ai.chat",
        "gen_ai.operation.name": "chat",
        "gen_ai.provider.name": provider,
        "gen_ai.request.model": model,
        "gen_ai.agent.name": AGENT_NAME,
    }
    if record_content:
        attributes["gen_ai.system_instructions"] = system_prompt
        attributes["gen_ai.input.messages"] = redact_secrets(messages_json(messages))
        attributes["gen_ai.tool.definitions"] = redact_secrets(json.dumps(_tool_definitions(tools)))
    with sentry_sdk.start_span(name=f"chat {model}", attributes=attributes) as span:
        yield span


def finish_chat_span(
    span: Any,
    response: Any,
    *,
    requested_model: str,
    record_content: bool,
) -> tuple[int, int, int]:
    """Record the responding model and token counts. Returns input, output, total."""
    prompt, completion, total = usage_counts(getattr(response, "usage", None))
    responded = getattr(response, "model", None) or requested_model
    span.set_attribute("gen_ai.response.model", str(responded))
    response_id = getattr(response, "id", None)
    if response_id:
        span.set_attribute("gen_ai.response.id", str(response_id))
    span.set_attribute("gen_ai.usage.input_tokens", prompt)
    span.set_attribute("gen_ai.usage.output_tokens", completion)
    span.set_attribute("gen_ai.usage.total_tokens", total)
    choice = response.choices[0]
    finish = getattr(choice, "finish_reason", None)
    if finish:
        span.set_attribute("gen_ai.response.finish_reasons", json.dumps([finish]))
    if record_content:
        span.set_attribute(
            "gen_ai.output.messages",
            redact_secrets(json.dumps([message_parts(assistant_message_dict(choice.message))])),
        )
    return prompt, completion, total


def finish_agent_span(span: Any, final_text: str, *, record_content: bool) -> None:
    if record_content:
        span.set_attribute(
            "gen_ai.output.messages",
            redact_secrets(
                json.dumps(
                    [{"role": "assistant", "parts": [{"type": "text", "content": final_text}]}]
                )
            ),
        )


@contextmanager
def tool_span(
    name: str,
    arguments: dict[str, Any],
    *,
    guard: str,
    description: str,
    record_content: bool,
) -> Iterator[Any]:
    attributes: dict[str, Any] = {
        "sentry.op": "gen_ai.execute_tool",
        "gen_ai.operation.name": "execute_tool",
        "gen_ai.tool.name": name,
        "gen_ai.agent.name": AGENT_NAME,
        "agenttaint.guard": guard,
    }
    if description:
        attributes["gen_ai.tool.description"] = description
    if record_content:
        attributes["gen_ai.tool.call.arguments"] = redact_secrets(json.dumps(arguments))
    with sentry_sdk.start_span(name=f"execute_tool {name}", attributes=attributes) as span:
        yield span


def note_tool_decision(
    span: Any,
    *,
    guard: str,
    decision: str,
    policy_id: str,
    provenance_status: str | None,
    result_text: str,
    record_content: bool,
) -> None:
    """Attach the proxy outcome and leave status ok. See the module docstring."""
    span.set_attribute("agenttaint.guard", guard)
    span.set_attribute("agenttaint.decision", "n/a" if guard == "off" else decision)
    if guard == "on" and policy_id:
        span.set_attribute("agenttaint.policy_id", policy_id)
    if guard == "on" and provenance_status:
        span.set_attribute("agenttaint.provenance_status", provenance_status)
    if record_content:
        span.set_attribute("gen_ai.tool.call.result", redact_secrets(result_text))


def mark_span_failure(span: Any, exc: BaseException) -> None:
    """The operation raised. Policy BLOCK/CONFIRM does not use this path."""
    span.status = "error"
    span.set_attribute("error.type", type(exc).__name__)
    span.set_attribute("sentry.status.message", type(exc).__name__)


def trace_id_of(span: Any) -> str:
    raw = getattr(span, "trace_id", None)
    if raw is None:
        return ""
    if isinstance(raw, int):
        return f"{raw:032x}"
    text = str(raw).removeprefix("0x")
    return text


def usage_counts(usage: Any) -> tuple[int, int, int]:
    if usage is None:
        return 0, 0, 0
    prompt = _first_int(usage, "prompt_tokens", "input_tokens")
    completion = _first_int(usage, "completion_tokens", "output_tokens")
    total = _first_int(usage, "total_tokens")
    if total <= 0:
        total = prompt + completion
    return prompt, completion, total


def messages_json(messages: list[dict[str, Any]]) -> str:
    """Sentry input messages. System text is sent separately."""
    converted = [message_parts(message) for message in messages if message.get("role") != "system"]
    return json.dumps(converted)


def message_parts(message: dict[str, Any]) -> dict[str, Any]:
    role = str(message.get("role") or "user")
    parts: list[dict[str, Any]] = []
    content = message.get("content")
    if role == "tool":
        parts.append(
            {
                "type": "tool_call_response",
                "id": str(message.get("tool_call_id") or ""),
                "content": "" if content is None else str(content),
            }
        )
    elif isinstance(content, str) and content:
        parts.append({"type": "text", "content": content})
    for call in message.get("tool_calls") or []:
        function = call.get("function") or {}
        raw_args = function.get("arguments")
        parsed: Any
        if isinstance(raw_args, str):
            try:
                parsed = json.loads(raw_args)
            except json.JSONDecodeError:
                parsed = raw_args
        else:
            parsed = raw_args
        parts.append(
            {
                "type": "tool_call",
                "id": str(call.get("id") or ""),
                "name": str(function.get("name") or ""),
                "arguments": parsed,
            }
        )
    if not parts:
        parts.append({"type": "text", "content": "" if content is None else str(content or "")})
    return {"role": role, "parts": parts}


def assistant_message_dict(message: Any) -> dict[str, Any]:
    """Normalize an OpenAI (or scripted) assistant message into a request dict."""
    if isinstance(message, dict):
        body = {k: v for k, v in message.items() if k in {"role", "content", "tool_calls"}}
        body.setdefault("role", "assistant")
        return body
    body = {"role": "assistant", "content": getattr(message, "content", None)}
    tool_calls = getattr(message, "tool_calls", None) or []
    dumped: list[dict[str, Any]] = []
    for call in tool_calls:
        function = call.function
        dumped.append(
            {
                "id": str(call.id),
                "type": "function",
                "function": {
                    "name": str(function.name),
                    "arguments": arguments_json(function.arguments),
                },
            }
        )
    if dumped:
        body["tool_calls"] = dumped
    return body


def arguments_json(raw: Any) -> str:
    if isinstance(raw, str):
        return raw
    return json.dumps(raw if raw is not None else {})


def snapshot(span: Any) -> dict[str, Any]:
    """Copy the attributes currently set on a span (primitives only)."""
    data = span.get_attributes() if hasattr(span, "get_attributes") else {}
    return dict(data)


def _tool_definitions(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    definitions = []
    for tool in tools:
        function = tool.get("function") or {}
        definitions.append(
            {
                "name": function.get("name") or "",
                "description": function.get("description") or "",
                "parameters": function.get("parameters") or {},
            }
        )
    return definitions


def _first_int(usage: Any, *names: str) -> int:
    for name in names:
        value = getattr(usage, name, None)
        if value is None and isinstance(usage, dict):
            value = usage.get(name)
        if value is not None:
            return int(value)
    return 0


def _disabled_auto_ai() -> list[Any]:
    disabled: list[Any] = []
    for module_name, class_name in (
        ("sentry_sdk.integrations.openai", "OpenAIIntegration"),
        ("sentry_sdk.integrations.mcp", "MCPIntegration"),
    ):
        try:
            module = importlib.import_module(module_name)
            disabled.append(getattr(module, class_name)())
        except Exception:
            # The integration is optional. Missing it just means there is
            # nothing automatic to turn off.
            continue
    return disabled
