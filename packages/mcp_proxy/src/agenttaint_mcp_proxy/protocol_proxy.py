"""Multi-process MCP protocol proxy.

Architecture:
  MCP client  --stdio-->  AgentTaint proxy (this module)  --stdio-->  backend MCP server

The proxy is a real MCP *server* to upstream clients and a real MCP *client* to the
downstream tool server. Enforcement always runs in SecurityGateway before any
backend tools/call is issued.
"""

from __future__ import annotations

import argparse
import asyncio
import functools
import json
import os
import shlex
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import anyio
import anyio.to_thread
import mcp.types as types
from agenttaint_core.config import ConfigurationError, resolve_confirm_secret
from agenttaint_core.schemas import DecisionOutcome, Origin
from anyio.lowlevel import checkpoint
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.server.lowlevel.server import NotificationOptions, Server
from mcp.server.stdio import stdio_server

from agenttaint_mcp_proxy.backends import ToolSpec
from agenttaint_mcp_proxy.errors import EnforcementError
from agenttaint_mcp_proxy.explain import preview_view
from agenttaint_mcp_proxy.gateway import SecurityGateway
from agenttaint_mcp_proxy.server import build_gateway_from_paths
from agenttaint_mcp_proxy.wire import (
    AGENTTAINT_META_KEY,
    AgentIdentityError,
    SessionIdentityError,
    WireMetadata,
    WireMetadataError,
    augment_input_schema,
    extract_wire_metadata,
    resolve_agent_identity,
    resolve_session_identity,
)

RESERVED_TOOL_PREFIX = "agenttaint."
_BUILTIN_TOOLS = frozenset({"agenttaint.preview", "agenttaint.audit_summary"})


def _reject(policy_id: str, error: str) -> types.CallToolResult:
    return _text_result(
        {"decision": "BLOCK", "policy_id": policy_id, "error": error}, is_error=True
    )


def _identities(
    wire: WireMetadata, agent_id: str, session_id: str
) -> tuple[str, str] | types.CallToolResult:
    """Resolve the connection-bound agent and session, or return a BLOCK result."""
    try:
        return resolve_agent_identity(wire, agent_id), resolve_session_identity(wire, session_id)
    except AgentIdentityError as exc:
        return _reject("agent-identity-mismatch", str(exc))
    except SessionIdentityError as exc:
        return _reject("session-identity-mismatch", str(exc))


# Proxy-side secrets must never be handed to downstream tool servers.
_SECRET_ENV_VARS = frozenset(
    {
        "AGENTTAINT_CONFIRM_SECRET",
        "AGENTTAINT_DASHBOARD_TOKEN",
        "AGENTTAINT_APPROVER_TOKEN",
        "AGENTTAINT_ADMIN_TOKEN",
        "AGENTTAINT_SHARED_SECRET",
        "AGENTTAINT_SECURITY_DB_URL",
        "AGENTTAINT_DATABASE_URL",
        "AGENTTAINT_HTTP_TOKEN",
        "AGENTTAINT_BACKEND_TOKEN",
    }
)


def backend_environment(environ: dict[str, str] | None = None) -> dict[str, str]:
    """Environment for the downstream MCP server, minus proxy secrets/keyrings."""
    src = dict(os.environ if environ is None else environ)
    return {
        k: v
        for k, v in src.items()
        if k not in _SECRET_ENV_VARS and not k.startswith("AGENTTAINT_ENVELOPE_KEY")
    }


class BackendUrlError(ValueError):
    """The remote MCP server address cannot be used safely."""


def backend_url_problem(url: str, token: str | None) -> str | None:
    """Why this remote server address is refused, or None when it is usable."""
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        return f"backend.url must be an http(s) URL, got {url!r}"
    if parts.username or parts.password:
        return "backend.url must not contain credentials; set AGENTTAINT_BACKEND_TOKEN"
    if token and parts.scheme == "http" and parts.hostname not in {"127.0.0.1", "localhost", "::1"}:
        return "refusing to send AGENTTAINT_BACKEND_TOKEN over plain http; use an https backend.url"
    return None


@asynccontextmanager
async def connect_backend(
    command: list[str], url: str | None = None
) -> AsyncIterator[ClientSession]:
    """Session with the protected server: a stdio child, or a streamable HTTP address."""
    if url:
        # Imported here: only remote backends need it, and older SDK 1.x lacks the name.
        import httpx

        try:
            from mcp.client.streamable_http import streamable_http_client
        except ImportError as exc:
            raise BackendUrlError("backend.url needs a newer mcp 1.x package") from exc

        token = os.environ.get("AGENTTAINT_BACKEND_TOKEN", "").strip() or None
        problem = backend_url_problem(url, token)
        if problem:
            raise BackendUrlError(problem)
        headers = {"Authorization": f"Bearer {token}"} if token else None
        timeout = httpx.Timeout(30.0, read=300.0)
        async with (
            httpx.AsyncClient(headers=headers, timeout=timeout) as client,
            streamable_http_client(url, http_client=client) as (read, write, _),
            ClientSession(read, write) as session,
        ):
            await session.initialize()
            yield session
        return
    if not command:
        raise ValueError("backend_command required")
    params = StdioServerParameters(
        command=command[0], args=list(command[1:]), env=backend_environment()
    )
    async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
        await session.initialize()
        yield session


SOURCE_META_KEY = "agenttaint/source"
# One result must not push earlier untrusted text out of the session window.
MAX_LABELLED_BLOCKS = 32


def _labelled_parts(result: types.CallToolResult) -> list[tuple[str, dict[str, Any] | None]]:
    """Text of a tool result with the source description the server attached, if any.

    A server may put ``{"source_id", "chunk_id", "document_revision", "trust_label"}``
    under ``_meta["agenttaint/source"]`` of the result or of single text blocks. When
    blocks carry their own description, each becomes its own span so a later decision can
    name the chunk. Above ``MAX_LABELLED_BLOCKS`` the blocks share one span.
    """

    def ref(item: Any) -> Any:
        return (getattr(item, "meta", None) or {}).get(SOURCE_META_KEY)

    whole = ref(result)
    texts = [(getattr(b, "text", None), ref(b)) for b in result.content]
    blocks = [(str(text), own) for text, own in texts if text]
    if any(own for _, own in blocks):
        if len(blocks) > MAX_LABELLED_BLOCKS:
            labels = [r.get("trust_label") for _, r in blocks if isinstance(r, dict)]
            if any(str(label).casefold() == "untrusted" for label in labels):
                whole = {**(whole if isinstance(whole, dict) else {}), "trust_label": "untrusted"}
            return [("\n".join(text for text, _ in blocks), whole)]
        return [(text, own or whole) for text, own in blocks]
    if not blocks:
        return [(json.dumps({"isError": result.isError}, sort_keys=True), whole)]
    return [("\n".join(text for text, _ in blocks), whole)]


class _ListingBackend:
    """Placeholder backend used only for gateway construction / list_tools cache."""

    def __init__(self) -> None:
        self._specs: list[ToolSpec] = []

    def set_specs(self, specs: list[ToolSpec]) -> None:
        self._specs = list(specs)

    def list_tools(self) -> list[ToolSpec]:
        return list(self._specs)

    def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
        raise RuntimeError(
            f"protocol proxy must forward {name!r} via MCP client, not ListingBackend"
        )


def _candidate_records(raw: list[dict[str, Any]] | None) -> list[Any]:
    if not raw:
        return []
    from agenttaint_reconstruction.engine import CandidateRecord

    out: list[Any] = []
    for item in raw:
        origin_raw = item.get("origin", "UNTRUSTED_TOOL")
        try:
            origin = Origin(str(origin_raw))
        except Exception:  # noqa: BLE001
            origin = Origin.UNTRUSTED_TOOL
        out.append(
            CandidateRecord(
                span_id=str(item.get("span_id") or item.get("id") or ""),
                text=str(item.get("text") or item.get("content") or ""),
                origin=origin,
            )
        )
    return out


def _pending_approval_payload(payload: dict[str, Any], confirmation: Any | None) -> dict[str, Any]:
    out = dict(payload)
    out.update(
        {
            "status": "pending_approval",
            "action": "await_human_approval",
            "retryable": False,
            "instructions": (
                "Action paused awaiting human approval. Do not retry until an operator "
                "supplies an approval_token for this confirmation_id."
            ),
        }
    )
    expires_at = getattr(confirmation, "expires_at", None)
    if expires_at is not None:
        out["expires_at"] = expires_at.isoformat()
    return out


def _text_result(payload: Any, *, is_error: bool = False) -> types.CallToolResult:
    if isinstance(payload, str):
        text = payload
    else:
        text = json.dumps(payload, sort_keys=True, default=str)
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=text)],
        isError=is_error,
    )


async def _list_backend_tools(session: ClientSession) -> list[ToolSpec]:
    listed = await session.list_tools()
    specs: list[ToolSpec] = []
    for tool in listed.tools:
        specs.append(
            ToolSpec(
                name=tool.name,
                description=tool.description or tool.name,
                input_schema=dict(tool.inputSchema or {"type": "object"}),
            )
        )
    return specs


def build_protocol_server(
    *,
    gateway: SecurityGateway,
    backend_session: ClientSession,
    agent_id: str = "agent_default",
    session_id: str | None = None,
) -> Server:
    """Create a low-level MCP Server that enforces then forwards.

    ``agent_id`` and ``session_id`` are bound to this connection. Callers cannot
    choose either: a different value in ``_agenttaint`` is rejected. When no session
    id is configured a random one is generated, so session-scoped grants only match
    when the operator configures the session explicitly.
    """
    server = Server("agenttaint-mcp-protocol-proxy")
    bound_session = session_id or uuid.uuid4().hex
    gateway.strict_lineage = True

    @server.list_tools()  # type: ignore[untyped-decorator, no-untyped-call]
    async def list_tools() -> list[types.Tool]:
        specs = gateway.list_tools()
        tools: list[types.Tool] = []
        for spec in specs:
            if spec.name.startswith(RESERVED_TOOL_PREFIX):
                continue  # a backend may not shadow AgentTaint's own tools
            tools.append(
                types.Tool(
                    name=spec.name,
                    description=spec.description,
                    inputSchema=augment_input_schema(spec.input_schema),
                )
            )
        tools.append(
            types.Tool(
                name="agenttaint.preview",
                description="Preview enforcement without executing the backend tool.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "tool_name": {"type": "string"},
                        "arguments": {"type": "object"},
                    },
                    "required": ["tool_name"],
                },
            )
        )
        tools.append(
            types.Tool(
                name="agenttaint.audit_summary",
                description="Return ALLOW/BLOCK/CONFIRM decision counts.",
                inputSchema={"type": "object", "properties": {}},
            )
        )
        return tools

    @server.call_tool()  # type: ignore[untyped-decorator]
    async def call_tool(name: str, arguments: dict[str, Any]) -> types.CallToolResult:
        if name == "agenttaint.audit_summary":
            return _text_result({"counts": gateway.audit.count_by_decision()})

        if name.startswith(RESERVED_TOOL_PREFIX) and name not in _BUILTIN_TOOLS:
            return _reject("reserved-tool-name", f"unknown AgentTaint tool {name!r}")

        if name == "agenttaint.preview":
            tool_name = str((arguments or {}).get("tool_name", ""))
            raw_args = (arguments or {}).get("arguments") or {}
            if not isinstance(raw_args, dict):
                return _reject("malformed-agenttaint-metadata", "arguments must be an object")
            try:
                wire = extract_wire_metadata(raw_args)
            except WireMetadataError as exc:
                return _reject("malformed-agenttaint-metadata", str(exc))
            ids = _identities(wire, agent_id, bound_session)
            if isinstance(ids, types.CallToolResult):
                return ids
            preview_agent, preview_session = ids
            # Evaluation can be CPU/IO heavy (embeddings, SQLite): keep the event loop free.
            decision = await anyio.to_thread.run_sync(
                functools.partial(
                    gateway.preview,
                    tool_name,
                    wire.clean_arguments or {},
                    agent_id=preview_agent,
                    argument_parent_span_ids=wire.argument_parent_span_ids,
                    candidates=_candidate_records(wire.candidates),
                    session_id=preview_session,
                )
            )
            return _text_result(preview_view(decision))

        try:
            wire = extract_wire_metadata(arguments or {})
        except WireMetadataError as exc:
            return _reject("malformed-agenttaint-metadata", str(exc))
        clean = dict(wire.clean_arguments or {})
        ids = _identities(wire, agent_id, bound_session)
        if isinstance(ids, types.CallToolResult):
            return ids
        effective_agent, effective_session = ids
        try:
            outcome = await anyio.to_thread.run_sync(
                functools.partial(
                    gateway.invoke,
                    name,
                    clean,
                    agent_id=effective_agent,
                    raise_on_deny=False,
                    confirmation_id=wire.confirmation_id,
                    approval_token=wire.approval_token,
                    argument_parent_span_ids=wire.argument_parent_span_ids,
                    candidates=_candidate_records(wire.candidates),
                    session_id=effective_session,
                    execute=False,
                )
            )
        except EnforcementError as exc:
            return _text_result(
                {
                    "decision": exc.decision.decision.value,
                    "explanation": exc.decision.explanation,
                    "policy_id": exc.decision.policy_id,
                    "call_id": exc.decision.call_id,
                    "confirmation_id": exc.decision.confirmation_id,
                },
                is_error=True,
            )

        if outcome.decision.decision != DecisionOutcome.ALLOW:
            payload: dict[str, Any] = {
                "decision": outcome.decision.decision.value,
                "explanation": outcome.decision.explanation,
                "policy_id": outcome.decision.policy_id,
                "call_id": outcome.decision.call_id,
                "confirmation_id": outcome.decision.confirmation_id,
            }
            if outcome.confirmation is not None:
                payload["confirmation_id"] = outcome.confirmation.confirmation_id
            if (
                outcome.decision.decision == DecisionOutcome.CONFIRM
                and outcome.confirmation is not None
            ):
                # A clean pause, not a failed call: clients must not retry in a loop.
                return _text_result(_pending_approval_payload(payload, outcome.confirmation))
            return _text_result(payload, is_error=True)

        # Cancellation checkpoint: if the request is cancelled here the backend was
        # never contacted, so a consumed approval can safely be given back. Once
        # ``call_tool`` has been issued the approval stays consumed (the action may
        # have run), which is the fail-closed choice.
        try:
            await checkpoint()
        except anyio.get_cancelled_exc_class():
            with anyio.CancelScope(shield=True):
                if wire.confirmation_id:
                    gateway.release_confirmation(wire.confirmation_id)
                outcome.decision.decision = DecisionOutcome.BLOCK
                outcome.decision.policy_id = "cancelled-before-forward"
                outcome.decision.explanation = "Request cancelled before the backend call."
                gateway.audit_final(outcome.decision)
            raise

        try:
            backend_result = await backend_session.call_tool(name, clean)
        except anyio.get_cancelled_exc_class():
            # Mid-flight cancel: the backend may have executed, so the approval stays
            # consumed. Record it rather than silently dropping the ALLOW.
            with anyio.CancelScope(shield=True):
                outcome.decision.policy_id = "cancelled-in-flight"
                outcome.decision.explanation = (
                    f"{outcome.decision.explanation} Cancelled after forward; outcome unknown."
                )
                gateway.audit_final(outcome.decision)
            raise
        except Exception as exc:  # noqa: BLE001
            outcome.decision.decision = DecisionOutcome.BLOCK
            outcome.decision.policy_id = "backend-error"
            outcome.decision.explanation = f"Backend failure after ALLOW: {exc}"
            gateway.audit_final(outcome.decision)
            return _text_result({"error": str(exc)}, is_error=True)

        # Label + audit success path (mirrors SecurityGateway.invoke post-forward).
        parts = _labelled_parts(backend_result)
        result_text = "\n".join(text for text, _ in parts)
        spans = [
            await anyio.to_thread.run_sync(
                functools.partial(
                    gateway.label_tool_result,
                    tool_name=name,
                    content=text,
                    agent_id=effective_agent,
                    session_id=effective_session,
                    source_ref=ref,
                )
            )
            for text, ref in parts
        ]
        span = next((s for s in spans if s.origin is Origin.UNTRUSTED_TOOL), spans[0])
        outcome.decision.explanation = (
            f"{outcome.decision.explanation} Provenance span={span.span_id} "
            f"origin={span.origin.value}."
        )
        gateway.audit_final(outcome.decision)

        meta = {
            "call_id": outcome.decision.call_id,
            "decision": outcome.decision.decision.value,
            "span_id": span.span_id,
            "span_ids": [s.span_id for s in spans],
            "origin": span.origin.value,
            "risk_tier": outcome.decision.risk_tier.value,
            "policy_id": outcome.decision.policy_id,
        }
        if backend_result.isError:
            return types.CallToolResult(
                content=list(backend_result.content)
                + [
                    types.TextContent(
                        type="text",
                        text=json.dumps({AGENTTAINT_META_KEY: meta}, sort_keys=True),
                    )
                ],
                isError=True,
            )
        # Prefer structured JSON when backend returned parseable JSON text.
        body: Any
        try:
            body = json.loads(result_text) if result_text else {}
        except json.JSONDecodeError:
            body = {"result": result_text}
        if not isinstance(body, dict):
            body = {"result": body}
        body[AGENTTAINT_META_KEY] = meta
        return _text_result(body, is_error=False)

    return server


async def run_protocol_proxy(
    backend_command: list[str],
    *,
    trust_registry_path: str | Path | None = None,
    policy_path: str | Path | None = None,
    database_url: str = "sqlite+pysqlite:///:memory:",
    security_database_url: str | None = None,
    agent_id: str = "agent_default",
    session_id: str | None = None,
    observers: list[Any] | None = None,
    backend_url: str | None = None,
) -> None:
    """Connect to the protected server (stdio, or ``backend_url``) and serve on stdio."""
    listing = _ListingBackend()
    gateway = build_gateway_from_paths(
        backend=listing,
        trust_registry_path=trust_registry_path,
        policy_path=policy_path,
        database_url=database_url,
        security_database_url=security_database_url,
        observers=observers,
    )

    async with connect_backend(backend_command, backend_url) as backend_session:
        listing.set_specs(await _list_backend_tools(backend_session))
        server = build_protocol_server(
            gateway=gateway,
            backend_session=backend_session,
            agent_id=agent_id,
            session_id=session_id,
        )
        init = server.create_initialization_options(
            notification_options=NotificationOptions(),
            experimental_capabilities={},
        )
        async with stdio_server() as (sread, swrite):
            await server.run(sread, swrite, init)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="AgentTaint multi-process MCP proxy")
    parser.add_argument(
        "--backend-cmd",
        default=os.environ.get("AGENTTAINT_BACKEND_CMD", ""),
        help="Shell command that launches the downstream MCP server on stdio",
    )
    parser.add_argument("--trust-registry", default=None)
    parser.add_argument("--policy", default=None)
    parser.add_argument(
        "--database-url",
        default=os.environ.get("AGENTTAINT_DATABASE_URL", "sqlite+pysqlite:///:memory:"),
    )
    parser.add_argument(
        "--security-database-url",
        default=os.environ.get("AGENTTAINT_SECURITY_DB_URL"),
    )
    parser.add_argument("--agent-id", default="agent_default")
    parser.add_argument(
        "--session-id",
        default=os.environ.get("AGENTTAINT_SESSION_ID"),
        help="Session bound to this proxy (matches session-scoped grants); random if unset",
    )
    args = parser.parse_args(argv)
    cmd = shlex.split(args.backend_cmd)
    if not cmd:
        raise SystemExit("AGENTTAINT_BACKEND_CMD / --backend-cmd is required")
    try:
        resolve_confirm_secret()
    except ConfigurationError as exc:
        raise SystemExit(f"AgentTaint proxy refusing to start: {exc}") from exc
    asyncio.run(
        run_protocol_proxy(
            cmd,
            trust_registry_path=args.trust_registry,
            policy_path=args.policy,
            database_url=args.database_url,
            security_database_url=args.security_database_url,
            agent_id=args.agent_id,
            session_id=args.session_id,
        )
    )


if __name__ == "__main__":
    main()
