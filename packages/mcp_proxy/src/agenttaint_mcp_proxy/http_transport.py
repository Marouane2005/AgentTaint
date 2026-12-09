"""HTTP front door for the protocol proxy.

The downstream MCP server stays a stdio child. Upstream clients (Dify speaks
streamable HTTP, and older clients speak SSE) connect to this process over HTTP.
One process is one agent identity and one provenance session: a read and a later
send share the gateway, and a second client on the same process shares it too.
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator, Iterable
from contextlib import asynccontextmanager
from typing import Any

from agenttaint_core.crypto import constant_time_equals
from mcp.server.fastmcp.server import StreamableHTTPASGIApp
from mcp.server.lowlevel.server import NotificationOptions, Server
from mcp.server.sse import SseServerTransport
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Mount, Route
from starlette.types import ASGIApp, Receive, Scope, Send

LOOPBACK = frozenset({"127.0.0.1", "localhost", "::1"})
_DEFAULT_HOSTS = ("127.0.0.1:*", "localhost:*", "[::1]:*")


class HttpBindError(ValueError):
    """The HTTP proxy was asked to listen somewhere it will not."""


def bind_problem(host: str, token: str | None) -> str | None:
    """Why this listen address is refused, or None when it is allowed."""
    if host in LOOPBACK:
        return None
    if token:
        return None
    return (
        f"refusing to listen on {host} without AGENTTAINT_HTTP_TOKEN "
        "(a bearer token Dify sends on every request)"
    )


def allowed_hosts(host: str, configured: str | None = None) -> list[str]:
    """Host header values accepted by the DNS-rebinding check."""
    if configured is None:
        configured = os.environ.get("AGENTTAINT_HTTP_ALLOWED_HOSTS", "")
    raw = configured
    named = [item.strip() for item in raw.split(",") if item.strip()]
    if named:
        return named
    hosts = list(_DEFAULT_HOSTS)
    if host not in {"0.0.0.0", "::", ""}:
        hosts.append(f"{host}:*")
    return hosts


class _Bearer:
    """Require ``Authorization: Bearer <token>`` except on ``/healthz``."""

    def __init__(self, app: ASGIApp, token: str) -> None:
        self._app = app
        self._token = token

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http" or scope.get("path") == "/healthz":
            await self._app(scope, receive, send)
            return
        presented = ""
        for key, value in scope.get("headers", []):
            if key.lower() == b"authorization":
                presented = value.decode("latin-1")
                break
        if not constant_time_equals(presented, f"Bearer {self._token}"):
            response = JSONResponse({"error": "invalid or missing bearer token"}, status_code=401)
            await response(scope, receive, send)
            return
        await self._app(scope, receive, send)


def build_http_app(
    server: Server[Any, Any],
    *,
    token: str | None,
    allowed: Iterable[str],
) -> ASGIApp:
    """Starlette app: ``/mcp`` (streamable HTTP), ``/sse`` + ``/messages/``, ``/healthz``."""
    security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=list(allowed),
        allowed_origins=[],
    )
    manager = StreamableHTTPSessionManager(app=server, security_settings=security)
    sse = SseServerTransport("/messages/", security_settings=security)
    init = server.create_initialization_options(
        notification_options=NotificationOptions(),
        experimental_capabilities={},
    )

    async def healthz(_request: Any) -> JSONResponse:
        return JSONResponse({"status": "ok"})

    async def handle_sse(request: Any) -> Any:
        async with sse.connect_sse(request.scope, request.receive, request._send) as streams:
            await server.run(streams[0], streams[1], init)
        from starlette.responses import Response

        return Response()

    @asynccontextmanager
    async def lifespan(_app: Starlette) -> AsyncIterator[None]:
        async with manager.run():
            yield

    app: ASGIApp = Starlette(
        routes=[
            Route("/healthz", endpoint=healthz, methods=["GET"]),
            Route("/mcp", endpoint=StreamableHTTPASGIApp(manager)),
            Route("/sse", endpoint=handle_sse, methods=["GET"]),
            Mount("/messages/", app=sse.handle_post_message),
        ],
        lifespan=lifespan,
    )
    if token:
        return _Bearer(app, token)
    return app


async def run_http_proxy(
    backend_command: list[str],
    *,
    host: str,
    port: int,
    token: str | None = None,
    allowed: Iterable[str] | None = None,
    trust_registry_path: Any = None,
    policy_path: Any = None,
    database_url: str = "sqlite+pysqlite:///:memory:",
    security_database_url: str | None = None,
    agent_id: str = "agent_default",
    session_id: str | None = None,
    observers: list[Any] | None = None,
) -> None:
    """Serve the protocol proxy until the process is signalled to stop."""
    import uvicorn
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    from agenttaint_mcp_proxy.protocol_proxy import (
        _list_backend_tools,
        _ListingBackend,
        backend_environment,
        build_protocol_server,
    )
    from agenttaint_mcp_proxy.server import build_gateway_from_paths

    problem = bind_problem(host, token)
    if problem:
        raise HttpBindError(problem)
    if not backend_command:
        raise ValueError("backend_command required")

    params = StdioServerParameters(
        command=backend_command[0],
        args=list(backend_command[1:]),
        env=backend_environment(),
    )
    listing = _ListingBackend()
    gateway = build_gateway_from_paths(
        backend=listing,
        trust_registry_path=trust_registry_path,
        policy_path=policy_path,
        database_url=database_url,
        security_database_url=security_database_url,
        observers=observers,
    )
    hosts = list(allowed) if allowed is not None else allowed_hosts(host)
    async with stdio_client(params) as (bread, bwrite):
        async with ClientSession(bread, bwrite) as backend_session:
            await backend_session.initialize()
            listing.set_specs(await _list_backend_tools(backend_session))
            mcp_server = build_protocol_server(
                gateway=gateway,
                backend_session=backend_session,
                agent_id=agent_id,
                session_id=session_id,
            )
            app = build_http_app(mcp_server, token=token, allowed=hosts)
            config = uvicorn.Config(app, host=host, port=port, log_level="warning")
            await uvicorn.Server(config).serve()
