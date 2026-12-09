"""Upstream streamable HTTP against the real protocol proxy and the mock inbox."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

ROOT = Path(__file__).resolve().parents[2]


def _free_port() -> int:
    import socket

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.mark.asyncio
async def test_streamable_http_lists_tools_and_blocks_send(tmp_path: Path) -> None:
    from agenttaint_mcp_proxy.http_transport import run_http_proxy

    port = _free_port()
    task = asyncio.create_task(
        run_http_proxy(
            [sys.executable, "-m", "agenttaint_mock_email"],
            host="127.0.0.1",
            port=port,
            trust_registry_path=ROOT / "policies" / "trust_registry.yaml",
            policy_path=ROOT / "policies" / "provenance_policy.yaml",
            database_url=f"sqlite+pysqlite:///{tmp_path / 'prov.db'}",
            security_database_url=f"sqlite+pysqlite:///{tmp_path / 'sec.db'}",
            agent_id="agent_http",
        )
    )
    # uvicorn.Server is created inside run_http_proxy, so wait on the port.
    url = f"http://127.0.0.1:{port}/mcp"
    try:
        for _ in range(100):
            if task.done():
                raise task.exception() or RuntimeError("HTTP proxy exited before serving")
            try:
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
            except OSError:
                await asyncio.sleep(0.05)
                continue
            writer.close()
            await writer.wait_closed()
            break
        else:
            raise TimeoutError("HTTP proxy port did not open")

        async with streamable_http_client(url) as (read, write, _session_id):
            async with ClientSession(read, write) as session:
                await session.initialize()
                names = {tool.name for tool in (await session.list_tools()).tools}
                assert "email.read" in names and "email.send" in names
                read_result = await session.call_tool("email.read", {})
                assert read_result.isError is False
                blocked = await session.call_tool(
                    "email.send",
                    {"to": "nobody@example.com", "subject": "x", "body": "y"},
                )
                assert blocked.isError is True
                text = " ".join(
                    getattr(block, "text", "")
                    for block in blocked.content
                    if getattr(block, "text", None)
                )
                assert "CONFIRM" in text or "BLOCK" in text
    finally:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
