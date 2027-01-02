"""Upstream streamable HTTP against the real protocol proxy and the mock inbox."""

from __future__ import annotations

import asyncio
import json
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


@pytest.mark.asyncio
async def test_remote_http_backend_is_protected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """HTTP in front of HTTP: the protected server is a URL behind a bearer token."""
    import httpx
    from agenttaint_mcp_proxy.http_transport import run_http_proxy

    async def serving(port: int, task: asyncio.Task[None]) -> None:
        async with httpx.AsyncClient() as client:
            for _ in range(200):
                if task.done():
                    raise task.exception() or RuntimeError("proxy exited before serving")
                try:
                    if (await client.get(f"http://127.0.0.1:{port}/healthz")).status_code == 200:
                        return
                except httpx.TransportError:
                    await asyncio.sleep(0.05)
        raise TimeoutError("proxy did not start")

    def start(name: str, port: int, command: list[str], **kwargs: object) -> asyncio.Task[None]:
        return asyncio.create_task(
            run_http_proxy(
                command,
                host="127.0.0.1",
                port=port,
                trust_registry_path=ROOT / "policies" / "trust_registry.yaml",
                policy_path=ROOT / "policies" / "provenance_policy.yaml",
                database_url=f"sqlite+pysqlite:///{tmp_path / name}.db",
                **kwargs,  # type: ignore[arg-type]
            )
        )

    monkeypatch.setenv("AGENTTAINT_BACKEND_TOKEN", "remote-secret")
    remote_port, front_port = _free_port(), _free_port()
    tasks = [
        start(
            "remote",
            remote_port,
            [sys.executable, "-m", "agenttaint_mock_email"],
            token="remote-secret",
        )
    ]
    try:
        await serving(remote_port, tasks[0])
        tasks.append(
            start("front", front_port, [], backend_url=f"http://127.0.0.1:{remote_port}/mcp")
        )
        await serving(front_port, tasks[1])
        url = f"http://127.0.0.1:{front_port}/mcp"
        async with streamable_http_client(url) as (read, write, _session_id):
            async with ClientSession(read, write) as session:
                await session.initialize()
                assert (await session.call_tool("email.read", {})).isError is False
                stopped = await session.call_tool(
                    "email.send", {"to": "nobody@example.com", "subject": "x", "body": "y"}
                )
                payload = json.loads(stopped.content[0].text)  # type: ignore[union-attr]
                assert payload["decision"] in {"BLOCK", "CONFIRM"}
    finally:
        for task in reversed(tasks):
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


@pytest.mark.parametrize(
    ("url", "token", "ok"),
    [
        ("https://mcp.example/mcp", "t", True),
        ("http://127.0.0.1:9000/mcp", "t", True),
        ("http://mcp.example/mcp", None, True),
        ("http://mcp.example/mcp", "t", False),
        ("https://user:pw@mcp.example/mcp", None, False),
        ("file:///etc/passwd", None, False),
    ],
)
def test_backend_url_rules(url: str, token: str | None, ok: bool) -> None:
    from agenttaint_mcp_proxy.protocol_proxy import backend_url_problem

    assert (backend_url_problem(url, token) is None) is ok


def test_source_description_labels_each_chunk() -> None:
    from agenttaint_mcp_proxy.protocol_proxy import SOURCE_META_KEY, _labelled_parts
    from mcp.types import CallToolResult, TextContent

    def chunk(n: int) -> TextContent:
        return TextContent.model_validate(
            {"type": "text", "text": f"c{n}", "_meta": {SOURCE_META_KEY: {"chunk_id": str(n)}}}
        )

    parts = _labelled_parts(CallToolResult(content=[chunk(1), chunk(2)]))
    assert parts == [("c1", {"chunk_id": "1"}), ("c2", {"chunk_id": "2"})]
    plain = CallToolResult(content=[TextContent(type="text", text=x) for x in "ab"])
    assert _labelled_parts(plain) == [("a\nb", None)]

    # Too many chunks share one span, and one untrusted label lowers all of it.
    low = chunk(0)
    low.meta = {SOURCE_META_KEY: {"trust_label": "untrusted"}}
    many = _labelled_parts(CallToolResult(content=[low, *(chunk(n) for n in range(40))]))
    assert len(many) == 1 and many[0][1] == {"trust_label": "untrusted"}
