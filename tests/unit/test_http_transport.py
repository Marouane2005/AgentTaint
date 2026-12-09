"""HTTP listen rules and the bearer check, without a downstream server."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest
from agenttaint_mcp_proxy.http_transport import bind_problem, build_http_app
from mcp.server.lowlevel.server import Server


def test_loopback_needs_no_token() -> None:
    assert bind_problem("127.0.0.1", None) is None
    assert bind_problem("localhost", None) is None


def test_public_bind_needs_a_token() -> None:
    assert bind_problem("0.0.0.0", None)
    assert bind_problem("0.0.0.0", "sekret") is None


@pytest.mark.asyncio
async def test_bearer_and_healthz() -> None:
    app = build_http_app(Server("test"), token="sekret", allowed=["127.0.0.1:*"])
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1") as client:
        health = await client.get("/healthz")
        assert health.status_code == 200
        assert health.json() == {"status": "ok"}
        denied = await client.post("/mcp")
        assert denied.status_code == 401
        still = await client.post("/mcp", headers={"Authorization": "Bearer wrong"})
        assert still.status_code == 401


def test_proxy_refuses_public_http_without_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os

    from agenttaint_cli.main import main

    monkeypatch.delenv("AGENTTAINT_HTTP_TOKEN", raising=False)
    before = os.environ.copy()
    try:
        assert main(["init", str(tmp_path)]) == 0
        code = main(
            [
                "proxy",
                "--config",
                str(tmp_path / "agenttaint.yaml"),
                "--transport",
                "http",
                "--host",
                "0.0.0.0",
                "--demo-backend",
            ]
        )
        assert code == 2
    finally:
        # init loads a file database URL into the process; later tests must not see it.
        os.environ.clear()
        os.environ.update(before)
