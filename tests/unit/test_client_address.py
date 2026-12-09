"""Client addresses for rate limiting (audit finding M-3).

Clients control X-Forwarded-For, CF-Connecting-IP and True-Client-IP. Only what the
operator configured is trusted: by default the socket peer, with
AGENTTAINT_TRUSTED_PROXY_HOPS=N the N-th X-Forwarded-For entry from the right, or a
single named header with AGENTTAINT_CLIENT_IP_HEADER.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from agenttaint_api.ratelimit import client_address, trusted_proxy_hops
from fastapi.testclient import TestClient
from starlette.requests import Request

PEER = "10.0.0.5"


@pytest.fixture(autouse=True)
def _no_proxy_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AGENTTAINT_TRUSTED_PROXY_HOPS", raising=False)
    monkeypatch.delenv("AGENTTAINT_CLIENT_IP_HEADER", raising=False)


def _request(headers: list[tuple[str, str]], peer: str | None = PEER) -> Request:
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/",
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers],
        "client": (peer, 50000) if peer else None,
    }
    return Request(scope)


SPOOFS = [
    [("X-Forwarded-For", "203.0.113.9")],
    [("X-Forwarded-For", "203.0.113.9, 198.51.100.1")],
    [("CF-Connecting-IP", "203.0.113.9")],
    [("True-Client-IP", "203.0.113.9")],
    [("X-Real-IP", "203.0.113.9")],
    [("Forwarded", "for=203.0.113.9")],
]


@pytest.mark.parametrize("headers", SPOOFS)
def test_default_trusts_no_header(headers: list[tuple[str, str]]) -> None:
    assert client_address(_request(headers)) == PEER


def test_default_without_peer_is_unknown() -> None:
    assert client_address(_request([("X-Forwarded-For", "203.0.113.9")], peer=None)) == "unknown"


@pytest.mark.parametrize(
    ("chain", "hops", "expected"),
    [
        ("198.51.100.7", 1, "198.51.100.7"),
        # A client prepends fake entries; the proxy-appended one (rightmost) still wins.
        ("1.1.1.1, 2.2.2.2, 198.51.100.7", 1, "198.51.100.7"),
        ("evil, 198.51.100.7", 1, "198.51.100.7"),
        # Two trusted proxies (edge + load balancer): the client is second from the right.
        ("203.0.113.1, 198.51.100.7, 192.0.2.10", 2, "198.51.100.7"),
        ("198.51.100.7, 192.0.2.10", 2, "198.51.100.7"),
        # IPv6 and addresses with ports are normalised.
        ("2001:DB8::1", 1, "2001:db8::1"),
        ("[2001:db8::1]:443", 1, "2001:db8::1"),
        ("198.51.100.7:51234", 1, "198.51.100.7"),
    ],
)
def test_trusted_hops_pick_from_the_right(
    monkeypatch: pytest.MonkeyPatch, chain: str, hops: int, expected: str
) -> None:
    monkeypatch.setenv("AGENTTAINT_TRUSTED_PROXY_HOPS", str(hops))
    assert client_address(_request([("X-Forwarded-For", chain)])) == expected


def test_repeated_forwarded_headers_form_one_list(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENTTAINT_TRUSTED_PROXY_HOPS", "1")
    headers = [("X-Forwarded-For", "6.6.6.6"), ("X-Forwarded-For", "198.51.100.7")]
    assert client_address(_request(headers)) == "198.51.100.7"


@pytest.mark.parametrize(
    ("chain", "hops"),
    [
        (None, 1),  # no header at all
        ("", 1),
        (" , ", 1),
        ("198.51.100.7", 2),  # fewer entries than trusted proxies
        ("not-an-ip", 1),
        ("198.51.100.7, <script>", 1),
        ("999.1.1.1", 1),
    ],
)
def test_missing_short_or_invalid_chains_fall_back_to_peer(
    monkeypatch: pytest.MonkeyPatch, chain: str | None, hops: int
) -> None:
    monkeypatch.setenv("AGENTTAINT_TRUSTED_PROXY_HOPS", str(hops))
    headers = [] if chain is None else [("X-Forwarded-For", chain)]
    assert client_address(_request(headers)) == PEER


def test_trusted_hops_ignore_cf_and_true_client_headers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENTTAINT_TRUSTED_PROXY_HOPS", "1")
    headers = [
        ("CF-Connecting-IP", "203.0.113.9"),
        ("True-Client-IP", "203.0.113.9"),
        ("X-Forwarded-For", "198.51.100.7"),
    ]
    assert client_address(_request(headers)) == "198.51.100.7"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("", 0), ("0", 0), ("1", 1), (" 2 ", 2), ("5", 5), ("6", 0), ("-1", 0), ("one", 0)],
)
def test_hop_count_parsing_fails_safe(raw: str, expected: int) -> None:
    assert trusted_proxy_hops(raw) == expected


def test_named_client_ip_header(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENTTAINT_CLIENT_IP_HEADER", "CF-Connecting-IP")
    monkeypatch.setenv("AGENTTAINT_TRUSTED_PROXY_HOPS", "1")  # the named header wins
    headers = [("CF-Connecting-IP", "198.51.100.7"), ("X-Forwarded-For", "203.0.113.9")]
    assert client_address(_request(headers)) == "198.51.100.7"


@pytest.mark.parametrize("value", [None, "", "garbage", "198.51.100.7, 203.0.113.9"])
def test_named_header_missing_or_invalid_falls_back_to_peer(
    monkeypatch: pytest.MonkeyPatch, value: str | None
) -> None:
    monkeypatch.setenv("AGENTTAINT_CLIENT_IP_HEADER", "cf-connecting-ip")
    headers = [] if value is None else [("CF-Connecting-IP", value)]
    headers.append(("X-Forwarded-For", "203.0.113.9"))
    assert client_address(_request(headers)) == PEER


def test_overlong_values_cannot_create_unbounded_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENTTAINT_TRUSTED_PROXY_HOPS", "1")
    assert client_address(_request([("X-Forwarded-For", "1" * 5000)])) == PEER


# --- end to end through the demo app's rate limiter ----------------------------------


@pytest.fixture()
def demo_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    from agenttaint_api import app as appmod
    from agenttaint_api import site, state

    for key in (
        "AGENTTAINT_DATABASE_URL",
        "AGENTTAINT_DASHBOARD_TOKEN",
        "AGENTTAINT_APPROVER_TOKEN",
        "AGENTTAINT_SECURITY_DB_URL",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("AGENTTAINT_DEMO_MODE", "1")
    monkeypatch.setenv("AGENTTAINT_API_AUTH", "off")
    monkeypatch.setenv("AGENTTAINT_SITE_DB_URL", f"sqlite+pysqlite:///{tmp_path / 'site.db'}")
    monkeypatch.setenv("AGENTTAINT_SEED_SCENARIOS", "1")
    site.reset_engine_for_tests()
    appmod.LIMITER.reset()
    state.reset_state_for_tests()
    with TestClient(appmod.app) as client:
        yield client
    site.reset_engine_for_tests()
    appmod.LIMITER.reset()
    state.reset_state_for_tests()


def _seed(client: TestClient, headers: dict[str, str]) -> int:
    # demo_seed allows 2 requests per client per minute (ratelimit.DEMO_RULES).
    return client.post("/api/v1/demo/seed", headers=headers).status_code


def test_rotating_spoofed_headers_do_not_bypass_the_limit(demo_client: TestClient) -> None:
    codes = [
        _seed(
            demo_client,
            {
                "X-Forwarded-For": f"203.0.113.{i}",
                "CF-Connecting-IP": f"198.51.100.{i}",
                "True-Client-IP": f"192.0.2.{i}",
            },
        )
        for i in range(1, 4)
    ]
    assert codes[:2] == [200, 200] and codes[2] == 429


def test_behind_one_trusted_proxy_prepended_spoofs_do_not_bypass(
    demo_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AGENTTAINT_TRUSTED_PROXY_HOPS", "1")
    codes = [
        _seed(demo_client, {"X-Forwarded-For": f"203.0.113.{i}, 198.51.100.7"}) for i in range(1, 4)
    ]
    assert codes == [200, 200, 429]


def test_behind_one_trusted_proxy_real_clients_are_counted_apart(
    demo_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AGENTTAINT_TRUSTED_PROXY_HOPS", "1")
    first = [_seed(demo_client, {"X-Forwarded-For": "198.51.100.7"}) for _ in range(3)]
    other = _seed(demo_client, {"X-Forwarded-For": "198.51.100.8"})
    assert first == [200, 200, 429] and other == 200
