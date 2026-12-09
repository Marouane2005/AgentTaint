"""Small in-process sliding-window rate limiter for the public demo.

One process serves the demo, so an in-memory limiter is enough. Keys are
client addresses; a global bucket per rule caps total load even when clients
rotate addresses.
"""

from __future__ import annotations

import ipaddress
import os
import threading
import time
from collections import deque
from dataclasses import dataclass

from starlette.requests import Request


@dataclass(frozen=True)
class Rule:
    name: str
    per_client: int
    global_limit: int
    window_s: float


class SlidingWindowLimiter:
    def __init__(self, max_keys: int = 20_000) -> None:
        self._hits: dict[tuple[str, str], deque[float]] = {}
        self._lock = threading.Lock()
        self._max_keys = max_keys

    def _allow(self, key: tuple[str, str], limit: int, window: float, now: float) -> float:
        q = self._hits.setdefault(key, deque())
        while q and now - q[0] >= window:
            q.popleft()
        if len(q) >= limit:
            return window - (now - q[0])
        return 0.0

    def check(self, rule: Rule, client: str, now: float | None = None) -> float:
        """Record a hit; return 0 when allowed, else seconds until retry."""
        now = time.monotonic() if now is None else now
        with self._lock:
            if len(self._hits) > self._max_keys:
                self._hits.clear()
            for key, limit in (
                ((rule.name, "*"), rule.global_limit),
                ((rule.name, client), rule.per_client),
            ):
                wait = self._allow(key, limit, rule.window_s, now)
                if wait > 0:
                    return wait
            self._hits[(rule.name, "*")].append(now)
            self._hits[(rule.name, client)].append(now)
            return 0.0

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


TRUSTED_PROXY_HOPS_ENV = "AGENTTAINT_TRUSTED_PROXY_HOPS"
CLIENT_IP_HEADER_ENV = "AGENTTAINT_CLIENT_IP_HEADER"
MAX_TRUSTED_PROXY_HOPS = 5


def _ip(value: str) -> str | None:
    """The normalised IP address in ``value``, or None if it is not one."""
    candidate = value.strip()
    if candidate.startswith("[") and "]" in candidate:  # "[2001:db8::1]:443"
        candidate = candidate[1 : candidate.index("]")]
    elif candidate.count(":") == 1:  # "203.0.113.7:443"
        candidate = candidate.split(":", 1)[0]
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def trusted_proxy_hops(raw: str | None = None) -> int:
    """How many reverse proxies in front of this server append to X-Forwarded-For.

    0 (the default) means none are trusted: the socket peer is the client.
    Invalid values fall back to 0, which never trusts a client-supplied header.
    """
    value = os.environ.get(TRUSTED_PROXY_HOPS_ENV, "") if raw is None else raw
    try:
        hops = int(value.strip() or "0")
    except ValueError:
        return 0
    return hops if 0 <= hops <= MAX_TRUSTED_PROXY_HOPS else 0


def client_address(request: Request) -> str:
    """The client address for rate limiting, trusting only what the operator configured.

    * ``AGENTTAINT_CLIENT_IP_HEADER`` (e.g. ``cf-connecting-ip``): read that one header,
      which the operator's edge proxy sets and overwrites. Off by default.
    * ``AGENTTAINT_TRUSTED_PROXY_HOPS=N``: each of the N trusted proxies appends the
      address it received the request from to ``X-Forwarded-For``, so the client is
      the N-th entry from the right. Entries further left are client-supplied and
      ignored, so prepending fake addresses changes nothing.
    * Otherwise the socket peer, as seen by the ASGI server.

    Anything that is not a valid IP address falls back to the socket peer.
    """
    peer = request.client.host if request.client else "unknown"
    header = os.environ.get(CLIENT_IP_HEADER_ENV, "").strip().lower()
    if header:
        return _ip(request.headers.get(header, "")) or peer
    hops = trusted_proxy_hops()
    if hops == 0:
        return peer
    # Repeated headers are one list, in order (RFC 9110, section 5.3).
    chain = [
        part.strip()
        for value in request.headers.getlist("x-forwarded-for")
        for part in value.split(",")
        if part.strip()
    ]
    if len(chain) < hops:
        # Fewer entries than trusted proxies: the request did not come through all of
        # them (or the hop count is too high). Do not trust the header at all.
        return peer
    return _ip(chain[-hops]) or peer


# Rules for the public demo, matched in order (method, path prefix).
DEMO_RULES: list[tuple[str, str, Rule]] = [
    ("POST", "/api/v1/waitlist", Rule("waitlist", 5, 200, 3600)),
    ("GET", "/api/v1/admin/", Rule("admin", 10, 60, 60)),
    ("POST", "/api/v1/demo/run", Rule("demo_run", 12, 240, 60)),
    ("POST", "/api/v1/demo/custom", Rule("demo_custom", 8, 160, 60)),
    ("DELETE", "/api/v1/admin/", Rule("admin_write", 10, 30, 60)),
    ("POST", "/api/v1/demo/seed", Rule("demo_seed", 2, 10, 60)),
    ("GET", "/api/v1/", Rule("api_read", 240, 6000, 60)),
]


def rule_for(method: str, path: str) -> Rule | None:
    for rule_method, prefix, rule in DEMO_RULES:
        if method == rule_method and path.startswith(prefix):
            return rule
    return None
