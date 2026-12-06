"""License status endpoint and the ``require_pro`` dependency for gated routes.

Enforcement (proxy, gateway, policy) never imports this module: a missing or
expired license only locks Pro routes, it cannot weaken a security decision.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from agenttaint_pro import LicenseError, load_license
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from agenttaint_api import demo as demo_mod

router = APIRouter()


class ProRequired(Exception):
    """Raised by ``require_pro``; answered as 402 ``{"error": "pro_required", ...}``."""

    def __init__(self, feature: str) -> None:
        super().__init__(feature)
        self.feature = feature


async def pro_required_handler(_request: Request, exc: Exception) -> JSONResponse:
    feature = exc.feature if isinstance(exc, ProRequired) else ""
    return JSONResponse(status_code=402, content={"error": "pro_required", "feature": feature})


def license_status() -> dict[str, Any]:
    """Describe the active license without ever including the key itself."""
    if demo_mod.demo_mode():
        # The public demo has no customer license; never read a key from its host.
        return {"active": False, "demo_preview": True}
    try:
        lic = load_license()
    except LicenseError as exc:
        return _inactive(exc.reason)
    if lic is None:
        return _inactive("no_license")
    return {
        "active": True,
        "plan": lic.plan,
        "features": sorted(lic.features),
        "expires_at": datetime.fromtimestamp(lic.exp, tz=UTC).isoformat(),
        "days_left": lic.days_left(),
        "reason": None,
    }


def _inactive(reason: str) -> dict[str, Any]:
    return {
        "active": False,
        "plan": None,
        "features": [],
        "expires_at": None,
        "days_left": 0,
        "reason": reason,
    }


@router.get("/api/v1/license")
def get_license() -> dict[str, Any]:
    return license_status()


def require_pro(feature: str, *, demo_preview: bool = False) -> Callable[[], None]:
    """FastAPI dependency: ``Depends(require_pro("history"))``. 402 unless licensed.

    ``demo_preview=True`` is for read-only GET routes: the public demo server
    (AGENTTAINT_DEMO_MODE=1, read from that server's own environment) lets them
    through so they can serve demo data. It unlocks nothing anywhere else, and
    write routes never set it.
    """

    def dependency() -> None:
        if demo_mod.demo_mode():
            allowed = demo_preview
        else:
            try:
                lic = load_license()
            except LicenseError:
                lic = None
            allowed = lic is not None and lic.has_feature(feature)
        if not allowed:
            raise ProRequired(feature)

    return dependency
