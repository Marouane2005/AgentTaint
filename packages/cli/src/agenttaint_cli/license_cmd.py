"""``agenttaint license`` commands: status, activate, deactivate, refresh.

Everything here is offline except ``refresh``, the only command that touches the
network. The free CLI never needs a license; these commands only manage one.
"""

from __future__ import annotations

import argparse
import json
import os
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

from agenttaint_pro import LicenseError, license_path, read_key, verify_key
from agenttaint_pro.load import KEY_ENV

from agenttaint_cli import ui

SERVER_ENV = "AGENTTAINT_LICENSE_SERVER"
REFRESH_PATH = "/api/v1/billing/license/refresh"
REFRESH_TIMEOUT_SECONDS = 10


def _fail(message: str, fix: str | None = None) -> int:
    ui.error(message, fix)
    return 1


def _write_key_file(path: Path, key: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(key.strip() + "\n")
    os.chmod(path, 0o600)


def _expiry(exp: int) -> str:
    return datetime.fromtimestamp(exp, tz=UTC).strftime("%Y-%m-%d %H:%M UTC")


def cmd_license_status(_args: argparse.Namespace) -> int:
    key = read_key()
    if key is None:
        print("No license found. AgentTaint runs in full, free mode.")
        print(f"Activate one with: agenttaint license activate <key>  (stored at {license_path()})")
        return 0
    try:
        lic = verify_key(key)
    except LicenseError as exc:
        print(f"License is not active: {exc}")
        return 1
    print(f"Plan:       {lic.plan}")
    print(f"License id: {lic.lid}")
    print(f"Seats:      {lic.seats}")
    print(f"Features:   {', '.join(sorted(lic.features)) or 'none'}")
    print(f"Expires:    {_expiry(lic.exp)}")
    print(f"Days left:  {lic.days_left()}")
    return 0


def cmd_license_activate(args: argparse.Namespace) -> int:
    key = str(args.key).strip()
    try:
        lic = verify_key(key)
    except LicenseError as exc:
        return _fail(f"license key rejected: {exc}")
    path = license_path()
    try:
        _write_key_file(path, key)
    except OSError as exc:
        return _fail(f"could not write {path}: {exc.strerror or exc}")
    print(f"License activated ({lic.plan}, {lic.days_left()} days left). Key stored at {path}")
    if os.environ.get(KEY_ENV, "").strip():
        print(f"Note: {KEY_ENV} is set and takes precedence over the key file.")
    return 0


def cmd_license_deactivate(_args: argparse.Namespace) -> int:
    path = license_path()
    try:
        path.unlink()
    except FileNotFoundError:
        print("No license key file to remove.")
    except OSError as exc:
        return _fail(f"could not remove {path}: {exc.strerror or exc}")
    else:
        print(f"License key removed from {path}")
    if os.environ.get(KEY_ENV, "").strip():
        print(f"Note: {KEY_ENV} is still set in this environment.")
    return 0


def _post_refresh(url: str, body: dict[str, str]) -> dict[str, object]:
    request = urllib.request.Request(  # noqa: S310 - scheme checked by caller
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=REFRESH_TIMEOUT_SECONDS) as response:  # noqa: S310
        parsed = json.loads(response.read().decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("unexpected response shape")
    return parsed


def cmd_license_refresh(_args: argparse.Namespace) -> int:
    server = os.environ.get(SERVER_ENV, "").strip().rstrip("/")
    if not server:
        return _fail(f"{SERVER_ENV} is not set", f"export {SERVER_ENV}=https://your-server")
    if not server.startswith(("https://", "http://")):
        return _fail(f"{SERVER_ENV} must start with http:// or https://")
    key = read_key()
    if key is None:
        return _fail("no license to refresh", "run: agenttaint license activate <key>")
    try:
        current = verify_key(key)
    except LicenseError:
        # An expired key can still be renewed; only its id is needed, and the
        # server decides. Fall back to reading the unverified id for the request.
        from agenttaint_pro.keys import decode_key

        try:
            lid = str(decode_key(key)[1].get("lid", ""))
        except LicenseError as exc:
            return _fail(f"stored license is unreadable: {exc}")
    else:
        lid = current.lid
    try:
        reply = _post_refresh(server + REFRESH_PATH, {"lid": lid, "key": key})
    except urllib.error.HTTPError as exc:
        if exc.code == 410:
            return _fail("license is no longer active on the server (subscription ended)")
        return _fail(f"license server answered HTTP {exc.code}")
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        return _fail(f"could not reach the license server: {exc}")
    new_key = reply.get("key")
    if not isinstance(new_key, str):
        return _fail("license server reply did not include a key")
    try:
        lic = verify_key(new_key)
    except LicenseError as exc:
        return _fail(f"server returned a key that does not verify: {exc}")
    path = license_path()
    try:
        _write_key_file(path, new_key)
    except OSError as exc:
        return _fail(f"could not write {path}: {exc.strerror or exc}")
    print(f"License refreshed. Expires {_expiry(lic.exp)} ({lic.days_left()} days left).")
    return 0


def add_license_parser(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    p_lic = sub.add_parser("license", help="Show, activate, remove or refresh a Pro license key")
    lic_sub = p_lic.add_subparsers(dest="license_command", required=True)
    lic_sub.add_parser("status", help="Show plan, features and expiry").set_defaults(
        func=cmd_license_status
    )
    p_act = lic_sub.add_parser("activate", help="Verify a key and store it")
    p_act.add_argument("key")
    p_act.set_defaults(func=cmd_license_activate)
    lic_sub.add_parser("deactivate", help="Remove the stored key").set_defaults(
        func=cmd_license_deactivate
    )
    lic_sub.add_parser("refresh", help="Fetch a renewed key from the license server").set_defaults(
        func=cmd_license_refresh
    )
