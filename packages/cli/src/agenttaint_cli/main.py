"""``agenttaint`` command: init, connect, doctor, demo, proxy, approve, log, report, dashboard,
version."""

from __future__ import annotations

import argparse
import os
import re
import secrets
import shlex
import shutil
import sys
from importlib import resources
from pathlib import Path
from typing import Any

from agenttaint_core.paths import PRESETS

from agenttaint_cli import __version__, ui
from agenttaint_cli.config import AgentTaintConfig, ConfigError, build_observers, load_config

DEFAULT_CONFIG = "agenttaint.yaml"
SECRET_KEYS = (
    "AGENTTAINT_CONFIRM_SECRET",
    "AGENTTAINT_DASHBOARD_TOKEN",
    "AGENTTAINT_APPROVER_TOKEN",
    "POSTGRES_PASSWORD",
)
LOOPBACK = {"127.0.0.1", "localhost", "::1"}


def _err(message: str, fix: str | None = None) -> None:
    # stdout belongs to the MCP stdio protocol when running the proxy.
    text = message[7:] if message.startswith("error: ") else message
    ui.error(text, fix)


def _config_fix(exc: ConfigError) -> str | None:
    text = str(exc)
    if "not found" in text:
        return "run `agenttaint init` in this directory, or pass --config <path-to-agenttaint.yaml>"
    return None


# --- init -----------------------------------------------------------------------


def _env_file_body(target: Path) -> str:
    db = target / "agenttaint.db"
    sec = target / "agenttaint-security.db"
    lines = [
        "# AgentTaint secrets and storage. Written by `agenttaint init`.",
        "# Keep this file private (mode 600). Rotate with `agenttaint init --rotate`.",
        f"AGENTTAINT_CONFIRM_SECRET={secrets.token_hex(32)}",
        f"AGENTTAINT_DASHBOARD_TOKEN={secrets.token_urlsafe(32)}",
        f"AGENTTAINT_APPROVER_TOKEN={secrets.token_urlsafe(32)}",
        f"POSTGRES_PASSWORD={secrets.token_urlsafe(24)}",
        f"AGENTTAINT_DATABASE_URL=sqlite+pysqlite:///{db}",
        f"AGENTTAINT_SECURITY_DB_URL=sqlite+pysqlite:///{sec}",
        "",
    ]
    return "\n".join(lines)


def _write_private(path: Path, body: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(body)
    os.chmod(path, 0o600)


def _rotate_secrets(env_path: Path) -> list[str]:
    """Replace secret values in an existing .env, keep everything else."""
    from agenttaint_cli.config import read_env_file

    current = read_env_file(env_path)
    fresh = {
        "AGENTTAINT_CONFIRM_SECRET": secrets.token_hex(32),
        "AGENTTAINT_DASHBOARD_TOKEN": secrets.token_urlsafe(32),
        "AGENTTAINT_APPROVER_TOKEN": secrets.token_urlsafe(32),
    }
    out: list[str] = []
    seen: set[str] = set()
    for raw in env_path.read_text(encoding="utf-8").splitlines():
        key = raw.partition("=")[0].strip()
        if key in fresh and not raw.lstrip().startswith("#"):
            out.append(f"{key}={fresh[key]}")
            seen.add(key)
        else:
            out.append(raw)
    for key, value in fresh.items():
        if key not in seen and key not in current:
            out.append(f"{key}={value}")
    _write_private(env_path, "\n".join(out) + "\n")
    return sorted(fresh)


def cmd_init(args: argparse.Namespace) -> int:
    target = Path(args.directory).expanduser().resolve()
    target.mkdir(parents=True, exist_ok=True)
    config_path = target / DEFAULT_CONFIG
    env_path = target / ".env"
    policy_dir = target / "policies"

    if args.rotate:
        if not env_path.is_file():
            _err(f"error: {env_path} does not exist; run `agenttaint init` first")
            return 1
        rotated = _rotate_secrets(env_path)
        print(f"Rotated {', '.join(rotated)} in {env_path} (values not shown).")
        print("Restart the proxy and dashboard. Pending confirmations become invalid.")
        return 0

    created: list[str] = []
    templates = resources.files("agenttaint_cli") / "templates"
    if not config_path.exists() or args.force:
        body = (templates / "agenttaint.yaml").read_text(encoding="utf-8")
        if args.backend:
            try:
                command = shlex.split(args.backend)
            except ValueError as exc:
                _err(
                    f"--backend is not a valid command line ({exc})",
                    'quote it: --backend "npx -y my-server"',
                )
                return 2
            if not command:
                _err(
                    "--backend is empty",
                    'pass the MCP server command, e.g. --backend "npx -y my-server"',
                )
                return 2
            line = "  command: [" + ", ".join(_yaml_str(c) for c in command) + "]"
            body = re.sub(r"(?m)^  command: \[.*\]$", lambda _m: line, body, count=1)
        if not args.backend:
            # MCP clients start the proxy from an arbitrary cwd, so root the default
            # filesystem backend at an absolute path next to the config.
            sandbox = target / "sandbox"
            body = body.replace('"./sandbox"', _yaml_str(str(sandbox)))
        config_path.write_text(body, encoding="utf-8")
        created.append(str(config_path))
        if not args.backend:
            if not sandbox.exists():
                sandbox.mkdir()
                created.append(f"{sandbox}/ (sandbox directory for the default filesystem backend)")

    from agenttaint_core.paths import (
        POLICY_FILE,
        TRUST_REGISTRY_FILE,
        packaged_default,
        packaged_preset,
    )

    policy_dir.mkdir(exist_ok=True)
    sources = {
        POLICY_FILE: packaged_preset(args.preset) if args.preset else packaged_default(POLICY_FILE),
        TRUST_REGISTRY_FILE: packaged_default(TRUST_REGISTRY_FILE),
    }
    for name, source in sources.items():
        dest = policy_dir / name
        if not dest.exists() or args.force:
            shutil.copyfile(source, dest)
            created.append(
                str(dest)
                + (f" (preset: {args.preset})" if name == POLICY_FILE and args.preset else "")
            )
        elif name == POLICY_FILE and args.preset:
            print(
                f"Kept existing {dest}; pass --force to replace it with the {args.preset} preset."
            )

    clients_dir = target / "clients"
    clients_dir.mkdir(exist_ok=True)
    for client in ui.CLIENTS:
        dest = clients_dir / ui.CLIENT_FILES[client]
        dest.write_text(ui.client_config(client, config_path) + "\n", encoding="utf-8")
    created.append(f"{clients_dir}/ (Claude Desktop, Cursor and Claude Code configs)")

    if env_path.exists():
        print(f"Kept existing {env_path} (secrets are never overwritten; use --rotate).")
    else:
        _write_private(env_path, _env_file_body(target))
        created.append(f"{env_path} (mode 600, secrets not shown)")

    for item in created:
        print(f"created {item}")
    print()
    print("Next steps:")
    if args.backend:
        print(f"  1. Backend set to: {args.backend}")
    else:
        print(f"  1. Edit {config_path}: set backend.command to the MCP server to protect")
        print("     (the default is the reference filesystem server on ./sandbox).")
    print(f"  2. Check everything:  agenttaint doctor --config {config_path}")
    print(f"  3. Connect your client with a ready config from {clients_dir}/:")
    desktop = ui.CLIENT_FILES["claude-desktop"]
    print(f"       Claude Desktop: merge {desktop} into claude_desktop_config.json")
    print(f"       Cursor:         merge {ui.CLIENT_FILES['cursor']} into ~/.cursor/mcp.json")
    print(f"       Claude Code:    sh {clients_dir / ui.CLIENT_FILES['claude-code']}")
    print(f"     (or print one: agenttaint connect claude-desktop --config {config_path})")
    print(f"  4. Optional dashboard: agenttaint dashboard --config {config_path}")
    print(f"     Tools not listed in {policy_dir / TRUST_REGISTRY_FILE} get the default risk tier.")
    if args.client:
        print()
        print(ui.client_snippet(args.client, config_path))
    return 0


def _yaml_str(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


# --- connect ----------------------------------------------------------------------


def cmd_connect(args: argparse.Namespace) -> int:
    config_path = Path(args.config).expanduser().resolve()
    if not config_path.is_file():
        _err(f"config file not found: {config_path}", "run `agenttaint init` first")
        return 1
    print(ui.client_snippet(args.client, config_path))
    return 0


# --- doctor -----------------------------------------------------------------------


_POLICY_FIX = "fix the file, or run `agenttaint init --force` to restore the defaults"


def _policy_file_problem(path: Path) -> str | None:
    """Load the policy the way the proxy does; return the error text, if any."""
    import yaml
    from agenttaint_policy.loader import load_gateway_options, load_policy, load_stub_policy

    try:
        if "stub" in path.name.lower():
            load_stub_policy(path)
        else:
            load_policy(path)
            load_gateway_options(path)
    except (ImportError, OSError, ValueError, yaml.YAMLError) as exc:
        return str(exc)
    return None


def _trust_registry_problem(path: Path) -> str | None:
    import yaml
    from agenttaint_provenance.trust import load_trust_registry

    try:
        load_trust_registry(path)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        return str(exc)
    return None


def cmd_doctor(args: argparse.Namespace) -> int:
    """Check the setup and say how to fix whatever is wrong."""
    checks: list[tuple[bool, str, str | None]] = []

    def check(ok: bool, label: str, fix: str | None = None) -> None:
        checks.append((ok, label, fix))

    try:
        cfg = _load(args, report_warnings=False)
    except ConfigError as exc:
        _err(str(exc), _config_fix(exc))
        return 1
    check(True, f"config loads: {cfg.path}")
    for warning in cfg.warnings:
        check(False, warning, "fix or remove the key (it is ignored)")
    for label, path in (("policy file", cfg.policy_file), ("trust registry", cfg.trust_registry)):
        check(
            path is not None and path.is_file(),
            f"{label} present: {path}",
            "run `agenttaint init --force` to restore the default policies",
        )
    if cfg.policy_file is not None and cfg.policy_file.is_file():
        problem = _policy_file_problem(cfg.policy_file)
        check(problem is None, f"policy file valid{f': {problem}' if problem else ''}", _POLICY_FIX)
    if cfg.trust_registry is not None and cfg.trust_registry.is_file():
        problem = _trust_registry_problem(cfg.trust_registry)
        check(
            problem is None, f"trust registry valid{f': {problem}' if problem else ''}", _POLICY_FIX
        )
    secret = os.environ.get("AGENTTAINT_CONFIRM_SECRET", "")
    check(
        len(secret) >= 32,
        "AGENTTAINT_CONFIRM_SECRET set (32+ chars)",
        "set it in .env (`agenttaint init` generates one) or export it",
    )
    check(
        bool(cfg.security_database_url),
        "storage.security_database_url set (needed for approvals)",
        "set AGENTTAINT_SECURITY_DB_URL in .env",
    )
    if cfg.backend_url:
        from agenttaint_mcp_proxy.protocol_proxy import backend_url_problem

        problem = backend_url_problem(
            cfg.backend_url, os.environ.get("AGENTTAINT_BACKEND_TOKEN", "").strip()
        )
        check(problem is None, "backend.url is usable", problem or "")
    elif cfg.backend_command:
        exe = cfg.backend_command[0]
        found = shutil.which(exe) is not None or Path(exe).expanduser().is_file()
        check(found, f"backend executable found: {exe}", f"install `{exe}` or fix backend.command")
    else:
        check(False, "backend.command is set", "set backend.command (or use --demo-backend)")
    for module, why in (("mcp", "the MCP SDK"), ("uvicorn", "the dashboard server")):
        try:
            __import__(module)
            check(True, f"python module `{module}` importable")
        except ImportError:
            check(False, f"python module `{module}` importable", f"pip install {module} ({why})")
    from agenttaint_api.plugins import (  # type: ignore[import-untyped]
        PLUGINS_ENV,
        check_requested_plugins,
    )

    for plugin_id, ok, detail in check_requested_plugins():
        check(
            ok,
            f"plugin {plugin_id!r} ({PLUGINS_ENV}): {detail}",
            f"install the plugin or remove {plugin_id!r} from {PLUGINS_ENV}",
        )
    failed = 0
    for ok, label, fix in checks:
        mark = ui.paint("OK  ", "green") if ok else ui.paint("FAIL", "red")
        print(f"[{mark}] {label}")
        if not ok:
            failed += 1
            if fix:
                print(f"       fix: {fix}")
    print()
    print("All checks passed." if not failed else f"{failed} check(s) failed.")
    return 0 if not failed else 1


# --- log --------------------------------------------------------------------------


def cmd_log(args: argparse.Namespace) -> int:
    """Show recent decisions with color-coded ALLOW / CONFIRM / BLOCK verdicts."""
    try:
        cfg = _load(args)
    except ConfigError as exc:
        _err(str(exc), _config_fix(exc))
        return 2
    from agenttaint_audit.store import AuditStore

    try:
        rows = AuditStore(cfg.database_url).list_decisions(limit=args.limit)
    except Exception as exc:  # noqa: BLE001 - surface DB problems with a hint
        _err(f"could not read the audit log ({exc})", "check storage.database_url in your config")
        return 1
    if not rows:
        print("No decisions recorded yet. Make a tool call through `agenttaint proxy` first.")
        return 0
    if args.json:
        import json

        from agenttaint_audit.observe import decision_event

        for row in reversed(rows):  # oldest first, like a log file
            print(json.dumps(decision_event(row), sort_keys=True, default=str))
        return 0

    from agenttaint_agent_sdk.confirm_cli import format_reason_lines

    for row in rows:
        print(ui.format_decision_row(row))
        if args.why and row.reason:
            for line in format_reason_lines(row.reason):
                print(ui.paint(line, "dim"))
    return 0


# --- report -----------------------------------------------------------------------


def _parse_since(value: str | None) -> Any:
    from datetime import UTC, datetime, timedelta

    if not value:
        return None
    m = re.fullmatch(r"(\d+)([mhd])", value.strip())
    if m:
        unit = {"m": "minutes", "h": "hours", "d": "days"}[m.group(2)]
        return datetime.now(UTC) - timedelta(**{unit: int(m.group(1))})
    parsed = datetime.fromisoformat(value)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def cmd_report(args: argparse.Namespace) -> int:
    """Summarize recorded decisions for a session, an agent or a time window."""
    try:
        cfg = _load(args)
    except ConfigError as exc:
        _err(str(exc), _config_fix(exc))
        return 2
    try:
        since = _parse_since(args.since)
    except (ValueError, OverflowError):
        _err(
            f"--since {args.since!r} is not a duration or date",
            "use e.g. 30m, 24h, 7d or 2026-12-01",
        )
        return 2
    from agenttaint_audit.report import render_markdown, render_text, summarize
    from agenttaint_audit.store import AuditStore

    try:
        rows, total = AuditStore(cfg.database_url).query_decisions(
            limit=args.limit, session_id=args.session, agent_id=args.agent, since=since
        )
    except Exception as exc:  # noqa: BLE001 - surface DB problems with a hint
        _err(f"could not read the audit log ({exc})", "check storage.database_url in your config")
        return 1
    summary = summarize(rows)
    summary["truncated"] = total > len(rows)
    if args.format == "json":
        import json

        print(json.dumps(summary, indent=2, sort_keys=True))
    elif args.format == "markdown":
        print(render_markdown(summary), end="")
    else:
        print(render_text(summary))
    if summary["truncated"]:
        print(f"(only the latest {len(rows)} of {total} decisions; raise --limit)", file=sys.stderr)
    return 0


# --- demo -------------------------------------------------------------------------


def cmd_demo(args: argparse.Namespace) -> int:
    """Run the self-contained injected-email demo (no client, Node or API key)."""
    from agenttaint_cli.demo import ATTACK, run_demo

    results = run_demo(preset=args.preset)
    # Exit 0 only when the injected send did not go through silently.
    return 0 if results.get(ATTACK["to"]) in {"BLOCK", "CONFIRM"} else 1


# --- proxy ------------------------------------------------------------------------


def _load(args: argparse.Namespace, *, report_warnings: bool = True) -> AgentTaintConfig:
    cfg = load_config(args.config)
    if report_warnings:
        for warning in cfg.warnings:
            # stderr only: stdout carries the MCP protocol for `agenttaint proxy`.
            print(f"agenttaint: warning: {warning}", file=sys.stderr)
    return cfg


def cmd_proxy(args: argparse.Namespace) -> int:
    from agenttaint_core.config import ConfigurationError, resolve_confirm_secret

    try:
        cfg = _load(args)
    except ConfigError as exc:
        _err(str(exc), _config_fix(exc))
        return 2
    try:
        resolve_confirm_secret()
    except ConfigurationError as exc:
        _err(
            f"AgentTaint proxy refusing to start: {exc}",
            "run `agenttaint init` (writes a .env with a generated secret) or export "
            "AGENTTAINT_CONFIRM_SECRET",
        )
        return 2
    if cfg.security_database_url:
        os.environ["AGENTTAINT_SECURITY_DB_URL"] = cfg.security_database_url

    try:
        observers = build_observers(cfg)
    except ConfigError as exc:
        _err(str(exc), "pip install 'agenttaint[otel]', or set observability.otel: false")
        return 2

    # Proxies given the same session id, agent id and database share one provenance ledger.
    session_id = os.environ.get("AGENTTAINT_SESSION_ID", "").strip() or None
    from agenttaint_mcp_proxy.protocol_proxy import BackendUrlError, run_protocol_proxy

    if args.transport == "http":
        import asyncio
        import sys

        from agenttaint_mcp_proxy.http_transport import HttpBindError, run_http_proxy

        backend = (
            [sys.executable, "-m", "agenttaint_mock_email"]
            if args.demo_backend
            else cfg.backend_command
        )
        url = None if args.demo_backend else cfg.backend_url
        if not backend and not url:
            _err(
                "backend.command is empty in the config",
                "set it to the MCP server to protect, or pass --demo-backend for the mock inbox",
            )
            return 2
        token = os.environ.get("AGENTTAINT_HTTP_TOKEN", "").strip() or None
        try:
            asyncio.run(
                run_http_proxy(
                    list(backend),
                    host=args.host,
                    port=args.port,
                    token=token,
                    trust_registry_path=cfg.trust_registry,
                    policy_path=cfg.policy_file,
                    database_url=cfg.database_url,
                    security_database_url=cfg.security_database_url,
                    agent_id=cfg.agent_id,
                    session_id=session_id,
                    observers=observers,
                    backend_url=url,
                )
            )
        except BackendUrlError as exc:
            _err(str(exc), "fix backend.url in the config")
            return 2
        except HttpBindError as exc:
            _err(
                str(exc),
                "bind to 127.0.0.1, or set AGENTTAINT_HTTP_TOKEN to a long random secret",
            )
            return 2
        return 0

    if args.demo_backend:
        from agenttaint_mcp_proxy.server import create_proxy_with_mock_email

        proxy, _ = create_proxy_with_mock_email(
            trust_registry_path=cfg.trust_registry,
            policy_path=cfg.policy_file,
            agent_id=cfg.agent_id,
            observers=observers,
        )
        proxy.run(transport="stdio")
        return 0

    if not cfg.backend_command and not cfg.backend_url:
        _err(
            "backend.command is empty in the config",
            'set it to the MCP server to protect, e.g. ["npx", "-y", "my-server"], or pass '
            "--demo-backend to try the built-in mock email server",
        )
        return 2

    import asyncio

    try:
        asyncio.run(
            run_protocol_proxy(
                cfg.backend_command,
                trust_registry_path=cfg.trust_registry,
                policy_path=cfg.policy_file,
                database_url=cfg.database_url,
                security_database_url=cfg.security_database_url,
                agent_id=cfg.agent_id,
                session_id=session_id,
                observers=observers,
                backend_url=cfg.backend_url,
            )
        )
    except BackendUrlError as exc:
        _err(str(exc), "fix backend.url in the config")
        return 2
    return 0


# --- approve ----------------------------------------------------------------------


def cmd_approve(args: argparse.Namespace) -> int:
    from agenttaint_agent_sdk.confirm_cli import main as confirm_main

    try:
        cfg = _load(args)
    except ConfigError as exc:
        _err(str(exc), _config_fix(exc))
        return 2
    if not cfg.security_database_url:
        _err(
            "storage.security_database_url must be set to approve confirmations",
            "set AGENTTAINT_SECURITY_DB_URL in .env (`agenttaint init` writes it)",
        )
        return 2
    argv = ["--database-url", cfg.security_database_url, args.action]
    if args.confirmation_id:
        argv.append(args.confirmation_id)
    elif args.action != "list":
        _err(
            f"`agenttaint approve {args.action}` needs a confirmation id",
            "run `agenttaint approve list` to see pending ids",
        )
        return 2
    if args.yes and args.action == "approve":
        argv.append("--yes")
    return int(confirm_main(argv) or 0)


# --- dashboard --------------------------------------------------------------------


def cmd_dashboard(args: argparse.Namespace) -> int:
    try:
        cfg = _load(args)
    except ConfigError as exc:
        _err(str(exc), _config_fix(exc))
        return 2
    host = args.host or cfg.dashboard_host
    port = args.port or cfg.dashboard_port
    auth = cfg.dashboard_auth
    if auth != "off" and not os.environ.get("AGENTTAINT_DASHBOARD_TOKEN", "").strip():
        _err(
            "dashboard.auth is enabled but AGENTTAINT_DASHBOARD_TOKEN is not set",
            "add AGENTTAINT_DASHBOARD_TOKEN to .env (`agenttaint init` generates one), or set "
            "dashboard.auth: off for loopback-only use",
        )
        return 2
    if auth == "off" and host not in LOOPBACK:
        _err(
            "refusing to serve an unauthenticated dashboard on a non-loopback host",
            "bind to 127.0.0.1, or set dashboard.auth: required",
        )
        return 2
    os.environ["AGENTTAINT_API_AUTH"] = auth
    os.environ["AGENTTAINT_DATABASE_URL"] = cfg.database_url
    if cfg.security_database_url:
        os.environ["AGENTTAINT_SECURITY_DB_URL"] = cfg.security_database_url
    if cfg.trust_registry is not None:
        os.environ.setdefault("AGENTTAINT_POLICY_DIR", str(cfg.trust_registry.parent))

    import uvicorn
    from agenttaint_api.app import ui_directory  # type: ignore[import-untyped]

    ui = ui_directory()
    print(f"AgentTaint dashboard on http://{host}:{port}  (auth: {auth})")
    if ui is None:
        print("Note: no bundled UI found; serving the API only (set AGENTTAINT_UI_DIR).")
    uvicorn.run("agenttaint_api.app:app", host=host, port=port, reload=False)
    return 0


# --- entry point ------------------------------------------------------------------


def _positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{value!r} is not a whole number") from None
    if number < 1:
        raise argparse.ArgumentTypeError(f"must be at least 1, got {number}")
    return number


def build_parser(*, load_plugins: bool = False) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agenttaint",
        description="Provenance-based tool-call firewall for MCP agents.",
    )
    parser.add_argument("--version", action="version", version=f"agenttaint {__version__}")
    parser.add_argument("--no-color", action="store_true", help="Disable colored output")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Create agenttaint.yaml, policies/ and a private .env")
    p_init.add_argument("directory", nargs="?", default=".")
    p_init.add_argument("--force", action="store_true", help="Overwrite config and policies")
    p_init.add_argument("--rotate", action="store_true", help="Rotate secrets in .env")
    p_init.add_argument(
        "--backend",
        metavar="CMD",
        help='MCP server command to protect, e.g. --backend "npx -y @scope/server /path"',
    )
    p_init.add_argument(
        "--client",
        choices=ui.CLIENTS,
        help="Also print the config snippet for this MCP client",
    )
    p_init.add_argument(
        "--preset",
        choices=list(PRESETS),
        default=None,
        help="Start from a policy preset instead of the default policy",
    )
    p_init.set_defaults(func=cmd_init)

    p_proxy = sub.add_parser("proxy", help="Run the MCP proxy in front of a server")
    p_proxy.add_argument("--config", default=DEFAULT_CONFIG)
    p_proxy.add_argument(
        "--demo-backend",
        action="store_true",
        help="Protect the built-in mock email server instead of backend.command",
    )
    p_proxy.add_argument(
        "--transport",
        choices=["stdio", "http"],
        default="stdio",
        help="stdio for desktop clients; http (streamable HTTP and SSE) for Dify",
    )
    p_proxy.add_argument(
        "--host",
        default=os.environ.get("AGENTTAINT_HTTP_HOST", "127.0.0.1"),
        help="Listen address (default 127.0.0.1; other hosts need AGENTTAINT_HTTP_TOKEN)",
    )
    p_proxy.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("AGENTTAINT_HTTP_PORT", "8091")),
        help="HTTP listen port (default 8091)",
    )
    p_proxy.set_defaults(func=cmd_proxy)

    p_approve = sub.add_parser("approve", help="List, show, approve or deny confirmations")
    p_approve.add_argument("--config", default=DEFAULT_CONFIG)
    p_approve.add_argument("action", choices=["list", "show", "approve", "deny"])
    p_approve.add_argument("confirmation_id", nargs="?")
    p_approve.add_argument("--yes", action="store_true", help="Skip the interactive prompt")
    p_approve.set_defaults(func=cmd_approve)

    p_dash = sub.add_parser("dashboard", help="Serve the dashboard and control-plane API")
    p_dash.add_argument("--config", default=DEFAULT_CONFIG)
    p_dash.add_argument("--host", default=None)
    p_dash.add_argument("--port", type=int, default=None)
    p_dash.set_defaults(func=cmd_dashboard)

    p_conn = sub.add_parser("connect", help="Print the MCP client config that runs the proxy")
    p_conn.add_argument("client", choices=ui.CLIENTS)
    p_conn.add_argument("--config", default=DEFAULT_CONFIG)
    p_conn.set_defaults(func=cmd_connect)

    p_doc = sub.add_parser("doctor", help="Check config, secrets, backend and dependencies")
    p_doc.add_argument("--config", default=DEFAULT_CONFIG)
    p_doc.set_defaults(func=cmd_doctor)

    p_report = sub.add_parser("report", help="Summarize a session's decisions")
    p_report.add_argument("--config", default=DEFAULT_CONFIG)
    p_report.add_argument("--session", help="Only this session id")
    p_report.add_argument("--agent", help="Only this agent id")
    p_report.add_argument("--since", help="Only decisions newer than 30m / 24h / 7d or an ISO date")
    p_report.add_argument("--format", choices=["text", "markdown", "json"], default="text")
    p_report.add_argument("--limit", type=_positive_int, default=100_000)
    p_report.set_defaults(func=cmd_report)

    p_demo = sub.add_parser(
        "demo", help="Watch an injected email try to redirect a send (no setup needed)"
    )
    p_demo.add_argument("--preset", choices=list(PRESETS), default="balanced")
    p_demo.set_defaults(func=cmd_demo)

    p_log = sub.add_parser("log", help="Show recent ALLOW / CONFIRM / BLOCK decisions")
    p_log.add_argument("--config", default=DEFAULT_CONFIG)
    p_log.add_argument("--limit", type=_positive_int, default=20)
    p_log.add_argument(
        "--why", action="store_true", help="Also print the reason for each BLOCK / CONFIRM"
    )
    p_log.add_argument(
        "--json", action="store_true", help="Print structured JSON lines (agenttaint.decision.v1)"
    )
    p_log.set_defaults(func=cmd_log)

    p_ver = sub.add_parser("version", help="Print the version")
    p_ver.set_defaults(func=lambda _a: print(f"agenttaint {__version__}") or 0)
    if load_plugins:
        _add_plugin_commands(sub)
    return parser


def _add_plugin_commands(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    """Subcommands from plugins the operator enabled in AGENTTAINT_PLUGINS (plugins.py)."""
    from agenttaint_api.plugins import load_plugins

    builtin = frozenset(sub.choices)
    for loaded in load_plugins(builtin_commands=builtin).loaded:
        for name, configure in loaded.context.cli_commands.items():
            if name in sub.choices:
                continue
            try:
                configure(sub)
            except Exception as exc:  # noqa: BLE001 - a plugin must not break the CLI
                _err(f"plugin {loaded.plugin_id!r} could not add `{name}`: {exc}")


def _command_name(argv: list[str]) -> str | None:
    for token in argv:
        if token == "--no-color":
            continue
        return None if token.startswith("-") else token
    return None


def builtin_commands() -> frozenset[str]:
    """Names of the subcommands this package defines (no plugins loaded)."""
    for action in build_parser()._actions:
        if isinstance(action, argparse._SubParsersAction):
            return frozenset(action.choices)
    return frozenset()


def main(argv: list[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    command = _command_name(arguments)
    # Built-in commands (proxy included) never load plugin code; only an unknown
    # command name makes the CLI look at the plugins the operator enabled.
    wants_plugins = command is not None and command not in builtin_commands()
    args = build_parser(load_plugins=wants_plugins).parse_args(arguments)
    ui.set_no_color(bool(args.no_color))
    return int(args.func(args) or 0)


if __name__ == "__main__":
    raise SystemExit(main())
