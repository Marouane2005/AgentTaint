"""Load ``agenttaint.yaml`` and its sibling ``.env`` without leaking secrets."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

_PLACEHOLDER = re.compile(r"\$\{([A-Z0-9_]+)\}")


class ConfigError(RuntimeError):
    """Raised for an unreadable or invalid configuration file."""


def read_env_file(path: Path) -> dict[str, str]:
    """Parse a simple KEY=VALUE .env file (comments and blank lines ignored)."""
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        if key:
            values[key] = value
    return values


def load_env_defaults(config_path: Path) -> list[str]:
    """Export values from ``.env`` next to the config unless already set.

    Returns the variable names loaded (never their values).
    """
    loaded: list[str] = []
    for key, value in read_env_file(config_path.parent / ".env").items():
        if key not in os.environ:
            os.environ[key] = value
            loaded.append(key)
    return loaded


def _expand(value: Any) -> Any:
    if isinstance(value, str):

        def repl(match: re.Match[str]) -> str:
            name = match.group(1)
            if name not in os.environ:
                raise ConfigError(
                    f"config references ${{{name}}} but it is not set. Add {name}=... to the "
                    ".env file next to agenttaint.yaml or export it (`agenttaint init` "
                    "generates a complete .env)"
                )
            return os.environ[name]

        return _PLACEHOLDER.sub(repl, value)
    if isinstance(value, list):
        return [_expand(v) for v in value]
    if isinstance(value, dict):
        return {k: _expand(v) for k, v in value.items()}
    return value


@dataclass
class AgentTaintConfig:
    path: Path
    agent_id: str = "agent_default"
    policy_file: Path | None = None
    trust_registry: Path | None = None
    database_url: str = "sqlite+pysqlite:///:memory:"
    security_database_url: str | None = None
    backend_command: list[str] = field(default_factory=list)
    backend_url: str | None = None
    dashboard_host: str = "127.0.0.1"
    dashboard_port: int = 8080
    dashboard_auth: str = "required"
    # Observability: JSON decision log ("" off, "stderr", or a file path) and OTel export.
    json_log: str = ""
    otel: bool = False
    otel_service_name: str = "agenttaint"
    # Problems that do not stop the config from loading (for now): unknown keys.
    warnings: list[str] = field(default_factory=list)


# Keys agenttaint.yaml may hold, per section. Unknown keys are reported as warnings
# (errors with AGENTTAINT_STRICT_CONFIG=1, and by default in a later release) so a typo
# such as `polcy:` is visible instead of silently dropping the policy file.
CONFIG_KEYS: dict[str, frozenset[str]] = {
    "": frozenset(
        {"version", "agent_id", "policy", "storage", "backend", "dashboard", "observability"}
    ),
    "policy": frozenset({"file", "trust_registry"}),
    "storage": frozenset({"database_url", "security_database_url"}),
    "backend": frozenset({"command", "url"}),
    "dashboard": frozenset({"host", "port", "auth"}),
    "observability": frozenset({"json_log", "otel", "service_name"}),
}
STRICT_CONFIG_ENV = "AGENTTAINT_STRICT_CONFIG"


def _unknown_key_problems(raw: dict[str, Any]) -> list[str]:
    from agenttaint_core.keys import describe_unknown, unknown_keys

    problems: list[str] = []
    for section, allowed in CONFIG_KEYS.items():
        mapping = raw if section == "" else raw.get(section)
        if not isinstance(mapping, dict):
            continue  # absent, or a type error reported by _section
        keys = unknown_keys(mapping, allowed)
        if keys:
            problems.append(describe_unknown(keys, allowed, section or "agenttaint.yaml"))
    return problems


_TRUE = frozenset({"true", "yes", "on", "1"})
_FALSE = frozenset({"false", "no", "off", "0", ""})


def _section(data: dict[str, Any], name: str, keys: str) -> dict[str, Any]:
    """Return the ``name`` mapping from the config (empty when absent)."""
    value = data.get(name) or {}
    if not isinstance(value, dict):
        raise ConfigError(f"{name} must be a mapping ({keys}), got {type(value).__name__}")
    return value


def _as_bool(value: Any, name: str) -> bool:
    """Parse a YAML boolean, also accepting strings from ``${VAR}`` placeholders.

    ``bool("false")`` is ``True``, so strings are matched explicitly and anything
    unrecognised is rejected rather than guessed.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str) and value.strip().lower() in _TRUE | _FALSE:
        return value.strip().lower() in _TRUE
    raise ConfigError(f"{name} must be true or false, got {value!r}")


def _as_port(value: Any, name: str) -> int:
    try:
        port = int(value)
    except (TypeError, ValueError):
        raise ConfigError(f"{name} must be a port number (1-65535), got {value!r}") from None
    if not 1 <= port <= 65535:
        raise ConfigError(f"{name} must be a port number (1-65535), got {port}")
    return port


def _resolve_path(base: Path, value: Any) -> Path | None:
    if value in (None, ""):
        return None
    p = Path(str(value)).expanduser()
    return p if p.is_absolute() else (base / p).resolve()


def load_config(path: str | Path, *, load_dotenv: bool = True) -> AgentTaintConfig:
    cfg_path = Path(path).expanduser().resolve()
    if not cfg_path.is_file():
        raise ConfigError(
            f"config file not found: {cfg_path}. Run `agenttaint init` to create one, or "
            "pass --config <path>"
        )
    if load_dotenv:
        load_env_defaults(cfg_path)
    try:
        raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(
            f"invalid YAML in {cfg_path}: {exc}. Check indentation (spaces, not tabs) and quoting"
        ) from exc
    if not isinstance(raw, dict):
        raise ConfigError(
            "config root must be a mapping of settings (version, agent_id, policy, storage, ...)"
        )
    if raw.get("version", 1) != 1:
        raise ConfigError(
            f"unsupported config version: {raw.get('version')!r}; this release reads `version: 1`"
        )
    key_problems = _unknown_key_problems(raw)
    if key_problems and os.environ.get(STRICT_CONFIG_ENV, "").strip().lower() in _TRUE:
        raise ConfigError(f"{'; '.join(key_problems)} ({STRICT_CONFIG_ENV} is on)")
    data = _expand(raw)
    base = cfg_path.parent
    policy = _section(data, "policy", "file, trust_registry")
    storage = _section(data, "storage", "database_url, security_database_url")
    backend = _section(data, "backend", "command, url")
    dashboard = _section(data, "dashboard", "host, port, auth")
    observability = _section(data, "observability", "json_log, otel, service_name")
    json_log = str(observability.get("json_log") or "")
    if json_log == "stdout":
        raise ConfigError(
            "observability.json_log cannot be stdout (the MCP protocol uses it); "
            "use stderr or a file path"
        )
    if json_log not in ("", "stderr"):
        json_log = str(_resolve_path(base, json_log))

    command = backend.get("command") or []
    if isinstance(command, str):
        import shlex

        try:
            command = shlex.split(command)
        except ValueError as exc:
            raise ConfigError(f"backend.command could not be parsed: {exc}") from exc
    if not isinstance(command, list) or not all(isinstance(c, str) for c in command):
        raise ConfigError(
            'backend.command must be a list of strings, e.g. ["npx", "-y", "my-mcp-server"]'
        )

    backend_url = str(backend.get("url") or "").strip() or None
    if backend_url and command:
        raise ConfigError("set either backend.command or backend.url, not both")

    auth = str(dashboard.get("auth", "required")).lower()
    if auth not in {"off", "mutations", "required"}:
        raise ConfigError(
            f"dashboard.auth is {auth!r}; it must be one of: off, mutations, required"
        )

    return AgentTaintConfig(
        path=cfg_path,
        agent_id=str(data.get("agent_id") or "agent_default"),
        policy_file=_resolve_path(base, policy.get("file")),
        trust_registry=_resolve_path(base, policy.get("trust_registry")),
        database_url=str(storage.get("database_url") or "sqlite+pysqlite:///:memory:"),
        security_database_url=(
            str(storage["security_database_url"]) if storage.get("security_database_url") else None
        ),
        backend_command=list(command),
        backend_url=backend_url,
        dashboard_host=str(dashboard.get("host", "127.0.0.1")),
        dashboard_port=_as_port(dashboard.get("port", 8080), "dashboard.port"),
        dashboard_auth=auth,
        json_log=json_log,
        otel=_as_bool(observability.get("otel", False), "observability.otel"),
        otel_service_name=str(observability.get("service_name") or "agenttaint"),
        warnings=key_problems,
    )


def build_observers(cfg: AgentTaintConfig) -> list[Any]:
    """Decision observers configured under ``observability`` (empty when off)."""
    observers: list[Any] = []
    if cfg.json_log:
        from agenttaint_audit.observe import JsonLinesObserver

        observers.append(JsonLinesObserver(cfg.json_log))
    if cfg.otel:
        from agenttaint_audit.observe import OpenTelemetryObserver

        try:
            observers.append(OpenTelemetryObserver(service_name=cfg.otel_service_name))
        except RuntimeError as exc:
            raise ConfigError(f"observability.otel is on but {exc}") from exc
    return observers
