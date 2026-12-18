"""Trusted, explicit loading of optional AgentTaint plugins (such as AgentTaint Pro).

Nothing here runs automatically. The rules:

1. Off by default. A plugin loads only when its id is listed in ``AGENTTAINT_PLUGINS``
   (comma or space separated) in the process environment. ``agenttaint dashboard`` also
   exports it from the ``.env`` next to ``agenttaint.yaml``; plugin CLI subcommands are
   chosen before any config is read, so for those it must already be in the environment.
2. Closed registry. Only ids in ``KNOWN_PLUGINS`` are accepted; each maps to one fixed
   distribution, module and attribute. Entry points are never scanned and module paths
   cannot be supplied from configuration.
3. Verified before any plugin code runs: the distribution must be installed at its
   minimum version (the 0.0.x PyPI placeholder is refused), a valid signed Pro license
   must be active (see ``entitlement.py``), the top-level module the import system would
   load must be one of that distribution's recorded files (or live in its editable source
   tree), so a different package cannot shadow it, and every recorded file of the package
   must match the sha256 in the distribution's RECORD.
4. Narrow interface: a plugin may mount routers under ``/api/v1/pro``, a static UI under
   ``/pro``, declare feature names and add CLI subcommands that are not built in.
5. Fail safe: any problem is logged and the free edition carries on unchanged.

Enforcement packages (proxy, gateway, policy, provenance, risk, audit, agent SDK) never
import this module; a test checks that.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import importlib
import importlib.metadata
import importlib.util
import json
import logging
import os
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse
from urllib.request import url2pathname

from agenttaint_api.entitlement import EntitlementStatus, current_entitlement

log = logging.getLogger("agenttaint.plugins")

PLUGIN_API_VERSION = 1
PLUGINS_ENV = "AGENTTAINT_PLUGINS"
ROUTE_PREFIX = "/api/v1/pro"
UI_PATH = "/pro"

_ID_RE = re.compile(r"[a-z][a-z0-9-]{0,31}")
_FEATURE_RE = re.compile(r"[a-z][a-z0-9_-]{0,31}")
_COMMAND_RE = re.compile(r"[a-z][a-z0-9-]{0,31}")
_VERSION_RE = re.compile(r"^(\d+)\.(\d+)")


@dataclass(frozen=True)
class KnownPlugin:
    plugin_id: str
    distribution: str
    module: str
    attribute: str
    min_version: tuple[int, int]


KNOWN_PLUGINS: dict[str, KnownPlugin] = {
    "pro": KnownPlugin(
        plugin_id="pro",
        distribution="agenttaint-pro",
        module="agenttaint_pro.plugin",
        attribute="Plugin",
        min_version=(1, 0),
    ),
}


class PluginError(Exception):
    """A plugin was requested but cannot be loaded safely."""


def _is_safe_route_path(path: str) -> bool:
    """True only for ``/api/v1/pro`` or a clean path beneath it."""
    if not path.startswith("/") or "\\" in path or "\x00" in path or "//" in path:
        return False
    lowered = path.lower()
    if any(token in lowered for token in ("%2e", "%2f", "%5c", "%00")):
        return False
    if ".." in path.split("/"):
        return False
    return path == ROUTE_PREFIX or path.startswith(ROUTE_PREFIX + "/")


@dataclass
class PluginContext:
    """What a plugin's ``register(context)`` may contribute. Nothing else is reachable."""

    plugin_id: str
    builtin_commands: frozenset[str] = frozenset()
    routers: list[Any] = field(default_factory=list)
    features: set[str] = field(default_factory=set)
    ui_directory: Path | None = None
    cli_commands: dict[str, Callable[[Any], None]] = field(default_factory=dict)
    allowed_ui_roots: tuple[Path, ...] = ()

    def add_router(self, router: Any) -> None:
        """Mount a FastAPI ``APIRouter``; every route must sit under ``/api/v1/pro``."""
        routes = getattr(router, "routes", None)
        if routes is None:
            raise PluginError("add_router expects a FastAPI APIRouter")
        from fastapi.routing import APIRoute
        from starlette.routing import Mount, Route

        for route in routes:
            path = str(getattr(route, "path", ""))
            if isinstance(route, Mount):
                raise PluginError(f"plugin may not mount sub-applications ({path!r})")
            if not isinstance(route, APIRoute | Route):
                raise PluginError(f"plugin route {path!r} must be a plain HTTP route")
            if not _is_safe_route_path(path):
                raise PluginError(f"plugin route {path!r} is outside {ROUTE_PREFIX}")
        self.routers.append(router)

    def add_feature(self, name: str) -> None:
        if not _FEATURE_RE.fullmatch(name):
            raise PluginError(f"invalid feature name {name!r}")
        self.features.add(name)

    def set_ui(self, directory: str | Path) -> None:
        try:
            path = Path(directory).resolve()
        except (OSError, RuntimeError, ValueError) as exc:
            raise PluginError(f"plugin UI directory cannot be resolved: {directory}") from exc
        if self.allowed_ui_roots and not any(
            path.is_relative_to(root.resolve()) for root in self.allowed_ui_roots
        ):
            raise PluginError(f"plugin UI directory is outside the plugin's files: {path}")
        index = path / "index.html"
        if not index.is_file():
            raise PluginError(f"plugin UI directory has no index.html: {path}")
        if self.allowed_ui_roots and not index.resolve().is_relative_to(path):
            raise PluginError(f"plugin UI index.html escapes its directory: {path}")
        self.ui_directory = path

    def add_cli_command(self, name: str, configure: Callable[[Any], None]) -> None:
        """``configure(subparsers)`` must add a subcommand called ``name``."""
        if not _COMMAND_RE.fullmatch(name):
            raise PluginError(f"invalid command name {name!r}")
        if name in self.builtin_commands:
            raise PluginError(f"plugin cannot replace the built-in command {name!r}")
        self.cli_commands[name] = configure


@dataclass
class LoadedPlugin:
    plugin_id: str
    distribution: str
    version: str
    context: PluginContext


@dataclass
class PluginReport:
    loaded: list[LoadedPlugin] = field(default_factory=list)
    errors: dict[str, str] = field(default_factory=dict)


def requested_plugin_ids(raw: str | None = None) -> list[str]:
    """Ids listed in ``AGENTTAINT_PLUGINS`` (deduplicated, order kept)."""
    value = os.environ.get(PLUGINS_ENV, "") if raw is None else raw
    ids: list[str] = []
    for item in re.split(r"[\s,]+", value.strip()):
        if item and item not in ids:
            ids.append(item)
    return ids


def _version_tuple(version: str) -> tuple[int, int] | None:
    match = _VERSION_RE.match(version)
    return (int(match.group(1)), int(match.group(2))) if match else None


def _editable_root(dist: importlib.metadata.Distribution) -> Path | None:
    """Source directory of an editable (``pip install -e``) install, if this is one."""
    try:
        raw = dist.read_text("direct_url.json")
    except OSError:
        return None
    if not raw:
        return None
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(data, dict) or not (data.get("dir_info") or {}).get("editable"):
        return None
    url = urlparse(str(data.get("url", "")))
    if url.scheme != "file":
        return None
    return Path(url2pathname(unquote(url.path))).resolve()


def _file_hash_matches(path: Path, recorded: Any) -> bool:
    """Compare a file with the ``sha256=<urlsafe-b64>`` value from RECORD (constant time)."""
    try:
        digest = hashlib.sha256(path.read_bytes()).digest()
    except OSError:
        return False
    actual = base64.urlsafe_b64encode(digest).rstrip(b"=")
    wanted = str(recorded.value).rstrip("=").encode("ascii", "replace")
    return hmac.compare_digest(actual, wanted)


def _check_recorded_hash(dist: importlib.metadata.Distribution, item: Any) -> None:
    recorded = getattr(item, "hash", None)
    if recorded is None:
        return
    if str(recorded.mode).lower() != "sha256":
        raise PluginError(f"{item} is recorded with unsupported hash algorithm {recorded.mode!r}")
    if not _file_hash_matches(Path(str(dist.locate_file(item))), recorded):
        raise PluginError(f"{item} does not match the sha256 recorded for {dist.version}")


def _verify_package_files(dist: importlib.metadata.Distribution, top: str) -> None:
    """Every recorded file of the top-level package must still match its RECORD hash."""
    for item in dist.files or ():
        first = item.parts[0] if item.parts else ""
        if first == top or first == f"{top}.py":
            _check_recorded_hash(dist, item)


def _owned_by(dist: importlib.metadata.Distribution, origin: Path) -> bool:
    for item in dist.files or ():
        try:
            if Path(str(dist.locate_file(item))).resolve() == origin:
                _check_recorded_hash(dist, item)
                return True
        except OSError:
            continue
    root = _editable_root(dist)
    return root is not None and origin.is_relative_to(root)


def _require_entitlement(plugin_id: str) -> None:
    if plugin_id != "pro":
        return
    status = current_entitlement()
    if not status.active:
        raise PluginError(f"pro entitlement required: {status.reason}")


def verify_plugin(plugin_id: str) -> tuple[KnownPlugin, importlib.metadata.Distribution]:
    """Check everything that can be checked without running plugin code."""
    if not _ID_RE.fullmatch(plugin_id):
        raise PluginError(f"invalid plugin id {plugin_id!r}")
    known = KNOWN_PLUGINS.get(plugin_id)
    if known is None:
        raise PluginError(f"unknown plugin {plugin_id!r} (known: {', '.join(KNOWN_PLUGINS)})")
    try:
        dist = importlib.metadata.distribution(known.distribution)
    except importlib.metadata.PackageNotFoundError as exc:
        raise PluginError(f"{known.distribution} is not installed") from exc
    _require_entitlement(plugin_id)
    version = dist.version
    parsed = _version_tuple(version)
    if parsed is None or parsed < known.min_version:
        minimum = ".".join(str(n) for n in known.min_version)
        raise PluginError(
            f"{known.distribution} {version} is not a usable plugin (need >= {minimum}); "
            "the PyPI placeholder cannot be loaded"
        )
    top = known.module.split(".")[0]
    # find_spec on a top-level name locates it without executing it.
    spec = importlib.util.find_spec(top)
    if spec is None or not spec.origin or spec.origin in {"built-in", "frozen"}:
        raise PluginError(f"module {top!r} cannot be located as a regular package")
    origin = Path(spec.origin).resolve()
    if not _owned_by(dist, origin):
        raise PluginError(
            f"module {top!r} at {origin} does not belong to {known.distribution} {version}"
        )
    _verify_package_files(dist, top)
    return known, dist


def _distribution_roots(
    dist: importlib.metadata.Distribution, module_file: str
) -> tuple[Path, ...]:
    """Directories a plugin may serve its UI from: its own package (and editable source)."""
    roots = [Path(module_file).resolve().parent]
    editable = _editable_root(dist)
    if editable is not None:
        roots.append(editable)
    return tuple(roots)


def _load_one(plugin_id: str, builtin_commands: frozenset[str]) -> LoadedPlugin:
    known, dist = verify_plugin(plugin_id)
    _require_entitlement(plugin_id)
    module = importlib.import_module(known.module)
    module_file = getattr(module, "__file__", None)
    if not module_file or not _owned_by(dist, Path(module_file).resolve()):
        raise PluginError(f"{known.module} does not belong to {known.distribution}")
    factory = getattr(module, known.attribute, None)
    if factory is None:
        raise PluginError(f"{known.module} has no {known.attribute}")
    plugin = factory() if isinstance(factory, type) else factory
    if getattr(plugin, "PLUGIN_API_VERSION", None) != PLUGIN_API_VERSION:
        raise PluginError(
            f"{known.distribution} targets plugin API "
            f"{getattr(plugin, 'PLUGIN_API_VERSION', None)!r}, this core supports "
            f"{PLUGIN_API_VERSION}"
        )
    register = getattr(plugin, "register", None)
    if not callable(register):
        raise PluginError(f"{known.distribution} plugin has no register()")
    context = PluginContext(
        plugin_id=plugin_id,
        builtin_commands=builtin_commands,
        allowed_ui_roots=_distribution_roots(dist, module_file),
    )
    register(context)
    return LoadedPlugin(plugin_id, known.distribution, dist.version, context)


def load_plugins(
    ids: Iterable[str] | None = None, *, builtin_commands: Iterable[str] = ()
) -> PluginReport:
    """Load the requested plugins. Never raises: failures are reported and logged."""
    report = PluginReport()
    builtins = frozenset(builtin_commands)
    for plugin_id in requested_plugin_ids() if ids is None else list(ids):
        try:
            report.loaded.append(_load_one(plugin_id, builtins))
        except Exception as exc:  # noqa: BLE001 - a plugin must never break the free core
            message = str(exc) or type(exc).__name__
            report.errors[plugin_id] = message
            log.warning("AgentTaint plugin %r not loaded: %s", plugin_id, message)
    return report


def check_requested_plugins(raw: str | None = None) -> list[tuple[str, bool, str]]:
    """For ``agenttaint doctor``: verify requested plugins without running their code."""
    results: list[tuple[str, bool, str]] = []
    for plugin_id in requested_plugin_ids(raw):
        try:
            known, dist = verify_plugin(plugin_id)
        except PluginError as exc:
            results.append((plugin_id, False, str(exc)))
            continue
        results.append((plugin_id, True, f"{known.distribution} {dist.version} installed"))
    return results


def apply_to_app(app: Any, report: PluginReport) -> None:
    """Mount what loaded plugins contributed. Call before the bundled UI is mounted at /."""
    ui_mounted = False
    for loaded in report.loaded:
        for router in loaded.context.routers:
            app.include_router(router)
        directory = loaded.context.ui_directory
        if directory is not None and not ui_mounted:
            from fastapi.staticfiles import StaticFiles

            app.mount(UI_PATH, StaticFiles(directory=directory, html=True), name="plugin-ui")
            ui_mounted = True


def capabilities(
    report: PluginReport, entitlement: EntitlementStatus | None = None
) -> dict[str, Any]:
    """Edition and features. Pro is reported only when it is loaded and licensed right now."""
    status = entitlement if entitlement is not None else current_entitlement()
    pro_loaded = any(p.plugin_id == "pro" for p in report.loaded)
    licensed = status.active
    declared = {f for p in report.loaded for f in p.context.features}
    features = sorted(declared & set(status.features)) if licensed else []
    ui = (
        next((UI_PATH + "/" for p in report.loaded if p.context.ui_directory is not None), None)
        if licensed
        else None
    )
    return {
        "edition": "pro" if pro_loaded and licensed else "free",
        "plugin_api_version": PLUGIN_API_VERSION,
        "plugins": [{"id": p.plugin_id, "version": p.version} for p in report.loaded],
        "features": features,
        "ui": ui,
        "plugin_errors": len(report.errors),
    }
