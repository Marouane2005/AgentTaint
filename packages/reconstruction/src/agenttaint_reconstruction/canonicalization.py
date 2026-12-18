"""Shared canonicalization for URLs, hosts and file paths.

One normalizer used by every reconstruction channel, so two code paths never
disagree about whether ``HTTPS://Example.COM:443/a/../b`` and
``https://example.com/b`` are the same destination.

Rules that hold for everything here:

* The raw input is always kept on the result; canonical forms are comparison
  keys, never replacements.
* Input that cannot be parsed safely yields ``ok=False`` with an ``error`` and an
  empty ``canonical``. Failures are never turned into a trusted value.
* Every normalization that changed something is named in ``operations`` so callers
  can report it. Canonicalized matches are INFERRED evidence only.

Path canonicalization is purely lexical. It is NOT filesystem authorization: it
does not resolve symlinks, mounts, or case-insensitive file systems, so a
canonical path says nothing about what the operating system will open.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass

DEFAULT_PORTS: dict[str, int] = {
    "http": 80,
    "https": 443,
    "ftp": 21,
    "ws": 80,
    "wss": 443,
    "ssh": 22,
}

_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]*)://(.*)$", re.DOTALL)
_UNRESERVED = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
_HEX = frozenset("0123456789abcdefABCDEF")
_IPV4_SHAPE_RE = re.compile(r"^\d+(?:\.\d+){3}$")
_DOUBLE_ENCODED_RE = re.compile(r"%25[0-9A-Fa-f]{2}")
_MAX_HOST_LEN = 253
_HOST_FORBIDDEN = frozenset("/\\?#@[]:%<>^|")


def _add(ops: list[str], name: str) -> None:
    if name not in ops:
        ops.append(name)


def _has_control(text: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)


# --------------------------------------------------------------------------------------
# Percent-encoding
# --------------------------------------------------------------------------------------


def _normalize_percent(text: str, ops: list[str], warnings: list[str]) -> str:
    """Decode only unreserved escapes; uppercase the hex of every other escape.

    Reserved delimiters (``%2F``, ``%3F``, ``%23``, ``%40`` ...) stay encoded, a
    ``%25`` stays ``%25`` (so ``%252F`` is never decoded twice), and a ``%`` that
    is not followed by two hex digits is kept literally and reported.
    """
    if "%" not in text:
        return text
    if _DOUBLE_ENCODED_RE.search(text):
        _add(ops, "multiply_encoded_detected")
        warnings.append("multiply encoded percent sequence (%25XX) left undecoded")
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch != "%":
            out.append(ch)
            i += 1
            continue
        pair = text[i + 1 : i + 3]
        if len(pair) == 2 and pair[0] in _HEX and pair[1] in _HEX:
            decoded = chr(int(pair, 16))
            if decoded in _UNRESERVED:
                out.append(decoded)
                _add(ops, "unreserved_percent_decoded")
            else:
                upper = pair.upper()
                if upper != pair:
                    _add(ops, "percent_hex_uppercased")
                out.append("%" + upper)
            i += 3
        else:
            out.append("%")
            _add(ops, "malformed_percent_encoding")
            warnings.append(f"malformed percent encoding at offset {i}")
            i += 1
    return "".join(out)


def remove_dot_segments(path: str) -> str:
    """RFC 3986 section 5.2.4."""
    out: list[str] = []
    rest = path
    while rest:
        if rest.startswith("../"):
            rest = rest[3:]
        elif rest.startswith("./"):
            rest = rest[2:]
        elif rest.startswith("/./"):
            rest = rest[2:]
        elif rest == "/.":
            rest = "/"
        elif rest.startswith("/../"):
            rest = rest[3:]
            if out:
                out.pop()
        elif rest == "/..":
            rest = "/"
            if out:
                out.pop()
        elif rest in (".", ".."):
            rest = ""
        else:
            start = 1 if rest.startswith("/") else 0
            cut = rest.find("/", start)
            if cut == -1:
                cut = len(rest)
            out.append(rest[:cut])
            rest = rest[cut:]
    return "".join(out)


# --------------------------------------------------------------------------------------
# Hosts
# --------------------------------------------------------------------------------------


def _canonical_host(host: str) -> tuple[str, list[str], str | None]:
    """Return ``(host, operations, error)``; ``host`` is empty when ``error`` is set."""
    ops: list[str] = []
    warnings: list[str] = []
    text = host.strip()
    if not text:
        return "", ops, "empty host"
    if _has_control(text) or any(ch.isspace() for ch in text):
        return "", ops, "control or whitespace character in host"

    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1]
        if "%" in inner:
            return "", ops, "IPv6 zone identifiers are not supported"
        try:
            addr = ipaddress.IPv6Address(inner)
        except ValueError:
            return "", ops, "invalid IPv6 address"
        compressed = f"[{addr.compressed}]"
        if compressed != text.lower():
            _add(ops, "ipv6_normalized")
        return compressed, ops, None
    if ":" in text:
        # A bare IPv6 literal (as returned by urlsplit().hostname).
        if "%" in text:
            return "", ops, "IPv6 zone identifiers are not supported"
        try:
            addr = ipaddress.IPv6Address(text)
        except ValueError:
            return "", ops, "invalid host"
        if addr.compressed != text.lower():
            _add(ops, "ipv6_normalized")
        return addr.compressed, ops, None

    decoded = _normalize_percent(text, ops, warnings)
    if "%" in decoded:
        return "", ops, "encoded or malformed percent sequence in host"
    folded = unicodedata.normalize("NFKC", decoded)
    if folded != decoded:
        _add(ops, "nfkc_normalized")
    # NFKC maps fullwidth look-alikes (U+FF20, U+FF0F ...) onto real delimiters.
    if any(ch in _HOST_FORBIDDEN or ch.isspace() or _has_control(ch) for ch in folded):
        return "", ops, "delimiter or control character in host after normalization"
    stripped = folded.rstrip(".")
    if stripped != folded:
        _add(ops, "trailing_dot_stripped")
    if not stripped:
        return "", ops, "empty host"
    if _IPV4_SHAPE_RE.match(stripped):
        try:
            v4 = str(ipaddress.IPv4Address(stripped))
        except ValueError:
            return "", ops, "invalid IPv4 address"
        return v4, ops, None
    try:
        ascii_host = stripped.encode("idna").decode("ascii")
    except UnicodeError:
        return "", ops, "invalid IDNA label"
    if not stripped.isascii():
        _add(ops, "idna_host")
    lowered = ascii_host.lower()
    if lowered != ascii_host or (stripped.isascii() and stripped != stripped.lower()):
        _add(ops, "host_lowercased")
    if len(lowered) > _MAX_HOST_LEN:
        return "", ops, "host too long"
    return lowered, ops, None


def canonicalize_host(host: str) -> tuple[str, tuple[str, ...]]:
    """Canonical host and the operations applied.

    Domain names are NFKC-folded, IDNA-encoded to ASCII and lowercased, trailing
    root dots are removed, unreserved percent-escapes are decoded, and IP literals
    are put in their compressed form. An unusable host returns ``("", ops)``.
    """
    value, ops, _ = _canonical_host(host)
    return value, tuple(ops)


# --------------------------------------------------------------------------------------
# URLs
# --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class CanonicalURL:
    raw: str
    canonical: str
    ok: bool
    error: str | None
    scheme: str
    userinfo: str | None
    host: str
    port: int | None
    path: str
    query: str
    fragment: str
    operations: tuple[str, ...]
    warnings: tuple[str, ...]


@dataclass(frozen=True)
class URLComponentDiff:
    scheme_match: bool
    userinfo_match: bool
    host_match: bool
    port_match: bool
    path_match: bool
    query_match: bool

    @property
    def all_match(self) -> bool:
        return (
            self.scheme_match
            and self.userinfo_match
            and self.host_match
            and self.port_match
            and self.path_match
            and self.query_match
        )


def _url_failure(raw: str, error: str, ops: list[str], warnings: list[str]) -> CanonicalURL:
    return CanonicalURL(
        raw=raw,
        canonical="",
        ok=False,
        error=error,
        scheme="",
        userinfo=None,
        host="",
        port=None,
        path="",
        query="",
        fragment="",
        operations=tuple(ops),
        warnings=tuple(warnings),
    )


def canonicalize_url(raw: str) -> CanonicalURL:
    """Parse and normalize an absolute URL (``scheme://authority/...``)."""
    ops: list[str] = []
    warnings: list[str] = []
    if _has_control(raw):
        return _url_failure(raw, "control character in input", ops, warnings)
    text = raw.strip()
    if not text:
        return _url_failure(raw, "empty input", ops, warnings)
    if any(ch.isspace() for ch in text):
        return _url_failure(raw, "whitespace inside URL", ops, warnings)
    match = _SCHEME_RE.match(text)
    if match is None:
        return _url_failure(raw, "missing scheme", ops, warnings)
    scheme_raw, rest = match.group(1), match.group(2)
    scheme = scheme_raw.lower()
    if scheme != scheme_raw:
        _add(ops, "scheme_lower")

    fragment = ""
    if "#" in rest:
        rest, _, fragment = rest.partition("#")
        if fragment:
            _add(ops, "fragment_stripped")
    query = ""
    has_query = "?" in rest
    if has_query:
        rest, _, query = rest.partition("?")

    cut = len(rest)
    for stop in "/\\":
        idx = rest.find(stop)
        if idx != -1:
            cut = min(cut, idx)
    authority, path = rest[:cut], rest[cut:]
    if path.startswith("\\"):
        warnings.append("backslash after authority is not treated as a path separator")

    userinfo: str | None = None
    hostport = authority
    if "@" in authority:
        userinfo, _, hostport = authority.rpartition("@")

    port_text = ""
    if hostport.startswith("["):
        close = hostport.find("]")
        if close == -1:
            return _url_failure(raw, "unterminated IPv6 literal", ops, warnings)
        host_text = hostport[: close + 1]
        tail = hostport[close + 1 :]
        if tail:
            if not tail.startswith(":"):
                return _url_failure(raw, "unexpected text after IPv6 literal", ops, warnings)
            port_text = tail[1:]
    elif ":" in hostport:
        host_text, _, port_text = hostport.rpartition(":")
        if ":" in host_text:
            return _url_failure(raw, "unbracketed IPv6 or extra colon in authority", ops, warnings)
    else:
        host_text = hostport

    host, host_ops, host_error = _canonical_host(host_text)
    for name in host_ops:
        _add(ops, name)
    if host_error is not None:
        return _url_failure(raw, host_error, ops, warnings)

    port: int | None = None
    if port_text:
        if not (port_text.isascii() and port_text.isdigit()):
            return _url_failure(raw, "non-numeric port", ops, warnings)
        number = int(port_text)
        if number < 1 or number > 65535:
            return _url_failure(raw, "port out of range", ops, warnings)
        if DEFAULT_PORTS.get(scheme) == number:
            _add(ops, "default_port_removed")
        else:
            port = number

    path = _normalize_percent(path, ops, warnings)
    before = path
    path = remove_dot_segments(path)
    if path != before:
        _add(ops, "dot_segments_resolved")
    if not path:
        path = "/"
    query = _normalize_percent(query, ops, warnings)

    canonical = f"{scheme}://"
    if userinfo is not None:
        canonical += f"{userinfo}@"
    canonical += host
    if port is not None:
        canonical += f":{port}"
    canonical += path
    if has_query:
        canonical += f"?{query}"
    return CanonicalURL(
        raw=raw,
        canonical=canonical,
        ok=True,
        error=None,
        scheme=scheme,
        userinfo=userinfo,
        host=host,
        port=port,
        path=path,
        query=query,
        fragment=fragment,
        operations=tuple(ops),
        warnings=tuple(warnings),
    )


def compare_url_components(a: CanonicalURL, b: CanonicalURL) -> URLComponentDiff:
    """Per-component equality. A URL that failed to parse matches nothing."""
    if not (a.ok and b.ok):
        return URLComponentDiff(False, False, False, False, False, False)
    return URLComponentDiff(
        scheme_match=a.scheme == b.scheme,
        userinfo_match=a.userinfo == b.userinfo,
        host_match=a.host == b.host,
        port_match=a.port == b.port,
        path_match=a.path == b.path,
        query_match=a.query == b.query,
    )


# --------------------------------------------------------------------------------------
# Paths
# --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class CanonicalPath:
    raw: str
    canonical: str
    ok: bool
    error: str | None
    is_absolute: bool
    is_windows: bool
    drive: str | None
    operations: tuple[str, ...]


_DRIVE_RE = re.compile(r"^([A-Za-z]):(.*)$", re.DOTALL)


def _path_failure(raw: str, error: str) -> CanonicalPath:
    return CanonicalPath(
        raw=raw,
        canonical="",
        ok=False,
        error=error,
        is_absolute=False,
        is_windows=False,
        drive=None,
        operations=(),
    )


def canonicalize_path(raw: str) -> CanonicalPath:
    """Lexically normalize a POSIX, Windows drive, or UNC path.

    This is NOT filesystem authorization. Symlinks, mount points, case-insensitive
    volumes and short names are not resolved, so a canonical path proves nothing
    about which file the operating system would open.
    """
    if _has_control(raw):
        return _path_failure(raw, "control character in path")
    text = raw.strip()
    if not text:
        return _path_failure(raw, "empty input")
    ops: list[str] = []

    is_windows = False
    drive: str | None = None
    unc = False
    body = text
    starts_unc = body.startswith("\\\\")
    if "\\" in body:
        body = body.replace("\\", "/")
        _add(ops, "windows_separators_normalized")
    drive_match = _DRIVE_RE.match(body)
    if drive_match is not None:
        is_windows = True
        letter = drive_match.group(1)
        drive = f"{letter.lower()}:"
        if letter != letter.lower():
            _add(ops, "drive_lowercased")
        body = drive_match.group(2)
    elif starts_unc and body.startswith("//") and not body.startswith("///"):
        # Two leading backslashes name a network share; POSIX "//" does not.
        unc = True
        is_windows = True

    is_absolute = body.startswith("/")
    parts = [s for s in body.split("/") if s]
    if "//" in body.lstrip("/") or body.startswith("///"):
        _add(ops, "repeated_separators_collapsed")

    unc_prefix: list[str] = []
    if unc:
        unc_prefix = parts[:2]
        parts = parts[2:]
    resolved: list[str] = []
    changed = False
    for seg in parts:
        if seg == ".":
            changed = True
        elif seg == "..":
            changed = True
            if resolved and resolved[-1] != "..":
                resolved.pop()
            elif not is_absolute:
                resolved.append("..")
        else:
            resolved.append(seg)
    if changed:
        _add(ops, "dot_segments_resolved")
    if body.endswith("/") and parts:
        _add(ops, "trailing_separator_stripped")

    if unc:
        head = "//" + "/".join(unc_prefix)
        canonical = head + ("/" + "/".join(resolved) if resolved else "")
    else:
        joined = "/".join(resolved)
        if is_absolute:
            canonical = (drive or "") + "/" + joined
        else:
            canonical = (drive or "") + joined
            if not canonical:
                canonical = "."
    return CanonicalPath(
        raw=raw,
        canonical=canonical,
        ok=True,
        error=None,
        is_absolute=is_absolute,
        is_windows=is_windows,
        drive=drive,
        operations=tuple(ops),
    )
