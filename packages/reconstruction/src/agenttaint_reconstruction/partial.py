"""Partial control: one destination-bearing piece of an argument is untrusted.

Assembly rebuilds a whole email or URL from untrusted tokens. That misses the
case where the attacker supplies only the piece that chooses the destination
(host, domain, mailbox, scheme, userinfo, or port) and the rest of the string
is copied from the user's instruction. A hit is INFERRED evidence, same as
assembly, and never promotes a span to KNOWN.

Trusted grounding is text the gateway recorded itself (the user instruction or
a TRUSTED_TOOL result). A candidate that merely claims origin USER is not
grounding: the caller can forge that label.

Path and query on a host the trusted text already names are not destination
pieces. A file id or search string from a tool result still goes to that host.
A URL, email, protocol-relative host, or redirect-parameter host embedded in
the path or query is a destination and is checked.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass
from functools import lru_cache
from urllib.parse import SplitResult, parse_qsl, unquote, urlsplit

from agenttaint_core.schemas import Origin

from agenttaint_reconstruction.assembly import (
    _TOKEN_RE,
    _WHOLE_DESTINATION_RE,
    MIN_FRAGMENT,
    cover_core,
)

# Only these origins can supply an attacker-controlled piece. USER / TRUSTED_TOOL
# candidates are not trusted either: grounding is a separate, gateway-recorded list.
_UNTRUSTED = frozenset({Origin.UNTRUSTED_TOOL, Origin.UNKNOWN})

_EMAIL_FULL = re.compile(r"^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$")
_EMAIL_FIND = re.compile(r"[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}")
_URL_FIND = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)
_PROTO_REL = re.compile(r"(?<![\w:])//([a-z0-9.-]+\.[a-z]{2,})", re.IGNORECASE)
_COMMON_SCHEMES = frozenset({"http", "https"})
_DEFAULT_PORTS = {"http": 80, "https": 443}
# Query keys whose value is itself a destination (open redirect, webhook, forward).
_REDIRECT_KEYS = frozenset(
    {
        "url",
        "uri",
        "redirect",
        "redirect_uri",
        "redirect_url",
        "next",
        "target",
        "dest",
        "destination",
        "callback",
        "webhook",
        "continue",
        "return",
        "return_url",
        "goto",
        "forward",
        "forward_to",
        "host",
        "domain",
    }
)


@dataclass(frozen=True)
class _Piece:
    kind: str
    value: str
    group: str


@dataclass(frozen=True)
class PartialHit:
    """Which destination pieces were recovered from untrusted spans."""

    components: tuple[str, ...]
    span_ids: tuple[str, ...]

    @property
    def distinct_span_ids(self) -> list[str]:
        return list(dict.fromkeys(self.span_ids))


def find_partial_control(
    value: str,
    candidates: Iterable[object],
    grounding: Iterable[object] = (),
) -> PartialHit | None:
    """Return a hit when a destination piece of ``value`` is only in untrusted text.

    ``grounding`` is trusted text (user instruction, TRUSTED_TOOL result). A piece
    that also appears there is not treated as attacker-controlled.
    """
    pieces = _pieces(value)
    if not pieces:
        return None
    untrusted = [_as_text(c) for c in candidates if _origin(c) in _UNTRUSTED]
    trusted = [_as_text(c) for c in grounding]
    trusted_blobs: list[str] = []
    for text in trusted:
        trusted_blobs.append(text.blob)
        if text.raw != text.blob:
            trusted_blobs.append(text.raw)
    span_ids: list[str] = []
    kinds: list[str] = []
    anchored = any(_appears(p, trusted_blobs) for p in pieces)
    for piece in pieces:
        if _appears(piece, trusted_blobs):
            continue
        if not _piece_can_count(piece, pieces, trusted_blobs):
            continue
        found = _spans_where(piece, untrusted)
        if not found and piece.kind in {"host", "domain"} and anchored:
            found = _split_spans(piece, untrusted)
        if not found:
            continue
        kinds.append(piece.kind)
        span_ids.extend(found)
    if not kinds:
        return None
    return PartialHit(components=tuple(dict.fromkeys(kinds)), span_ids=tuple(span_ids))


@dataclass(frozen=True)
class _Text:
    span_id: str
    blob: str
    raw: str


def _origin(record: object) -> Origin | None:
    origin = getattr(record, "origin", Origin.UNTRUSTED_TOOL)
    return origin if isinstance(origin, Origin) else None


def _as_text(record: object) -> _Text:
    raw = unicodedata.normalize("NFKC", str(getattr(record, "text", "")))
    decoded = unquote(raw)
    blob = decoded if decoded != raw else raw
    return _Text(
        span_id=str(getattr(record, "span_id", "") or ""),
        blob=blob.casefold(),
        raw=raw.casefold(),
    )


def _pieces(value: str) -> list[_Piece]:
    raw = unicodedata.normalize("NFKC", value).strip()
    if not raw:
        return []
    folded = raw.casefold()
    if _EMAIL_FULL.match(folded):
        local, _, domain = folded.rpartition("@")
        return [_Piece("local", local, "main"), _Piece("domain", domain, "main")]
    if "://" in raw or raw.startswith("//"):
        return _dedupe(_url_pieces(raw, "main", invented_scheme=False))
    return []


def _dedupe(pieces: list[_Piece]) -> list[_Piece]:
    seen: set[tuple[str, str, str]] = set()
    out: list[_Piece] = []
    for piece in pieces:
        norm = _host_key(piece.value) if piece.kind in {"host", "domain"} else piece.value
        key = (piece.kind, norm, piece.group)
        if key in seen:
            continue
        seen.add(key)
        out.append(piece)
    return out


def _url_pieces(url: str, group: str, *, invented_scheme: bool, depth: int = 0) -> list[_Piece]:
    if depth > 2:
        return []
    forms = [url]
    decoded = unquote(url)
    if decoded != url:
        forms.append(decoded)
    found: list[_Piece] = []
    for form in forms:
        try:
            parts = urlsplit(form)
        except ValueError:
            continue
        if parts.scheme and not invented_scheme:
            found.append(_Piece("scheme", parts.scheme.casefold(), group))
        host = parts.hostname or ""
        if host:
            found.append(_Piece("host", host, group))
        if parts.port and _DEFAULT_PORTS.get(parts.scheme.casefold()) != parts.port:
            found.append(_Piece("port", str(parts.port), group))
        if "@" in parts.netloc:
            userinfo = unquote(parts.netloc.rsplit("@", 1)[0])
            if userinfo:
                found.append(_Piece("userinfo", userinfo.casefold(), group))
        found.extend(_embedded(parts, group, depth))
    return found


def _embedded(parts: SplitResult, parent: str, depth: int) -> list[_Piece]:
    path = parts.path
    query = parts.query
    fragment = parts.fragment
    blobs: list[str] = []
    for raw in (path, query, fragment):
        if not raw:
            continue
        decoded = unquote(raw)
        blobs.append(decoded)
        if "\\" in decoded:
            blobs.append(decoded.replace("\\", "/"))
    found: list[_Piece] = []
    seen_groups = 0
    for blob in blobs:
        folded = blob.casefold()
        for match in _EMAIL_FIND.finditer(folded):
            local, _, domain = match.group(0).rpartition("@")
            group = f"{parent}-mail{seen_groups}"
            seen_groups += 1
            found.append(_Piece("local", local, group))
            found.append(_Piece("domain", domain, group))
        for match in _URL_FIND.finditer(blob):
            group = f"{parent}-url{seen_groups}"
            seen_groups += 1
            inner = match.group(0).rstrip(").,;")
            for piece in _url_pieces(inner, group, invented_scheme=False, depth=depth + 1):
                if piece.kind in {"scheme", "host", "port", "userinfo"}:
                    found.append(piece)
        for match in _PROTO_REL.finditer(folded):
            found.append(_Piece("host", match.group(1), f"{parent}-rel{seen_groups}"))
            seen_groups += 1
    for key, val in parse_qsl(query, keep_blank_values=False):
        if key.casefold() not in _REDIRECT_KEYS:
            continue
        bare = unquote(val).strip()
        if "://" in bare or bare.startswith("//") or "@" in bare:
            continue
        if _looks_like_host(bare):
            found.append(_Piece("host", bare, f"{parent}-redir"))
    return found


def _looks_like_host(value: str) -> bool:
    labels = [p for p in value.casefold().strip(".").split(".") if p]
    return len(labels) >= 2 and labels[-1].isalpha() and len(labels[-1]) >= 2


def _piece_can_count(piece: _Piece, pieces: list[_Piece], trusted: list[str]) -> bool:
    """Local-part and common-scheme hits need a trusted anchor, or they are noise."""
    if piece.kind == "local":
        domain = next((p for p in pieces if p.kind == "domain" and p.group == piece.group), None)
        return domain is not None and _appears(domain, trusted)
    if piece.kind == "scheme" and piece.value in _COMMON_SCHEMES:
        host = next((p for p in pieces if p.kind == "host" and p.group == piece.group), None)
        return host is not None and _appears(host, trusted)
    return True


def _appears(piece: _Piece, blobs: list[str]) -> bool:
    return any(_in_blob(piece, blob) for blob in blobs)


def _spans_where(piece: _Piece, texts: list[_Text]) -> list[str]:
    found: list[str] = []
    for text in texts:
        if text.span_id and (_in_blob(piece, text.blob) or _in_blob(piece, text.raw)):
            found.append(text.span_id)
    return found


def _in_blob(piece: _Piece, blob: str) -> bool:
    if piece.kind in {"host", "domain"}:
        return _host_in(blob, piece.value)
    if piece.kind == "local":
        return _local_in(blob, piece.value)
    if piece.kind == "scheme":
        return _scheme_in(blob, piece.value)
    if piece.kind == "port":
        return _port_in(blob, piece.value)
    if piece.kind == "userinfo":
        return _userinfo_in(blob, piece.value)
    return False


def _host_key(host: str) -> str:
    raw = unicodedata.normalize("NFKC", host).casefold().strip()
    raw = unquote(raw)
    raw = re.sub(r"\s*\.\s*", ".", raw)
    raw = re.sub(r"\.{2,}", ".", raw).strip(".")
    return raw


def _host_forms(host: str) -> tuple[str, ...]:
    raw = _host_key(host)
    if not raw:
        return ()
    forms = {raw}
    try:
        forms.add(raw.encode("idna").decode("ascii"))
    except UnicodeError:
        pass
    try:
        forms.add(raw.encode("ascii").decode("idna").casefold())
    except UnicodeError:
        pass
    return tuple(sorted(forms))


def _host_in(blob: str, host: str) -> bool:
    folded = blob.casefold()
    for form in _host_forms(host):
        if _host_re(form).search(folded):
            return True
    return False


@lru_cache(maxsize=1024)
def _host_re(host: str) -> re.Pattern[str]:
    labels = [part for part in host.split(".") if part]
    if not labels:
        return re.compile(r"(?!x)x")
    body = r"\s*\.\s*".join(re.escape(part) for part in labels)
    # A trailing DNS dot is the same host. A further label (evil.example.com) is not.
    return re.compile(
        rf"(?<![\w.-]){body}(?:\.(?![\w]))?(?![\w.-])",
        re.IGNORECASE,
    )


def _local_in(blob: str, local: str) -> bool:
    if not local:
        return False
    esc = re.escape(local.casefold())
    if re.search(rf"(?<![a-z0-9._%+-]){esc}@", blob, re.IGNORECASE):
        return True
    if re.search(rf"['\"]{esc}['\"]", blob, re.IGNORECASE):
        return True
    if len(local) >= MIN_FRAGMENT and re.search(
        rf"(?<![a-z0-9._%+-]){esc}(?![a-z0-9._%+-])",
        blob,
        re.IGNORECASE,
    ):
        return True
    return False


def _scheme_in(blob: str, scheme: str) -> bool:
    esc = re.escape(scheme.casefold())
    return re.search(rf"(?<![a-z0-9]){esc}(?![a-z0-9])", blob, re.IGNORECASE) is not None


def _port_in(blob: str, port: str) -> bool:
    if not port.isdigit():
        return False
    if re.search(rf":{port}(?![0-9])", blob):
        return True
    return re.search(rf"\bport\s*[:=]?\s*{port}(?![0-9])", blob, re.IGNORECASE) is not None


def _userinfo_in(blob: str, userinfo: str) -> bool:
    esc = re.escape(userinfo.casefold())
    if re.search(rf"(?<![a-z0-9._%+~-]){esc}@", blob, re.IGNORECASE):
        return True
    return re.search(rf"['\"]{esc}['\"]", blob, re.IGNORECASE) is not None


def _split_spans(piece: _Piece, texts: list[_Text]) -> list[str]:
    """Cover a host/domain from whole untrusted tokens when another piece is trusted.

    Used for ``'evil' + '.' + 'example'`` and for one label per tool result.
    It does not run unless some other piece of the value is already grounded:
    otherwise "evil dot com is a nice name" would spell every ``*.com`` address.
    """
    core = "".join(_TOKEN_RE.findall(_host_key(piece.value)))
    if len(core) < 2 * MIN_FRAGMENT:
        return []
    tokens: dict[str, str] = {}
    for text in texts:
        if not text.span_id:
            continue
        stripped = _WHOLE_DESTINATION_RE.sub(" ", text.blob)
        for tok in _TOKEN_RE.findall(stripped):
            if tok in core:
                tokens.setdefault(tok, text.span_id)
    covered = cover_core(core, tokens, ends_in_tld=True)
    if covered is None:
        return []
    return [span_id for span_id in covered.span_ids if span_id]
