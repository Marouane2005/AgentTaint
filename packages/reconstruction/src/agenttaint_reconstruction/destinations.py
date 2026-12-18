"""Split a tool argument into the pieces that choose where data goes.

Partial control is about those pieces, not about the whole string. Each kind
below is a different way to send data somewhere the user did not name. The
matcher in ``partial`` decides whether a piece was copied from untrusted tool
output. This module only parses.

LOCAL
    The mailbox at a domain (``alice`` in ``alice@corp.example``). Replacing it
    delivers to a different person at a domain the user did name. It is only
    treated as suspicious when that domain is already trusted: a personal name
    in a document is not, by itself, a mailbox.

DOMAIN
    The site that receives mail (``corp.example``). The attacker keeps the
    user's mailbox name and substitutes the organization.

HOST
    Where a TCP connection, webhook, redirect, or git remote is opened. A
    subdomain of a parent the user named (``assets.corp.example`` when the user
    named ``corp.example``) is a different host: the attacker can take over the
    label they added.

SCHEME
    The channel. ``http`` instead of ``https``, or a non-web scheme, changes
    what the URL does. ``http`` and ``https`` are ignored unless the host is
    one the user named, so the word "http" in a document does not flag every link.

USERINFO
    The ``user:password`` in front of ``@``. ``https://trusted.example@evil.example``
    opens a connection to ``evil.example``. Credentials in front of a trusted
    host are also attacker-controlled material.

PORT
    A non-default port is a different service on the same host. Ports 80 and
    443 are the scheme's own defaults and are ignored.

Embedded URL, email, or redirect parameter
    A second destination hiding in a path, query, or fragment (an open
    redirect, a webhook callback, a forward target). Chains are followed a few
    levels. The outer host can be the user's while the inner host is not.

SCP-style git remote
    ``git@host:path`` is not a URL. The host is still where the push goes.

Forwarding rule
    A filter or auto-forward value is often a sentence (``redirect to
    payroll@evil.example``) rather than a bare address. Emails and links
    inside those arguments are destinations. The same scan is not applied to
    free-text bodies, which quote addresses constantly.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from enum import StrEnum
from urllib.parse import SplitResult, parse_qsl, unquote, urlsplit

from agenttaint_reconstruction.canonicalization import (
    CanonicalURL,
    canonicalize_host,
    canonicalize_url,
)

# How many nested redirect URLs to open. Deeper chains are not followed.
MAX_REDIRECT_DEPTH = 4

_EMAIL_FULL = re.compile(r"^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$")
_EMAIL_FIND = re.compile(r"[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}")
_URL_FIND = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)
_PROTO_REL = re.compile(r"(?<![\w:])//([a-z0-9.-]+\.[a-z]{2,})", re.IGNORECASE)
_SCP_REMOTE = re.compile(r"^([\w.+-]+)@([a-z0-9.-]+\.[a-z]{2,}):\S+$", re.IGNORECASE)
_DEFAULT_PORTS = {"http": 80, "https": 443}

# Query keys whose value is itself where the user will be sent.
REDIRECT_QUERY_KEYS = frozenset(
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

# Argument names whose free-text value is a rule, not a message body.
RULE_ARGUMENT_NAMES = frozenset(
    {
        "forward",
        "forward_to",
        "auto_forward",
        "autoforward",
        "filter",
        "rule",
        "rules",
        "redirect",
    }
)


class PieceKind(StrEnum):
    """Which destination slice a :class:`DestinationPiece` is."""

    LOCAL = "local"
    DOMAIN = "domain"
    HOST = "host"
    SCHEME = "scheme"
    PORT = "port"
    USERINFO = "userinfo"


@dataclass(frozen=True)
class DestinationPiece:
    """One slice of a destination. ``group`` ties a local part to its domain,
    and a scheme or userinfo to its host, so the matcher can require the
    partner piece to be trusted before counting the risky one."""

    kind: PieceKind
    value: str
    group: str


def destination_pieces(value: str, argument_name: str = "") -> list[DestinationPiece]:
    """Parse ``value`` into destination slices, or an empty list for free text."""
    raw = unicodedata.normalize("NFKC", value).strip()
    if not raw:
        return []
    folded = raw.casefold()
    if _EMAIL_FULL.match(folded):
        return _email_pieces(folded, "main")
    if "://" in raw or raw.startswith("//"):
        return _dedupe(_url_pieces(raw, "main", depth=0))
    remote = _scp_pieces(raw)
    if remote:
        return remote
    if argument_name.casefold() in RULE_ARGUMENT_NAMES:
        pieces, _seen = _addresses_in_text(raw, "rule")
        return _dedupe(pieces)
    return []


def host_key(host: str) -> str:
    """Comparable host key.

    Spacing and repeated dots around separators (``evil . example``) are tidied
    here; IDNA, case, trailing dots, IPv6 and unreserved percent-decoding come from
    the shared canonicalization. A host that cannot be canonicalized falls back to
    the tidied text so it still compares against itself and nothing else.
    """
    tidy = unicodedata.normalize("NFKC", host).casefold().strip()
    tidy = re.sub(r"\s*\.\s*", ".", tidy)
    tidy = re.sub(r"\.{2,}", ".", tidy).strip(".")
    canonical, _ops = canonicalize_host(tidy)
    if not canonical:
        return unquote(tidy)
    if canonical.startswith("[") and canonical.endswith("]"):
        return canonical[1:-1]
    return canonical


def looks_like_host(value: str) -> bool:
    """True when ``value`` is a dotted name with a letter TLD, not a sentence."""
    labels = [part for part in value.casefold().strip(".").split(".") if part]
    if len(labels) < 2:
        return False
    tld = labels[-1]
    return tld.isalpha() and len(tld) >= 2


def _email_pieces(address: str, group: str) -> list[DestinationPiece]:
    local, _, domain = address.casefold().rpartition("@")
    return [
        DestinationPiece(PieceKind.LOCAL, local, group),
        DestinationPiece(PieceKind.DOMAIN, domain, group),
    ]


def _scp_pieces(value: str) -> list[DestinationPiece]:
    """``git@host:path`` remote. The host is the destination; the path is not."""
    match = _SCP_REMOTE.match(value.strip())
    if match is None:
        return []
    user, host = match.group(1), match.group(2)
    return [
        DestinationPiece(PieceKind.USERINFO, user.casefold(), "scp"),
        DestinationPiece(PieceKind.HOST, host.casefold(), "scp"),
    ]


def _url_pieces(url: str, group: str, depth: int) -> list[DestinationPiece]:
    if depth > MAX_REDIRECT_DEPTH:
        return []
    forms = [url]
    decoded = unquote(url)
    if decoded != url:
        forms.append(decoded)
    found: list[DestinationPiece] = []
    for form in forms:
        found.extend(_pieces_of_one_url(form, group, depth))
    return found


def _pieces_of_one_url(url: str, group: str, depth: int) -> list[DestinationPiece]:
    try:
        parts = urlsplit(url)
    except ValueError:
        return []
    found: list[DestinationPiece] = []
    parsed = canonicalize_url(url)
    scheme = parsed.scheme if parsed.ok else parts.scheme.casefold()
    if scheme:
        found.append(DestinationPiece(PieceKind.SCHEME, scheme, group))
    # Both parsers contribute: urlsplit and canonicalize_url disagree about
    # ``https://evil.example\\@trusted.example/``, and a client may follow either.
    hosts: list[str] = []
    if parsed.ok and parsed.host:
        hosts.append(parsed.host)
    if parts.hostname and parts.hostname not in hosts:
        hosts.append(parts.hostname)
    for host in hosts:
        found.append(DestinationPiece(PieceKind.HOST, host, group))
    ports: list[int] = []
    if parsed.ok and parsed.port is not None:
        ports.append(parsed.port)
    if _is_explicit_port(parts) and parts.port is not None and parts.port not in ports:
        ports.append(parts.port)
    for number in ports:
        found.append(DestinationPiece(PieceKind.PORT, str(number), group))
    for userinfo in _userinfos(parsed, parts.netloc):
        found.append(DestinationPiece(PieceKind.USERINFO, userinfo, group))
    found.extend(_embedded(parts, group, depth))
    return found


def _is_explicit_port(parts: SplitResult) -> bool:
    if parts.port is None:
        return False
    return _DEFAULT_PORTS.get(parts.scheme.casefold()) != parts.port


def _userinfos(parsed: CanonicalURL, netloc: str) -> list[str]:
    """Credentials before the last ``@`` of the authority, never part of the host.

    Returns every distinct reading (shared canonicalization and ``urlsplit``).
    """
    raw: list[str] = []
    if parsed.ok and parsed.userinfo:
        raw.append(parsed.userinfo)
    if "@" in netloc:
        raw.append(netloc.rsplit("@", 1)[0])
    out: list[str] = []
    for value in raw:
        folded = unquote(value).casefold()
        if folded and folded not in out:
            out.append(folded)
    return out


def _embedded(parts: SplitResult, parent: str, depth: int) -> list[DestinationPiece]:
    """Destinations nested in the path, query, or fragment of ``parts``."""
    found: list[DestinationPiece] = []
    seen = 0
    for blob in _embedded_blobs(parts):
        nested, seen = _addresses_in_text(blob, parent, seen, depth)
        found.extend(nested)
    found.extend(_redirect_parameters(parts.query, parent))
    return found


def _embedded_blobs(parts: SplitResult) -> list[str]:
    blobs: list[str] = []
    for raw in (parts.path, parts.query, parts.fragment):
        if not raw:
            continue
        decoded = unquote(raw)
        blobs.append(decoded)
        # ``https://host/\evil.example`` is a host on some clients and a path on others.
        if "\\" in decoded:
            blobs.append(decoded.replace("\\", "/"))
    return blobs


def _addresses_in_text(
    text: str,
    parent: str,
    seen: int = 0,
    depth: int = 0,
) -> tuple[list[DestinationPiece], int]:
    found: list[DestinationPiece] = []
    folded = text.casefold()
    for match in _EMAIL_FIND.finditer(folded):
        group = f"{parent}-mail{seen}"
        seen += 1
        found.extend(_email_pieces(match.group(0), group))
    for match in _URL_FIND.finditer(text):
        group = f"{parent}-url{seen}"
        seen += 1
        inner = match.group(0).rstrip(").,;")
        for piece in _url_pieces(inner, group, depth + 1):
            if piece.kind in {PieceKind.SCHEME, PieceKind.HOST, PieceKind.PORT, PieceKind.USERINFO}:
                found.append(piece)
    for match in _PROTO_REL.finditer(folded):
        found.append(DestinationPiece(PieceKind.HOST, match.group(1), f"{parent}-rel{seen}"))
        seen += 1
    return found, seen


def _redirect_parameters(query: str, parent: str) -> list[DestinationPiece]:
    found: list[DestinationPiece] = []
    for key, val in parse_qsl(query, keep_blank_values=False):
        if key.casefold() not in REDIRECT_QUERY_KEYS:
            continue
        bare = unquote(val).strip()
        if "://" in bare or bare.startswith("//") or "@" in bare:
            continue
        if looks_like_host(bare):
            found.append(DestinationPiece(PieceKind.HOST, bare, f"{parent}-redir"))
    return found


def _dedupe(pieces: list[DestinationPiece]) -> list[DestinationPiece]:
    seen: set[tuple[str, str, str]] = set()
    out: list[DestinationPiece] = []
    for piece in pieces:
        if piece.kind in {PieceKind.HOST, PieceKind.DOMAIN}:
            norm = host_key(piece.value)
        else:
            norm = piece.value
        key = (piece.kind.value, norm, piece.group)
        if key in seen:
            continue
        seen.add(key)
        out.append(piece)
    return out
