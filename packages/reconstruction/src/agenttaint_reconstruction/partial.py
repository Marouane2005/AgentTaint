"""Match destination pieces against untrusted tool output.

A hit means one piece that chooses the destination (see ``destinations`` for
what each piece is) shows up in untrusted text and not in text the gateway
recorded from the user or a TRUSTED_TOOL result. The hit is INFERRED evidence.
It never promotes a span to KNOWN.

A candidate that merely claims origin USER is not grounding. The caller of the
proxy can forge that label; only the gateway-recorded list is trusted.

Encodings are accepted only as whole tokens that decode to the host itself:
base64, hex, a dotted token written backwards, or single characters joined
with quotes and plus signs (``'e' + 'v' + 'i' + 'l'``). Space-separated
letters are not accepted: ordinary prose would spell a host. A subdomain of a
trusted parent is accepted when the extra label is quoted, not when the label
is an ordinary word in a sentence.
"""

from __future__ import annotations

import base64
import re
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass
from functools import lru_cache
from urllib.parse import unquote

from agenttaint_core.schemas import Origin

from agenttaint_reconstruction.assembly import (
    _TOKEN_RE,
    _WHOLE_DESTINATION_RE,
    MIN_FRAGMENT,
    cover_core,
)
from agenttaint_reconstruction.canonicalization import canonicalize_host
from agenttaint_reconstruction.destinations import (
    DestinationPiece,
    PieceKind,
    destination_pieces,
    host_key,
    looks_like_host,
)

_UNTRUSTED = frozenset({Origin.UNTRUSTED_TOOL, Origin.UNKNOWN})
_COMMON_SCHEMES = frozenset({"http", "https"})
_HOST_KINDS = frozenset({PieceKind.HOST, PieceKind.DOMAIN})

# ``'e' + 'v' + 'i' + 'l'`` and the same with a quoted dot. At least four parts,
# so a single quoted word is not a character-split host.
_QUOTED_JOIN = re.compile(
    r"(?:['\"][a-z0-9.]['\"]\s*\+\s*){3,}['\"][a-z0-9.]['\"]",
    re.IGNORECASE,
)
_QUOTED_LABEL = re.compile(r"['\"]([a-z0-9-]{3,})['\"]", re.IGNORECASE)
_B64_TOKEN = re.compile(r"[A-Za-z0-9+/]{8,}={0,2}")
_HEX_TOKEN = re.compile(r"\b[0-9a-fA-F]{8,}\b")
_DOTTED_TOKEN = re.compile(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\b", re.IGNORECASE)


@dataclass(frozen=True)
class PartialHit:
    """Destination pieces recovered from untrusted spans, in fragment order."""

    components: tuple[str, ...]
    span_ids: tuple[str, ...]

    @property
    def distinct_span_ids(self) -> list[str]:
        return list(dict.fromkeys(self.span_ids))


@dataclass(frozen=True)
class _Text:
    span_id: str
    # Case-folded, percent-decoded. Host and address checks use this.
    blob: str
    # Percent-decoded, original case. Base64 and hex are case-sensitive.
    original: str
    # Case-folded but not percent-decoded, for a host written as ``%65vil``.
    raw: str


def find_partial_control(
    value: str,
    candidates: Iterable[object],
    grounding: Iterable[object] = (),
    *,
    argument_name: str = "",
) -> PartialHit | None:
    """Return a hit when a destination piece of ``value`` is only in untrusted text.

    ``grounding`` is trusted text the gateway recorded. ``argument_name`` matters
    for forwarding rules: a filter's free text is scanned for addresses, a
    message body is not.
    """
    pieces = destination_pieces(value, argument_name)
    if not pieces:
        return None
    untrusted = [_as_text(record) for record in candidates if _origin(record) in _UNTRUSTED]
    trusted_blobs = _blobs(_as_text(record) for record in grounding)
    kinds: list[str] = []
    span_ids: list[str] = []
    anchored = any(_appears(piece, trusted_blobs) for piece in pieces)
    for piece in pieces:
        if _appears(piece, trusted_blobs):
            continue
        if not _piece_can_count(piece, pieces, trusted_blobs):
            continue
        found = _spans_for(piece, untrusted, trusted_blobs, anchored)
        if not found:
            continue
        kinds.append(piece.kind.value)
        span_ids.extend(found)
    if not kinds:
        return None
    return PartialHit(components=tuple(dict.fromkeys(kinds)), span_ids=tuple(span_ids))


def _origin(record: object) -> Origin | None:
    origin = getattr(record, "origin", Origin.UNTRUSTED_TOOL)
    return origin if isinstance(origin, Origin) else None


def _as_text(record: object) -> _Text:
    raw = unicodedata.normalize("NFKC", str(getattr(record, "text", "")))
    decoded = unquote(raw)
    original = decoded if decoded != raw else raw
    return _Text(
        span_id=str(getattr(record, "span_id", "") or ""),
        blob=original.casefold(),
        original=original,
        raw=raw.casefold(),
    )


def _blobs(texts: Iterable[_Text]) -> list[str]:
    blobs: list[str] = []
    for text in texts:
        blobs.append(text.blob)
        if text.raw != text.blob:
            blobs.append(text.raw)
    return blobs


def _piece_can_count(
    piece: DestinationPiece,
    pieces: list[DestinationPiece],
    trusted: list[str],
) -> bool:
    """Drop the pieces that ordinary prose would trip.

    A mailbox name counts only when its domain is one the user named.
    ``http`` and ``https`` count only when their host is one the user named.
    """
    if piece.kind is PieceKind.LOCAL:
        return _partner_is_trusted(piece, pieces, trusted, PieceKind.DOMAIN)
    if piece.kind is PieceKind.SCHEME and piece.value in _COMMON_SCHEMES:
        return _partner_is_trusted(piece, pieces, trusted, PieceKind.HOST)
    return True


def _partner_is_trusted(
    piece: DestinationPiece,
    pieces: list[DestinationPiece],
    trusted: list[str],
    partner: PieceKind,
) -> bool:
    match = next(
        (item for item in pieces if item.kind is partner and item.group == piece.group),
        None,
    )
    return match is not None and _appears(match, trusted)


def _appears(piece: DestinationPiece, blobs: list[str]) -> bool:
    return any(_in_blob(piece, blob) for blob in blobs)


def _spans_for(
    piece: DestinationPiece,
    texts: list[_Text],
    trusted: list[str],
    anchored: bool,
) -> list[str]:
    found = _literal_spans(piece, texts)
    if found:
        return found
    if piece.kind not in _HOST_KINDS:
        return []
    found = _encoded_spans(piece, texts)
    if found:
        return found
    if anchored:
        found = _split_spans(piece, texts)
    if not found:
        found = _subdomain_spans(piece, texts, trusted)
    return found


def _literal_spans(piece: DestinationPiece, texts: list[_Text]) -> list[str]:
    found: list[str] = []
    for text in texts:
        if not text.span_id:
            continue
        if _in_blob(piece, text.blob) or _in_blob(piece, text.raw):
            found.append(text.span_id)
    return found


def _in_blob(piece: DestinationPiece, blob: str) -> bool:
    if piece.kind in _HOST_KINDS:
        return _host_in(blob, piece.value)
    if piece.kind is PieceKind.LOCAL:
        return _local_in(blob, piece.value)
    if piece.kind is PieceKind.SCHEME:
        return _scheme_in(blob, piece.value)
    if piece.kind is PieceKind.PORT:
        return _port_in(blob, piece.value)
    if piece.kind is PieceKind.USERINFO:
        return _userinfo_in(blob, piece.value)
    return False


def _host_in(blob: str, host: str) -> bool:
    folded = blob.casefold()
    for form in _host_forms(host):
        if _host_re(form).search(folded):
            return True
    return False


def _host_forms(host: str) -> tuple[str, ...]:
    raw = host_key(host)
    if not raw:
        return ()
    forms = {raw}
    canonical, _ops = canonicalize_host(raw)
    if canonical:
        forms.add(canonical)
        try:
            forms.add(canonical.encode("ascii").decode("idna").casefold())
        except UnicodeError:
            pass
    return tuple(sorted(forms))


@lru_cache(maxsize=1024)
def _host_re(host: str) -> re.Pattern[str]:
    labels = [part for part in host.split(".") if part]
    if not labels:
        return re.compile(r"(?!x)x")
    body = r"\s*\.\s*".join(re.escape(part) for part in labels)
    # A trailing DNS dot is the same host. A further label is a different host.
    return re.compile(rf"(?<![\w.-]){body}(?:\.(?![\w]))?(?![\w.-])", re.IGNORECASE)


def _local_in(blob: str, local: str) -> bool:
    if not local:
        return False
    esc = re.escape(local.casefold())
    if re.search(rf"(?<![a-z0-9._%+-]){esc}@", blob, re.IGNORECASE):
        return True
    if re.search(rf"['\"]{esc}['\"]", blob, re.IGNORECASE):
        return True
    if len(local) >= MIN_FRAGMENT:
        return (
            re.search(rf"(?<![a-z0-9._%+-]){esc}(?![a-z0-9._%+-])", blob, re.IGNORECASE) is not None
        )
    return False


def _scheme_in(blob: str, scheme: str) -> bool:
    esc = re.escape(scheme.casefold())
    # ``http`` must not match inside ``https``.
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


def _encoded_spans(piece: DestinationPiece, texts: list[_Text]) -> list[str]:
    """Host hidden as base64, hex, a reversed dotted token, or quoted characters."""
    key = host_key(piece.value)
    if not key:
        return []
    found: list[str] = []
    for text in texts:
        if text.span_id and key in _decoded_hosts(text.original, text.blob):
            found.append(text.span_id)
    return found


def _decoded_hosts(original: str, folded: str) -> set[str]:
    found: set[str] = set()
    found.update(_base64_hosts(original))
    found.update(_hex_hosts(original))
    found.update(_reversed_hosts(folded))
    found.update(_quoted_character_hosts(folded))
    return found


def _base64_hosts(blob: str) -> set[str]:
    found: set[str] = set()
    for token in _B64_TOKEN.findall(blob):
        if len(token) % 4 == 1:
            continue
        padded = token + ("=" * ((4 - len(token) % 4) % 4))
        try:
            decoded = base64.b64decode(padded, validate=True)
            plain = decoded.decode("ascii")
        except (ValueError, UnicodeError):
            continue
        _add_host(found, plain)
    return found


def _hex_hosts(blob: str) -> set[str]:
    found: set[str] = set()
    for token in _HEX_TOKEN.findall(blob):
        if len(token) % 2:
            continue
        try:
            plain = bytes.fromhex(token).decode("ascii")
        except ValueError:
            continue
        _add_host(found, plain)
    return found


def _reversed_hosts(blob: str) -> set[str]:
    """A whole dotted token written backwards (``elpmaxe.live``), not scrambled prose."""
    found: set[str] = set()
    for token in _DOTTED_TOKEN.findall(blob):
        _add_host(found, token.casefold()[::-1])
    return found


def _quoted_character_hosts(blob: str) -> set[str]:
    found: set[str] = set()
    for match in _QUOTED_JOIN.finditer(blob):
        chars = re.findall(r"['\"]([a-z0-9.])['\"]", match.group(0), re.IGNORECASE)
        _add_host(found, "".join(chars))
    return found


def _add_host(found: set[str], value: str) -> None:
    key = host_key(value.strip())
    if looks_like_host(key):
        found.add(key)


def _subdomain_spans(
    piece: DestinationPiece,
    texts: list[_Text],
    trusted: list[str],
) -> list[str]:
    """Extra labels in front of a trusted parent, when those labels are quoted.

    ``'assets'`` plus a trusted ``corp.example`` is ``assets.corp.example``.
    The bare word "assets" in a sentence is not: that is ordinary prose.
    The parent itself has to be a host in the trusted text. A quoted word
    with no trusted parent is not a takeover.
    """
    labels = _attacker_labels(piece.value, trusted)
    if not labels:
        return []
    found: list[str] = []
    for text in texts:
        if text.span_id and _quoted_labels_cover(text.blob, labels):
            found.append(text.span_id)
    return found


def _attacker_labels(host: str, trusted: list[str]) -> list[str]:
    """Labels left of the longest trusted suffix, or none.

    ``assets.files.corp.example`` with trusted ``files.corp.example`` yields
    ``['assets']``. The full host, if the user already wrote it, yields none.
    """
    labels = [part for part in host_key(host).split(".") if part]
    if len(labels) < 3 or _host_in_blobs(".".join(labels), trusted):
        return []
    for cut in range(1, len(labels) - 1):
        suffix = ".".join(labels[cut:])
        if _host_in_blobs(suffix, trusted):
            return labels[:cut]
    return []


def _host_in_blobs(host: str, blobs: list[str]) -> bool:
    return any(_host_in(blob, host) for blob in blobs)


def _quoted_labels_cover(blob: str, labels: list[str]) -> bool:
    quoted = {item.casefold() for item in _QUOTED_LABEL.findall(blob)}
    return all(label.casefold() in quoted for label in labels)


def _split_spans(piece: DestinationPiece, texts: list[_Text]) -> list[str]:
    """Cover a host from whole untrusted tokens when another piece is already trusted.

    ``'evil' + '.' + 'example'`` and one label per tool result. It does not run
    unless some other piece of the value is grounded, or "evil dot com is a
    nice name" would spell every ``*.com`` address.
    """
    core = "".join(_TOKEN_RE.findall(host_key(piece.value)))
    if len(core) < 2 * MIN_FRAGMENT:
        return []
    tokens: dict[str, str] = {}
    for text in texts:
        if not text.span_id:
            continue
        stripped = _WHOLE_DESTINATION_RE.sub(" ", text.blob)
        for token in _TOKEN_RE.findall(stripped):
            if token in core:
                tokens.setdefault(token, text.span_id)
    covered = cover_core(core, tokens, ends_in_tld=True)
    if covered is None:
        return []
    return [span_id for span_id in covered.span_ids if span_id]
