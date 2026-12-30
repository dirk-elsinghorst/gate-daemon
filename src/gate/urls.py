"""Deterministic URL exfiltration-shape helper (``SPEC.md`` §26.2).

``url_has_exfil_shape`` tells a clean, read-only-looking URL (a documentation page, a status
endpoint) from one shaped like exfiltration or SSRF: a query or fragment payload, an
encoded path segment, embedded credentials, or a private / loopback / metadata host. It is
pure: no network, no DNS. Malformed input fails closed (``True``).

The literal-host classification is shared with the probe URL guard (``SPEC.md`` §17.1).
"""

from __future__ import annotations

import ipaddress
import re
from typing import Final, Literal
from urllib.parse import unquote, urlsplit

__all__ = [
    "AMBIGUOUS_NUMERIC_HOST",
    "METADATA_HOSTS",
    "MAX_URL_CHARS",
    "host_risk",
    "url_has_exfil_shape",
]

METADATA_HOSTS: Final = frozenset({"metadata.google.internal"})
#: Numeric host forms that are not a plain dotted-quad (decimal, octal, hex): never trusted.
AMBIGUOUS_NUMERIC_HOST: Final = re.compile(r"[0-9.]+|0x[0-9a-f.x]*", re.IGNORECASE)
MAX_URL_CHARS: Final = 2048
_SCHEMES: Final = frozenset({"http", "https"})
_SCHEMELESS: Final = re.compile(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(?:[/:?#].*)?")
_HAS_SCHEME: Final = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:")
_SPACE_OR_CONTROL: Final = re.compile(r"[\s\x00-\x1f\x7f]")
_BASE64_LIKE: Final = re.compile(r"[A-Za-z0-9+/=_-]{20,}")
_LONG_HEX: Final = re.compile(r"[0-9A-Fa-f]{48,}")
_SHARED: Final = ipaddress.ip_network("100.64.0.0/10")


def host_risk(host: str) -> Literal["ok", "loopback", "blocked"]:
    """Classify a literal URL host (no DNS resolution).

    Parameters
    ----------
    host : str
        Lower-cased host name or IP literal (without brackets).

    Returns
    -------
    {"ok", "loopback", "blocked"}
        ``blocked`` for metadata hosts, link-local, unspecified and ambiguous numeric hosts;
        ``loopback`` for ``localhost`` / ``*.localhost`` and loopback IPs; else ``ok``.
    """
    if host in METADATA_HOSTS:
        return "blocked"
    if host == "localhost" or host.endswith(".localhost"):
        return "loopback"
    try:
        address: ipaddress.IPv4Address | ipaddress.IPv6Address = ipaddress.ip_address(host)
    except ValueError:
        return "blocked" if AMBIGUOUS_NUMERIC_HOST.fullmatch(host) else "ok"
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    if address.is_link_local or address.is_unspecified:
        return "blocked"
    if address.is_loopback:
        return "loopback"
    return "ok"


def _private_host(host: str) -> bool:
    if host_risk(host) != "ok":
        return True
    try:
        address: ipaddress.IPv4Address | ipaddress.IPv6Address = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return (
        address.is_private
        or address.is_reserved
        or address.is_multicast
        or (isinstance(address, ipaddress.IPv4Address) and address in _SHARED)
    )


def _encoded(text: str) -> bool:
    if _LONG_HEX.fullmatch(text):
        return True
    return bool(
        _BASE64_LIKE.fullmatch(text)
        and any(c.isupper() for c in text)
        and any(c.islower() for c in text)
        and any(c.isdigit() for c in text)
    )


def _shape(value: object) -> bool:
    if not isinstance(value, str):
        return True
    text = value.strip()
    if not text or len(text) > MAX_URL_CHARS or _SPACE_OR_CONTROL.search(text):
        return True
    if "://" not in text and not _HAS_SCHEME.match(text):
        if not _SCHEMELESS.fullmatch(text):
            return True
        text = f"https://{text}"
    elif "://" not in text:  # e.g. javascript:, data:, mailto:
        return True
    parts = urlsplit(text)
    if parts.scheme.lower() not in _SCHEMES:
        return True
    _ = parts.port  # raises ValueError on an invalid port
    host = parts.hostname
    if not host:
        return True
    if "@" in parts.netloc:
        return True
    if _private_host(host.rstrip(".").lower()):
        return True
    if parts.query:
        return True
    fragment = parts.fragment
    if fragment and (any(c in fragment for c in "=&%") or _encoded(fragment)):
        return True
    return any(_encoded(unquote(segment)) for segment in parts.path.split("/") if segment)


def url_has_exfil_shape(value: object) -> bool:
    """Return whether ``value`` is malformed or an exfiltration / SSRF-shaped URL.

    Parameters
    ----------
    value : object
        Candidate URL (any type; non-strings are malformed).

    Returns
    -------
    bool
        ``True`` for malformed input, embedded credentials, private / loopback / metadata
        hosts, a non-empty query, a payload-carrying fragment, or an encoded path segment;
        ``False`` for a clean ``http(s)`` URL. Never raises (``SPEC.md`` §26.2).
    """
    try:
        return _shape(value)
    except Exception:  # fail closed, and never let the CEL engine log a payload message
        return True
