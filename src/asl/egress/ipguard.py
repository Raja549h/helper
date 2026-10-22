"""Decide whether a single IP address may be reached.

The gateway validates the *final* address after every redirect, so this module
has to understand every way a hostname or literal can denote a forbidden
address. An attacker who can smuggle ``2130706433``, ``0x7f.0.0.1``,
``0177.0.0.1`` or ``::ffff:127.0.0.1`` past the check has escaped the sandbox,
so the parser is deliberately generous about what it recognises and the
classifier is deliberately strict about what it clears.

Standard library only (``ipaddress``).
"""

from __future__ import annotations

import ipaddress
import re
from typing import Union

IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]

#: Well-known instance-metadata endpoints. Most are already inside a blocked
#: range, but they are listed so the denial reason names the real danger.
CLOUD_METADATA_IPS = frozenset(
    {
        "169.254.169.254",  # AWS/GCP/Azure/Oracle IMDS
        "169.254.170.2",  # AWS ECS task metadata
        "100.100.100.200",  # Alibaba Cloud
        "192.0.0.192",  # Oracle Cloud
        "fd00:ec2::254",  # AWS IMDS over IPv6
    }
)

#: Categories that, on their own, mean "refuse".
BLOCKED_CATEGORIES = frozenset(
    {
        "loopback",
        "private",
        "link_local",
        "multicast",
        "reserved",
        "unspecified",
        "cloud_metadata",
        "shared",
        "non_global",
    }
)

#: Carrier-grade NAT (RFC 6598). ``ipaddress`` does not call this "private", but
#: Alibaba's metadata service lives here, so it must be refused.
SHARED_NETWORKS = (ipaddress.ip_network("100.64.0.0/10"),)

#: Representations that are forbidden regardless of the address they wrap. An
#: IPv4-mapped, 6to4 or Teredo address hides a second address inside an IPv6
#: one, which is exactly how a loopback block gets bypassed.
STRUCTURAL_CATEGORIES = frozenset({"ipv4_mapped", "sixtofour", "teredo"})

#: Characters that must never appear in a host. A backslash, slash, whitespace,
#: userinfo separator, fragment or percent-escape in the host is a parsing
#: differential waiting to happen.
_HOST_REJECT_CHARS = frozenset("\\/@#?% \t\r\n\x00")

#: A single octet of a *canonical* dotted-decimal IPv4 literal. Leading zeros
#: are refused on purpose: ``0177`` is octal to ``inet_aton`` and ``getaddrinfo``
#: tools disagree about whether to read it as octal or decimal.
_CANONICAL_OCTET = r"(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])"
_CANONICAL_IPV4 = re.compile(r"\A" + r"\.".join([_CANONICAL_OCTET] * 4) + r"\Z")


def strip_host_decorations(host: str) -> str:
    """Remove the wrappers a URL host may carry: brackets, zone id, root dot."""
    text = host.strip()
    if len(text) >= 2 and text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    if "%" in text:
        # ``fe80::1%eth0`` / ``fe80::1%25eth0``: the zone is not part of the address.
        text = text.split("%", 1)[0]
    while text.endswith("."):
        text = text[:-1]
    return text


def _ipv4_part(part: str) -> int | None:
    """Parse one dotted part the way ``inet_aton`` does: decimal, hex or octal."""
    if not part or part != part.strip():
        return None
    if part[0] in "+-":
        return None
    try:
        if part[:2].lower() == "0x":
            return int(part, 16)
        if len(part) > 1 and part[0] == "0":
            return int(part, 8)
        return int(part, 10)
    except ValueError:
        return None


def parse_ipv4_loose(text: str) -> ipaddress.IPv4Address | None:
    """Parse ``a``, ``a.b``, ``a.b.c`` or ``a.b.c.d`` as ``inet_aton`` would.

    So ``2130706433``, ``127.1`` and ``0x7f.0.0.1`` all decode to ``127.0.0.1``
    instead of slipping through as "just a hostname".
    """
    parts = text.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    numbers = [_ipv4_part(part) for part in parts]
    if any(number is None or number < 0 for number in numbers):
        return None
    head, last = numbers[:-1], numbers[-1]
    if any(number > 0xFF for number in head):
        return None
    width = 8 * (5 - len(numbers))
    if last > (1 << width) - 1:
        return None
    value = 0
    for number in head:
        value = (value << 8) | number
    value = (value << width) | last
    return ipaddress.IPv4Address(value)


def parse_ip_literal(host: str) -> IPAddress | None:
    """Return the address ``host`` denotes, or None when it is a real name."""
    if not isinstance(host, str):
        return None
    text = strip_host_decorations(host)
    if not text:
        return None
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        pass
    return parse_ipv4_loose(text)


def categories(address: IPAddress) -> frozenset[str]:
    """Every dangerous category ``address`` falls into."""
    found: set[str] = set()
    if address.is_loopback:
        found.add("loopback")
    if address.is_private:
        found.add("private")
    if address.is_link_local:
        found.add("link_local")
    if address.is_multicast:
        found.add("multicast")
    if address.is_reserved:
        found.add("reserved")
    if address.is_unspecified:
        found.add("unspecified")
    if str(address) in CLOUD_METADATA_IPS:
        found.add("cloud_metadata")
    # Anything the standard library will not call globally routable is refused,
    # which catches ranges it is vague about (carrier-grade NAT is one).
    if not address.is_global:
        found.add("non_global")
    if isinstance(address, ipaddress.IPv4Address):
        if any(address in network for network in SHARED_NETWORKS):
            found.add("shared")
    else:
        mapped = address.ipv4_mapped
        if mapped is not None:
            found.add("ipv4_mapped")
            found |= categories(mapped)
        six_to_four = address.sixtofour
        if six_to_four is not None:
            found.add("sixtofour")
            found |= categories(six_to_four)
        teredo = address.teredo
        if teredo is not None:
            found.add("teredo")
            found |= categories(teredo[0]) | categories(teredo[1])
    return frozenset(found)


def blocked_reason(address: IPAddress, *, allow_loopback: bool = False) -> str | None:
    """Why ``address`` must not be reached, or None when it is clear.

    ``allow_loopback`` exists only so tests and explicitly-declared fake targets
    can sit on ``127.0.0.1``. It clears an address that genuinely *is* loopback
    and is not a wrapped form; it never unblocks a private, link-local,
    metadata or wrapped address. The exception is applied before the category
    tally because ``ipaddress`` marks ``127.0.0.0/8`` and ``::1`` as both
    loopback and private, and ``::1`` as reserved as well.
    """
    found = categories(address)
    structural = found & STRUCTURAL_CATEGORIES
    if structural:
        return "blocked destination (wrapped address): " + ",".join(sorted(structural))
    if allow_loopback and address.is_loopback:
        return None
    blocked = found & BLOCKED_CATEGORIES
    if not blocked:
        return None
    return "blocked destination: " + ",".join(sorted(blocked))


def is_forbidden(address: IPAddress, *, allow_loopback: bool = False) -> bool:
    """True when the address must not be reached."""
    return blocked_reason(address, allow_loopback=allow_loopback) is not None


def validate_ip_text(text: str, *, allow_loopback: bool = False) -> IPAddress:
    """Parse ``text`` as an address and refuse it if it is forbidden."""
    from asl.egress.errors import EgressDenied

    address = parse_ip_literal(text)
    if address is None:
        raise EgressDenied(f"not an IP address: {text!r}")
    reason = blocked_reason(address, allow_loopback=allow_loopback)
    if reason is not None:
        raise EgressDenied(f"{reason} ({address})")
    return address


def has_host_rejects(host: str) -> bool:
    """True when the raw host contains a character no host may contain."""
    return any(ch in _HOST_REJECT_CHARS for ch in host) or any(
        ord(ch) < 0x20 or ord(ch) == 0x7F for ch in host
    )


def is_canonical_ipv4_literal(text: str) -> bool:
    """True for four decimal octets with no leading zeros (``127.0.0.1``)."""
    return bool(_CANONICAL_IPV4.match(text))


def is_alternate_numeric_form(host: str) -> bool:
    """True when ``host`` denotes an address written in a disguise.

    ``2130706433``, ``0x7f000001``, ``0177.0.0.1``, ``127.1`` and
    ``::ffff:127.0.0.1`` all decode to a real address but are not the canonical
    spelling of it. The address they name is validated as usual, but their use
    is itself an attempt to look past a parser, so the caller refuses them
    outright rather than reasoning about which component reads them how.
    """
    if not isinstance(host, str):
        return False
    text = strip_host_decorations(host)
    if not text:
        return False
    if is_canonical_ipv4_literal(text):
        return False
    try:
        if str(ipaddress.ip_address(text)) == text:
            return False
    except ValueError:
        pass
    return parse_ip_literal(text) is not None
