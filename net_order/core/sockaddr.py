"""Decode socket addresses and network-order values from raw bytes.

Malware often embeds a ready-made ``sockaddr_in`` in its data to hide the C2
address.  :func:`decode_sockaddr` recognizes ``sockaddr_in`` and
``sockaddr_in6`` in both layouts in use: a 16-bit ``sa_family_t`` in host
order (Linux, Windows) and the BSD layout with a ``sin_len`` byte followed by
an 8-bit family (macOS, FreeBSD, OpenBSD, NetBSD).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import FrozenSet, List, Optional, Tuple

from .addresses import format_ipv6, ipv4_from_bytes, is_plausible_ipv4
from .checks import os_name_or_none
from .errors import ParseError
from .formatting import AF_INET, AF_INET6_BY_OS

__all__ = (
    "LAYOUT_BSD",
    "LAYOUT_SA_FAMILY",
    "MAX_DECODE_BYTES",
    "Sockaddr",
    "af_inet6_values",
    "decode_sockaddr",
    "describe_bytes",
    "os_from_platform",
    "sanity_notes",
)

LAYOUT_SA_FAMILY = "16-bit family"
LAYOUT_BSD = "BSD sin_len + 8-bit family"
#: The longest structure decoded (``sockaddr_in6`` is 28 bytes).
MAX_DECODE_BYTES = 28
#: Size of a ``sockaddr_in``; its last 8 bytes (``sin_zero``) are zero in a real one.
SOCKADDR_IN_SIZE = 16
_SIN_ZERO = slice(8, SOCKADDR_IN_SIZE)
_SOCKADDR_IN_LENGTHS = (0, 16)
_SOCKADDR_IN6_LENGTHS = (0, 28)
_BSD_FAMILY = ("darwin", "freebsd", "dragonfly", "openbsd", "netbsd")
_PLATFORM_PREFIXES: Tuple[Tuple[str, str], ...] = (
    ("windows", "windows"),
    ("efi-windows", "windows"),
    ("linux", "linux"),
    ("android", "linux"),
    ("mac", "darwin"),
    ("ios", "darwin"),
    ("freebsd", "freebsd"),
    ("dragonfly", "dragonfly"),
    ("openbsd", "openbsd"),
    ("netbsd", "netbsd"),
    ("solaris", "solaris"),
)


def os_from_platform(name: object) -> Optional[str]:
    """Operating system of a Binary Ninja platform name: ``linux-x86_64`` -> ``linux``.

    ``mac-*`` and ``ios-*`` map to ``darwin``; unknown names give None.
    """
    if not isinstance(name, str):
        return None
    lowered = name.lower()
    for prefix, os_name in _PLATFORM_PREFIXES:
        if lowered == prefix or lowered.startswith(prefix + "-") or lowered.startswith(prefix + "_"):
            return os_name
    return None


def af_inet6_values(os_name: Optional[str]) -> FrozenSet[int]:
    """``AF_INET6`` of ``os_name``, or every known value when the system is unknown."""
    os_name = os_name_or_none(os_name)
    if os_name in AF_INET6_BY_OS:
        return frozenset({AF_INET6_BY_OS[os_name]})  # type: ignore[index]
    return frozenset(AF_INET6_BY_OS.values())


@dataclass(frozen=True)
class Sockaddr:
    """A decoded ``sockaddr_in`` or ``sockaddr_in6``."""

    family: int
    family_name: str
    layout: str
    port: int
    address: str
    flowinfo: Optional[int] = None
    scope_id: Optional[int] = None

    @property
    def struct_name(self) -> str:
        return "sockaddr_in6" if self.family_name == "AF_INET6" else "sockaddr_in"

    def describe(self) -> str:
        text = f"{self.struct_name} ({self.layout}): {self.family_name} ({self.family}), port {self.port}, " \
               f"address {self.address}"
        if self.flowinfo is not None:
            text += f", flow info {self.flowinfo:#x}"
        if self.scope_id is not None:
            text += f", scope id {self.scope_id}"
        return text


def _bytes(data: object) -> bytes:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise ParseError(f"expected bytes, got {type(data).__name__}")
    return bytes(data)


def decode_sockaddr(data: object, *, host_big_endian: bool = False, os_name: Optional[str] = None) -> Optional[Sockaddr]:
    """Decode a socket address at the start of ``data``; None when no known family value is there.

    The family is read in host byte order, the port, flow info and address in
    network order, and the IPv6 scope id in host order.  The BSD layout is
    tried first for BSD-family systems and accepted only with a ``sin_len`` of
    0 or the structure's size.
    """
    raw = _bytes(data)
    if len(raw) < 8:
        return None
    os_name = os_name_or_none(os_name)
    order = "big" if host_big_endian else "little"
    inet6 = af_inet6_values(os_name)
    layouts = [(LAYOUT_SA_FAMILY, int.from_bytes(raw[0:2], order), None),
               (LAYOUT_BSD, raw[1], raw[0])]
    if os_name in _BSD_FAMILY:
        layouts.reverse()
    port = int.from_bytes(raw[2:4], "big")
    for layout, family, length in layouts:
        if family == AF_INET and (length is None or length in _SOCKADDR_IN_LENGTHS):
            return Sockaddr(AF_INET, "AF_INET", layout, port, ipv4_from_bytes(raw[4:8]))
        if family in inet6 and len(raw) >= 24 and (length is None or length in _SOCKADDR_IN6_LENGTHS):
            scope = int.from_bytes(raw[24:28], order) if len(raw) >= 28 else None
            return Sockaddr(family, "AF_INET6", layout, port, format_ipv6(raw[8:24]),
                            int.from_bytes(raw[4:8], "big"), scope)
    return None


def sanity_notes(found: Sockaddr, data: object) -> List[str]:
    """Reasons why ``found``, decoded from the start of ``data``, is probably not a real destination address.

    A family value alone is weak evidence (``02 00`` is common in any data),
    so this lists what speaks against it: a ``sockaddr_in`` whose
    ``sin_zero`` is not zero (checked only when all 16 bytes are there),
    port 0, and an IPv4 address in ``0.0.0.0/8`` or ``255.255.255.255``.
    An empty list means nothing was found against it.
    """
    if not isinstance(found, Sockaddr):
        raise ParseError(f"expected a Sockaddr, got {type(found).__name__}")
    raw = _bytes(data)
    notes: List[str] = []
    inet = found.family_name == "AF_INET"
    if inet and len(raw) >= SOCKADDR_IN_SIZE and any(raw[_SIN_ZERO]):
        notes.append("Note: sin_zero (bytes 8 to 15) is not zero, so this is probably not a sockaddr_in.")
    if found.port == 0:
        notes.append("Note: port 0 is not a usable destination port.")
    if inet and len(raw) >= 8:
        address = int.from_bytes(raw[4:8], "big")
        if address == 0:
            notes.append("Note: address 0.0.0.0 is INADDR_ANY (any local address), not a remote host.")
        elif address == 0xFFFFFFFF:
            notes.append("Note: address 255.255.255.255 is INADDR_BROADCAST (or INADDR_NONE), not a single host.")
        elif not is_plausible_ipv4(address):
            notes.append(f"Note: address {found.address} is in 0.0.0.0/8, which is not a valid destination.")
    return notes


def describe_bytes(
    data: object,
    address: Optional[int] = None,
    *,
    host_big_endian: bool = False,
    os_name: Optional[str] = None,
) -> List[str]:
    """Human-readable interpretations of the bytes at ``address``.

    Shows the bytes, a socket address when one starts there (followed by any
    :func:`sanity_notes` against it), and the first 2, 4 and 16 bytes read as
    a network-order port, IPv4 address and IPv6 address (each only when that
    many bytes are available).
    """
    raw = _bytes(data)[:MAX_DECODE_BYTES]
    where = f" at {address:#x}" if isinstance(address, int) and not isinstance(address, bool) else ""
    if not raw:
        return [f"No readable bytes{where}."]
    lines = [f"Bytes{where}: {raw.hex(' ')}"]
    found = decode_sockaddr(raw, host_big_endian=host_big_endian, os_name=os_name)
    if found is not None:
        lines.append(found.describe())
        lines.extend(sanity_notes(found, raw))
    else:
        lines.append("No sockaddr_in or sockaddr_in6 family value starts here.")
    lines.append("Read as network-order values:")
    if len(raw) >= 2:
        lines.append(f"  port (2 bytes): {int.from_bytes(raw[:2], 'big')}")
    if len(raw) >= 4:
        lines.append(f"  IPv4 address (4 bytes): {ipv4_from_bytes(raw[:4])}")
    if len(raw) >= 16:
        lines.append(f"  IPv6 address (16 bytes): {format_ipv6(raw[:16])}")
    if len(raw) < 2:
        lines.append("  (fewer than 2 bytes are readable)")
    return lines
