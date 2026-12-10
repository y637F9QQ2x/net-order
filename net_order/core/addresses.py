"""Text forms and plausibility tests for IPv4/IPv6 addresses and ports."""

from __future__ import annotations

from typing import List

from .byteorder import to_unsigned
from .errors import ParseError

__all__ = [
    "format_ipv6",
    "int_to_ipv4",
    "ipv4_from_bytes",
    "is_plausible_ipv4",
    "is_plausible_port",
]


def _as_bytes(data: object, length: int, what: str) -> bytes:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise ParseError(f"{what} must be bytes-like, got {type(data).__name__}")
    raw = bytes(data)
    if len(raw) != length:
        raise ParseError(f"{what} needs exactly {length} bytes, got {len(raw)}")
    return raw


def int_to_ipv4(value: object) -> str:
    """Dotted quad of a logical (host-order) address: ``0x0A000005`` is ``10.0.0.5``."""
    address = to_unsigned(value, 4)
    return f"{address >> 24}.{(address >> 16) & 0xFF}.{(address >> 8) & 0xFF}.{address & 0xFF}"


def ipv4_from_bytes(data: object) -> str:
    """Dotted quad of four bytes in network order (the first byte is the first octet)."""
    return int_to_ipv4(int.from_bytes(_as_bytes(data, 4, "an IPv4 address"), "big"))


def format_ipv6(data: object) -> str:
    """RFC 5952 text form of a 16-byte IPv6 address.

    Groups are lower-case hex without leading zeros, the longest run of two or
    more zero groups (the first one on a tie) becomes ``::``, and an
    IPv4-mapped address keeps its dotted tail (``::ffff:10.0.0.5``).
    """
    raw = _as_bytes(data, 16, "an IPv6 address")
    groups: List[int] = [int.from_bytes(raw[index:index + 2], "big") for index in range(0, 16, 2)]
    if groups[:5] == [0, 0, 0, 0, 0] and groups[5] == 0xFFFF:
        return "::ffff:" + ipv4_from_bytes(raw[12:])
    best_start, best_length = -1, 0
    index = 0
    while index < 8:
        if groups[index]:
            index += 1
            continue
        end = index
        while end < 8 and not groups[end]:
            end += 1
        if end - index > best_length:
            best_start, best_length = index, end - index
        index = end
    if best_length < 2:
        return ":".join(f"{group:x}" for group in groups)
    head = ":".join(f"{group:x}" for group in groups[:best_start])
    tail = ":".join(f"{group:x}" for group in groups[best_start + best_length:])
    return f"{head}::{tail}"


def is_plausible_port(port: object, strict: bool = False) -> bool:
    """A usable port number: 1..65535.

    ``strict`` also rejects multiples of 256: such a port is what you get when
    a small host-order number (``80`` stored as ``0x0050``) is byte-swapped, so
    the value was most likely never in network order.
    """
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 0xFFFF:
        return False
    return not (strict and port & 0xFF == 0)


def is_plausible_ipv4(address: object, strict: bool = False) -> bool:
    """A logical IPv4 address that can be a destination.

    Rejected: ``0.0.0.0/8`` and ``255.255.255.255``.  ``strict`` also rejects
    the reserved ``240.0.0.0/4`` block and addresses whose last three octets
    are all zero (``1.0.0.0``), which small host-order numbers turn into.
    """
    if isinstance(address, bool) or not isinstance(address, int) or not 0 <= address <= 0xFFFFFFFF:
        return False
    first = address >> 24
    if first == 0 or address == 0xFFFFFFFF:
        return False
    return not (strict and (first >= 240 or address & 0xFFFFFF == 0))
