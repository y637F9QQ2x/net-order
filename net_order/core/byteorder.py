"""Width-aware byte swapping for 16-, 32- and 64-bit integers.

A constant in decompiled code is the integer the CPU sees, that is the bytes
of a field read in the *host* byte order.  A field defined in another byte
order (network order is big-endian) holds a different logical value; the
helpers here convert between the two without assuming a little-endian host.
"""

from __future__ import annotations

from typing import Optional

from .checks import describe_value
from .errors import ParseError

__all__ = (
    "SUPPORTED_WIDTHS",
    "bswap",
    "bswap16",
    "bswap32",
    "bswap64",
    "htonl",
    "htons",
    "mask",
    "ntohl",
    "ntohs",
    "stored_to_logical",
    "to_unsigned",
    "try_unsigned",
)

#: Integer widths (in bytes) the helpers accept.
SUPPORTED_WIDTHS = (2, 4, 8)


def _check_width(width: object) -> int:
    if isinstance(width, bool) or not isinstance(width, int) or width not in SUPPORTED_WIDTHS:
        raise ParseError(f"unsupported integer width {describe_value(width)} (expected 2, 4 or 8 bytes)")
    return width


def mask(width: int) -> int:
    """All-ones value of ``width`` bytes (``mask(2) == 0xFFFF``)."""
    return (1 << (8 * _check_width(width))) - 1


def to_unsigned(value: object, width: int) -> int:
    """Return ``value`` as an unsigned ``width``-byte integer.

    Both the unsigned form (``0 .. 2**bits - 1``) and the two's-complement
    signed form (``-2**(bits-1) .. -1``) are accepted, so ``-17663`` and
    ``0xBB01`` are the same 16-bit value.  Anything else raises
    :class:`ParseError`.
    """
    bits = 8 * _check_width(width)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ParseError(f"expected an int, got {type(value).__name__}")
    if value < -(1 << (bits - 1)) or value > (1 << bits) - 1:
        shown = f"{value:#x}" if value.bit_length() <= 64 else describe_value(value)
        raise ParseError(f"value {shown} does not fit in {bits} bits")
    return value & ((1 << bits) - 1)


def try_unsigned(value: object, width: object) -> Optional[int]:
    """Like :func:`to_unsigned` but returns None instead of raising."""
    try:
        return to_unsigned(value, width)  # type: ignore[arg-type]
    except ParseError:
        return None


def bswap(value: object, width: int) -> int:
    """Reverse the byte order of a ``width``-byte integer."""
    unsigned = to_unsigned(value, width)
    return int.from_bytes(unsigned.to_bytes(width, "little"), "big")


def bswap16(value: object) -> int:
    """Swap the two bytes of a 16-bit value: ``bswap16(0xBB01) == 0x01BB``."""
    return bswap(value, 2)


def bswap32(value: object) -> int:
    """Reverse the four bytes of a 32-bit value."""
    return bswap(value, 4)


def bswap64(value: object) -> int:
    """Reverse the eight bytes of a 64-bit value."""
    return bswap(value, 8)


def stored_to_logical(value: object, width: int, *, stored_big_endian: bool, host_big_endian: bool) -> int:
    """Logical value of a field stored in one byte order and loaded by a host of another.

    ``value`` is the integer a host with ``host_big_endian`` byte order reads
    from ``width`` bytes that were written in ``stored_big_endian`` order.  The
    bytes are swapped exactly when the two orders differ.
    """
    unsigned = to_unsigned(value, width)
    if bool(stored_big_endian) == bool(host_big_endian):
        return unsigned
    return bswap(unsigned, width)


def htons(value: object, *, host_big_endian: bool = False) -> int:
    """C ``htons`` for a host of the given byte order (a swap only on little-endian hosts)."""
    return stored_to_logical(value, 2, stored_big_endian=True, host_big_endian=host_big_endian)


def ntohs(value: object, *, host_big_endian: bool = False) -> int:
    """C ``ntohs``; the same byte swap as :func:`htons`."""
    return htons(value, host_big_endian=host_big_endian)


def htonl(value: object, *, host_big_endian: bool = False) -> int:
    """C ``htonl`` for a host of the given byte order (a swap only on little-endian hosts)."""
    return stored_to_logical(value, 4, stored_big_endian=True, host_big_endian=host_big_endian)


def ntohl(value: object, *, host_big_endian: bool = False) -> int:
    """C ``ntohl``; the same byte swap as :func:`htonl`."""
    return htonl(value, host_big_endian=host_big_endian)
