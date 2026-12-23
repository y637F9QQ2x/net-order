"""Find socket addresses embedded in data: ready-made ``sockaddr_in`` / ``sockaddr_in6`` structures.

Malware often keeps its C2 endpoint as a complete ``sockaddr_in`` in its
data.  :func:`find_sockaddrs` looks for one in a block of bytes: it searches
for the family values of the target's layouts and keeps a candidate only when
:func:`decode_sockaddr` reads a structure there and nothing speaks against it
(:func:`sanity_notes`: ``sin_zero`` is zero, the port is 1 to 65535 and the
IPv4 address is a possible destination).  A ``sockaddr_in6`` also needs a
flow info of 0 and an address other than ``::``.

The scan works on one block at a time, so a caller can read a large segment
in pieces: pass the bytes of a piece plus :data:`SCAN_OVERLAP` bytes of what
follows it, and ``end`` = the length of the piece, and only structures that
start inside the piece are reported.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, FrozenSet, Iterator, List, Optional, Tuple

from .checks import check_int, os_name_or_none
from .errors import ParseError
from .formatting import AF_INET
from .sockaddr import (
    LAYOUT_BSD,
    MAX_DECODE_BYTES,
    SOCKADDR_IN_SIZE,
    Sockaddr,
    _BSD_FAMILY,
    _bytes,
    af_inet6_values,
    decode_sockaddr,
    sanity_notes,
)

__all__ = (
    "DEFAULT_SCAN_LIMIT",
    "FoundSockaddr",
    "SCAN_OVERLAP",
    "SOCKADDR_IN6_MIN_SIZE",
    "family_prefixes",
    "find_sockaddrs",
    "scan_lines",
)

#: How many bytes past the end of a block a structure that starts in it may need.
SCAN_OVERLAP = MAX_DECODE_BYTES - 1
#: Most results a scan reports by default.
DEFAULT_SCAN_LIMIT = 1000
#: Bytes of a ``sockaddr_in6`` up to the end of its address (the scope id that follows is optional).
SOCKADDR_IN6_MIN_SIZE = 24
_SOCKADDR_IN6_SIZE = 28
_BSD_LENGTHS_IN = (0, SOCKADDR_IN_SIZE)
_BSD_LENGTHS_IN6 = (0, _SOCKADDR_IN6_SIZE)


@dataclass(frozen=True)
class FoundSockaddr:
    """A socket address found at ``address``, ``size`` bytes long."""

    address: int
    sockaddr: Sockaddr
    size: int


def family_prefixes(*, host_big_endian: bool = False, os_name: Optional[str] = None) -> FrozenSet[bytes]:
    """The 2-byte patterns a socket address of the target starts with.

    The 16-bit family in host byte order (``02 00`` on little-endian targets)
    for ``AF_INET`` and the target's ``AF_INET6``; for BSD-family systems, and
    when the system is unknown, also ``sin_len`` (0 or the size) followed by an
    8-bit family.
    """
    os_name = os_name_or_none(os_name)
    order = "big" if host_big_endian else "little"
    inet6 = af_inet6_values(os_name)
    prefixes = {AF_INET.to_bytes(2, order)}
    prefixes.update(value.to_bytes(2, order) for value in inet6)
    if os_name is None or os_name in _BSD_FAMILY:
        prefixes.update(bytes([length, AF_INET]) for length in _BSD_LENGTHS_IN)
        prefixes.update(bytes([length, value]) for value in inet6 for length in _BSD_LENGTHS_IN6)
    return frozenset(prefixes)


def _accept(found: Sockaddr, window: bytes) -> Optional[int]:
    """The size of ``found`` when it looks like a real destination, otherwise None."""
    if sanity_notes(found, window):
        return None
    if found.family_name == "AF_INET":
        return SOCKADDR_IN_SIZE if len(window) >= SOCKADDR_IN_SIZE else None
    if found.flowinfo or not any(window[8:SOCKADDR_IN6_MIN_SIZE]):
        return None
    return _SOCKADDR_IN6_SIZE if len(window) >= _SOCKADDR_IN6_SIZE else SOCKADDR_IN6_MIN_SIZE


def _shadows_native(raw: bytes, offset: int, found: Sockaddr, host_big_endian: bool, os_name: Optional[str]) -> bool:
    """Whether ``found`` at ``offset`` is a ``sin_len`` 0 reading of the byte before a native structure.

    When the operating system is not known, ``00 02`` one byte before a
    little-endian ``02 00`` family also decodes in the BSD layout.  The native
    structure at ``offset + 1`` is preferred when it passes as well.
    """
    if os_name is not None or found.layout != LAYOUT_BSD or raw[offset] != 0:
        return False
    window = raw[offset + 1:offset + 1 + MAX_DECODE_BYTES]
    native = decode_sockaddr(window, host_big_endian=host_big_endian, os_name=os_name)
    return native is not None and native.layout != LAYOUT_BSD and _accept(native, window) is not None


def _candidates(raw: bytes, prefixes: FrozenSet[bytes], end: int) -> Iterator[int]:
    """Offsets below ``end`` where one of the 2-byte ``prefixes`` starts, in increasing order.

    The offsets are produced one at a time (each ``find`` stops at the next
    match), so memory stays constant however many candidates the data holds.
    """
    stop = end + 1
    following: Dict[bytes, int] = {prefix: raw.find(prefix, 0, stop) for prefix in sorted(prefixes)}
    while True:
        live = [position for position in following.values() if position != -1]
        if not live:
            return
        position = min(live)
        yield position
        for prefix in list(following):
            if following[prefix] == position:
                following[prefix] = raw.find(prefix, position + 1, stop)


def find_sockaddrs(
    data: object,
    base: int = 0,
    *,
    end: Optional[int] = None,
    host_big_endian: bool = False,
    os_name: Optional[str] = None,
    limit: int = DEFAULT_SCAN_LIMIT,
) -> Tuple[List[FoundSockaddr], bool]:
    """Socket addresses that start in the first ``end`` bytes of ``data`` (all of it by default).

    ``base`` is the address of ``data[0]``.  Returns the structures found, in
    address order and not overlapping, and whether ``limit`` cut the list
    short (then more may exist).  ``data`` that is not bytes-like, or a
    ``base``, ``end`` or ``limit`` that is not a non-negative int, raises
    :class:`ParseError`.
    """
    raw = _bytes(data)
    check_int(base, "base address")
    check_int(limit, "limit")
    if base < 0 or limit < 0:
        raise ParseError("the base address and the limit must not be negative")
    if end is None:
        end = len(raw)
    check_int(end, "end")
    if end < 0:
        raise ParseError("end must not be negative")
    end = min(end, len(raw))
    os_name = os_name_or_none(os_name)
    results: List[FoundSockaddr] = []
    next_free = 0
    for offset in _candidates(raw, family_prefixes(host_big_endian=host_big_endian, os_name=os_name), end):
        if offset < next_free:
            continue
        window = raw[offset:offset + MAX_DECODE_BYTES]
        found = decode_sockaddr(window, host_big_endian=host_big_endian, os_name=os_name)
        if found is None:
            continue
        size = _accept(found, window)
        if size is None or _shadows_native(raw, offset, found, host_big_endian, os_name):
            continue
        if len(results) >= limit:
            return results, True
        results.append(FoundSockaddr(base + offset, found, size))
        next_free = offset + size
    return results, False


def scan_lines(found: object, *, truncated: bool = False, cancelled: bool = False, scanned: int = 0,
               unread: int = 0) -> List[str]:
    """Plain-text lines that list the socket addresses ``found`` (for the log and the report).

    The first line counts them ("at least N" when ``truncated`` or
    ``cancelled``, or when ``unread`` bytes could not be read and were not
    scanned); each further line is ``0x404000: sockaddr_in (...): ...``.
    """
    if isinstance(found, (str, bytes, bytearray)):
        raise ParseError("found must be a sequence of FoundSockaddr")
    try:
        items = list(found)  # type: ignore[call-overload]
    except TypeError:
        raise ParseError(f"found must be a sequence of FoundSockaddr, got {type(found).__name__}") from None
    for item in items:
        if not isinstance(item, FoundSockaddr):
            raise ParseError(f"found must contain FoundSockaddr objects, got {type(item).__name__}")
    check_int(scanned, "scanned byte count")
    check_int(unread, "unread byte count")
    if unread < 0:
        raise ParseError("the unread byte count must not be negative")
    count = f"at least {len(items)}" if truncated or cancelled or unread else str(len(items))
    head = f"Found {count} embedded socket address(es) in {scanned} byte(s) of readable non-code segments."
    if cancelled:
        head += " The scan was cancelled before the end."
    elif truncated:
        head += f" The list stops at {len(items)}; more may exist."
    if unread:
        head += f" {unread} byte(s) could not be read and were not scanned."
    lines = [head]
    lines.extend(f"{item.address:#x}: {item.sockaddr.describe()}" for item in items)
    return lines
