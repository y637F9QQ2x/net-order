"""How a marked or recognized integer is stored and shown."""

from __future__ import annotations

import enum
from types import MappingProxyType
from typing import List, Mapping, NamedTuple, Optional, Tuple

from .checks import describe_value
from .errors import ParseError

__all__ = ("KIND_ORDER", "Kind", "kind_choices", "kind_from_choice", "parse_kind")


class _Info(NamedTuple):
    width: int
    stored_big_endian: Optional[bool]
    always_render: bool
    label: str
    summary: str


class Kind(str, enum.Enum):
    """A display rule for one integer.

    *Network-order* kinds (``port``, ``ipv4``, ``net16``, ``net32``, ``net``)
    always show the conversion, even on big-endian targets where no bytes move
    (the ``htons`` documents that the field is in network order).  ``net``
    follows the size of the constant (an IPv6 address is written 2 or 4 bytes
    at a time).  *Explicit byte-order* kinds (``be16`` ... ``le32``) are shown
    only when the stored order differs from the target's, and ``host``
    switches rendering off.
    """

    PORT = "port"
    IPV4 = "ipv4"
    NET16 = "net16"
    NET32 = "net32"
    NET = "net"
    BE16 = "be16"
    BE32 = "be32"
    LE16 = "le16"
    LE32 = "le32"
    HOST = "host"

    @property
    def width(self) -> int:
        """Size in bytes of the value this kind describes (0 for ``net``, which takes either, and ``host``)."""
        return _INFO[self].width

    def describes(self, width: object) -> bool:
        """Whether this kind describes a value of exactly ``width`` bytes (an ``int``)."""
        if isinstance(width, bool) or not isinstance(width, int):
            return False
        if self is Kind.NET:
            return width in (2, 4)
        return self is not Kind.HOST and width == self.width

    @property
    def stored_big_endian(self) -> Optional[bool]:
        """Byte order the value is stored in (None for ``host``)."""
        return _INFO[self].stored_big_endian

    @property
    def always_render(self) -> bool:
        """True for network-order kinds, which show the conversion on every target."""
        return _INFO[self].always_render

    @property
    def label(self) -> str:
        """One-line choice label for the user interface."""
        return _INFO[self].label

    @property
    def summary(self) -> str:
        """What the kind renders, for reports."""
        return _INFO[self].summary


_INFO: Mapping[Kind, _Info] = MappingProxyType({
    Kind.PORT: _Info(2, True, True, "Port, network order: htons(443)", "`htons(N)`, N in decimal"),
    Kind.IPV4: _Info(
        4, True, True, 'IPv4 address, network order: inet_addr("10.0.0.5")', '`inet_addr("a.b.c.d")`'
    ),
    Kind.NET16: _Info(2, True, True, "16-bit, network order: htons(0x800)", "`htons(0xN)`"),
    Kind.NET32: _Info(4, True, True, "32-bit, network order: htonl(0x7f000001)", "`htonl(0xN)`"),
    Kind.NET: _Info(
        0, True, True, "16 or 32 bits by size, network order: htons()/htonl()",
        "`htons(0xN)` for 2-byte and `htonl(0xN)` for 4-byte values",
    ),
    Kind.BE16: _Info(
        2, True, False, "16-bit big-endian (shown only on little-endian targets)",
        "`htons(0xN)` on little-endian targets, unchanged on big-endian ones",
    ),
    Kind.BE32: _Info(
        4, True, False, "32-bit big-endian (shown only on little-endian targets)",
        "`htonl(0xN)` on little-endian targets, unchanged on big-endian ones",
    ),
    Kind.LE16: _Info(
        2, False, False, "16-bit little-endian (shown only on big-endian targets)",
        "`__builtin_bswap16(0xN)` on big-endian targets, unchanged on little-endian ones",
    ),
    Kind.LE32: _Info(
        4, False, False, "32-bit little-endian (shown only on big-endian targets)",
        "`__builtin_bswap32(0xN)` on big-endian targets, unchanged on little-endian ones",
    ),
    Kind.HOST: _Info(0, None, False, "Host order: never render (overrides built-in rules)", "never rendered"),
})

#: Kinds in the order the user interface lists them.
KIND_ORDER: Tuple[Kind, ...] = (
    Kind.PORT, Kind.IPV4, Kind.NET16, Kind.NET32, Kind.NET, Kind.BE16, Kind.BE32, Kind.LE16, Kind.LE32,
    Kind.HOST,
)


def parse_kind(text: object) -> Kind:
    """The :class:`Kind` named ``text`` (exact, lower-case value); ParseError otherwise."""
    if isinstance(text, Kind):
        return text
    if not isinstance(text, str):
        raise ParseError(f"kind must be a string, got {type(text).__name__}")
    try:
        return Kind(text)
    except ValueError:
        raise ParseError(f"unknown kind {text[:40]!r}") from None


def kind_choices() -> List[str]:
    """Choice labels for a kind selector, in :data:`KIND_ORDER`."""
    return [kind.label for kind in KIND_ORDER]


def kind_from_choice(index: object) -> Kind:
    """The kind behind a choice index returned by the user interface; ParseError when out of range."""
    if isinstance(index, bool) or not isinstance(index, int) or not 0 <= index < len(KIND_ORDER):
        raise ParseError(f"invalid kind choice {describe_value(index)}")
    return KIND_ORDER[index]
