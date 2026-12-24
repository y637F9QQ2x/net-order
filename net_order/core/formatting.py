"""Turn a recognized integer into C-like text such as ``htons(443)``.

The result is a :class:`Rendering`: a list of typed :class:`Piece` objects
that the Binary Ninja adapter maps one-to-one onto text tokens.  Nothing here
knows about Binary Ninja.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Iterable, List, Mapping, Optional, Sequence, Tuple

from .addresses import int_to_ipv4
from .byteorder import stored_to_logical, try_unsigned
from .checks import check_int, check_str, is_int, os_name_or_none
from .errors import ParseError
from .kinds import Kind, parse_kind
from .plausibility import Plausibility, parse_plausibility, passes

__all__ = (
    "AF_INET",
    "AF_INET6_BY_OS",
    "BITWISE_OR_PRECEDENCE",
    "INADDR_ANY",
    "MemberSlot",
    "Piece",
    "ROLE_CLOSE",
    "ROLE_INTEGER",
    "ROLE_NAME",
    "ROLE_OPEN",
    "ROLE_OPERATOR",
    "ROLE_STRING",
    "ROLE_TEXT",
    "Rendering",
    "convert",
    "family_name",
    "format_number",
    "render",
    "render_composite",
)

ROLE_NAME = "name"
ROLE_OPEN = "open"
ROLE_CLOSE = "close"
ROLE_INTEGER = "integer"
ROLE_STRING = "string"
ROLE_OPERATOR = "operator"
ROLE_TEXT = "text"

#: ``OperatorPrecedence.BitwiseOrOperatorPrecedence`` in Binary Ninja.  A
#: composite rendering (``a | b << 16``) needs parentheses in any context that
#: binds tighter than ``|``.
BITWISE_OR_PRECEDENCE = 5

AF_INET = 2
#: How an IPv4 address of 0 is named in a symbolic rendering (``htonl(INADDR_ANY)``).
INADDR_ANY = "INADDR_ANY"
#: ``AF_INET6`` differs between operating systems (read-only).
AF_INET6_BY_OS: Mapping[str, int] = MappingProxyType({
    "linux": 10,
    "windows": 23,
    "darwin": 30,
    "freebsd": 28,
    "dragonfly": 28,
    "openbsd": 24,
    "netbsd": 24,
    "solaris": 26,
})

_CALL_NAMES: Mapping[Kind, str] = MappingProxyType({
    Kind.NET16: "htons",
    Kind.BE16: "htons",
    Kind.NET32: "htonl",
    Kind.BE32: "htonl",
    Kind.LE16: "__builtin_bswap16",
    Kind.LE32: "__builtin_bswap32",
})


@dataclass(frozen=True)
class Piece:
    """One text token of a rendering."""

    role: str
    text: str
    value: int = 0
    size: int = 0


@dataclass(frozen=True)
class Rendering:
    """The text that replaces one constant."""

    kind: Optional[Kind]
    pieces: Tuple[Piece, ...]
    logical: int
    composite: bool = False

    @property
    def text(self) -> str:
        return "".join(piece.text for piece in self.pieces)

    def needs_parentheses(self, precedence: object) -> bool:
        """Whether the rendering must be wrapped in ``( )`` at operator ``precedence``.

        An unreadable precedence is treated as binding tighter than ``|``, so a
        composite rendering is parenthesized rather than misread.
        """
        try:
            level = int(precedence)  # type: ignore[call-overload]
        except (TypeError, ValueError, OverflowError):
            level = BITWISE_OR_PRECEDENCE + 1
        return self.composite and level > BITWISE_OR_PRECEDENCE


@dataclass(frozen=True)
class MemberSlot:
    """A structure member that a wide store may cover (see :func:`render_composite`).

    Construction validates the fields: ``name`` is a string, ``offset`` and
    ``size`` are ints, and ``kind`` is a :class:`Kind`, its string value or
    None; anything else raises :class:`ParseError`.
    """

    name: str
    offset: int
    size: int
    kind: Optional[Kind] = None
    family: bool = False

    def __post_init__(self) -> None:
        check_str(self.name, "member name")
        check_int(self.offset, "member offset")
        check_int(self.size, "member size")
        if self.kind is not None:
            object.__setattr__(self, "kind", parse_kind(self.kind))
        object.__setattr__(self, "family", bool(self.family))


_SPACE = Piece(ROLE_TEXT, " ")


#: The widest int :func:`format_number` writes in decimal.
_MAX_DECIMAL_BITS = 64


def format_number(value: int, decimal: bool = False) -> str:
    """``443`` in decimal, otherwise hex with a ``0x`` prefix (digits below 10 stay bare).

    Decimal text is written only for ints of at most 64 bits; a wider one
    raises :class:`ParseError` (decimal conversion is quadratic in the
    number of digits, and Python refuses it beyond 4300 digits).
    """
    check_int(value, "number")
    if decimal:
        if value.bit_length() > _MAX_DECIMAL_BITS:
            raise ParseError(f"cannot write an int of {value.bit_length()} bits in decimal")
        return str(value)
    if 0 <= value < 10:
        return str(value)
    return f"{value:#x}"


def _call(name: str, argument: Piece) -> Tuple[Piece, ...]:
    return (Piece(ROLE_NAME, name), Piece(ROLE_OPEN, "("), argument, Piece(ROLE_CLOSE, ")"))


def _pieces_for(kind: Kind, logical: int, width: int) -> Tuple[Piece, ...]:
    if kind is Kind.PORT:
        return _call("htons", Piece(ROLE_INTEGER, format_number(logical, decimal=True), logical, 2))
    if kind is Kind.IPV4:
        return _call("inet_addr", Piece(ROLE_STRING, f'"{int_to_ipv4(logical)}"'))
    name = ("htons" if width == 2 else "htonl") if kind is Kind.NET else _CALL_NAMES[kind]
    return _call(name, Piece(ROLE_INTEGER, format_number(logical), logical, width))


def _convert(kind: Kind, value: object, width: object, host_big_endian: bool) -> Optional[Tuple[int, int]]:
    """``(logical value, width converted)`` or None; see :func:`convert`.  ``kind`` is a :class:`Kind`."""
    if kind is Kind.HOST:
        return None
    unsigned = try_unsigned(value, width)
    if unsigned is None:
        return None
    kind_width = int(width) if kind.describes(width) else kind.width  # type: ignore[call-overload]
    if width != kind_width and not (kind_width == 2 and width == 4 and unsigned <= 0xFFFF):
        return None
    stored_big_endian = bool(kind.stored_big_endian)
    if not kind.always_render and stored_big_endian == bool(host_big_endian):
        return None
    logical = stored_to_logical(unsigned, kind_width, stored_big_endian=stored_big_endian,
                                host_big_endian=bool(host_big_endian))
    return logical, kind_width


def convert(kind: Kind, value: object, width: object, *, host_big_endian: bool = False) -> Optional[int]:
    """The value ``kind`` shows for a ``width``-byte constant, or None when the kind does not apply.

    None is returned for ``host``, for a width the kind cannot describe, for a
    value that is not an integer of that width, and for explicit byte-order
    kinds whose order already matches the target.  A 16-bit kind also accepts
    a 4-byte constant whose value fits in 16 bits (a port passed as an ``int``
    argument); ``net`` takes 2- and 4-byte values.  ``kind`` may be a
    :class:`Kind` or its string value; an unknown kind raises
    :class:`ParseError`.
    """
    converted = _convert(parse_kind(kind), value, width, host_big_endian)
    return None if converted is None else converted[0]


def _symbolic(kind: Kind, logical: int, symbolic: bool) -> Optional[Tuple[Piece, ...]]:
    """``htonl(INADDR_ANY)`` for an IPv4 address of 0 when ``symbolic`` is set, otherwise None.

    Only ``INADDR_ANY`` is named: ``0xffffffff`` is ``INADDR_BROADCAST`` in a
    store but ``INADDR_NONE`` in a comparison with the result of
    ``inet_addr``, so it is left to the plausibility filter.
    """
    if symbolic and kind is Kind.IPV4 and logical == 0:
        return _call("htonl", Piece(ROLE_NAME, INADDR_ANY, 0, 4))
    return None


def render(
    kind: Kind,
    value: object,
    width: object,
    *,
    host_big_endian: bool = False,
    plausibility: Plausibility = Plausibility.NORMAL,
    symbolic: bool = False,
) -> Optional[Rendering]:
    """Render one constant as ``kind``; None when the kind does not apply or the value is implausible.

    With ``symbolic``, an ``ipv4`` value of 0 is shown as ``htonl(INADDR_ANY)``
    at every plausibility level (binding to any local address is common and
    meaningful); without it, 0 goes through the plausibility filter like any
    other value.  ``kind`` and ``plausibility`` may also be given by their
    string values (``"port"``, ``"off"``); unknown names raise
    :class:`ParseError`.
    """
    kind = parse_kind(kind)
    level = parse_plausibility(plausibility)
    converted = _convert(kind, value, width, host_big_endian)
    if converted is None:
        return None
    logical, kind_width = converted
    named = _symbolic(kind, logical, bool(symbolic))
    if named is not None:
        return Rendering(kind, named, logical)
    if not passes(kind, logical, level):
        return None
    return Rendering(kind, _pieces_for(kind, logical, kind_width), logical)


def family_name(value: object, os_name: Optional[str] = None) -> Optional[str]:
    """``AF_INET`` for 2, ``AF_INET6`` for the target operating system's value, otherwise None."""
    if not is_int(value):
        return None
    if value == AF_INET:
        return "AF_INET"
    os_name = os_name_or_none(os_name)
    if os_name is not None and AF_INET6_BY_OS.get(os_name) == value:
        return "AF_INET6"
    return None


def _slots(slots: object) -> Tuple[MemberSlot, ...]:
    if isinstance(slots, (str, bytes, bytearray)):
        raise ParseError(f"slots must be a sequence of MemberSlot, got {type(slots).__name__}")
    try:
        items = tuple(slots)  # type: ignore[call-overload]
    except TypeError:
        raise ParseError(f"slots must be a sequence of MemberSlot, got {type(slots).__name__}") from None
    for slot in items:
        if not isinstance(slot, MemberSlot):
            raise ParseError(f"slots must contain MemberSlot objects, got {type(slot).__name__}")
    return items


def _join(terms: Iterable[Tuple[Piece, ...]]) -> Tuple[Piece, ...]:
    pieces: List[Piece] = []
    for term in terms:
        if pieces:
            pieces.extend((_SPACE, Piece(ROLE_OPERATOR, "|"), _SPACE))
        pieces.extend(term)
    return tuple(pieces)


def render_composite(
    slots: Sequence[MemberSlot],
    store_offset: int,
    value: object,
    width: object,
    *,
    host_big_endian: bool = False,
    plausibility: Plausibility = Plausibility.NORMAL,
    os_name: Optional[str] = None,
    symbolic: bool = False,
) -> Optional[Rendering]:
    """Render one wide store that writes several structure members at once.

    Optimizing compilers can merge
    ``sin_family = AF_INET; sin_port = htons(4444);`` into a single 32-bit
    store of ``0x5c110002``.  When the members in ``slots`` exactly tile the
    ``width`` bytes stored at ``store_offset`` (at least two of them) and at
    least one member has a kind that converts, the value is shown member by
    member: ``AF_INET | htons(4444) << 16``.  Members with a zero value and no
    kind are left out; a network member whose value fails the plausibility
    filter rejects the whole rendering.  With ``symbolic``, an ``ipv4`` member
    equal to 0 is shown as ``htonl(INADDR_ANY)`` instead of rejecting it (see
    :func:`render`).

    ``slots`` that is not a sequence of :class:`MemberSlot`, a non-int
    ``store_offset`` or an unknown plausibility level raise
    :class:`ParseError`; a value that is not a ``width``-byte integer gives None.
    """
    items = _slots(slots)
    check_int(store_offset, "store offset")
    level = parse_plausibility(plausibility)
    os_name = os_name_or_none(os_name)
    unsigned = try_unsigned(value, width)
    if unsigned is None:
        return None
    size = int(width)  # type: ignore[call-overload]
    end = store_offset + size
    covered = sorted(
        (slot for slot in items if slot.offset < end and slot.offset + slot.size > store_offset),
        key=lambda slot: (slot.offset, slot.size),
    )
    position = store_offset
    for slot in covered:
        if slot.size <= 0 or slot.offset != position:
            return None
        position += slot.size
    if position != end or len(covered) < 2:
        return None
    order = "big" if host_big_endian else "little"
    data = unsigned.to_bytes(size, order)
    terms: List[Tuple[Piece, ...]] = []
    converted = False
    for slot in covered:
        relative = slot.offset - store_offset
        member_value = int.from_bytes(data[relative:relative + slot.size], order)
        shift = 8 * (size - relative - slot.size if host_big_endian else relative)
        pieces: Optional[Tuple[Piece, ...]] = None
        if slot.kind is not None and slot.kind.describes(slot.size):
            result = _convert(slot.kind, member_value, slot.size, host_big_endian)
            if result is not None:
                pieces = _symbolic(slot.kind, result[0], bool(symbolic))
                if pieces is None:
                    if not passes(slot.kind, result[0], level):
                        return None
                    pieces = _pieces_for(slot.kind, result[0], result[1])
                converted = True
        if pieces is None and slot.family:
            name = family_name(member_value, os_name)
            if name is not None:
                pieces = (Piece(ROLE_NAME, name, member_value, slot.size),)
        if pieces is None:
            if member_value == 0:
                continue
            pieces = (Piece(ROLE_INTEGER, format_number(member_value), member_value, slot.size),)
        if shift:
            pieces += (_SPACE, Piece(ROLE_OPERATOR, "<<"), _SPACE, Piece(ROLE_INTEGER, str(shift), shift, 1))
        terms.append(pieces)
    if not converted:
        return None
    return Rendering(None, _join(terms), unsigned, composite=True)
