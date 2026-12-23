"""The renderer's decision: what, if anything, a constant should look like."""

from __future__ import annotations

from typing import List, Optional

from .byteorder import try_unsigned
from .checks import os_name_or_none
from .config import RenderOptions
from .errors import ParseError
from .formatting import MemberSlot, Rendering, render, render_composite
from .kinds import Kind
from .marks import MarkSet
from .rules import (
    FAMILY_FIELDS,
    ConstantContext,
    StoreSpan,
    _check_marks,
    canonical_struct_names,
    inaddr_any_applies,
    member_kind,
    resolve_kind,
)

__all__ = ("decide", "member_slots")


def member_slots(span: StoreSpan, marks: MarkSet, *, builtin_rules: bool = True) -> List[MemberSlot]:
    """The members of ``span`` with the kind each one resolves to."""
    if not isinstance(span, StoreSpan):
        raise ParseError(f"span must be a StoreSpan, got {type(span).__name__}")
    _check_marks(marks)
    names = canonical_struct_names(span.struct_names)
    return [
        MemberSlot(
            member.name,
            member.offset,
            member.size,
            member_kind(names, member, marks, builtin_rules=builtin_rules),
            member.name in FAMILY_FIELDS,
        )
        for member in span.members
    ]


def _inaddr_any(context: ConstantContext, width: int) -> bool:
    """Whether an ``ipv4`` 0 in ``context`` may be shown as ``htonl(INADDR_ANY)`` (not in a netmask or route)."""
    field = context.field
    if field is not None and not inaddr_any_applies(field.struct_names, field.field_name, ()):
        return False
    span = context.span
    if span is not None:
        end = span.offset + width
        for member in span.members:
            if member.offset < end and member.offset + member.size > span.offset and not inaddr_any_applies(
                    span.struct_names, member.name, member.type_names):
                return False
    return inaddr_any_applies((), None, context.type_names)


def decide(
    value: object,
    width: object,
    context: ConstantContext,
    marks: MarkSet,
    options: RenderOptions = RenderOptions(),
    *,
    host_big_endian: bool = False,
    os_name: Optional[str] = None,
) -> Optional[Rendering]:
    """Render a ``width``-byte constant ``value`` that appears in ``context``, or return None.

    A mark on the constant itself wins.  Otherwise a store that is wider than
    the field it starts at (a merged store of several members) is rendered
    member by member, and anything else goes through :func:`resolve_kind`.
    An ``ipv4`` value of 0 is shown as ``htonl(INADDR_ANY)``, also as a
    member of a merged store, except in a netmask or route destination
    (:func:`inaddr_any_applies`).

    A value that is not a ``width``-byte integer gives None; a ``context``,
    ``marks`` or ``options`` of the wrong type raises :class:`ParseError`.
    """
    if not isinstance(context, ConstantContext):
        raise ParseError(f"context must be a ConstantContext, got {type(context).__name__}")
    _check_marks(marks)
    if not isinstance(options, RenderOptions):
        raise ParseError(f"options must be RenderOptions, got {type(options).__name__}")
    if not options.enabled:
        return None
    unsigned = try_unsigned(value, width)
    if unsigned is None:
        return None
    host_big_endian = bool(host_big_endian)
    symbolic = _inaddr_any(context, int(width))  # type: ignore[call-overload]
    if context.address is not None:
        kind = marks.address_kind(context.address, unsigned)
        if kind is not None:
            if kind is Kind.HOST:
                return None
            return render(kind, unsigned, width, host_big_endian=host_big_endian, plausibility=options.plausibility,
                          symbolic=symbolic)
    field = context.field
    span = context.span
    if span is not None and field is not None and 0 < field.field_size < int(width):  # type: ignore[call-overload]
        return render_composite(
            member_slots(span, marks, builtin_rules=options.builtin_rules),
            span.offset,
            unsigned,
            width,
            host_big_endian=host_big_endian,
            plausibility=options.plausibility,
            os_name=os_name_or_none(os_name),
            symbolic=symbolic,
        )
    kind = resolve_kind(context, unsigned, marks, builtin_rules=options.builtin_rules)
    if kind is None or kind is Kind.HOST:
        return None
    return render(kind, unsigned, width, host_big_endian=host_big_endian, plausibility=options.plausibility,
                  symbolic=symbolic)
