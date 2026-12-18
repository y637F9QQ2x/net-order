"""Argument checks shared by the core modules; every failure is a :class:`ParseError`."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Optional, Tuple

from .errors import ParseError

__all__ = (
    "MAX_DESCRIBED_LENGTH",
    "check_int",
    "check_names",
    "check_optional_int",
    "check_str",
    "describe_value",
    "is_int",
    "os_name_or_none",
)

#: The longest text :func:`describe_value` returns for a value shown by its repr.
MAX_DESCRIBED_LENGTH = 40
#: Ints wider than this are described by their size instead of their digits.
_MAX_DESCRIBED_BITS = 64


def describe_value(value: object) -> str:
    """A short description of ``value`` for an error message, whatever its size.

    Error messages built from caller or stored data must stay small, and
    building them must not fail: ``repr`` of an int with more than 4300
    decimal digits raises ``ValueError``, and the repr of a long string, a
    huge container or an arbitrary object can be megabytes long.  An int
    wider than 64 bits is described by its bit length, ``None``, bools,
    ints and floats by their repr, strings and bytes by the repr of a short
    prefix (at most :data:`MAX_DESCRIBED_LENGTH` characters in all), and
    anything else by its type name.
    """
    if isinstance(value, bool) or value is None:
        return repr(value)
    if isinstance(value, int):
        bits = value.bit_length()
        if bits > _MAX_DESCRIBED_BITS:
            return f"an int of {bits} bits"
        text = int.__repr__(value)
    elif isinstance(value, float):
        text = float.__repr__(value)
    elif isinstance(value, (str, bytes, bytearray)):
        # Slice through the built-in type, so a subclass (a str enum, for example) cannot
        # change what is copied, and only a short prefix is ever copied.
        base = str if isinstance(value, str) else bytes if isinstance(value, bytes) else bytearray
        text = repr(base.__getitem__(value, slice(0, MAX_DESCRIBED_LENGTH)))
    else:
        return type(value).__name__
    if len(text) > MAX_DESCRIBED_LENGTH:
        text = text[:MAX_DESCRIBED_LENGTH - 3] + "..."
    return text


def is_int(value: object) -> bool:
    """True for an ``int`` that is not a ``bool``."""
    return isinstance(value, int) and not isinstance(value, bool)


def check_int(value: object, what: str) -> int:
    """``value`` when it is an ``int`` (not a ``bool``); ParseError otherwise."""
    if not is_int(value):
        raise ParseError(f"{what} must be an int, got {type(value).__name__}")
    return value  # type: ignore[return-value]


def check_optional_int(value: object, what: str) -> Optional[int]:
    """Like :func:`check_int` but also accepts None."""
    return None if value is None else check_int(value, what)


def check_str(value: object, what: str) -> str:
    """``value`` when it is a ``str``; ParseError otherwise."""
    if not isinstance(value, str):
        raise ParseError(f"{what} must be a string, got {type(value).__name__}")
    return value


def check_names(value: object, what: str) -> Tuple[str, ...]:
    """``value`` as a tuple of names: one string, or an iterable of strings."""
    if isinstance(value, str):
        return (value,)
    if isinstance(value, (bytes, bytearray, memoryview, Mapping)):
        raise ParseError(f"{what} must be a string or a sequence of strings, got {type(value).__name__}")
    try:
        names = tuple(value)  # type: ignore[call-overload]
    except TypeError:
        raise ParseError(f"{what} must be a string or a sequence of strings, got {type(value).__name__}") from None
    for name in names:
        if not isinstance(name, str):
            raise ParseError(f"{what} must contain only strings, got {type(name).__name__}")
    return names


def os_name_or_none(os_name: object) -> Optional[str]:
    """An operating system name, or None for anything that is not a string."""
    return os_name if isinstance(os_name, str) else None
