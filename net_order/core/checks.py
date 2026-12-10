"""Argument checks shared by the core modules; every failure is a :class:`ParseError`."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Optional, Tuple

from .errors import ParseError

__all__ = ["check_int", "check_names", "check_optional_int", "check_str", "is_int", "os_name_or_none"]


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
