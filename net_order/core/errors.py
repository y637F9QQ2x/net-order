"""The single error type raised by the Network Order core."""

from __future__ import annotations

__all__ = ("ParseError",)


class ParseError(ValueError):
    """Malformed input: stored marks, user-typed names or out-of-range values.

    Core functions raise only this exception type for bad input.  They never
    leak ``KeyError``, ``IndexError``, ``json.JSONDecodeError``,
    ``RecursionError`` or ``UnicodeError`` to callers.
    """
