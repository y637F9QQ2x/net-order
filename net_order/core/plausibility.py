"""Plausibility filters: render a converted value only when it looks sane."""

from __future__ import annotations

import enum

from .addresses import is_plausible_ipv4, is_plausible_port
from .checks import is_int
from .errors import ParseError
from .kinds import Kind, parse_kind

__all__ = ("Plausibility", "parse_plausibility", "passes")


class Plausibility(str, enum.Enum):
    """How picky the renderer is about converted values.

    ``normal``: never render 0 (it reads the same in both byte orders), and
    require a port of 1..65535 and an IPv4 address outside ``0.0.0.0/8`` that
    is not ``255.255.255.255``.

    ``strict``: ``normal`` plus: no port that is a multiple of 256 and no IPv4
    address in ``240.0.0.0/4`` or with its last three octets zero; these are
    what a small host-order number turns into when it is byte-swapped.

    ``off``: render every value a rule matches.
    """

    NORMAL = "normal"
    STRICT = "strict"
    OFF = "off"


def parse_plausibility(text: object) -> Plausibility:
    """The :class:`Plausibility` named ``text``; ParseError otherwise."""
    if isinstance(text, Plausibility):
        return text
    if not isinstance(text, str):
        raise ParseError(f"plausibility must be a string, got {type(text).__name__}")
    try:
        return Plausibility(text.strip().lower())
    except ValueError:
        raise ParseError(f"unknown plausibility level {text[:40]!r}") from None


def passes(kind: object, logical: object, level: object) -> bool:
    """Whether the converted value ``logical`` of ``kind`` may be rendered at ``level``.

    ``kind`` and ``level`` may also be given by their string values
    (``"port"``, ``"strict"``); unknown names raise :class:`ParseError`.
    """
    kind = parse_kind(kind)
    level = parse_plausibility(level)
    if not is_int(logical):
        return False
    if level is Plausibility.OFF:
        return True
    if logical == 0:
        return False
    strict = level is Plausibility.STRICT
    if kind is Kind.PORT:
        return is_plausible_port(logical, strict)
    if kind is Kind.IPV4:
        return is_plausible_ipv4(logical, strict)
    return True
