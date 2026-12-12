from __future__ import annotations

import pytest

from net_order.core import Kind, ParseError, Plausibility
from net_order.core.plausibility import parse_plausibility, passes


def test_parse_plausibility():
    assert parse_plausibility("normal") is Plausibility.NORMAL
    assert parse_plausibility(" Strict ") is Plausibility.STRICT
    assert parse_plausibility("OFF") is Plausibility.OFF
    assert parse_plausibility(Plausibility.OFF) is Plausibility.OFF
    for bad in ("loose", "", None, 3):
        with pytest.raises(ParseError):
            parse_plausibility(bad)


def test_off_accepts_everything():
    for kind in Kind:
        assert passes(kind, 0, Plausibility.OFF)
        assert passes(kind, 0x5000, Plausibility.OFF)


@pytest.mark.parametrize("kind", list(Kind))
def test_zero_never_passes_when_filtering(kind):
    assert not passes(kind, 0, Plausibility.NORMAL)
    assert not passes(kind, 0, Plausibility.STRICT)


def test_port_filters():
    assert passes(Kind.PORT, 443, Plausibility.NORMAL)
    assert passes(Kind.PORT, 0x5000, Plausibility.NORMAL)
    assert not passes(Kind.PORT, 0x5000, Plausibility.STRICT)
    assert passes(Kind.PORT, 443, Plausibility.STRICT)


def test_ipv4_filters():
    assert passes(Kind.IPV4, 0x0A000005, Plausibility.NORMAL)
    assert not passes(Kind.IPV4, 0x00000005, Plausibility.NORMAL)
    assert not passes(Kind.IPV4, 0xFFFFFFFF, Plausibility.NORMAL)
    assert passes(Kind.IPV4, 0x01000000, Plausibility.NORMAL)
    assert not passes(Kind.IPV4, 0x01000000, Plausibility.STRICT)


def test_generic_kinds_only_reject_zero():
    for kind in (Kind.NET16, Kind.NET32, Kind.NET, Kind.BE16, Kind.BE32, Kind.LE16, Kind.LE32):
        assert passes(kind, 0x100, Plausibility.STRICT)
        assert passes(kind, 0xFFFF, Plausibility.NORMAL)
