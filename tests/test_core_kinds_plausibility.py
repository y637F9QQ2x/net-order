from __future__ import annotations

import json

import pytest

from net_order.core import KIND_ORDER, Kind, ParseError, Plausibility, kind_choices, kind_from_choice, parse_kind
from net_order.core.plausibility import parse_plausibility, passes


def test_every_kind_is_listed_once_in_ui_order():
    assert list(KIND_ORDER) == list(Kind)
    assert len(set(KIND_ORDER)) == len(KIND_ORDER)
    assert KIND_ORDER[0] is Kind.PORT and KIND_ORDER[-1] is Kind.HOST


@pytest.mark.parametrize(
    "kind, width, big, always",
    [
        (Kind.PORT, 2, True, True),
        (Kind.IPV4, 4, True, True),
        (Kind.NET16, 2, True, True),
        (Kind.NET32, 4, True, True),
        (Kind.NET, 0, True, True),
        (Kind.BE16, 2, True, False),
        (Kind.BE32, 4, True, False),
        (Kind.LE16, 2, False, False),
        (Kind.LE32, 4, False, False),
        (Kind.HOST, 0, None, False),
    ],
)
def test_kind_properties(kind, width, big, always):
    assert kind.width == width
    assert kind.stored_big_endian is big
    assert kind.always_render is always
    assert kind.label and kind.summary


def test_kinds_serialize_as_their_values():
    assert json.dumps([kind.value for kind in Kind]) == (
        '["port", "ipv4", "net16", "net32", "net", "be16", "be32", "le16", "le32", "host"]'
    )
    assert Kind("port") is Kind.PORT


def test_describes():
    assert Kind.NET.describes(2) and Kind.NET.describes(4) and not Kind.NET.describes(8)
    assert Kind.PORT.describes(2) and not Kind.PORT.describes(4)
    assert Kind.IPV4.describes(4) and not Kind.IPV4.describes(2)
    assert not Kind.HOST.describes(0) and not Kind.HOST.describes(2)


def test_parse_kind():
    for kind in Kind:
        assert parse_kind(kind.value) is kind
        assert parse_kind(kind) is kind
    for bad in ("PORT", "htons", "", "x" * 100, None, 1, b"port"):
        with pytest.raises(ParseError):
            parse_kind(bad)


def test_kind_choices_round_trip():
    labels = kind_choices()
    assert len(labels) == len(KIND_ORDER)
    for index, kind in enumerate(KIND_ORDER):
        assert kind_from_choice(index) is kind
        assert labels[index] == kind.label
        labels[index].encode("charmap")  # Binary Ninja's choice widgets need Latin-1 text
    for bad in (-1, len(KIND_ORDER), True, None, "0", 1.0):
        with pytest.raises(ParseError):
            kind_from_choice(bad)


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
