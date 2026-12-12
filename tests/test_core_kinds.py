from __future__ import annotations

import json

import pytest

from net_order.core import KIND_ORDER, Kind, ParseError, kind_choices, kind_from_choice, parse_kind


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
