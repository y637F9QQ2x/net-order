"""Randomized robustness checks: core parsers raise only ParseError and renderers never raise."""

from __future__ import annotations

import json
import random
import string

import pytest

from net_order.core import (
    Kind,
    MarkSet,
    ParseError,
    Plausibility,
    RenderOptions,
    Target,
    decide,
    describe_bytes,
    format_ipv6,
    parse_name_target,
    render,
    render_composite,
)
from net_order.core.formatting import MemberSlot
from net_order.core.rules import ConstantContext, FieldRef, MemberInfo, StoreSpan
from net_order.core.sockaddr import decode_sockaddr

ITERATIONS = 2500
NAMES = ["sockaddr_in", "SOCKADDR_IN", "in_addr", "in6_addr", "tcphdr", "mine", "*", "", "x" * 300, "a\x00b"]
FIELDS = ["sin_port", "sin_addr", "s_addr", "S_addr", "dest", "port", "sin_family", "__u6_addr32"]
TYPES = ["in_port_t", "in_addr_t", "__be16", "__le32", "uint16_t", "my_port_t", "n_long"]


def _random_text(rng, alphabet=string.printable + "é中​\x00", limit=40):
    return "".join(rng.choice(alphabet) for _ in range(rng.randrange(limit)))


def _random_marks(rng):
    marks = MarkSet()
    for _ in range(rng.randrange(6)):
        kind = rng.choice(list(Kind))
        choice = rng.randrange(3)
        try:
            if choice == 0:
                marks = marks.with_mark(Target.for_field(rng.choice(NAMES), rng.choice(FIELDS)), kind)
            elif choice == 1:
                marks = marks.with_mark(Target.for_type(rng.choice(TYPES)), kind)
            else:
                marks = marks.with_mark(Target.for_constant(rng.randrange(1 << 20), rng.randrange(1 << 16), 2), kind)
        except ParseError:
            continue
    return marks


def test_json_parser_raises_only_parse_error():
    rng = random.Random(0x6061)
    valid = _random_marks(random.Random(1)).with_mark(Target.for_type("t"), Kind.PORT).to_json()
    for _ in range(ITERATIONS):
        mode = rng.randrange(4)
        if mode == 0:
            raw = _random_text(rng, limit=80)
        elif mode == 1:
            data = bytearray(valid.encode("utf-8"))
            for _ in range(rng.randrange(1, 6)):
                data[rng.randrange(len(data))] = rng.randrange(256)
            raw = bytes(data)
        elif mode == 2:
            document = json.loads(valid)
            section = rng.choice(["fields", "types", "addresses", "version"])
            document[section] = rng.choice([None, 1, "x", [], [{}], [{"kind": "port"}], {"a": 1}, [[1, 2]], True])
            raw = json.dumps(document)
        else:
            raw = valid[: rng.randrange(len(valid))]
        try:
            marks = MarkSet.from_json(raw)
        except ParseError:
            continue
        assert isinstance(marks, MarkSet)
        assert MarkSet.from_json(marks.to_json()) == marks


def test_mark_sets_round_trip():
    rng = random.Random(7)
    for _ in range(ITERATIONS // 5):
        marks = _random_marks(rng)
        assert MarkSet.from_json(marks.to_json()) == marks
        assert len(marks.entries()) == len(marks)


def test_name_parser_raises_only_parse_error():
    rng = random.Random(0x6676)
    pieces = ["struct ", "union ", ".", "..", " ", "*", "sockaddr_in", "sin_port", "\t", "\x00", "::"]
    for _ in range(ITERATIONS):
        text = "".join(rng.choice(pieces) for _ in range(rng.randrange(6))) + _random_text(rng, limit=6)
        try:
            target = parse_name_target(text)
        except ParseError:
            continue
        assert target.scope in ("field", "type")
        assert target.label


def _random_context(rng):
    field = None
    span = None
    if rng.random() < 0.6:
        field = FieldRef((rng.choice(NAMES),), rng.choice(FIELDS), rng.randrange(8), rng.choice([0, 1, 2, 4, 16]))
    if rng.random() < 0.3:
        members = tuple(
            MemberInfo(rng.choice(FIELDS), rng.randrange(8), rng.choice([0, 1, 2, 4]), (rng.choice(TYPES),))
            for _ in range(rng.randrange(5))
        )
        span = StoreSpan((rng.choice(NAMES),), rng.randrange(4), members)
    names = tuple(rng.choice(TYPES) for _ in range(rng.randrange(3)))
    return ConstantContext(address=rng.choice([None, rng.randrange(1 << 20)]), type_names=names, field=field, span=span)


def test_decide_never_raises():
    rng = random.Random(0xBB01)
    for _ in range(ITERATIONS):
        width = rng.choice([2, 4, 3, 8])
        value = rng.choice([0, rng.randrange(1 << 16), rng.randrange(1 << 32), -rng.randrange(1 << 15), 1 << 40])
        options = RenderOptions(rng.random() < 0.95, rng.random() < 0.8, rng.choice(list(Plausibility)))
        rendering = decide(value, width, _random_context(rng), _random_marks(rng), options,
                           host_big_endian=rng.random() < 0.3, os_name=rng.choice([None, "linux", "windows", "darwin"]))
        if rendering is not None:
            assert rendering.text and rendering.pieces
            assert rendering.text.count("(") == rendering.text.count(")")


def test_render_matches_byte_semantics():
    rng = random.Random(443)
    for _ in range(ITERATIONS):
        port = rng.randrange(1, 1 << 16)
        memory = port.to_bytes(2, "big")
        for host_big in (False, True):
            loaded = int.from_bytes(memory, "big" if host_big else "little")
            rendering = render(Kind.PORT, loaded, 2, host_big_endian=host_big, plausibility=Plausibility.OFF)
            assert rendering.text == f"htons({port})"
        address = rng.randrange(1 << 32)
        memory = address.to_bytes(4, "big")
        loaded = int.from_bytes(memory, "little")
        rendering = render(Kind.IPV4, loaded, 4, plausibility=Plausibility.OFF)
        assert rendering.logical == address


def test_composite_never_raises():
    rng = random.Random(4444)
    kinds = list(Kind) + [None, None]
    for _ in range(ITERATIONS):
        slots = [
            MemberSlot(rng.choice(FIELDS), rng.randrange(8), rng.choice([0, 1, 2, 4, 8]), rng.choice(kinds),
                       rng.random() < 0.3)
            for _ in range(rng.randrange(5))
        ]
        width = rng.choice([2, 4, 8])
        value = rng.randrange(1 << (8 * width))
        rendering = render_composite(slots, rng.randrange(4), value, width, host_big_endian=rng.random() < 0.5,
                                     plausibility=rng.choice(list(Plausibility)), os_name=rng.choice([None, "linux"]))
        if rendering is not None:
            assert rendering.composite and rendering.kind is None and rendering.text
            assert rendering.logical == value


def test_byte_decoders_raise_only_parse_error():
    rng = random.Random(28)
    for _ in range(ITERATIONS):
        data = bytes(rng.randrange(256) for _ in range(rng.randrange(40)))
        if rng.random() < 0.2:
            data = bytes([rng.choice([2, 10, 23, 30, 16, 28]), rng.choice([0, 2, 30])]) + data
        found = decode_sockaddr(data, host_big_endian=rng.random() < 0.5, os_name=rng.choice([None, "linux", "darwin"]))
        if found is not None:
            assert 0 <= found.port <= 0xFFFF and found.address
        lines = describe_bytes(data, rng.choice([None, rng.randrange(1 << 32)]))
        assert lines and all(isinstance(line, str) for line in lines)
        if len(data) >= 16:
            assert format_ipv6(data[:16])
    for bad in (None, "text", 5, [1, 2]):
        with pytest.raises(ParseError):
            describe_bytes(bad)
