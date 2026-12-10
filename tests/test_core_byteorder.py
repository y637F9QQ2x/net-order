from __future__ import annotations

import random
import struct

import pytest

from net_order.core import ParseError
from net_order.core import byteorder as b


@pytest.mark.parametrize("width, expected", [(2, 0xFFFF), (4, 0xFFFFFFFF), (8, (1 << 64) - 1)])
def test_mask(width, expected):
    assert b.mask(width) == expected


@pytest.mark.parametrize("width", [0, 1, 3, 16, -2, 2.0, True, "2", None])
def test_unsupported_widths(width):
    with pytest.raises(ParseError):
        b.mask(width)
    with pytest.raises(ParseError):
        b.to_unsigned(1, width)
    assert b.try_unsigned(1, width) is None


@pytest.mark.parametrize(
    "value, width, expected",
    [
        (0xBB01, 2, 0xBB01),
        (-17663, 2, 0xBB01),
        (-1, 2, 0xFFFF),
        (-(1 << 15), 2, 0x8000),
        (0, 4, 0),
        (-1, 4, 0xFFFFFFFF),
        (0x0500000A, 4, 0x0500000A),
        (-(1 << 63), 8, 1 << 63),
    ],
)
def test_to_unsigned_accepts_signed_and_unsigned(value, width, expected):
    assert b.to_unsigned(value, width) == expected
    assert b.try_unsigned(value, width) == expected


@pytest.mark.parametrize("value, width", [(0x10000, 2), (-(1 << 15) - 1, 2), (1 << 32, 4), (1 << 64, 8)])
def test_to_unsigned_rejects_out_of_range(value, width):
    with pytest.raises(ParseError):
        b.to_unsigned(value, width)
    assert b.try_unsigned(value, width) is None


@pytest.mark.parametrize("value", [True, False, 1.0, "1", None, b"\x01", [1]])
def test_to_unsigned_rejects_non_integers(value):
    with pytest.raises(ParseError):
        b.to_unsigned(value, 4)


def test_known_swaps():
    assert b.bswap16(0xBB01) == 0x01BB == 443
    assert b.bswap16(0x5000) == 80
    assert b.bswap32(0x0500000A) == 0x0A000005
    assert b.bswap32(0x0100007F) == 0x7F000001
    assert b.bswap64(0x0102030405060708) == 0x0807060504030201
    assert b.bswap(-17663, 2) == 443


def test_swaps_match_struct_and_are_involutions():
    rng = random.Random(0x6061)
    for _ in range(2000):
        for width, fmt in ((2, "H"), (4, "I"), (8, "Q")):
            value = rng.randrange(1 << (8 * width))
            swapped = b.bswap(value, width)
            assert swapped == struct.unpack(">" + fmt, struct.pack("<" + fmt, value))[0]
            assert b.bswap(swapped, width) == value


def test_stored_to_logical_depends_on_both_orders():
    # little-endian host reading a big-endian field: swap
    assert b.stored_to_logical(0xBB01, 2, stored_big_endian=True, host_big_endian=False) == 443
    # big-endian host reading a big-endian field: as is
    assert b.stored_to_logical(0x01BB, 2, stored_big_endian=True, host_big_endian=True) == 443
    # big-endian host reading a little-endian field: swap
    assert b.stored_to_logical(0xBB01, 2, stored_big_endian=False, host_big_endian=True) == 443
    # little-endian host reading a little-endian field: as is
    assert b.stored_to_logical(443, 2, stored_big_endian=False, host_big_endian=False) == 443


def test_stored_to_logical_matches_memory_semantics():
    rng = random.Random(6676)
    for _ in range(1000):
        for width in (2, 4, 8):
            logical = rng.randrange(1 << (8 * width))
            memory = logical.to_bytes(width, "big")  # network order in memory
            for host_big in (False, True):
                loaded = int.from_bytes(memory, "big" if host_big else "little")
                assert b.stored_to_logical(loaded, width, stored_big_endian=True, host_big_endian=host_big) == logical


def test_c_helpers():
    assert b.htons(0xBB01) == 443 == b.ntohs(0xBB01)
    assert b.htons(443, host_big_endian=True) == 443
    assert b.htonl(0x0500000A) == 0x0A000005 == b.ntohl(0x0500000A)
    assert b.htonl(0x0A000005, host_big_endian=True) == 0x0A000005
    assert b.ntohs(b.htons(8080)) == 8080
    with pytest.raises(ParseError):
        b.htons(0x10000)
    with pytest.raises(ParseError):
        b.htonl(1 << 32)
