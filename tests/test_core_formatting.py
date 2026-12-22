from __future__ import annotations

import pytest

from net_order.core import Kind, Plausibility
from net_order.core import formatting as f
from net_order.core.formatting import MemberSlot

LE = {"host_big_endian": False}
BE = {"host_big_endian": True}


def roles(rendering):
    return [piece.role for piece in rendering.pieces]


@pytest.mark.parametrize(
    "value, decimal, text", [(443, True, "443"), (443, False, "0x1bb"), (9, False, "9"), (10, False, "0xa"), (0, False, "0")]
)
def test_format_number(value, decimal, text):
    assert f.format_number(value, decimal) == text


# --------------------------------------------------------------------------- convert


def test_convert_network_kinds_swap_on_little_endian_only():
    assert f.convert(Kind.PORT, 0xBB01, 2, **LE) == 443
    assert f.convert(Kind.PORT, 0x01BB, 2, **BE) == 443
    assert f.convert(Kind.NET32, 0x0100007F, 4, **LE) == 0x7F000001
    assert f.convert(Kind.IPV4, 0x0A000005, 4, **BE) == 0x0A000005


def test_convert_explicit_order_kinds_apply_only_on_a_mismatch():
    assert f.convert(Kind.BE16, 0x0008, 2, **LE) == 0x0800
    assert f.convert(Kind.BE16, 0x0800, 2, **BE) is None
    assert f.convert(Kind.BE32, 0x0100007F, 4, **LE) == 0x7F000001
    assert f.convert(Kind.LE16, 0x3412, 2, **BE) == 0x1234
    assert f.convert(Kind.LE16, 0x1234, 2, **LE) is None
    assert f.convert(Kind.LE32, 0x78563412, 4, **BE) == 0x12345678


def test_convert_net_follows_the_constant_size():
    assert f.convert(Kind.NET, 0x0120, 2, **LE) == 0x2001
    assert f.convert(Kind.NET, 0xB80D0120, 4, **LE) == 0x20010DB8
    assert f.convert(Kind.NET, 0x20010DB8, 4, **BE) == 0x20010DB8
    assert f.convert(Kind.NET, 0x0120, 8, **LE) is None


def test_convert_width_rules():
    assert f.convert(Kind.PORT, 0xBB01, 4, **LE) == 443  # an int argument holding a 16-bit port
    assert f.convert(Kind.PORT, 0x1BB01, 4, **LE) is None  # does not fit in 16 bits
    assert f.convert(Kind.IPV4, 0xBB01, 2, **LE) is None
    assert f.convert(Kind.NET16, 0xBB01, 8, **LE) is None
    assert f.convert(Kind.HOST, 0xBB01, 2, **LE) is None
    assert f.convert(Kind.PORT, -17663, 2, **LE) == 443
    assert f.convert(Kind.PORT, 1 << 20, 2, **LE) is None
    assert f.convert(Kind.PORT, "0xbb01", 2, **LE) is None


# --------------------------------------------------------------------------- render


def test_render_port():
    rendering = f.render(Kind.PORT, 0xBB01, 2)
    assert rendering.text == "htons(443)"
    assert rendering.kind is Kind.PORT and rendering.logical == 443 and not rendering.composite
    assert roles(rendering) == [f.ROLE_NAME, f.ROLE_OPEN, f.ROLE_INTEGER, f.ROLE_CLOSE]
    integer = rendering.pieces[2]
    assert (integer.value, integer.size) == (443, 2)


def test_render_ipv4():
    rendering = f.render(Kind.IPV4, 0x0500000A, 4)
    assert rendering.text == 'inet_addr("10.0.0.5")'
    assert roles(rendering) == [f.ROLE_NAME, f.ROLE_OPEN, f.ROLE_STRING, f.ROLE_CLOSE]
    assert f.render(Kind.IPV4, 0x0A000005, 4, **BE).text == 'inet_addr("10.0.0.5")'


@pytest.mark.parametrize(
    "kind, value, width, host, text",
    [
        (Kind.NET16, 0x0008, 2, LE, "htons(0x800)"),
        (Kind.NET16, 0x0800, 2, BE, "htons(0x800)"),
        (Kind.NET32, 0x0100007F, 4, LE, "htonl(0x7f000001)"),
        (Kind.BE16, 0x0008, 2, LE, "htons(0x800)"),
        (Kind.BE32, 0x01000000, 4, LE, "htonl(1)"),
        (Kind.LE16, 0x3412, 2, BE, "__builtin_bswap16(0x1234)"),
        (Kind.LE32, 0x78563412, 4, BE, "__builtin_bswap32(0x12345678)"),
        (Kind.PORT, 0x01BB, 2, BE, "htons(443)"),
        (Kind.NET, 0x0120, 2, LE, "htons(0x2001)"),
        (Kind.NET, 0xB80D0120, 4, LE, "htonl(0x20010db8)"),
        (Kind.NET, 0x20010DB8, 4, BE, "htonl(0x20010db8)"),
    ],
)
def test_render_generic_kinds(kind, value, width, host, text):
    assert f.render(kind, value, width, **host).text == text


def test_render_respects_plausibility():
    assert f.render(Kind.PORT, 0, 2) is None
    assert f.render(Kind.PORT, 0, 2, plausibility=Plausibility.OFF).text == "htons(0)"
    assert f.render(Kind.PORT, 0x0050, 2).text == "htons(20480)"
    assert f.render(Kind.PORT, 0x0050, 2, plausibility=Plausibility.STRICT) is None
    assert f.render(Kind.IPV4, 0x01000000, 4) is None  # 0.0.0.1
    assert f.render(Kind.IPV4, 0xFFFFFFFF, 4) is None
    assert f.render(Kind.BE16, 0x0800, 2, **BE) is None
    assert f.render(Kind.HOST, 0xBB01, 2) is None


def test_single_renderings_never_need_parentheses():
    rendering = f.render(Kind.PORT, 0xBB01, 2)
    for precedence in range(20):
        assert not rendering.needs_parentheses(precedence)


# --------------------------------------------------------------------------- composite

SOCKADDR_IN = [
    MemberSlot("sin_family", 0, 2, None, family=True),
    MemberSlot("sin_port", 2, 2, Kind.PORT),
    MemberSlot("sin_addr", 4, 4, Kind.IPV4),
    MemberSlot("sin_zero", 8, 8),
]
BSD_SOCKADDR_IN = [
    MemberSlot("sin_len", 0, 1),
    MemberSlot("sin_family", 1, 1, None, family=True),
    MemberSlot("sin_port", 2, 2, Kind.PORT),
    MemberSlot("sin_addr", 4, 4, Kind.IPV4),
]


def test_family_names():
    assert f.family_name(2) == "AF_INET"
    assert f.family_name(10, "linux") == "AF_INET6"
    assert f.family_name(23, "windows") == "AF_INET6"
    assert f.family_name(30, "darwin") == "AF_INET6"
    assert f.family_name(10, "windows") is None
    assert f.family_name(10) is None


def test_composite_head_store_little_endian():
    rendering = f.render_composite(SOCKADDR_IN, 0, 0x5C110002, 4, **LE)
    assert rendering.text == "AF_INET | htons(4444) << 16"
    assert rendering.composite and rendering.kind is None and rendering.logical == 0x5C110002
    assert rendering.needs_parentheses(8) and not rendering.needs_parentheses(1)
    assert not rendering.needs_parentheses(5)
    assert rendering.needs_parentheses("not a precedence")


def test_composite_head_store_big_endian():
    assert f.render_composite(SOCKADDR_IN, 0, 0x0002115C, 4, **BE).text == "AF_INET << 16 | htons(4444)"


def test_composite_eight_byte_store():
    value = int.from_bytes(bytes.fromhex("0200115c0a000005"), "little")
    assert f.render_composite(SOCKADDR_IN, 0, value, 8, **LE).text == (
        'AF_INET | htons(4444) << 16 | inet_addr("10.0.0.5") << 32'
    )


def test_composite_bsd_layout():
    value = int.from_bytes(bytes([16, 2, 0x11, 0x5C]), "little")
    assert f.render_composite(BSD_SOCKADDR_IN, 0, value, 4, **LE).text == "0x10 | AF_INET << 8 | htons(4444) << 16"


def test_composite_ipv6_family_needs_the_os():
    slots = [MemberSlot("sin6_family", 0, 2, None, family=True), MemberSlot("sin6_port", 2, 2, Kind.PORT)]
    value = int.from_bytes(bytes([10, 0, 0x01, 0xBB]), "little")
    assert f.render_composite(slots, 0, value, 4, os_name="linux").text == "AF_INET6 | htons(443) << 16"
    assert f.render_composite(slots, 0, value, 4).text == "0xa | htons(443) << 16"


def test_composite_with_size_following_members():
    slots = [MemberSlot("hi", 0, 2, Kind.NET), MemberSlot("lo", 2, 2, Kind.NET)]
    value = int.from_bytes(bytes.fromhex("20010db8"), "little")
    assert f.render_composite(slots, 0, value, 4).text == "htons(0x2001) | htons(0xdb8) << 16"
    wide = [MemberSlot("a", 0, 4, Kind.NET), MemberSlot("b", 4, 4)]
    assert f.render_composite(wide, 0, int.from_bytes(bytes.fromhex("0a00000501000000"), "little"), 8).text == (
        "htonl(0xa000005) | 1 << 32"
    )


def test_composite_drops_zero_members_without_a_kind():
    slots = [MemberSlot("pad", 0, 2), MemberSlot("port", 2, 2, Kind.PORT)]
    assert f.render_composite(slots, 0, 0xBB010000, 4).text == "htons(443) << 16"


def test_composite_needs_a_converting_member():
    slots = [MemberSlot("a", 0, 2), MemberSlot("b", 2, 2)]
    assert f.render_composite(slots, 0, 0x12345678, 4) is None
    host = [MemberSlot("a", 0, 2), MemberSlot("b", 2, 2, Kind.HOST)]
    assert f.render_composite(host, 0, 0x12345678, 4) is None
    same_order = [MemberSlot("a", 0, 2), MemberSlot("b", 2, 2, Kind.BE16)]
    assert f.render_composite(same_order, 0, 0x12345678, 4, **BE) is None
    mismatched = [MemberSlot("a", 0, 2), MemberSlot("b", 2, 2, Kind.IPV4)]
    assert f.render_composite(mismatched, 0, 0x12345678, 4) is None


def test_composite_rejects_implausible_network_members():
    assert f.render_composite(SOCKADDR_IN, 0, 0x00000002, 4) is None  # port 0
    assert f.render_composite(SOCKADDR_IN, 0, 0x00000002, 4, plausibility=Plausibility.OFF).text == (
        "AF_INET | htons(0) << 16"
    )


def test_composite_requires_an_exact_tiling():
    assert f.render_composite(SOCKADDR_IN, 1, 0x5C110002, 4) is None  # starts inside a member
    assert f.render_composite(SOCKADDR_IN, 2, 0x5C110002, 2) is None  # a single member
    assert f.render_composite(SOCKADDR_IN, 0, 0x5C110002, 2) is None
    gap = [MemberSlot("a", 0, 1), MemberSlot("port", 2, 2, Kind.PORT)]
    assert f.render_composite(gap, 0, 0x5C110002, 4) is None
    overlap = [MemberSlot("a", 0, 4), MemberSlot("port", 2, 2, Kind.PORT)]
    assert f.render_composite(overlap, 0, 0x5C110002, 4) is None
    short = [MemberSlot("a", 0, 2), MemberSlot("port", 2, 1, Kind.PORT)]
    assert f.render_composite(short, 0, 0x5C110002, 4) is None
    empty = [MemberSlot("a", 0, 2), MemberSlot("zero", 2, 0), MemberSlot("port", 2, 2, Kind.PORT)]
    assert f.render_composite(empty, 0, 0x5C110002, 4) is None


def test_composite_rejects_bad_values():
    assert f.render_composite(SOCKADDR_IN, 0, 1 << 40, 4) is None
    assert f.render_composite(SOCKADDR_IN, 0, 0x5C110002, 3) is None
    assert f.render_composite(SOCKADDR_IN, 0, "0x5c110002", 4) is None
    assert f.render_composite([], 0, 0x5C110002, 4) is None


def test_symbolic_inaddr_any_is_opt_in():
    rendering = f.render(Kind.IPV4, 0, 4, symbolic=True)
    assert rendering.text == "htonl(INADDR_ANY)" and rendering.logical == 0 and rendering.kind is Kind.IPV4
    assert [piece.role for piece in rendering.pieces] == [f.ROLE_NAME, f.ROLE_OPEN, f.ROLE_NAME, f.ROLE_CLOSE]
    assert f.render(Kind.IPV4, 0, 4, symbolic=True, plausibility=Plausibility.OFF).text == "htonl(INADDR_ANY)"
    assert f.render(Kind.IPV4, 0, 4) is None
    assert f.render(Kind.IPV4, 0, 4, plausibility=Plausibility.OFF).text == 'inet_addr("0.0.0.0")'
    assert f.render(Kind.NET32, 0, 4, symbolic=True) is None
    assert f.render(Kind.IPV4, 0xFFFFFFFF, 4, symbolic=True) is None
    assert f.render(Kind.IPV4, 0x0500000A, 4, symbolic=True).text == 'inet_addr("10.0.0.5")'


def test_symbolic_inaddr_any_in_a_composite():
    value = int.from_bytes(bytes.fromhex("0200115c00000000"), "little")
    assert f.render_composite(SOCKADDR_IN[:3], 0, value, 8, **LE) is None
    assert f.render_composite(SOCKADDR_IN[:3], 0, value, 8, symbolic=True, **LE).text == (
        "AF_INET | htons(4444) << 16 | htonl(INADDR_ANY) << 32"
    )
    big = int.from_bytes(bytes.fromhex("0002115c00000000"), "big")
    assert f.render_composite(SOCKADDR_IN[:3], 0, big, 8, symbolic=True, **BE).text == (
        "AF_INET << 48 | htons(4444) << 32 | htonl(INADDR_ANY)"
    )
    port_zero = int.from_bytes(bytes.fromhex("0200000000000000"), "little")
    assert f.render_composite(SOCKADDR_IN[:3], 0, port_zero, 8, symbolic=True, **LE) is None  # port 0 still rejects
