from __future__ import annotations

import pytest

from net_order.core import ParseError
from net_order.core import sockaddr as s

LINUX_IN = bytes.fromhex("020001bb0a000005") + bytes(8)
LINUX_IN6 = bytes.fromhex("0a0001bb00012345") + bytes.fromhex("20010db8000000000000000000000001") + (3).to_bytes(4, "little")
WINDOWS_IN6 = bytes.fromhex("170001bb00000000") + bytes.fromhex("fe800000000000000000000000000001") + bytes(4)
BSD_IN = bytes.fromhex("100201bb7f000001") + bytes(8)
BSD_IN6 = bytes.fromhex("1c1e01bb00000000") + bytes.fromhex("00000000000000000000000000000001") + bytes(4)


@pytest.mark.parametrize(
    "name, os_name",
    [
        ("linux-x86_64", "linux"),
        ("linux-mipsel", "linux"),
        ("android-aarch64", "linux"),
        ("windows-x86_64", "windows"),
        ("windows-kernel-x86_64", "windows"),
        ("efi-windows-x86_64", "windows"),
        ("mac-aarch64", "darwin"),
        ("ios-kernel-aarch64", "darwin"),
        ("freebsd-x86_64", "freebsd"),
        ("openbsd_x86", "openbsd"),
        ("Linux-PPC32", "linux"),
        ("windows", "windows"),
        ("efi-x86_64", None),
        ("decree-x86", None),
        ("linuxish", None),
        ("", None),
        (None, None),
        (5, None),
    ],
)
def test_os_from_platform(name, os_name):
    assert s.os_from_platform(name) == os_name


def test_af_inet6_values():
    assert s.af_inet6_values("linux") == {10}
    assert s.af_inet6_values("windows") == {23}
    assert s.af_inet6_values(None) == {10, 23, 30, 28, 24, 26}
    assert s.af_inet6_values("plan9") == s.af_inet6_values(None)


def test_decode_linux_sockaddr_in():
    found = s.decode_sockaddr(LINUX_IN)
    assert (found.family, found.family_name, found.port, found.address) == (2, "AF_INET", 443, "10.0.0.5")
    assert found.layout == s.LAYOUT_SA_FAMILY and found.struct_name == "sockaddr_in"
    assert found.flowinfo is None and found.scope_id is None
    assert found.describe() == "sockaddr_in (16-bit family): AF_INET (2), port 443, address 10.0.0.5"


def test_decode_sockaddr_in_on_a_big_endian_target():
    data = bytes.fromhex("000201bb0a000005")
    found = s.decode_sockaddr(data, host_big_endian=True)
    assert (found.family, found.port, found.address, found.layout) == (2, 443, "10.0.0.5", s.LAYOUT_SA_FAMILY)


def test_decode_linux_sockaddr_in6():
    found = s.decode_sockaddr(LINUX_IN6, os_name="linux")
    assert found.family_name == "AF_INET6" and found.family == 10 and found.struct_name == "sockaddr_in6"
    assert (found.port, found.address, found.flowinfo, found.scope_id) == (443, "2001:db8::1", 0x12345, 3)
    assert "flow info 0x12345" in found.describe() and "scope id 3" in found.describe()
    assert s.decode_sockaddr(LINUX_IN6) is not None  # unknown OS: every AF_INET6 value is accepted
    assert s.decode_sockaddr(LINUX_IN6, os_name="windows") is None


def test_decode_windows_sockaddr_in6_without_scope():
    found = s.decode_sockaddr(WINDOWS_IN6[:24], os_name="windows")
    assert (found.family, found.address, found.scope_id) == (23, "fe80::1", None)


def test_decode_bsd_layouts():
    found = s.decode_sockaddr(BSD_IN, os_name="darwin")
    assert (found.layout, found.port, found.address) == (s.LAYOUT_BSD, 443, "127.0.0.1")
    found = s.decode_sockaddr(BSD_IN)  # unknown OS: the 16-bit family 0x0210 is no family, the BSD one is
    assert found.layout == s.LAYOUT_BSD
    found6 = s.decode_sockaddr(BSD_IN6, os_name="darwin")
    assert (found6.family, found6.address, found6.layout) == (30, "::1", s.LAYOUT_BSD)


def test_bsd_layout_checks_sin_len():
    bad_len = bytes.fromhex("050201bb7f000001")
    assert s.decode_sockaddr(bad_len, os_name="darwin") is None
    zero_len = bytes.fromhex("000201bb7f000001")
    assert s.decode_sockaddr(zero_len, os_name="freebsd").layout == s.LAYOUT_BSD


def test_decode_misses():
    assert s.decode_sockaddr(b"") is None
    assert s.decode_sockaddr(LINUX_IN[:7]) is None
    assert s.decode_sockaddr(bytes.fromhex("0b0001bb0a000005")) is None
    assert s.decode_sockaddr(LINUX_IN6[:20], os_name="linux") is None  # too short for sockaddr_in6
    with pytest.raises(ParseError):
        s.decode_sockaddr("02 00 01 bb")


def test_describe_bytes_with_sockaddr():
    lines = s.describe_bytes(LINUX_IN, 0x404000, os_name="linux")
    assert lines[0] == "Bytes at 0x404000: 02 00 01 bb 0a 00 00 05 00 00 00 00 00 00 00 00"
    assert lines[1].startswith("sockaddr_in (16-bit family): AF_INET (2), port 443")
    assert "  port (2 bytes): 512" in lines
    assert "  IPv4 address (4 bytes): 2.0.1.187" in lines
    assert "  IPv6 address (16 bytes): 200:1bb:a00:5::" in lines


def test_describe_bytes_at_a_field():
    lines = s.describe_bytes(bytes.fromhex("01bb0a000005"))
    assert lines[0] == "Bytes: 01 bb 0a 00 00 05"
    assert lines[1] == "No sockaddr_in or sockaddr_in6 family value starts here."
    assert "  port (2 bytes): 443" in lines and "  IPv4 address (4 bytes): 1.187.10.0" in lines
    assert not any("IPv6" in line for line in lines)


def test_describe_bytes_edge_cases():
    assert s.describe_bytes(b"", 0x10) == ["No readable bytes at 0x10."]
    assert s.describe_bytes(b"", True) == ["No readable bytes."]
    one = s.describe_bytes(b"\x7f")
    assert one[-1] == "  (fewer than 2 bytes are readable)"
    long = s.describe_bytes(bytes(100))
    assert long[0] == "Bytes: " + " ".join(["00"] * s.MAX_DECODE_BYTES)
    with pytest.raises(ParseError):
        s.describe_bytes(None)


def test_describe_bytes_adds_sanity_notes_after_the_sockaddr_line():
    clean = s.describe_bytes(LINUX_IN, os_name="linux")
    assert not any(line.startswith("Note:") for line in clean)
    dirty = bytes.fromhex("02000000ffffffff0102030405060708")
    lines = s.describe_bytes(dirty, 0x10, os_name="linux")
    assert lines[1].startswith("sockaddr_in (16-bit family): AF_INET (2), port 0, address 255.255.255.255")
    assert lines[2:5] == [
        "Note: sin_zero (bytes 8 to 15) is not zero, so this is probably not a sockaddr_in.",
        "Note: port 0 is not a usable destination port.",
        "Note: address 255.255.255.255 is INADDR_BROADCAST (or INADDR_NONE), not a single host.",
    ]
    assert lines[5] == "Read as network-order values:"
    assert len(lines) <= 10


def test_sanity_notes_for_each_address_and_short_data():
    bind_any = bytes.fromhex("0200115c00000000") + bytes(8)
    found = s.decode_sockaddr(bind_any)
    assert s.sanity_notes(found, bind_any) == [
        "Note: address 0.0.0.0 is INADDR_ANY (any local address), not a remote host."]
    zero_net = bytes.fromhex("0200115c00010203")
    assert s.sanity_notes(s.decode_sockaddr(zero_net), zero_net) == [
        "Note: address 0.1.2.3 is in 0.0.0.0/8, which is not a valid destination."]
    short = bytes.fromhex("0200115c0a00000501")  # 9 bytes: sin_zero is not all there, so it is not judged
    assert s.sanity_notes(s.decode_sockaddr(short), short) == []
    assert s.describe_bytes(short)[2] == "Read as network-order values:"
    six = LINUX_IN6[:2] + bytes(2) + LINUX_IN6[4:]
    assert s.sanity_notes(s.decode_sockaddr(six, os_name="linux"), six) == [
        "Note: port 0 is not a usable destination port."]
    with pytest.raises(ParseError):
        s.sanity_notes(s.decode_sockaddr(LINUX_IN), "text")
    with pytest.raises(ParseError):
        s.sanity_notes(None, LINUX_IN)
