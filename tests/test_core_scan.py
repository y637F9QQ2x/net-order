from __future__ import annotations

import socket
import struct

import pytest

from net_order.core import FoundSockaddr, ParseError, find_sockaddrs, scan_lines
from net_order.core import scan as sc

C2 = struct.pack("<H", 2) + struct.pack("!H", 4444) + socket.inet_aton("10.0.0.5") + bytes(8)
C2_BE = struct.pack(">H", 2) + struct.pack("!H", 4444) + socket.inet_aton("10.0.0.5") + bytes(8)
BSD_C2 = bytes([16, 2]) + struct.pack("!H", 443) + socket.inet_aton("192.168.1.1") + bytes(8)
V6 = (struct.pack("<H", 10) + struct.pack("!H", 8443) + bytes(4) + socket.inet_pton(socket.AF_INET6, "2001:db8::1")
      + struct.pack("<I", 0))


def addresses(found):
    return [(item.address, item.sockaddr.port, item.sockaddr.address, item.size) for item in found]


def test_family_prefixes_follow_the_target():
    assert sc.family_prefixes(os_name="linux") == {b"\x02\x00", b"\x0a\x00"}
    assert sc.family_prefixes(host_big_endian=True, os_name="windows") == {b"\x00\x02", b"\x00\x17"}
    darwin = sc.family_prefixes(os_name="darwin")
    assert {b"\x10\x02", b"\x00\x02", b"\x1c\x1e", b"\x00\x1e", b"\x02\x00", b"\x1e\x00"} == darwin
    unknown = sc.family_prefixes()
    assert b"\x10\x02" in unknown and b"\x17\x00" in unknown and b"\x0a\x00" in unknown


def test_finds_a_sockaddr_in_inside_data():
    data = b"\xcc" * 13 + C2 + b"\x02\x00junk" + b"\xff" * 20  # the second family value has a nonzero sin_zero
    found, truncated = find_sockaddrs(data, 0x404000, os_name="linux")
    assert not truncated
    assert addresses(found) == [(0x404000 + 13, 4444, "10.0.0.5", 16)]
    assert isinstance(found[0], FoundSockaddr) and found[0].sockaddr.family_name == "AF_INET"


def test_finds_big_endian_bsd_and_ipv6_layouts():
    found, _ = find_sockaddrs(b"\x00" * 3 + C2_BE, host_big_endian=True, os_name="linux")
    assert addresses(found) == [(3, 4444, "10.0.0.5", 16)]
    assert find_sockaddrs(C2_BE, os_name="linux") == ([], False)  # read as little-endian, the family is 512
    found, _ = find_sockaddrs(b"\xff" + BSD_C2, os_name="freebsd")
    assert addresses(found) == [(1, 443, "192.168.1.1", 16)]
    assert found[0].sockaddr.layout == "BSD sin_len + 8-bit family"
    assert find_sockaddrs(b"\xff" + BSD_C2, os_name="linux") == ([], False)  # no sin_len layout on Linux
    found, _ = find_sockaddrs(V6 + b"\x01" * 4, os_name="linux")
    assert addresses(found) == [(0, 8443, "2001:db8::1", 28)]
    found, _ = find_sockaddrs(V6[:24], os_name="linux")
    assert addresses(found) == [(0, 8443, "2001:db8::1", 24)]


def test_rejects_what_speaks_against_a_socket_address():
    def variant(port=4444, address="10.0.0.5", zero=bytes(8)):
        return struct.pack("<H", 2) + struct.pack("!H", port) + socket.inet_aton(address) + zero

    for data in (variant(zero=b"\x01" + bytes(7)), variant(port=0), variant(address="0.0.0.0"),
                 variant(address="0.1.2.3"), variant(address="255.255.255.255"), variant()[:15]):
        assert find_sockaddrs(data, os_name="linux") == ([], False), data.hex()
    flow = bytearray(V6)
    flow[4] = 1
    unspecified = V6[:8] + bytes(16) + V6[24:]
    port_zero = V6[:2] + bytes(2) + V6[4:]
    for data in (bytes(flow), unspecified, port_zero):
        assert find_sockaddrs(data, os_name="linux") == ([], False)


def test_results_do_not_overlap_and_respect_the_limit():
    data = C2 + C2 + b"\x00" + C2
    found, truncated = find_sockaddrs(data, 0x1000, os_name="linux")
    assert [item.address for item in found] == [0x1000, 0x1010, 0x1021] and not truncated
    found, truncated = find_sockaddrs(data, 0x1000, os_name="linux", limit=2)
    assert [item.address for item in found] == [0x1000, 0x1010] and truncated
    assert find_sockaddrs(data, os_name="linux", limit=0) == ([], True)
    assert find_sockaddrs(data, os_name="linux", limit=3)[1] is False


def test_end_limits_the_starts_but_not_the_bytes_read():
    data = bytes(10) + C2
    assert addresses(find_sockaddrs(data, end=11, os_name="linux")[0]) == [(10, 4444, "10.0.0.5", 16)]
    assert find_sockaddrs(data, end=10, os_name="linux") == ([], False)
    assert find_sockaddrs(data, end=10_000, os_name="linux")[0][0].address == 10
    assert find_sockaddrs(b"", os_name="linux") == ([], False)


def test_many_candidates_stay_bounded():
    noise = b"\x02\x00" * 5000  # every other offset starts with the family value
    found, truncated = find_sockaddrs(noise + C2, os_name="linux")
    assert [item.address for item in found] == [len(noise)] and not truncated


@pytest.mark.parametrize("call", [
    lambda: find_sockaddrs("02 00"),
    lambda: find_sockaddrs(None),
    lambda: find_sockaddrs(C2, -1),
    lambda: find_sockaddrs(C2, "0"),
    lambda: find_sockaddrs(C2, limit=-1),
    lambda: find_sockaddrs(C2, limit=True),
    lambda: find_sockaddrs(C2, end=-1),
    lambda: find_sockaddrs(C2, end=1.5),
])
def test_bad_arguments_raise_parse_error(call):
    with pytest.raises(ParseError):
        call()


def test_scan_lines():
    found, _ = find_sockaddrs(b"\xcc" + C2, 0x404000, os_name="linux")
    lines = scan_lines(found, scanned=17)
    assert lines[0] == "Found 1 embedded socket address(es) in 17 byte(s) of readable non-code segments."
    assert lines[1] == "0x404001: sockaddr_in (16-bit family): AF_INET (2), port 4444, address 10.0.0.5"
    capped = scan_lines(found, truncated=True, scanned=17)
    assert capped[0].startswith("Found at least 1 ") and "The list stops at 1; more may exist." in capped[0]
    cancelled = scan_lines([], cancelled=True, truncated=True)
    assert cancelled == ["Found at least 0 embedded socket address(es) in 0 byte(s) of readable non-code segments. "
                         "The scan was cancelled before the end."]
    assert scan_lines(()) == ["Found 0 embedded socket address(es) in 0 byte(s) of readable non-code segments."]
    for bad in ("text", b"x", 5, [1], [found[0], None]):
        with pytest.raises(ParseError):
            scan_lines(bad)
    with pytest.raises(ParseError):
        scan_lines(found, scanned=None)


def test_unknown_os_prefers_a_native_sockaddr_over_a_shadowing_bsd_one():
    # "00 02" one byte before a little-endian sockaddr_in also decodes as a BSD sin_len 0 layout
    # (port 0x11 and address 92.10.1.2 here); the real structure starts one byte later.
    native = struct.pack("<H", 2) + struct.pack("!H", 4444) + socket.inet_aton("10.1.2.0") + bytes(8)
    data = b"\x00" + native + bytes(4)
    found, truncated = find_sockaddrs(data, 0x1000)
    assert not truncated
    assert addresses(found) == [(0x1001, 4444, "10.1.2.0", 16)]
    assert found[0].sockaddr.layout == "16-bit family"
    # on a BSD-family system the sin_len layout is the native one and stays
    assert find_sockaddrs(data, 0x1000, os_name="freebsd")[0][0].address == 0x1000
    # a shadowed start at the end of a block is left to the next block
    assert find_sockaddrs(data, 0x1000, end=1) == ([], False)
    # a real BSD structure with sin_len 0 is kept when nothing native follows it
    bsd_zero_len = bytes([0, 2]) + struct.pack("!H", 443) + socket.inet_aton("192.168.1.1") + bytes(8)
    assert addresses(find_sockaddrs(bsd_zero_len)[0]) == [(0, 443, "192.168.1.1", 16)]


def test_scan_lines_reports_unread_bytes():
    found, _ = find_sockaddrs(b"\xcc" + C2, 0x404000, os_name="linux")
    lines = scan_lines(found, scanned=17, unread=64)
    assert lines[0] == ("Found at least 1 embedded socket address(es) in 17 byte(s) of readable non-code segments. "
                        "64 byte(s) could not be read and were not scanned.")
    assert scan_lines([], unread=64)[0].startswith("Found at least 0 ")
    assert scan_lines(found, scanned=17, unread=0) == scan_lines(found, scanned=17)
    both = scan_lines([], cancelled=True, unread=3)[0]
    assert "cancelled" in both and "3 byte(s) could not be read" in both
    for bad in (None, -1, 1.5):
        with pytest.raises(ParseError):
            scan_lines(found, unread=bad)
