from __future__ import annotations

import ipaddress
import random

import pytest

from net_order.core import ParseError
from net_order.core import addresses as a


@pytest.mark.parametrize(
    "value, text",
    [
        (0x0A000005, "10.0.0.5"),
        (0x7F000001, "127.0.0.1"),
        (0xC0A80101, "192.168.1.1"),
        (0, "0.0.0.0"),
        (0xFFFFFFFF, "255.255.255.255"),
        (-1, "255.255.255.255"),
    ],
)
def test_int_to_ipv4(value, text):
    assert a.int_to_ipv4(value) == text


def test_int_to_ipv4_matches_ipaddress():
    rng = random.Random(4)
    for _ in range(2000):
        value = rng.randrange(1 << 32)
        assert a.int_to_ipv4(value) == str(ipaddress.IPv4Address(value))


@pytest.mark.parametrize("bad", [1 << 32, -(1 << 31) - 1, 1.5, "10.0.0.5", None, True])
def test_int_to_ipv4_rejects_bad_values(bad):
    with pytest.raises(ParseError):
        a.int_to_ipv4(bad)


def test_ipv4_from_bytes():
    assert a.ipv4_from_bytes(b"\x0a\x00\x00\x05") == "10.0.0.5"
    assert a.ipv4_from_bytes(bytearray([192, 168, 0, 1])) == "192.168.0.1"
    assert a.ipv4_from_bytes(memoryview(b"\x7f\x00\x00\x01")) == "127.0.0.1"
    for bad in (b"\x01\x02\x03", b"\x01\x02\x03\x04\x05", "abcd", None, 5):
        with pytest.raises(ParseError):
            a.ipv4_from_bytes(bad)


@pytest.mark.parametrize(
    "hextets, text",
    [
        ("2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"),
        ("2001:0db8:0000:0001:0001:0001:0001:0001", "2001:db8:0:1:1:1:1:1"),
        ("2001:0000:0000:0001:0000:0000:0000:0001", "2001:0:0:1::1"),
        ("2001:0db8:0000:0000:0001:0000:0000:0001", "2001:db8::1:0:0:1"),
        ("0000:0000:0000:0000:0000:0000:0000:0000", "::"),
        ("0000:0000:0000:0000:0000:0000:0000:0001", "::1"),
        ("0001:0000:0000:0000:0000:0000:0000:0000", "1::"),
        ("fe80:0000:0000:0000:0202:b3ff:fe1e:8329", "fe80::202:b3ff:fe1e:8329"),
        ("0000:0000:0000:0000:0000:ffff:0a00:0005", "::ffff:10.0.0.5"),
        ("0001:0002:0003:0004:0005:0006:0007:0008", "1:2:3:4:5:6:7:8"),
        ("abcd:0000:ef01:0000:2345:0000:6789:0000", "abcd:0:ef01:0:2345:0:6789:0"),
    ],
)
def test_format_ipv6_rfc5952(hextets, text):
    assert a.format_ipv6(bytes.fromhex(hextets.replace(":", ""))) == text


def test_format_ipv6_matches_ipaddress_outside_the_mapped_range():
    rng = random.Random(5952)
    for _ in range(2000):
        groups = [rng.choice((0, 0, 0, rng.randrange(1 << 16))) for _ in range(8)]
        raw = b"".join(group.to_bytes(2, "big") for group in groups)
        address = ipaddress.IPv6Address(raw)
        if address.ipv4_mapped is not None:
            continue
        assert a.format_ipv6(raw) == address.compressed


@pytest.mark.parametrize("bad", [bytes(15), bytes(17), "::1", None, 1])
def test_format_ipv6_rejects_bad_input(bad):
    with pytest.raises(ParseError):
        a.format_ipv6(bad)


@pytest.mark.parametrize("port", [1, 21, 80, 443, 1023, 4444, 0xFFFF, 0x1F90])
def test_plausible_ports(port):
    assert a.is_plausible_port(port)
    assert a.is_plausible_port(port, strict=True)


@pytest.mark.parametrize("port", [0, -1, 0x10000, True, "80", None, 80.0])
def test_implausible_ports(port):
    assert not a.is_plausible_port(port)
    assert not a.is_plausible_port(port, strict=True)


@pytest.mark.parametrize("port", [0x100, 0x400, 0x5000, 0xFF00])
def test_multiples_of_256_fail_only_in_strict_mode(port):
    assert a.is_plausible_port(port)
    assert not a.is_plausible_port(port, strict=True)


@pytest.mark.parametrize("address", [0x0A000005, 0x7F000001, 0x08080808, 0xEFFFFFFA, 0x01020304])
def test_plausible_addresses(address):
    assert a.is_plausible_ipv4(address)
    assert a.is_plausible_ipv4(address, strict=True)


@pytest.mark.parametrize("address", [0, 0x00FFFFFF, 0x00000001, 0xFFFFFFFF, -1, 1 << 32, True, "8.8.8.8", None])
def test_implausible_addresses(address):
    assert not a.is_plausible_ipv4(address)
    assert not a.is_plausible_ipv4(address, strict=True)


@pytest.mark.parametrize("address", [0xF0000001, 0xFE000001, 0x01000000, 0x0A000000])
def test_reserved_and_dot_zero_addresses_fail_only_in_strict_mode(address):
    assert a.is_plausible_ipv4(address)
    assert not a.is_plausible_ipv4(address, strict=True)
