"""Adversarial checks of the core: realistic socket values, hostile inputs and API invariants.

The byte-level tests build real ``sockaddr_in`` / ``sockaddr_in6`` memory and
check the renderer against independent oracles from the standard library
(``socket`` for byte order and ``ipaddress`` for address text).
"""

from __future__ import annotations

import ipaddress
import random
import socket
import struct

import pytest

from net_order import core
from net_order.core import (
    ConstantContext,
    FieldRef,
    Kind,
    MarkRegistry,
    MarkSet,
    MemberInfo,
    ParseError,
    Plausibility,
    RenderOptions,
    StoreSpan,
    Target,
    decide,
    render,
    render_composite,
)
from net_order.core import marks as m
from net_order.core.byteorder import mask
from net_order.core.formatting import MemberSlot, Rendering, convert, family_name, format_number
from net_order.core.plausibility import passes
from net_order.core.rules import builtin_field_kind, canonical_struct_names, member_kind
from net_order.core.sockaddr import af_inet6_values, decode_sockaddr

LITTLE = "little"
BIG = "big"


def loaded(memory, host):
    """The integer a host of byte order ``host`` reads from ``memory``."""
    return int.from_bytes(memory, host)


def text(rendering):
    return None if rendering is None else rendering.text


# --------------------------------------------------------------------------- realistic sockaddr_in values


@pytest.mark.parametrize("port", [21, 22, 53, 80, 443, 4444, 8080, 31337, 65535])
@pytest.mark.parametrize("host", [LITTLE, BIG])
def test_sin_port_matches_the_c_library(port, host):
    memory = struct.pack("!H", port)  # how sin_port = htons(port) lies in memory
    constant = loaded(memory, host)
    context = ConstantContext(field=FieldRef(("sockaddr_in",), "sin_port", 2, 2))
    assert text(decide(constant, 2, context, MarkSet(), host_big_endian=host == BIG)) == f"htons({port})"
    if host == LITTLE and socket.htons(1) != 1:  # the C library agrees on little-endian test machines
        assert constant == socket.htons(port)


def test_the_issue_examples():
    port = ConstantContext(field=FieldRef(("sockaddr_in",), "sin_port", 2, 2))
    address = ConstantContext(field=FieldRef(("in_addr",), "s_addr", 0, 4))
    assert text(decide(0xBB01, 2, port, MarkSet())) == "htons(443)"
    assert text(decide(0x0500000A, 4, address, MarkSet())) == 'inet_addr("10.0.0.5")'
    assert text(decide(0x01BB, 2, port, MarkSet(), host_big_endian=True)) == "htons(443)"
    assert text(decide(0x0A000005, 4, address, MarkSet(), host_big_endian=True)) == 'inet_addr("10.0.0.5")'
    assert core.htons(0xBB01) == 443 and core.htonl(0x0500000A) == 0x0A000005
    assert core.int_to_ipv4(core.ntohl(0x0500000A)) == "10.0.0.5"


@pytest.mark.parametrize("dotted", ["10.0.0.5", "192.168.1.1", "8.8.8.8", "127.0.0.1", "172.16.254.3", "1.2.3.4"])
@pytest.mark.parametrize("host", [LITTLE, BIG])
def test_sin_addr_matches_inet_aton(dotted, host):
    memory = socket.inet_aton(dotted)
    constant = loaded(memory, host)
    for context in (ConstantContext(field=FieldRef(("sockaddr_in",), "sin_addr", 4, 4)),
                    ConstantContext(type_names=("in_addr_t",))):
        assert text(decide(constant, 4, context, MarkSet(), host_big_endian=host == BIG)) == f'inet_addr("{dotted}")'


def test_random_ports_and_addresses_round_trip_through_memory():
    rng = random.Random(0x5C11)
    for _ in range(3000):
        port = rng.randrange(1, 1 << 16)
        address = rng.randrange(1 << 32)
        for host in (LITTLE, BIG):
            big = host == BIG
            port_constant = loaded(port.to_bytes(2, BIG), host)
            assert core.stored_to_logical(port_constant, 2, stored_big_endian=True, host_big_endian=big) == port
            assert render(Kind.PORT, port_constant, 2, host_big_endian=big, plausibility="off").logical == port
            address_constant = loaded(address.to_bytes(4, BIG), host)
            rendering = render(Kind.IPV4, address_constant, 4, host_big_endian=big, plausibility="off")
            assert rendering.text == f'inet_addr("{ipaddress.IPv4Address(address)}")'


def test_merged_family_and_port_store_matches_memory():
    # struct.pack builds the bytes the C code stores: family in host order, port in network order
    slots = [MemberSlot("sin_family", 0, 2, None, True), MemberSlot("sin_port", 2, 2, Kind.PORT),
             MemberSlot("sin_addr", 4, 4, Kind.IPV4)]
    for host, fmt in ((LITTLE, "<H"), (BIG, ">H")):
        memory = struct.pack(fmt, 2) + struct.pack("!H", 4444)
        rendering = render_composite(slots, 0, loaded(memory, host), 4, host_big_endian=host == BIG)
        expected = "AF_INET | htons(4444) << 16" if host == LITTLE else "AF_INET << 16 | htons(4444)"
        assert rendering.text == expected
        whole = memory + socket.inet_aton("10.0.0.5")
        rendering = render_composite(slots, 0, loaded(whole, host), 8, host_big_endian=host == BIG)
        assert "htons(4444)" in rendering.text and 'inet_addr("10.0.0.5")' in rendering.text


def test_decoded_sockaddr_matches_the_standard_library():
    rng = random.Random(28)
    for _ in range(500):
        port = rng.randrange(1 << 16)
        address = bytes(rng.randrange(256) for _ in range(4))
        memory = struct.pack("<H", 2) + struct.pack("!H", port) + address + bytes(8)
        found = decode_sockaddr(memory, os_name="linux")
        assert (found.port, found.address) == (port, socket.inet_ntoa(address))
        raw6 = bytes(rng.randrange(256) for _ in range(16))
        memory6 = struct.pack("<H", 10) + struct.pack("!H", port) + bytes(4) + raw6 + struct.pack("<I", 7)
        found6 = decode_sockaddr(memory6, os_name="linux")
        assert found6.port == port and found6.scope_id == 7
        # version-independent oracle: the text parses back to exactly the stored bytes
        assert ipaddress.IPv6Address(found6.address).packed == raw6
        assert found6.address == found6.address.lower() and ":::" not in found6.address


def test_ipv4_mapped_addresses_keep_the_dotted_tail():
    raw = bytes(10) + b"\xff\xff" + socket.inet_aton("10.0.0.5")
    assert core.format_ipv6(raw) == "::ffff:10.0.0.5"


# --------------------------------------------------------------------------- plausibility rejects nonsense


@pytest.mark.parametrize("level", [Plausibility.NORMAL, Plausibility.STRICT])
@pytest.mark.parametrize("kind, constant, width", [
    (Kind.PORT, 0x0000, 2),        # port 0
    (Kind.IPV4, 0x00000000, 4),    # 0.0.0.0
    (Kind.IPV4, 0x05000000, 4),    # 0.0.0.5: 0.0.0.0/8
    (Kind.IPV4, 0xFFFFFFFF, 4),    # 255.255.255.255
    (Kind.NET16, 0x0000, 2),
    (Kind.NET32, 0x00000000, 4),
])
def test_plausibility_rejects_nonsense(level, kind, constant, width):
    assert render(kind, constant, width, plausibility=level) is None


@pytest.mark.parametrize("kind, constant, width, shown", [
    (Kind.PORT, 0x0050, 2, "htons(20480)"),             # 80 stored without htons
    (Kind.PORT, 0x0001, 2, "htons(256)"),               # 1 stored without htons
    (Kind.IPV4, 0x050000F0, 4, 'inet_addr("240.0.0.5")'),  # reserved block
    (Kind.IPV4, 0x00000001, 4, 'inet_addr("1.0.0.0")'),    # 1 stored without htonl
])
def test_strict_rejects_byte_swapped_small_numbers(kind, constant, width, shown):
    assert render(kind, constant, width).text == shown
    assert render(kind, constant, width, plausibility=Plausibility.STRICT) is None
    assert render(kind, constant, width, plausibility="strict") is None


# --------------------------------------------------------------------------- kinds and levels given as strings


def test_string_kinds_and_levels_behave_like_the_enums():
    assert render("port", 0xBB01, 2).text == "htons(443)"
    assert convert("ipv4", 0x0500000A, 4) == 0x0A000005
    assert render(Kind.PORT, 0, 2, plausibility="off").text == "htons(0)"
    assert render(Kind.PORT, 0, 2, plausibility=" OFF ").text == "htons(0)"
    assert passes(Kind.PORT, 0x5000, "strict") is False
    assert passes("port", 0x5000, "normal") is True
    assert passes(Kind.PORT, "443", "off") is False
    options = RenderOptions(plausibility="off")
    assert options.plausibility is Plausibility.OFF
    context = ConstantContext(field=FieldRef(("sockaddr_in",), "sin_port", 2, 2))
    assert text(decide(0, 2, context, MarkSet(), options)) == "htons(0)"
    assert text(decide(0x0050, 2, context, MarkSet())) == "htons(20480)"
    assert decide(0x0050, 2, context, MarkSet(), RenderOptions(plausibility="strict")) is None
    slots = [MemberSlot("sin_family", 0, 2, None, True), MemberSlot("sin_port", 2, 2, "port")]
    assert slots[1].kind is Kind.PORT
    assert render_composite(slots, 0, 0x00000002, 4, plausibility="off").text == "AF_INET | htons(0) << 16"


@pytest.mark.parametrize("call", [
    lambda: render("bogus", 1, 2),
    lambda: render(Kind.PORT, 1, 2, plausibility="loose"),
    lambda: convert(None, 1, 2),
    lambda: passes(Kind.PORT, 1, None),
    lambda: passes(3, 1, "off"),
    lambda: render_composite([], 0, 1, 2, plausibility=7),
    lambda: RenderOptions(plausibility="loose"),
    lambda: RenderOptions(enabled="yes"),
    lambda: RenderOptions(builtin_rules=None),
    lambda: MemberSlot("a", 0, 2, "bogus"),
])
def test_unknown_kinds_and_levels_raise_parse_error(call):
    with pytest.raises(ParseError):
        call()


# --------------------------------------------------------------------------- typedef and structure field rules


def test_typedef_rules_follow_typedef_chains_and_marks():
    marks = MarkSet()
    for names, constant, width, expected in [
        (("in_port_t",), 0xBB01, 2, "htons(443)"),
        (("my_port_t", "in_port_t"), 0xBB01, 2, "htons(443)"),
        (("in_addr_t",), 0x0500000A, 4, 'inet_addr("10.0.0.5")'),
        (("__be16",), 0x0008, 2, "htons(0x800)"),
        (("n_long",), 0x0100007F, 4, "htonl(0x7f000001)"),
        (("uint16_t",), 0xBB01, 2, None),
        (("in_port_t",), 0x0500000A, 4, None),  # a 4-byte value never is a port
    ]:
        assert text(decide(constant, width, ConstantContext(type_names=names), marks)) == expected, names
    marked = marks.with_mark(Target.for_type("my_port_t"), Kind.HOST)
    assert decide(0xBB01, 2, ConstantContext(type_names=("my_port_t", "in_port_t")), marked) is None


def test_field_rules_need_the_right_structure_and_field():
    for struct_name, field_name, expected in [
        ("sockaddr_in", "sin_port", "htons(443)"),
        ("SOCKADDR_IN", "sin_port", "htons(443)"),
        ("tcphdr", "dest", "htons(443)"),
        ("udphdr", "source", "htons(443)"),
        ("sockaddr_in", "sin_family", None),
        ("my_struct", "sin_port", None),
        ("sockaddr_in6", "sin6_scope_id", None),
    ]:
        context = ConstantContext(field=FieldRef((struct_name,), field_name, 0, 2))
        assert text(decide(0xBB01, 2, context, MarkSet())) == expected, (struct_name, field_name)


def test_alias_spellings_are_symmetric_for_marks():
    assert canonical_struct_names(["sockaddr_in"]) == ("sockaddr_in", "SOCKADDR_IN")
    assert canonical_struct_names("SOCKADDR_IN6") == (
        "SOCKADDR_IN6", "sockaddr_in6", "SOCKADDR_IN6_LH", "SOCKADDR_IN6_W2KSP1")
    assert canonical_struct_names(["mine", "SOCKADDR_IN"]) == ("mine", "SOCKADDR_IN", "sockaddr_in")
    # a mark made under the Windows spelling applies to the canonical one, and back
    windows = MarkSet().with_mark(Target.for_field("SOCKADDR_IN", "sin_port"), Kind.HOST)
    canonical_use = ConstantContext(field=FieldRef(("sockaddr_in",), "sin_port", 2, 2))
    assert decide(0xBB01, 2, canonical_use, windows) is None
    unix = MarkSet().with_mark(Target.for_field("sockaddr_in6", "sin6_port"), Kind.HOST)
    windows_use = ConstantContext(field=FieldRef(("SOCKADDR_IN6_LH",), "sin6_port", 2, 2))
    assert decide(0xBB01, 2, windows_use, unix) is None
    assert member_kind(("SOCKADDR_IN",), MemberInfo("sin_port", 2, 2), unix) is Kind.PORT
    # the exact spelling wins over another spelling of the same structure
    both = (MarkSet().with_mark(Target.for_field("SOCKADDR_IN", "sin_port"), Kind.NET16)
            .with_mark(Target.for_field("sockaddr_in", "sin_port"), Kind.HOST))
    assert decide(0xBB01, 2, canonical_use, both) is None
    windows_spelling = ConstantContext(field=FieldRef(("SOCKADDR_IN",), "sin_port", 2, 2))
    assert text(decide(0xBB01, 2, windows_spelling, both)) == "htons(0x1bb)"


# --------------------------------------------------------------------------- edge-case inputs


def test_empty_single_and_huge_inputs():
    assert MarkSet().entries() == [] and not MarkSet()
    assert MarkSet.from_json(MarkSet().to_json()) == MarkSet()
    assert render_composite([], 0, 0x5C110002, 4) is None
    assert render_composite([MemberSlot("only", 0, 4, Kind.IPV4)], 0, 0x0500000A, 4) is None  # one member
    for huge in (1 << 64, 1 << 1000, -(1 << 1000)):
        assert render(Kind.PORT, huge, 2) is None
        assert decide(huge, 4, ConstantContext(type_names=("in_addr_t",)), MarkSet()) is None
        assert render_composite([MemberSlot("a", 0, 2), MemberSlot("b", 2, 2, Kind.PORT)], 0, huge, 4) is None
        with pytest.raises(ParseError):
            Target.for_constant(huge, 1, 2)
    assert core.describe_bytes(b"") == ["No readable bytes."]
    assert decode_sockaddr(b"") is None


def test_overlapping_and_mixed_members():
    union_like = [MemberSlot("a8", 0, 4), MemberSlot("a32", 0, 4, Kind.NET32), MemberSlot("tail", 4, 4)]
    assert render_composite(union_like, 0, 0x01020304, 8) is None  # two members at one offset: no tiling
    mixed = [MemberSlot("flags", 0, 2), MemberSlot("port", 2, 2, Kind.PORT), MemberSlot("addr", 4, 4, Kind.IPV4)]
    value = int.from_bytes(bytes([0x34, 0x12]) + struct.pack("!H", 443) + socket.inet_aton("10.0.0.5"), LITTLE)
    assert render_composite(mixed, 0, value, 8).text == '0x1234 | htons(443) << 16 | inet_addr("10.0.0.5") << 32'
    implausible = int.from_bytes(bytes([0x34, 0x12]) + struct.pack("!H", 443) + bytes(4), LITTLE)
    assert render_composite(mixed, 0, implausible, 8) is None  # address 0.0.0.0 rejects the whole store


@pytest.mark.parametrize("build", [
    lambda: FieldRef(None, "sin_port"),
    lambda: FieldRef((1,), "sin_port"),
    lambda: FieldRef(("sockaddr_in",), None),
    lambda: FieldRef(("sockaddr_in",), "sin_port", "2"),
    lambda: FieldRef(("sockaddr_in",), "sin_port", 2, None),
    lambda: FieldRef(b"sockaddr_in", "sin_port"),
    lambda: FieldRef({"sockaddr_in": 1}, "sin_port"),
    lambda: MemberInfo(None, 0, 2),
    lambda: MemberInfo("a", True, 2),
    lambda: MemberInfo("a", 0, 2.0),
    lambda: MemberInfo("a", 0, 2, 5),
    lambda: StoreSpan(("s",), None, ()),
    lambda: StoreSpan(("s",), 0, None),
    lambda: StoreSpan(("s",), 0, "members"),
    lambda: StoreSpan(("s",), 0, (1, 2)),
    lambda: ConstantContext(address="0x1000"),
    lambda: ConstantContext(address=True),
    lambda: ConstantContext(type_names=7),
    lambda: ConstantContext(type_names=[None]),
    lambda: ConstantContext(field=("sockaddr_in", "sin_port")),
    lambda: ConstantContext(span=[]),
    lambda: MemberSlot(None, 0, 2),
    lambda: MemberSlot("a", None, 2),
    lambda: MemberSlot("a", 0, 2.0),
])
def test_malformed_structures_raise_parse_error(build):
    with pytest.raises(ParseError):
        build()


def test_context_classes_normalize_name_sequences():
    field = FieldRef(["sockaddr_in"], "sin_port", 2, 2)
    assert field.struct_names == ("sockaddr_in",) and hash(field)
    assert FieldRef("sockaddr_in", "sin_port").struct_names == ("sockaddr_in",)
    span = StoreSpan(["s"], 0, [MemberInfo("a", 0, 2, ["t"])])
    assert span.members == (MemberInfo("a", 0, 2, ("t",)),) and span.struct_names == ("s",)
    assert ConstantContext(type_names=(name for name in ["in_port_t"])).type_names == ("in_port_t",)
    assert MemberSlot("a", 0, 2, None, 1).family is True


@pytest.mark.parametrize("call", [
    lambda: decide(1, 2, None, MarkSet()),
    lambda: decide(1, 2, ConstantContext(), None),
    lambda: decide(1, 2, ConstantContext(), MarkSet(), {"enabled": True}),
    lambda: core.member_slots(None, MarkSet()),
    lambda: core.member_slots(StoreSpan((), 0, ()), None),
    lambda: core.resolve_kind(None, 1, MarkSet()),
    lambda: core.resolve_kind(ConstantContext(), 1, "marks"),
    lambda: core.resolve_kind(ConstantContext(address=1), "1", MarkSet()),
    lambda: member_kind(("s",), ("sin_port", 2, 2), MarkSet()),
    lambda: member_kind(("s",), MemberInfo("sin_port", 2, 2), None),
    lambda: builtin_field_kind(["sockaddr_in"], None),
    lambda: core.rules.builtin_type_kind(None),
    lambda: canonical_struct_names(5),
    lambda: render_composite(None, 0, 1, 2),
    lambda: render_composite("slots", 0, 1, 2),
    lambda: render_composite([1], 0, 1, 2),
    lambda: render_composite([], None, 1, 2),
    lambda: render_composite([], True, 1, 2),
    lambda: format_number("10"),
    lambda: format_number(None),
    lambda: core.options_from_values(None),
    lambda: core.options_from_values("net_order.enabled"),
    lambda: core.rules_report(None),
    lambda: core.decode_report(None),
    lambda: core.decode_report("one line"),
])
def test_wrong_argument_types_raise_parse_error(call):
    with pytest.raises(ParseError):
        call()


def test_lenient_helpers_never_raise():
    assert family_name("2") is None and family_name(10, ["linux"]) is None and family_name(10, "linux") == "AF_INET6"
    assert af_inet6_values(["linux"]) == af_inet6_values(None)
    assert decode_sockaddr(b"\x0a\x00" + bytes(26), os_name={}).family_name == "AF_INET6"
    assert core.describe_bytes(bytes(28), os_name=[])
    assert core.decode_report([1, None]).count("\n") == 6
    assert Kind.NET.describes(2) and not Kind.NET.describes(2.0) and not Kind.PORT.describes(True)
    assert not Kind.PORT.describes([])
    composite = Rendering(None, (), 0, composite=True)
    assert composite.needs_parentheses(float("inf")) and composite.needs_parentheses(None)
    assert not composite.needs_parentheses(5)


# --------------------------------------------------------------------------- the marks persistence gate


def test_hand_built_targets_are_validated_before_they_are_stored():
    for bad in (Target(m.SCOPE_FIELD), Target(m.SCOPE_FIELD, struct=None, name=None),
                Target(m.SCOPE_TYPE, name="a\x00b"), Target(m.SCOPE_TYPE, name="x", width=-1),
                Target(m.SCOPE_ADDRESS, address=-5, value=1), Target(m.SCOPE_ADDRESS, address=1, value=1 << 40),
                Target(m.SCOPE_ADDRESS, address=1, value="1"), Target("bogus", name="x")):
        with pytest.raises(ParseError):
            MarkSet().with_mark(bad, Kind.PORT)
        assert MarkSet().kind_for(bad) is None
        assert MarkSet().without(bad) == MarkSet()
    for junk in (None, "sockaddr_in.sin_port", ("field", "a", "b")):
        for call in (lambda: MarkSet().with_mark(junk, Kind.PORT), lambda: MarkSet().kind_for(junk),
                     lambda: MarkSet().without(junk)):
            with pytest.raises(ParseError):
                call()


def test_hand_built_targets_are_canonicalized():
    marks = MarkSet().with_mark(Target(m.SCOPE_FIELD, struct="my  config", name=" port "), Kind.PORT)
    assert marks.kind_for(Target.for_field("my config", "port")) is Kind.PORT
    assert marks.kind_for(Target(m.SCOPE_FIELD, struct="my  config", name=" port ")) is Kind.PORT
    assert marks.without(Target(m.SCOPE_FIELD, struct="my config", name="port")) == MarkSet()
    marks = marks.with_mark(Target(m.SCOPE_ADDRESS, address=0x401000, value=0xBB01), Kind.PORT)
    assert marks.address_kind(0x401000, 0xBB01) is Kind.PORT


def test_every_mark_set_survives_a_round_trip():
    rng = random.Random(0x6061)
    scopes = (m.SCOPE_FIELD, m.SCOPE_TYPE, m.SCOPE_ADDRESS, "other")
    junk = (None, "", " ", "x", "a.b", "*", "\t", "a\x01", 5, -1, 1 << 40, True)
    for _ in range(2000):
        marks = MarkSet()
        for _ in range(rng.randrange(6)):
            target = Target(rng.choice(scopes), struct=rng.choice(junk), name=rng.choice(junk),
                            address=rng.choice(junk), value=rng.choice(junk), width=rng.choice((0, 2, 4, -1)))
            try:
                marks = marks.with_mark(target, rng.choice(list(Kind)))
            except ParseError:
                continue
        assert MarkSet.from_json(marks.to_json()) == marks
        assert len(marks.entries()) == len(marks)


def test_mark_lookups_validate_their_arguments():
    marks = MarkSet().with_mark(Target.for_field("a", "b"), Kind.PORT).with_mark(Target.for_type("t"), Kind.PORT)
    assert marks.field_kind("a", "b") is Kind.PORT and marks.type_kind("t") is Kind.PORT
    assert MarkSet().field_kind(("a",), "b") is None and MarkSet().type_kind(("t",)) is None
    for call in (lambda: marks.field_kind(None, "b"), lambda: marks.field_kind(("a",), None),
                 lambda: marks.type_kind([1]), lambda: marks.address_kind([1], 1),
                 lambda: marks.address_kind(1, None), lambda: MarkSet().address_kind(True, 1)):
        with pytest.raises(ParseError):
            call()


# --------------------------------------------------------------------------- the registry


def test_registry_setdefault_never_replaces_published_marks():
    registry = MarkRegistry()
    first = MarkSet().with_mark(Target.for_type("a"), Kind.PORT)
    assert registry.setdefault("v", first) is first
    assert registry.setdefault("v", MarkSet()) is first  # a stale lazy load does not win
    registry.set("v", MarkSet())
    assert registry.get("v") == MarkSet()
    constant = MarkSet().with_mark(Target.for_constant(1, 1, 2), Kind.PORT)
    assert registry.setdefault("w", constant) is constant and registry.any_addresses()


def test_registry_rejects_bad_keys_and_values():
    registry = MarkRegistry(max_views=4)
    assert registry.get([1]) is None and [1] not in registry
    registry.forget([1])  # nothing stored under an unhashable key
    for call in (lambda: registry.set([1], MarkSet()), lambda: registry.set("v", None),
                 lambda: registry.setdefault({}, MarkSet()), lambda: registry.setdefault("v", "marks"),
                 lambda: MarkRegistry("8"), lambda: MarkRegistry(None), lambda: MarkRegistry(True)):
        with pytest.raises(ParseError):
            call()
    assert len(registry) == 0


# --------------------------------------------------------------------------- hostile values everywhere

#: Ints too large for ``repr`` (Python refuses more than 4300 decimal digits).
HUGE = 10**5000

JUNK = [None, True, False, 0, -1, 2, 4, 1 << 70, 1.5, float("nan"), float("inf"), "", "port", "x" * 300,
        b"\x02\x00\x01\xbb", bytearray(28), [], [1], ["a"], (), ("a",), {}, {"a": 1}, object(), Kind.PORT,
        Plausibility.OFF, MarkSet(), ConstantContext(), RenderOptions(), MemberSlot("a", 0, 2), HUGE, -HUGE]

PUBLIC_CALLS = [
    ("bswap", 2), ("bswap16", 1), ("bswap32", 1), ("bswap64", 1), ("htons", 1), ("htonl", 1), ("ntohs", 1),
    ("ntohl", 1), ("to_unsigned", 2), ("try_unsigned", 2), ("int_to_ipv4", 1), ("ipv4_from_bytes", 1),
    ("format_ipv6", 1), ("is_plausible_port", 2), ("is_plausible_ipv4", 2), ("parse_kind", 1),
    ("kind_from_choice", 1), ("parse_plausibility", 1), ("parse_name_target", 1), ("format_number", 2),
    ("family_name", 2), ("render", 3), ("render_composite", 4), ("decide", 4), ("member_slots", 2),
    ("resolve_kind", 3), ("os_from_platform", 1), ("decode_sockaddr", 1), ("describe_bytes", 2),
    ("escape_markdown", 1), ("rules_report", 1), ("decode_report", 1), ("options_from_values", 1),
]


def test_public_functions_raise_only_parse_error_for_hostile_values():
    rng = random.Random(0xBADF00D)
    for _ in range(6000):
        name, arity = rng.choice(PUBLIC_CALLS)
        arguments = [rng.choice(JUNK) for _ in range(arity)]
        try:
            getattr(core, name)(*arguments)
        except ParseError:
            pass


def test_mark_set_methods_raise_only_parse_error_for_hostile_values():
    rng = random.Random(0x5EED)
    marks = (MarkSet().with_mark(Target.for_field("a", "b"), Kind.PORT).with_mark(Target.for_type("t"), Kind.IPV4)
             .with_mark(Target.for_constant(1, 2, 2), Kind.NET16))
    registry = MarkRegistry()
    calls = [(marks.with_mark, 2), (marks.without, 1), (marks.kind_for, 1), (marks.field_kind, 2),
             (marks.type_kind, 1), (marks.address_kind, 2), (MarkSet.from_json, 1), (registry.get, 1),
             (registry.set, 2), (registry.setdefault, 2), (registry.forget, 1), (Target.for_field, 2),
             (Target.for_type, 1), (Target.for_constant, 3), (MarkRegistry, 1)]
    for _ in range(4000):
        call, arity = rng.choice(calls)
        try:
            call(*[rng.choice(JUNK) for _ in range(arity)])
        except ParseError:
            pass
    assert MarkSet.from_json(marks.to_json()) == marks


# --------------------------------------------------------------------------- ints too large for repr()


def test_lenient_calls_return_none_for_huge_ints():
    assert core.try_unsigned(1, HUGE) is None and core.try_unsigned(1, -HUGE) is None
    assert core.try_unsigned(HUGE, 2) is None
    assert decide(1, HUGE, ConstantContext(type_names=("in_port_t",)), MarkSet()) is None
    assert decide(HUGE, 2, ConstantContext(type_names=("in_port_t",)), MarkSet()) is None
    assert render(Kind.PORT, 1, HUGE) is None
    assert convert(Kind.PORT, 1, HUGE) is None
    assert render_composite([], 0, 1, HUGE) is None
    assert render_composite([MemberSlot("a", 0, 2), MemberSlot("b", 2, 2, Kind.PORT)], 0, 1, -HUGE) is None


@pytest.mark.parametrize("call", [
    lambda: Target.for_constant(HUGE, 1, 2),
    lambda: Target.for_constant(1, 1, HUGE),
    lambda: Target.for_constant(1, HUGE, 2),
    lambda: Target.for_field("a", "b", -HUGE),
    lambda: MarkSet().with_mark(Target("address", address=1, value=HUGE), Kind.PORT),
    lambda: MarkSet().with_mark(Target(HUGE), Kind.PORT),
    lambda: MarkSet().at_base(HUGE),
    lambda: core.kind_from_choice(HUGE),
    lambda: core.kind_from_choice(-HUGE),
    lambda: format_number(HUGE, True),
    lambda: format_number(-HUGE, True),
    lambda: format_number(1 << 64, True),
    lambda: core.escape_markdown(HUGE),
    lambda: core.decode_report([HUGE]),
    lambda: core.decode_report(["fine", -HUGE]),
    lambda: core.rules_report(MarkSet(), title=HUGE),
    lambda: RenderOptions(enabled=HUGE),
    lambda: RenderOptions(builtin_rules=-HUGE),
    lambda: core.to_unsigned(HUGE, 4),
    lambda: core.to_unsigned(1, HUGE),
    lambda: core.bswap(1, HUGE),
    lambda: mask(HUGE),
])
def test_huge_ints_raise_exactly_parse_error_with_a_short_message(call):
    with pytest.raises(ParseError) as caught:  # ParseError subclasses ValueError: check the exact type
        call()
    assert type(caught.value) is ParseError
    assert len(str(caught.value)) < 200


def test_huge_setting_values_become_short_warnings():
    options, warnings = core.options_from_values({"net_order.enabled": HUGE, "net_order.builtinRules": -HUGE})
    assert options == RenderOptions()
    assert len(warnings) == 2 and all(len(warning) < 200 for warning in warnings)
    assert "an int of 16610 bits" in warnings[0]


def test_format_number_still_writes_64_bit_decimals():
    assert format_number((1 << 64) - 1, True) == "18446744073709551615"
    assert format_number(-(1 << 63), True) == "-9223372036854775808"
    assert format_number(1 << 100) == hex(1 << 100)  # hex text is linear in the size: no limit needed
