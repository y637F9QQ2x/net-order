from __future__ import annotations

from net_order.core import Kind, MarkSet, Plausibility, RenderOptions, Target, decide, member_slots
from net_order.core.rules import ConstantContext, FieldRef, MemberInfo, StoreSpan

SIN_PORT = FieldRef(("sockaddr_in",), "sin_port", 2, 2)
S_ADDR = FieldRef(("in_addr",), "s_addr", 0, 4)
HEAD = StoreSpan(
    ("sockaddr_in",),
    0,
    (MemberInfo("sin_family", 0, 2), MemberInfo("sin_port", 2, 2, ("in_port_t",)), MemberInfo("sin_addr", 4, 4)),
)
HEAD_FIELD = FieldRef(("sockaddr_in",), "sin_family", 0, 2)


def text(rendering):
    return None if rendering is None else rendering.text


def test_issue_examples():
    marks = MarkSet()
    assert text(decide(0xBB01, 2, ConstantContext(field=SIN_PORT), marks)) == "htons(443)"
    assert text(decide(0x0500000A, 4, ConstantContext(field=S_ADDR), marks)) == 'inet_addr("10.0.0.5")'
    assert text(decide(0x0500000A, 4, ConstantContext(type_names=("in_addr_t",)), marks)) == 'inet_addr("10.0.0.5")'


def test_big_endian_targets():
    marks = MarkSet()
    assert text(decide(0x01BB, 2, ConstantContext(field=SIN_PORT), marks, host_big_endian=True)) == "htons(443)"
    assert decide(0x0800, 2, ConstantContext(type_names=("__be16",)), marks, host_big_endian=True) is None
    assert text(decide(0x0008, 2, ConstantContext(type_names=("__be16",)), marks)) == "htons(0x800)"
    assert text(decide(0x3412, 2, ConstantContext(type_names=("__le16",)), marks, host_big_endian=True)) == (
        "__builtin_bswap16(0x1234)"
    )


def test_ipv6_addresses_written_in_pieces():
    marks = MarkSet()
    whole = FieldRef(("sockaddr_in6",), "sin6_addr", 8, 16)
    assert text(decide(0xB80D0120, 4, ConstantContext(field=whole), marks)) == "htonl(0x20010db8)"
    assert text(decide(0x0120, 2, ConstantContext(field=whole), marks)) == "htons(0x2001)"
    words = FieldRef(("in6_addr",), "__u6_addr32", 0, 16)
    assert text(decide(0x01000000, 4, ConstantContext(field=words), marks)) == "htonl(1)"
    assert decide(0x0100, 2, ConstantContext(field=words), marks) is None  # a 2-byte write into 4-byte words


def test_disabled_and_invalid_values():
    marks = MarkSet()
    context = ConstantContext(field=SIN_PORT)
    assert decide(0xBB01, 2, context, marks, RenderOptions(enabled=False)) is None
    assert decide(1 << 20, 2, context, marks) is None
    assert decide(0xBB01, 3, context, marks) is None
    assert decide("0xbb01", 2, context, marks) is None


def test_no_rule_no_rendering():
    assert decide(0xBB01, 2, ConstantContext(address=0x1000), MarkSet()) is None
    assert decide(0xBB01, 2, ConstantContext(field=FieldRef(("mine",), "port", 0, 2)), MarkSet()) is None


def test_builtin_switch():
    options = RenderOptions(builtin_rules=False)
    assert decide(0xBB01, 2, ConstantContext(field=SIN_PORT), MarkSet(), options) is None
    marks = MarkSet().with_mark(Target.for_field("mine", "port"), Kind.PORT)
    context = ConstantContext(field=FieldRef(("mine",), "port", 0, 2))
    assert text(decide(0xBB01, 2, context, marks, options)) == "htons(443)"


def test_host_marks_suppress_rendering():
    context = ConstantContext(address=0x1000, field=SIN_PORT)
    marks = MarkSet().with_mark(Target.for_field("sockaddr_in", "sin_port"), Kind.HOST)
    assert decide(0xBB01, 2, context, marks) is None
    marks = MarkSet().with_mark(Target.for_constant(0x1000, 0xBB01, 2), Kind.HOST)
    assert decide(0xBB01, 2, context, marks) is None


def test_address_marks_work_without_any_other_context():
    marks = MarkSet().with_mark(Target.for_constant(0x401000, 0x0500000A, 4), Kind.IPV4)
    context = ConstantContext(address=0x401000)
    assert text(decide(0x0500000A, 4, context, marks)) == 'inet_addr("10.0.0.5")'
    assert decide(0x0500000B, 4, context, marks) is None
    port = MarkSet().with_mark(Target.for_constant(0x401000, 0xBB01, 4), Kind.PORT)
    assert text(decide(0xBB01, 4, context, port)) == "htons(443)"  # int argument holding a port


def test_address_marks_beat_wide_stores():
    marks = MarkSet().with_mark(Target.for_constant(0x401000, 0x0500000A, 4), Kind.IPV4)
    context = ConstantContext(address=0x401000, field=HEAD_FIELD, span=HEAD)
    assert text(decide(0x0500000A, 4, context, marks)) == 'inet_addr("10.0.0.5")'


def test_plausibility_option():
    context = ConstantContext(field=SIN_PORT)
    assert text(decide(0x0050, 2, context, MarkSet())) == "htons(20480)"
    assert decide(0x0050, 2, context, MarkSet(), RenderOptions(plausibility=Plausibility.STRICT)) is None
    assert decide(0, 2, context, MarkSet()) is None
    assert text(decide(0, 2, context, MarkSet(), RenderOptions(plausibility=Plausibility.OFF))) == "htons(0)"


def test_wide_store_renders_member_by_member():
    context = ConstantContext(address=0x1000, field=HEAD_FIELD, span=HEAD)
    rendering = decide(0x5C110002, 4, context, MarkSet())
    assert rendering.composite and rendering.text == "AF_INET | htons(4444) << 16"
    big = decide(0x0002115C, 4, context, MarkSet(), host_big_endian=True)
    assert big.text == "AF_INET << 16 | htons(4444)"


def test_wide_store_uses_marks_and_builtin_switch():
    context = ConstantContext(field=HEAD_FIELD, span=HEAD)
    marks = MarkSet().with_mark(Target.for_field("sockaddr_in", "sin_port"), Kind.HOST)
    assert decide(0x5C110002, 4, context, marks) is None
    # with built-ins off the port member still matches through its in_port_t type mark
    marks = MarkSet().with_mark(Target.for_type("in_port_t"), Kind.NET16)
    rendering = decide(0x5C110002, 4, context, marks, RenderOptions(builtin_rules=False))
    assert rendering.text == "AF_INET | htons(0x115c) << 16"
    assert decide(0x5C110002, 4, context, MarkSet(), RenderOptions(builtin_rules=False)) is None


def test_wide_store_family_name_follows_the_os():
    span = StoreSpan(("sockaddr_in6",), 0, (MemberInfo("sin6_family", 0, 2), MemberInfo("sin6_port", 2, 2)))
    context = ConstantContext(field=FieldRef(("sockaddr_in6",), "sin6_family", 0, 2), span=span)
    assert decide(0xBB010017, 4, context, MarkSet(), os_name="windows").text == "AF_INET6 | htons(443) << 16"
    assert decide(0xBB01000A, 4, context, MarkSet(), os_name="linux").text == "AF_INET6 | htons(443) << 16"


def test_span_is_ignored_when_the_store_is_not_wider_than_the_field():
    context = ConstantContext(field=SIN_PORT, span=HEAD)
    assert decide(0xBB01, 2, context, MarkSet()).text == "htons(443)"
    unknown_size = ConstantContext(field=FieldRef(("sockaddr_in",), "sin_port", 2, 0), span=HEAD)
    assert decide(0xBB01, 2, unknown_size, MarkSet()).text == "htons(443)"


def test_member_slots():
    slots = member_slots(HEAD, MarkSet())
    assert [(slot.name, slot.kind, slot.family) for slot in slots] == [
        ("sin_family", None, True), ("sin_port", Kind.PORT, False), ("sin_addr", Kind.IPV4, False)
    ]
    aliased = StoreSpan(("SOCKADDR_IN",), 0, HEAD.members)
    assert member_slots(aliased, MarkSet())[1].kind is Kind.PORT
    assert [slot.kind for slot in member_slots(HEAD, MarkSet(), builtin_rules=False)] == [None, None, None]


def test_inaddr_any_is_named():
    marks = MarkSet()
    for level in Plausibility:
        options = RenderOptions(plausibility=level)
        assert text(decide(0, 4, ConstantContext(field=S_ADDR), marks, options)) == "htonl(INADDR_ANY)"
        assert text(decide(0, 4, ConstantContext(type_names=("in_addr_t",)), marks, options)) == "htonl(INADDR_ANY)"
        assert text(decide(0, 4, ConstantContext(type_names=("IPAddr",)), marks, options,
                           host_big_endian=True)) == "htonl(INADDR_ANY)"
    # other kinds and other special addresses keep the plausibility filter
    assert decide(0, 2, ConstantContext(field=SIN_PORT), marks) is None
    assert decide(0, 4, ConstantContext(type_names=("n_long",)), marks) is None
    assert decide(0xFFFFFFFF, 4, ConstantContext(field=S_ADDR), marks) is None
    assert decide(0, 4, ConstantContext(field=S_ADDR), marks, RenderOptions(builtin_rules=False)) is None
    host = MarkSet().with_mark(Target.for_field("in_addr", "s_addr"), Kind.HOST)
    assert decide(0, 4, ConstantContext(field=S_ADDR), host) is None


def test_inaddr_any_from_a_constant_mark():
    marks = MarkSet().with_mark(Target.for_constant(0x401000, 0, 4), Kind.IPV4)
    assert text(decide(0, 4, ConstantContext(address=0x401000), marks)) == "htonl(INADDR_ANY)"


def test_inaddr_any_in_a_merged_store():
    span = StoreSpan(("sockaddr_in",), 0, HEAD.members)
    rendering = decide(int.from_bytes(bytes.fromhex("0200115c00000000"), "little"), 8,
                       ConstantContext(field=HEAD_FIELD, span=span), MarkSet())
    assert text(rendering) == "AF_INET | htons(4444) << 16 | htonl(INADDR_ANY) << 32"


def test_ip_helper_port_in_a_dword():
    port = FieldRef(("MIB_TCPROW_OWNER_PID",), "dwRemotePort", 16, 4)
    address = FieldRef(("_MIB_TCPROW_LH",), "dwRemoteAddr", 12, 4)
    assert text(decide(0x5C11, 4, ConstantContext(field=port), MarkSet())) == "htons(4444)"
    assert text(decide(0x0500000A, 4, ConstantContext(field=address), MarkSet())) == 'inet_addr("10.0.0.5")'
    assert decide(0x15C11, 4, ConstantContext(field=port), MarkSet()) is None  # more than 16 bits: not a port


def test_masks_and_route_destinations_are_not_inaddr_any():
    # A netmask of 0 or a default-route destination of 0 is not a bind to any local address.
    marks = MarkSet()
    contexts = [
        ConstantContext(field=FieldRef(("MIB_IPFORWARDROW",), "dwForwardMask", 4, 4)),
        ConstantContext(field=FieldRef(("_MIB_IPFORWARDROW",), "dwForwardDest", 0, 4)),
        ConstantContext(field=FieldRef(("MIB_IPADDRROW_XP",), "dwMask", 8, 4)),
        ConstantContext(type_names=("IPMask",)),
    ]
    for context in contexts:
        assert decide(0, 4, context, marks) is None, context
        assert text(decide(0, 4, context, marks, RenderOptions(plausibility=Plausibility.OFF))) == \
            'inet_addr("0.0.0.0")', context
        assert text(decide(0x00FFFFFF, 4, context, marks)) == 'inet_addr("255.255.255.0")', context
    # a constant mark on such a field does not name it either
    marked = MarkSet().with_mark(Target.for_constant(0x401000, 0, 4), Kind.IPV4)
    assert decide(0, 4, ConstantContext(address=0x401000, field=contexts[0].field), marked) is None
    # the address fields of the same structures still are
    for field in (FieldRef(("MIB_IPFORWARDROW",), "dwForwardNextHop", 8, 4), FieldRef(("MIB_IPADDRROW",), "dwAddr", 0, 4)):
        assert text(decide(0, 4, ConstantContext(field=field), marks)) == "htonl(INADDR_ANY)"
    # a merged store covering a mask does not name a zero mask
    route = StoreSpan(("MIB_IPFORWARDROW",), 0, (MemberInfo("dwForwardDest", 0, 4), MemberInfo("dwForwardMask", 4, 4)))
    assert decide(0, 8, ConstantContext(field=FieldRef(("MIB_IPFORWARDROW",), "dwForwardDest", 0, 4), span=route),
                  marks) is None
    row = StoreSpan(("MIB_IPADDRROW",), 4, (MemberInfo("dwAddr", 0, 4), MemberInfo("dwIndex", 4, 4),
                                             MemberInfo("dwMask", 8, 4)))
    index = ConstantContext(field=FieldRef(("MIB_IPADDRROW",), "dwIndex", 4, 4), span=row)
    assert decide(3, 8, index, marks) is None  # dwIndex 3, dwMask 0: the zero mask is not INADDR_ANY
    assert text(decide(3 | 0x00FFFFFF << 32, 8, index, marks)) == '3 | inet_addr("255.255.255.0") << 32'
