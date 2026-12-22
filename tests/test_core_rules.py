from __future__ import annotations

import pytest

from net_order.core import Kind, MarkSet, Target
from net_order.core import rules as r
from net_order.core.rules import ConstantContext, FieldRef, MemberInfo, StoreSpan

SIN_PORT = FieldRef(("sockaddr_in",), "sin_port", 2, 2)


def context(**kwargs):
    kwargs.setdefault("address", 0x401000)
    return ConstantContext(**kwargs)


def test_has_context():
    assert not ConstantContext().has_context
    assert not ConstantContext(address=1).has_context
    assert ConstantContext(type_names=("x",)).has_context
    assert ConstantContext(field=SIN_PORT).has_context
    assert ConstantContext(span=StoreSpan((), 0, ())).has_context


def test_builtin_tables_are_consistent():
    for (struct, field), kind in r.BUILTIN_FIELD_RULES.items():
        assert struct and field and isinstance(kind, Kind) and kind is not Kind.HOST
    for name, kind in r.BUILTIN_TYPE_RULES.items():
        assert name and isinstance(kind, Kind) and kind is not Kind.HOST
    for alias, canonical in r.STRUCT_ALIASES.items():
        assert any(struct == canonical for struct, _ in r.BUILTIN_FIELD_RULES), alias
    assert set(r.ALIASES_BY_CANONICAL) == set(r.STRUCT_ALIASES.values())


def test_canonical_struct_names():
    assert r.canonical_struct_names(["SOCKADDR_IN"]) == ("SOCKADDR_IN", "sockaddr_in")
    assert r.canonical_struct_names(["sockaddr_in", "SOCKADDR_IN"]) == ("sockaddr_in", "SOCKADDR_IN")
    assert r.canonical_struct_names(["mine", "mine"]) == ("mine",)
    assert r.canonical_struct_names([]) == ()


@pytest.mark.parametrize(
    "struct, field, kind",
    [
        ("sockaddr_in", "sin_port", Kind.PORT),
        ("SOCKADDR_IN", "sin_addr", Kind.IPV4),
        ("SOCKADDR_IN6_LH", "sin6_port", Kind.PORT),
        ("sockaddr_in6", "sin6_flowinfo", Kind.NET32),
        ("in_addr", "S_addr", Kind.IPV4),
        ("in6_addr", "__u6_addr32", Kind.NET32),
        ("IN6_ADDR", "Word", Kind.NET16),
        ("tcphdr", "th_dport", Kind.PORT),
        ("udphdr", "dest", Kind.PORT),
        ("ethhdr", "h_proto", Kind.NET16),
        ("iphdr", "daddr", Kind.IPV4),
        ("sockaddr_in6", "sin6_addr", Kind.NET),
        ("IN6_ADDR", "u", Kind.NET),
        ("in6_addr", "__in6_u", Kind.NET),
        ("ipv6hdr", "saddr", Kind.NET),
        ("ip6_hdr", "ip6_dst", Kind.NET),
        ("ipv6hdr", "payload_len", Kind.NET16),
    ],
)
def test_builtin_field_kind(struct, field, kind):
    assert r.builtin_field_kind([struct], field) is kind


def test_builtin_field_kind_misses():
    assert r.builtin_field_kind(["sockaddr_in"], "sin_family") is None
    assert r.builtin_field_kind(["sockaddr_in6"], "sin6_scope_id") is None
    assert r.builtin_field_kind(["my_struct"], "sin_port") is None
    assert r.builtin_field_kind([], "sin_port") is None


def test_builtin_type_kind():
    assert r.builtin_type_kind(["my_port_t", "in_port_t"]) is Kind.PORT
    assert r.builtin_type_kind(["in_addr_t"]) is Kind.IPV4
    assert r.builtin_type_kind(["__be16"]) is Kind.BE16
    assert r.builtin_type_kind(["__le32"]) is Kind.LE32
    assert r.builtin_type_kind(["n_long"]) is Kind.NET32
    assert r.builtin_type_kind(["uint16_t"]) is None
    assert r.builtin_type_kind([]) is None


def test_resolve_uses_builtins():
    assert r.resolve_kind(context(field=SIN_PORT), 0xBB01, MarkSet()) is Kind.PORT
    assert r.resolve_kind(context(type_names=("in_port_t",)), 0xBB01, MarkSet()) is Kind.PORT
    assert r.resolve_kind(context(), 0xBB01, MarkSet()) is None
    assert r.resolve_kind(ConstantContext(), 0xBB01, MarkSet()) is None


def test_resolve_aliases_through_field_names():
    windows = FieldRef(("SOCKADDR_IN",), "sin_port", 2, 2)
    assert r.resolve_kind(context(field=windows), 0xBB01, MarkSet()) is Kind.PORT


def test_builtins_can_be_switched_off():
    assert r.resolve_kind(context(field=SIN_PORT), 0xBB01, MarkSet(), builtin_rules=False) is None
    assert r.resolve_kind(context(type_names=("in_port_t",)), 0xBB01, MarkSet(), builtin_rules=False) is None
    marks = MarkSet().with_mark(Target.for_field("sockaddr_in", "sin_port"), Kind.NET16)
    assert r.resolve_kind(context(field=SIN_PORT), 0xBB01, marks, builtin_rules=False) is Kind.NET16


def test_field_rules_beat_type_rules():
    tcp = FieldRef(("tcphdr",), "dest", 2, 2)
    assert r.resolve_kind(context(field=tcp, type_names=("__be16",)), 0x5000, MarkSet()) is Kind.PORT


def test_precedence_of_marks():
    address = Target.for_constant(0x401000, 0xBB01, 2)
    field = Target.for_field("sockaddr_in", "sin_port")
    wildcard = Target.for_field("*", "sin_port")
    typedef = Target.for_type("in_port_t")
    full = ConstantContext(address=0x401000, type_names=("in_port_t",), field=SIN_PORT)

    marks = MarkSet().with_mark(typedef, Kind.NET16)
    assert r.resolve_kind(full, 0xBB01, marks) is Kind.NET16  # type mark beats the built-in field rule
    marks = marks.with_mark(wildcard, Kind.BE16)
    assert r.resolve_kind(full, 0xBB01, marks) is Kind.BE16  # field marks beat type marks
    marks = marks.with_mark(field, Kind.HOST)
    assert r.resolve_kind(full, 0xBB01, marks) is Kind.HOST  # exact structure beats the wildcard
    marks = marks.with_mark(address, Kind.IPV4)
    assert r.resolve_kind(full, 0xBB01, marks) is Kind.IPV4  # the constant itself beats everything
    assert r.resolve_kind(full, 0xBB02, marks) is Kind.HOST  # ...but only for that value


def test_member_kind():
    marks = MarkSet()
    port = MemberInfo("sin_port", 2, 2)
    family = MemberInfo("sin_family", 0, 2)
    typed = MemberInfo("whatever", 0, 2, ("in_port_t",))
    assert r.member_kind(("sockaddr_in",), port, marks) is Kind.PORT
    assert r.member_kind(("sockaddr_in",), family, marks) is None
    assert r.member_kind(("mine",), typed, marks) is Kind.PORT
    assert r.member_kind(("sockaddr_in",), port, marks, builtin_rules=False) is None
    marks = marks.with_mark(Target.for_field("mine", "whatever"), Kind.HOST)
    assert r.member_kind(("mine",), typed, marks) is Kind.HOST
    marks = MarkSet().with_mark(Target.for_type("in_port_t"), Kind.NET16)
    assert r.member_kind(("mine",), typed, marks) is Kind.NET16


def test_builtin_rule_rows():
    rows = r.builtin_rule_rows()
    assert len(rows) == len(r.BUILTIN_FIELD_RULES) + len(r.BUILTIN_TYPE_RULES)
    assert rows[0][0] == "field" and rows[-1][0] == "type"
    assert ("field", "sockaddr_in.sin_port", Kind.PORT) in rows
    assert ("type", "in_addr_t", Kind.IPV4) in rows
    fields = [tuple(name.split(".", 1)) for scope, name, _ in rows if scope == "field"]
    assert fields == sorted(fields)
    types = [name for scope, name, _ in rows if scope == "type"]
    assert types == sorted(types)


@pytest.mark.parametrize("struct", ["MIB_TCPROW", "_MIB_TCPROW", "MIB_TCPROW_LH", "_MIB_TCPROW_LH", "MIB_TCPROW_W2K",
                                    "MIB_TCPROW2", "MIB_TCPROW_OWNER_PID", "_MIB_TCPROW_OWNER_MODULE"])
def test_ip_helper_tcp_rows(struct):
    assert r.builtin_field_kind([struct], "dwLocalAddr") is Kind.IPV4
    assert r.builtin_field_kind([struct], "dwRemoteAddr") is Kind.IPV4
    assert r.builtin_field_kind([struct], "dwLocalPort") is Kind.PORT
    assert r.builtin_field_kind([struct], "dwRemotePort") is Kind.PORT
    assert r.builtin_field_kind([struct], "dwState") is None


def test_ip_helper_and_icmp_rules():
    for struct in ("MIB_UDPROW", "_MIB_UDPROW_OWNER_PID", "MIB_UDPROW_OWNER_MODULE"):
        assert r.builtin_field_kind([struct], "dwLocalAddr") is Kind.IPV4
        assert r.builtin_field_kind([struct], "dwLocalPort") is Kind.PORT
    for struct in ("MIB_IPNETROW", "MIB_IPNETROW_LH", "_MIB_IPNETROW_W2K"):
        assert r.builtin_field_kind([struct], "dwAddr") is Kind.IPV4
    for struct in ("MIB_IPADDRROW", "MIB_IPADDRROW_XP", "_MIB_IPADDRROW_W2K"):
        assert r.builtin_field_kind([struct], "dwAddr") is Kind.IPV4
        assert r.builtin_field_kind([struct], "dwMask") is Kind.IPV4
        assert r.builtin_field_kind([struct], "dwBCastAddr") is None  # holds a flag in practice, not an address
    for field in ("dwForwardDest", "dwForwardMask", "dwForwardNextHop"):
        assert r.builtin_field_kind(["_MIB_IPFORWARDROW"], field) is Kind.IPV4
    assert r.builtin_field_kind(["MIB_IPFORWARDROW"], "dwForwardPolicy") is None
    assert r.builtin_field_kind(["icmp_echo_reply"], "Address") is Kind.IPV4
    assert r.builtin_type_kind(["IPAddr"]) is Kind.IPV4 and r.builtin_type_kind(["IPMask"]) is Kind.IPV4
    assert r.canonical_struct_names(["MIB_TCPROW_LH"]) == (
        "MIB_TCPROW_LH", "MIB_TCPROW", "MIB_TCPROW_W2K", "_MIB_TCPROW", "_MIB_TCPROW_LH", "_MIB_TCPROW_W2K")
    # different structures with the same fields stay separate: a mark on one does not reach the other
    assert "MIB_TCPROW" not in r.canonical_struct_names(["MIB_TCPROW_OWNER_PID"])


def test_ip_helper_marks_still_win():
    marks = MarkSet().with_mark(Target.for_field("MIB_TCPROW", "dwLocalPort"), Kind.HOST)
    port = FieldRef(("MIB_TCPROW_LH",), "dwLocalPort", 8, 4)
    assert r.resolve_kind(context(field=port), 0x5C11, marks) is Kind.HOST
    assert r.resolve_kind(context(field=port), 0x5C11, MarkSet()) is Kind.PORT
