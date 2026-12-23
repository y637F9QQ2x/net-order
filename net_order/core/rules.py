"""Which constants are network-order: built-in rules, user marks and their precedence.

The adapter describes where a constant appears as a :class:`ConstantContext`
(the type names it flows into, the structure field it is stored to or compared
with, and the instruction address).  :func:`resolve_kind` applies, in order:

1. a user mark on that exact constant (instruction address and value),
2. a user mark on the structure field (the structure's name as given, its
   other spellings from :data:`STRUCT_ALIASES`, then ``*``),
3. a user mark on one of the type names,
4. a built-in structure field rule (``sockaddr_in.sin_port`` ...),
5. a built-in type rule (``in_port_t``, ``__be16`` ...).

The first match wins; a ``host`` mark therefore switches a built-in rule off.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Dict, Iterable, List, Mapping, Optional, Tuple

from .checks import check_int, check_names, check_optional_int, check_str
from .errors import ParseError
from .kinds import Kind
from .marks import MarkSet

__all__ = (
    "ALIASES_BY_CANONICAL",
    "BUILTIN_FIELD_RULES",
    "BUILTIN_TYPE_RULES",
    "FAMILY_FIELDS",
    "NOT_INADDR_ANY_FIELDS",
    "NOT_INADDR_ANY_TYPES",
    "STRUCT_ALIASES",
    "ConstantContext",
    "FieldRef",
    "MemberInfo",
    "StoreSpan",
    "builtin_field_kind",
    "builtin_rule_rows",
    "builtin_type_kind",
    "canonical_struct_names",
    "inaddr_any_applies",
    "member_kind",
    "resolve_kind",
)


#: The context classes below validate their fields when they are built (names
#: are strings, offsets and sizes are ints) and store name lists as tuples, so a
#: malformed context raises :class:`ParseError` at construction instead of an
#: arbitrary exception later.


@dataclass(frozen=True)
class FieldRef:
    """The structure field a constant is stored to or compared with."""

    struct_names: Tuple[str, ...]
    field_name: str
    field_offset: int = 0
    field_size: int = 0

    def __post_init__(self) -> None:
        object.__setattr__(self, "struct_names", check_names(self.struct_names, "structure names"))
        check_str(self.field_name, "field name")
        check_int(self.field_offset, "field offset")
        check_int(self.field_size, "field size")


@dataclass(frozen=True)
class MemberInfo:
    """One member of a structure (for stores that cover several members)."""

    name: str
    offset: int
    size: int
    type_names: Tuple[str, ...] = ()

    def __post_init__(self) -> None:
        check_str(self.name, "member name")
        check_int(self.offset, "member offset")
        check_int(self.size, "member size")
        object.__setattr__(self, "type_names", check_names(self.type_names, "member type names"))


@dataclass(frozen=True)
class StoreSpan:
    """A store of a constant at ``offset`` into a structure with ``members``."""

    struct_names: Tuple[str, ...]
    offset: int
    members: Tuple[MemberInfo, ...]

    def __post_init__(self) -> None:
        object.__setattr__(self, "struct_names", check_names(self.struct_names, "structure names"))
        check_int(self.offset, "store offset")
        if isinstance(self.members, (str, bytes, bytearray)):
            raise ParseError("members must be a sequence of MemberInfo")
        try:
            members = tuple(self.members)
        except TypeError:
            raise ParseError(f"members must be a sequence of MemberInfo, got {type(self.members).__name__}") from None
        for member in members:
            if not isinstance(member, MemberInfo):
                raise ParseError(f"members must contain MemberInfo objects, got {type(member).__name__}")
        object.__setattr__(self, "members", members)


@dataclass(frozen=True)
class ConstantContext:
    """Everything the renderer learned about where a constant appears."""

    address: Optional[int] = None
    type_names: Tuple[str, ...] = ()
    field: Optional[FieldRef] = None
    span: Optional[StoreSpan] = None

    def __post_init__(self) -> None:
        check_optional_int(self.address, "address")
        object.__setattr__(self, "type_names", check_names(self.type_names, "type names"))
        if self.field is not None and not isinstance(self.field, FieldRef):
            raise ParseError(f"field must be a FieldRef, got {type(self.field).__name__}")
        if self.span is not None and not isinstance(self.span, StoreSpan):
            raise ParseError(f"span must be a StoreSpan, got {type(self.span).__name__}")

    @property
    def has_context(self) -> bool:
        """True when a type, field or wide store could match a rule (an address alone cannot)."""
        return bool(self.type_names) or self.field is not None or self.span is not None


#: Typedef names whose values are stored in a fixed byte order (read-only).
BUILTIN_TYPE_RULES: Mapping[str, Kind] = MappingProxyType({
    "in_port_t": Kind.PORT,
    "in_addr_t": Kind.IPV4,
    "n_short": Kind.NET16,
    "n_long": Kind.NET32,
    "__be16": Kind.BE16,
    "__be32": Kind.BE32,
    "be16": Kind.BE16,
    "be32": Kind.BE32,
    "be16_t": Kind.BE16,
    "be32_t": Kind.BE32,
    "rte_be16_t": Kind.BE16,
    "rte_be32_t": Kind.BE32,
    "__le16": Kind.LE16,
    "__le32": Kind.LE32,
    "le16": Kind.LE16,
    "le32": Kind.LE32,
    "le16_t": Kind.LE16,
    "le32_t": Kind.LE32,
    "rte_le16_t": Kind.LE16,
    "rte_le32_t": Kind.LE32,
    # <ipexport.h> (IcmpSendEcho, SendARP)
    "IPAddr": Kind.IPV4,
    "IPMask": Kind.IPV4,
})

#: ``(structure, field)`` pairs that hold network-order values (read-only).
BUILTIN_FIELD_RULES: Mapping[Tuple[str, str], Kind] = MappingProxyType({
    # <netinet/in.h>, <ws2def.h>, <ws2ipdef.h>
    ("sockaddr_in", "sin_port"): Kind.PORT,
    ("sockaddr_in", "sin_addr"): Kind.IPV4,
    ("sockaddr_in6", "sin6_port"): Kind.PORT,
    ("sockaddr_in6", "sin6_flowinfo"): Kind.NET32,
    ("in_addr", "s_addr"): Kind.IPV4,
    ("in_addr", "S_addr"): Kind.IPV4,
    ("in6_addr", "__u6_addr16"): Kind.NET16,
    ("in6_addr", "__u6_addr32"): Kind.NET32,
    ("in6_addr", "u6_addr16"): Kind.NET16,
    ("in6_addr", "u6_addr32"): Kind.NET32,
    ("in6_addr", "s6_addr16"): Kind.NET16,
    ("in6_addr", "s6_addr32"): Kind.NET32,
    ("in6_addr", "Word"): Kind.NET16,
    # the address as a whole, written 2 or 4 bytes at a time
    ("sockaddr_in6", "sin6_addr"): Kind.NET,
    ("in6_addr", "__in6_u"): Kind.NET,
    ("in6_addr", "__u6_addr"): Kind.NET,
    ("in6_addr", "in6_u"): Kind.NET,
    ("in6_addr", "u"): Kind.NET,
    ("in6_addr", "__u6_addr8"): Kind.NET,
    ("in6_addr", "u6_addr8"): Kind.NET,
    ("in6_addr", "s6_addr"): Kind.NET,
    ("in6_addr", "Byte"): Kind.NET,
    ("ip_mreq", "imr_multiaddr"): Kind.IPV4,
    ("ip_mreq", "imr_interface"): Kind.IPV4,
    # <netinet/ip.h>, <linux/ip.h>
    ("ip", "ip_src"): Kind.IPV4,
    ("ip", "ip_dst"): Kind.IPV4,
    ("iphdr", "saddr"): Kind.IPV4,
    ("iphdr", "daddr"): Kind.IPV4,
    ("iphdr", "tot_len"): Kind.NET16,
    ("iphdr", "id"): Kind.NET16,
    ("iphdr", "frag_off"): Kind.NET16,
    # <netinet/ip6.h>, <linux/ipv6.h>
    ("ip6_hdr", "ip6_src"): Kind.NET,
    ("ip6_hdr", "ip6_dst"): Kind.NET,
    ("ipv6hdr", "saddr"): Kind.NET,
    ("ipv6hdr", "daddr"): Kind.NET,
    ("ipv6hdr", "payload_len"): Kind.NET16,
    # <netinet/tcp.h>, <netinet/udp.h>
    ("tcphdr", "source"): Kind.PORT,
    ("tcphdr", "dest"): Kind.PORT,
    ("tcphdr", "th_sport"): Kind.PORT,
    ("tcphdr", "th_dport"): Kind.PORT,
    ("tcphdr", "seq"): Kind.NET32,
    ("tcphdr", "ack_seq"): Kind.NET32,
    ("tcphdr", "th_seq"): Kind.NET32,
    ("tcphdr", "th_ack"): Kind.NET32,
    ("tcphdr", "window"): Kind.NET16,
    ("tcphdr", "th_win"): Kind.NET16,
    ("udphdr", "source"): Kind.PORT,
    ("udphdr", "dest"): Kind.PORT,
    ("udphdr", "uh_sport"): Kind.PORT,
    ("udphdr", "uh_dport"): Kind.PORT,
    ("udphdr", "len"): Kind.NET16,
    ("udphdr", "uh_ulen"): Kind.NET16,
    # <net/ethernet.h>, <linux/if_ether.h>, <net/if_arp.h>
    ("ethhdr", "h_proto"): Kind.NET16,
    ("ether_header", "ether_type"): Kind.NET16,
    ("arphdr", "ar_hrd"): Kind.NET16,
    ("arphdr", "ar_pro"): Kind.NET16,
    ("arphdr", "ar_op"): Kind.NET16,
    # <ipexport.h>: the reply of IcmpSendEcho
    ("ICMP_ECHO_REPLY", "Address"): Kind.IPV4,
    # <tcpmib.h>, <udpmib.h>, <ipmib.h> (IP Helper): addresses in network order, ports in network
    # order in the low 16 bits of a DWORD
    ("MIB_TCPROW", "dwLocalAddr"): Kind.IPV4,
    ("MIB_TCPROW", "dwLocalPort"): Kind.PORT,
    ("MIB_TCPROW", "dwRemoteAddr"): Kind.IPV4,
    ("MIB_TCPROW", "dwRemotePort"): Kind.PORT,
    ("MIB_TCPROW2", "dwLocalAddr"): Kind.IPV4,
    ("MIB_TCPROW2", "dwLocalPort"): Kind.PORT,
    ("MIB_TCPROW2", "dwRemoteAddr"): Kind.IPV4,
    ("MIB_TCPROW2", "dwRemotePort"): Kind.PORT,
    ("MIB_TCPROW_OWNER_PID", "dwLocalAddr"): Kind.IPV4,
    ("MIB_TCPROW_OWNER_PID", "dwLocalPort"): Kind.PORT,
    ("MIB_TCPROW_OWNER_PID", "dwRemoteAddr"): Kind.IPV4,
    ("MIB_TCPROW_OWNER_PID", "dwRemotePort"): Kind.PORT,
    ("MIB_TCPROW_OWNER_MODULE", "dwLocalAddr"): Kind.IPV4,
    ("MIB_TCPROW_OWNER_MODULE", "dwLocalPort"): Kind.PORT,
    ("MIB_TCPROW_OWNER_MODULE", "dwRemoteAddr"): Kind.IPV4,
    ("MIB_TCPROW_OWNER_MODULE", "dwRemotePort"): Kind.PORT,
    ("MIB_UDPROW", "dwLocalAddr"): Kind.IPV4,
    ("MIB_UDPROW", "dwLocalPort"): Kind.PORT,
    ("MIB_UDPROW_OWNER_PID", "dwLocalAddr"): Kind.IPV4,
    ("MIB_UDPROW_OWNER_PID", "dwLocalPort"): Kind.PORT,
    ("MIB_UDPROW_OWNER_MODULE", "dwLocalAddr"): Kind.IPV4,
    ("MIB_UDPROW_OWNER_MODULE", "dwLocalPort"): Kind.PORT,
    ("MIB_IPNETROW", "dwAddr"): Kind.IPV4,
    ("MIB_IPADDRROW", "dwAddr"): Kind.IPV4,
    ("MIB_IPADDRROW", "dwMask"): Kind.IPV4,
    ("MIB_IPFORWARDROW", "dwForwardDest"): Kind.IPV4,
    ("MIB_IPFORWARDROW", "dwForwardMask"): Kind.IPV4,
    ("MIB_IPFORWARDROW", "dwForwardNextHop"): Kind.IPV4,
})

#: Other spellings of the structures above (Windows typedefs and structure tags; read-only).
STRUCT_ALIASES: Mapping[str, str] = MappingProxyType({
    "SOCKADDR_IN": "sockaddr_in",
    "SOCKADDR_IN6": "sockaddr_in6",
    "SOCKADDR_IN6_LH": "sockaddr_in6",
    "SOCKADDR_IN6_W2KSP1": "sockaddr_in6",
    "IN_ADDR": "in_addr",
    "IN6_ADDR": "in6_addr",
    "IP_MREQ": "ip_mreq",
    "icmp_echo_reply": "ICMP_ECHO_REPLY",
    "_MIB_TCPROW": "MIB_TCPROW",
    "MIB_TCPROW_LH": "MIB_TCPROW",
    "_MIB_TCPROW_LH": "MIB_TCPROW",
    "MIB_TCPROW_W2K": "MIB_TCPROW",
    "_MIB_TCPROW_W2K": "MIB_TCPROW",
    "_MIB_TCPROW2": "MIB_TCPROW2",
    "_MIB_TCPROW_OWNER_PID": "MIB_TCPROW_OWNER_PID",
    "_MIB_TCPROW_OWNER_MODULE": "MIB_TCPROW_OWNER_MODULE",
    "_MIB_UDPROW": "MIB_UDPROW",
    "_MIB_UDPROW_OWNER_PID": "MIB_UDPROW_OWNER_PID",
    "_MIB_UDPROW_OWNER_MODULE": "MIB_UDPROW_OWNER_MODULE",
    "_MIB_IPNETROW": "MIB_IPNETROW",
    "MIB_IPNETROW_LH": "MIB_IPNETROW",
    "_MIB_IPNETROW_LH": "MIB_IPNETROW",
    "MIB_IPNETROW_W2K": "MIB_IPNETROW",
    "_MIB_IPNETROW_W2K": "MIB_IPNETROW",
    "_MIB_IPADDRROW": "MIB_IPADDRROW",
    "MIB_IPADDRROW_XP": "MIB_IPADDRROW",
    "_MIB_IPADDRROW_XP": "MIB_IPADDRROW",
    "MIB_IPADDRROW_W2K": "MIB_IPADDRROW",
    "_MIB_IPADDRROW_W2K": "MIB_IPADDRROW",
    "_MIB_IPFORWARDROW": "MIB_IPFORWARDROW",
})

#: Address-family members, shown as ``AF_INET`` inside a wide store.
FAMILY_FIELDS = frozenset({"sin_family", "sin6_family"})

#: ``ipv4`` fields whose 0 is a netmask or a default-route destination, never ``INADDR_ANY``.
NOT_INADDR_ANY_FIELDS = frozenset({
    ("MIB_IPADDRROW", "dwMask"),
    ("MIB_IPFORWARDROW", "dwForwardDest"),
    ("MIB_IPFORWARDROW", "dwForwardMask"),
})
#: ``ipv4`` typedefs whose 0 is a netmask, never ``INADDR_ANY``.
NOT_INADDR_ANY_TYPES = frozenset({"IPMask"})


def canonical_struct_names(names: Iterable[str]) -> Tuple[str, ...]:
    """``names`` followed by every other spelling of the same structures (no duplicates).

    The other spellings of a structure are its canonical name and all of its
    aliases (``SOCKADDR_IN`` -> ``sockaddr_in``, and ``sockaddr_in`` ->
    ``SOCKADDR_IN``), so a mark made under one spelling applies under all of
    them.  The given names come first and keep their order.
    """
    given = check_names(names, "structure names")
    result: List[str] = []
    for name in given:
        if name and name not in result:
            result.append(name)
    for name in given:
        canonical = STRUCT_ALIASES.get(name, name)
        for candidate in (canonical, *ALIASES_BY_CANONICAL.get(canonical, ())):
            if candidate and candidate not in result:
                result.append(candidate)
    return tuple(result)


def inaddr_any_applies(struct_names: Iterable[str], field_name: Optional[str], type_names: Iterable[str]) -> bool:
    """Whether an ``ipv4`` value of 0 stored in this field or typed with these names may be named ``INADDR_ANY``.

    Not for a netmask or a route destination (:data:`NOT_INADDR_ANY_FIELDS`,
    under any spelling of the structure, and :data:`NOT_INADDR_ANY_TYPES`):
    there 0 means "no bits" or "the default route", not "any local address".
    """
    if field_name is not None:
        check_str(field_name, "field name")
        for struct in canonical_struct_names(struct_names):
            if (struct, field_name) in NOT_INADDR_ANY_FIELDS:
                return False
    return not any(name in NOT_INADDR_ANY_TYPES for name in check_names(type_names, "type names"))


def builtin_field_kind(struct_names: Iterable[str], field_name: str) -> Optional[Kind]:
    """Built-in kind of ``field_name`` in the first of ``struct_names`` that has one."""
    check_str(field_name, "field name")
    for struct in canonical_struct_names(struct_names):
        kind = BUILTIN_FIELD_RULES.get((struct, field_name))
        if kind is not None:
            return kind
    return None


def builtin_type_kind(type_names: Iterable[str]) -> Optional[Kind]:
    """Built-in kind of the first rule-bearing name in ``type_names``."""
    for name in check_names(type_names, "type names"):
        kind = BUILTIN_TYPE_RULES.get(name)
        if kind is not None:
            return kind
    return None


def _check_marks(marks: object) -> MarkSet:
    if not isinstance(marks, MarkSet):
        raise ParseError(f"marks must be a MarkSet, got {type(marks).__name__}")
    return marks


def resolve_kind(
    context: ConstantContext,
    value: int,
    marks: MarkSet,
    *,
    builtin_rules: bool = True,
) -> Optional[Kind]:
    """The kind for a constant ``value`` in ``context`` (``host`` included), or None.

    A ``context`` that is not a :class:`ConstantContext` or ``marks`` that is
    not a :class:`MarkSet` raises :class:`ParseError`.
    """
    if not isinstance(context, ConstantContext):
        raise ParseError(f"context must be a ConstantContext, got {type(context).__name__}")
    _check_marks(marks)
    if context.address is not None:
        kind = marks.address_kind(context.address, value)
        if kind is not None:
            return kind
    field = context.field
    struct_names = canonical_struct_names(field.struct_names) if field is not None else ()
    if field is not None:
        kind = marks.field_kind(struct_names, field.field_name)
        if kind is not None:
            return kind
    kind = marks.type_kind(context.type_names)
    if kind is not None:
        return kind
    if not builtin_rules:
        return None
    if field is not None:
        kind = builtin_field_kind(struct_names, field.field_name)
        if kind is not None:
            return kind
    return builtin_type_kind(context.type_names)


def member_kind(
    struct_names: Tuple[str, ...],
    member: MemberInfo,
    marks: MarkSet,
    *,
    builtin_rules: bool = True,
) -> Optional[Kind]:
    """The kind of one member of a structure (field marks, type marks, then built-ins)."""
    if not isinstance(member, MemberInfo):
        raise ParseError(f"member must be a MemberInfo, got {type(member).__name__}")
    _check_marks(marks)
    struct_names = canonical_struct_names(struct_names)
    kind = marks.field_kind(struct_names, member.name)
    if kind is None:
        kind = marks.type_kind(member.type_names)
    if kind is None and builtin_rules:
        kind = builtin_field_kind(struct_names, member.name)
        if kind is None:
            kind = builtin_type_kind(member.type_names)
    return kind


def builtin_rule_rows() -> List[Tuple[str, str, Kind]]:
    """``(scope, name, kind)`` for every built-in rule, fields first, each group sorted."""
    rows: List[Tuple[str, str, Kind]] = [
        ("field", f"{struct}.{field}", kind) for (struct, field), kind in sorted(BUILTIN_FIELD_RULES.items())
    ]
    rows.extend(("type", name, kind) for name, kind in sorted(BUILTIN_TYPE_RULES.items()))
    return rows


def _aliases_by_canonical() -> Dict[str, List[str]]:
    grouped: Dict[str, List[str]] = {}
    for alias, canonical in sorted(STRUCT_ALIASES.items()):
        grouped.setdefault(canonical, []).append(alias)
    return grouped


#: Canonical structure name -> its aliases (for reports; read-only).
ALIASES_BY_CANONICAL: Mapping[str, Tuple[str, ...]] = MappingProxyType({
    canonical: tuple(aliases) for canonical, aliases in _aliases_by_canonical().items()
})
