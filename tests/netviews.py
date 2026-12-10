"""Builders for fake binary views that carry the socket types the renderer looks for."""

from __future__ import annotations

from types import SimpleNamespace

import binaryninja as bn

U8 = bn.IntegerType(1)
U16 = bn.IntegerType(2)
U32 = bn.IntegerType(4)


def socket_view(endianness=bn.Endianness.LittleEndian, platform="linux-x86_64", session_id=1, view_type="ELF"):
    """A view with Linux-style socket types and one function; returns ``(bv, func, types)``."""
    arch = bn.Architecture("mips32" if endianness == bn.Endianness.BigEndian else "x86_64", endianness)
    bv = bn.BinaryView(bytes(64), start=0x404000, session_id=session_id, view_type=view_type,
                       endianness=endianness, platform=bn.Platform(platform, arch), arch=arch)
    t = SimpleNamespace()
    t.in_port_t = bv.define_named_type("in_port_t", bn.IntegerType(2))
    t.in_addr_t = bv.define_named_type("in_addr_t", bn.IntegerType(4))
    t.my_port_t = bv.define_named_type("my_port_t", t.in_port_t)
    t.be16 = bv.define_named_type("__be16", bn.IntegerType(2))
    t.wide_t = bv.define_named_type("wide_t", bn.IntegerType(8))
    t.in_addr_struct = bn.StructureType([bn.StructureMember(t.in_addr_t, "s_addr", 0)])
    t.in_addr = bv.define_named_type("in_addr", t.in_addr_struct)
    t.sockaddr_in_struct = bn.StructureType([
        bn.StructureMember(U16, "sin_family", 0),
        bn.StructureMember(t.in_port_t, "sin_port", 2),
        bn.StructureMember(t.in_addr, "sin_addr", 4),
        bn.StructureMember(bn.ArrayType(U8, 8), "sin_zero", 8),
    ])
    t.sockaddr_in = bv.define_named_type("sockaddr_in", t.sockaddr_in_struct)
    t.SOCKADDR_IN = bv.define_named_type("SOCKADDR_IN", t.sockaddr_in)
    t.PSOCKADDR_IN = bv.define_named_type("PSOCKADDR_IN", bn.PointerType(t.sockaddr_in))
    t.in6_union = bn.StructureType([
        bn.StructureMember(bn.ArrayType(U8, 16), "__u6_addr8", 0),
        bn.StructureMember(bn.ArrayType(U16, 8), "__u6_addr16", 0),
        bn.StructureMember(bn.ArrayType(U32, 4), "__u6_addr32", 0),
    ], union=True)
    t.in6_addr = bv.define_named_type("in6_addr", bn.StructureType([bn.StructureMember(t.in6_union, "__in6_u", 0)]))
    t.ethhdr = bv.define_named_type("ethhdr", bn.StructureType([
        bn.StructureMember(bn.ArrayType(U8, 6), "h_dest", 0),
        bn.StructureMember(bn.ArrayType(U8, 6), "h_source", 6),
        bn.StructureMember(t.be16, "h_proto", 12),
    ]))
    t.flags = bv.define_named_type("flags_t", bn.StructureType([
        bn.StructureMember(U16, "low", 0, bit_width=4),
        bn.StructureMember(U16, "port", 2),
    ]))
    func = bv.add_function(0x401000, "main", size=0x1000)
    return bv, func, t


def windows_in_addr(bv):
    """``struct in_addr { union { struct {...} S_un_b; ULONG S_addr; } S_un; }`` (anonymous union)."""
    bytes_struct = bn.StructureType([bn.StructureMember(U8, name, index) for index, name in enumerate("abcd")])
    union = bn.StructureType([
        bn.StructureMember(bytes_struct, "S_un_b", 0),
        bn.StructureMember(U32, "S_addr", 0),
    ], union=True)
    return bv.define_named_type("IN_ADDR", bn.StructureType([bn.StructureMember(union, "S_un", 0)]),
                                type_id="id:win_in_addr")


def var(h, name, var_type):
    """``HLIL_VAR`` of a new variable of ``var_type``."""
    return bn.HighLevelILVar(h, bn.Variable(name, var_type))


def field(h, src, offset, member_index=None, expr_type=None, size=4, deref=False):
    cls = bn.HighLevelILDerefField if deref else bn.HighLevelILStructField
    return cls(h, src, offset, member_index, size=size, expr_type=expr_type)


def const(h, value, size, address=0x401010, expr_type=None):
    return bn.HighLevelILConst(h, value, size, address=address, expr_type=expr_type)
