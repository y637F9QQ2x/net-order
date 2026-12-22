"""Network Order core: pure standard-library logic, no Binary Ninja imports.

Everything the plugin decides (byte swaps, rule matching, marks, formatting,
plausibility, socket-address decoding and scanning) lives here so it can be tested
without Binary Ninja.
"""

from __future__ import annotations

from .addresses import format_ipv6, int_to_ipv4, ipv4_from_bytes, is_plausible_ipv4, is_plausible_port
from .byteorder import (
    bswap,
    bswap16,
    bswap32,
    bswap64,
    htonl,
    htons,
    ntohl,
    ntohs,
    stored_to_logical,
    to_unsigned,
    try_unsigned,
)
from .config import SETTINGS, CachedValue, RenderOptions, options_from_values
from .engine import decide, member_slots
from .errors import ParseError
from .formatting import MemberSlot, Piece, Rendering, family_name, format_number, render, render_composite
from .kinds import KIND_ORDER, Kind, kind_choices, kind_from_choice, parse_kind
from .marks import MarkRegistry, MarkSet, Target, parse_name_target
from .plausibility import Plausibility, parse_plausibility
from .report import decode_report, escape_markdown, rules_report
from .rules import (
    BUILTIN_FIELD_RULES,
    BUILTIN_TYPE_RULES,
    ConstantContext,
    FieldRef,
    MemberInfo,
    StoreSpan,
    resolve_kind,
)
from .scan import FoundSockaddr, find_sockaddrs, scan_lines
from .sockaddr import Sockaddr, decode_sockaddr, describe_bytes, os_from_platform, sanity_notes

__all__ = (
    "BUILTIN_FIELD_RULES",
    "BUILTIN_TYPE_RULES",
    "CachedValue",
    "ConstantContext",
    "FieldRef",
    "FoundSockaddr",
    "KIND_ORDER",
    "Kind",
    "MarkRegistry",
    "MarkSet",
    "MemberInfo",
    "MemberSlot",
    "ParseError",
    "Piece",
    "Plausibility",
    "RenderOptions",
    "Rendering",
    "SETTINGS",
    "Sockaddr",
    "StoreSpan",
    "Target",
    "bswap",
    "bswap16",
    "bswap32",
    "bswap64",
    "decide",
    "decode_report",
    "decode_sockaddr",
    "describe_bytes",
    "escape_markdown",
    "family_name",
    "find_sockaddrs",
    "format_ipv6",
    "format_number",
    "htonl",
    "htons",
    "int_to_ipv4",
    "ipv4_from_bytes",
    "is_plausible_ipv4",
    "is_plausible_port",
    "kind_choices",
    "kind_from_choice",
    "member_slots",
    "ntohl",
    "ntohs",
    "options_from_values",
    "os_from_platform",
    "parse_kind",
    "parse_name_target",
    "parse_plausibility",
    "render",
    "render_composite",
    "resolve_kind",
    "rules_report",
    "sanity_notes",
    "scan_lines",
    "stored_to_logical",
    "to_unsigned",
    "try_unsigned",
)
