"""Binary Ninja glue: the constant renderer, HLIL context extraction and mark storage.

This module and ``plugin.py`` are the only ones that import ``binaryninja``.
Everything here only *collects* facts from Binary Ninja objects (type names,
the structure field a constant is stored to, the target's byte order) and
hands them to the pure core, which makes every decision.

Python constant renderers run for every constant on screen and hold the GIL,
so :func:`accepts_type` is a handful of attribute checks and
:func:`render_constant` stops as early as possible for constants that no rule
can match.
"""

from __future__ import annotations

import re
import threading
from typing import Any, Callable, Dict, Hashable, Iterable, List, Optional, Sequence, Set, Tuple

import binaryninja
from binaryninja import (
    Endianness,
    HighLevelILOperation,
    InstructionTextToken,
    InstructionTextTokenType,
    NamedTypeReferenceClass,
    Settings,
    SettingsScope,
    StructureVariant,
)

from .core.byteorder import try_unsigned
from .core.config import (
    KEY_BUILTIN_RULES,
    KEY_ENABLED,
    KEY_PLAUSIBILITY,
    LEGACY_KEYS,
    SETTINGS,
    CachedValue,
    RenderOptions,
    options_from_values,
)
from .core.engine import decide
from .core.errors import ParseError
from .core.formatting import ROLE_CLOSE, ROLE_INTEGER, ROLE_NAME, ROLE_OPEN, ROLE_OPERATOR, ROLE_STRING, ROLE_TEXT, Rendering
from .core.marks import SCOPE_ADDRESS, SCOPE_FIELD, WILDCARD, MarkRegistry, MarkSet, Target
from .core.plausibility import Plausibility
from .core.kinds import Kind
from .core.rules import BUILTIN_TYPE_RULES, ConstantContext, FieldRef, MemberInfo, StoreSpan, canonical_struct_names
from .core.scan import DEFAULT_SCAN_LIMIT, SCAN_OVERLAP, FoundSockaddr, find_sockaddrs
from .core.sockaddr import MAX_DECODE_BYTES, describe_bytes, os_from_platform

__all__ = [
    "LEGACY_MARKS_KEY",
    "LOGGER_NAME",
    "MARKS_BACKUP_KEY",
    "MARKS_KEY",
    "NetworkOrderRenderer",
    "OPTIONS",
    "REGISTRY",
    "RENDERER_NAME",
    "SCAN_CHUNK",
    "accepts_type",
    "constant_context",
    "current_function",
    "describe_address",
    "discard_unreadable_marks",
    "emit",
    "field_context",
    "functions_for_target",
    "functions_for_targets",
    "host_is_big_endian",
    "load_marks",
    "log",
    "marks_for",
    "migrate_settings",
    "on_view_ready",
    "read_options",
    "refresh_functions",
    "register_renderer",
    "render_constant",
    "save_marks",
    "scan_ranges",
    "scan_view",
    "stored_marks_unreadable",
    "targets_at",
    "type_exists",
    "type_names",
    "update_marks",
    "view_key",
]

LOGGER_NAME = "Network Order"
#: Metadata key of the marks: the versioned JSON document of :meth:`MarkSet.to_json`.
MARKS_KEY = "net_order.state"
#: Where the first release stored the same document.  It is read while :data:`MARKS_KEY` is absent
#: and removed when the marks are next saved, so marks made with that release carry over on upgrade.
LEGACY_MARKS_KEY = "netOrder.marks"
#: Where :func:`discard_unreadable_marks` keeps a copy of stored marks it removes.
MARKS_BACKUP_KEY = MARKS_KEY + ".corrupt"
RENDERER_NAME = "NetworkOrderConstants"
#: Most targets offered by the mark dialog for one line.
MAX_TARGETS = 32
#: Most functions re-analyzed after a mark changes.
MAX_REFRESH = 256
_MAX_TYPE_HOPS = 4
_MAX_ENCLOSING = 4
_MAX_CAST_HOPS = 2
_MAX_LOGGED_ERRORS = 3

_OP = HighLevelILOperation
_CASTS = frozenset({_OP.HLIL_ZX, _OP.HLIL_SX, _OP.HLIL_LOW_PART})
_FIELDS = frozenset({_OP.HLIL_STRUCT_FIELD, _OP.HLIL_DEREF_FIELD})
_COMPARES = frozenset({_OP.HLIL_CMP_E, _OP.HLIL_CMP_NE})
_CALLS = frozenset({_OP.HLIL_CALL, _OP.HLIL_TAILCALL})

_NamedTypeReferenceType = binaryninja.NamedTypeReferenceType
_StructureType = binaryninja.StructureType
_PointerType = binaryninja.PointerType
_FunctionType = binaryninja.FunctionType
_IntegerType = binaryninja.IntegerType
_EnumerationType = binaryninja.EnumerationType
_TYPEDEF = NamedTypeReferenceClass.TypedefNamedTypeClass
_UNION = StructureVariant.UnionStructureType
#: Names compilers and loaders give to anonymous aggregates (``anonymous_struct_12``, ``__anon_union_0x10``).
#: A numeric suffix is ``0x`` hex, or else holds at least one digit (and starts with one when no
#: separator precedes it), so real names spelled with hex letters (``AnonDB``, ``UnnamedFeed``,
#: ``anon_cafe``) are not taken for it.
_ANONYMOUS_NAME = re.compile(
    r"(?:__)?(?:anonymous|unnamed|anon)(?:[_-](?:struct|union|class|enum|type|tag))?"
    r"(?:[_-]?0x[0-9a-f]+|[_-](?=[0-9a-f]*[0-9])[0-9a-f]+|[0-9][0-9a-f]*)?",
    re.IGNORECASE,
)

_TOKEN_TYPES = {
    ROLE_NAME: InstructionTextTokenType.TextToken,
    ROLE_INTEGER: InstructionTextTokenType.IntegerToken,
    ROLE_STRING: InstructionTextTokenType.StringToken,
    ROLE_OPERATOR: InstructionTextTokenType.OperationToken,
    ROLE_TEXT: InstructionTextTokenType.TextToken,
}

def _view_evicted(key: Hashable, marks: MarkSet) -> None:
    """Registry callback: say so when the cached marks of a view are dropped to stay under the view cap."""
    if marks:
        log("warn", f"more than {REGISTRY.max_views} views were opened in this session, so the cached marks of an "
                    f"older view ({len(marks)} mark(s)) were dropped from memory; they stay in its database and "
                    f"are loaded again the next time that view is rendered")


#: Marks of every open view (see :func:`view_key`).
REGISTRY = MarkRegistry(on_evict=_view_evicted)
_MARKS_LOCK = threading.RLock()
_ERRORS = {"count": 0}
_LAST_WARNINGS: List[Tuple[str, ...]] = [()]


# ---------------------------------------------------------------------------
# logging and settings
# ---------------------------------------------------------------------------

def log(level: str, message: str) -> None:
    """Log through Binary Ninja under the plugin's logger name."""
    writer = {
        "debug": binaryninja.log_debug,
        "info": binaryninja.log_info,
        "warn": binaryninja.log_warn,
        "error": binaryninja.log_error,
    }.get(level, binaryninja.log_info)
    writer(message, LOGGER_NAME)


def _report_error(where: str, exc: BaseException) -> None:
    """Log the first few unexpected renderer failures (never raise from a renderer)."""
    _ERRORS["count"] += 1
    if _ERRORS["count"] <= _MAX_LOGGED_ERRORS:
        log("warn", f"{where} failed: {type(exc).__name__}: {exc}")


def read_options() -> RenderOptions:
    """Read and validate the settings; invalid values become logged warnings."""
    values = {}
    try:
        settings = Settings()
    except Exception:  # pragma: no cover - defensive: settings backend unavailable
        return RenderOptions()
    for key, getter in ((KEY_ENABLED, "get_bool"), (KEY_BUILTIN_RULES, "get_bool"), (KEY_PLAUSIBILITY, "get_string")):
        try:
            if settings.contains(key):
                values[key] = getattr(settings, getter)(key)
        except Exception:
            continue
    options, warnings = options_from_values(values)
    if warnings != _LAST_WARNINGS[0]:
        _LAST_WARNINGS[0] = warnings
        for warning in warnings:
            log("warn", warning)
    return options


#: Settings snapshot, re-read at most once per second.
OPTIONS = CachedValue(read_options, ttl=1.0)


def migrate_settings() -> List[str]:
    """Carry user values stored under the keys of the first release (``netOrder.*``) over to the current keys.

    Run right after the settings are registered.  Binary Ninja carries such a
    value over by itself, because every setting lists its old key under
    ``"aliases"``; this also covers an old key that is still registered (an
    older copy of the plugin loaded in the same session).  A current key that
    already holds a user value is never touched and the old value is left in
    place, so running this again changes nothing and an older copy keeps its
    settings.  Returns the current keys that received a value; never raises.
    """
    try:
        settings = Settings()
    except Exception:  # pragma: no cover - defensive: settings backend unavailable
        return []
    user = SettingsScope.SettingsUserScope
    types = {key: properties["type"] for key, properties in SETTINGS}
    migrated: List[str] = []
    for key, legacy in LEGACY_KEYS:
        boolean = types[key] == "boolean"
        try:
            get = settings.get_bool_with_scope if boolean else settings.get_string_with_scope
            if not settings.contains(key) or not settings.contains(legacy):
                continue
            if get(key)[1] == user:
                continue  # the user already has a value under the current key (or it was carried over)
            value, scope = get(legacy)
            if scope != user or not isinstance(value, bool if boolean else str):
                continue
            stored = (settings.set_bool if boolean else settings.set_string)(key, value, None, user)
            if stored:
                migrated.append(key)
        except Exception:
            continue
    return migrated


# ---------------------------------------------------------------------------
# marks
# ---------------------------------------------------------------------------

def view_key(bv: Any) -> Hashable:
    """Identity of a binary view in :data:`REGISTRY` (session id plus view type)."""
    try:
        return ("session", bv.file.session_id, bv.view_type)
    except Exception:
        return ("object", id(bv))


def _stored_marks(bv: Any) -> Optional[Tuple[str, Any]]:
    """``(key, value)`` of the stored marks document, or None when there is none.

    :data:`MARKS_KEY` wins; the first release's key (:data:`LEGACY_MARKS_KEY`)
    is read only while the current key is absent.  A failure to query the
    metadata other than "no such key" propagates.
    """
    for key in (MARKS_KEY, LEGACY_MARKS_KEY):
        try:
            return key, bv.query_metadata(key)
        except KeyError:
            continue
    return None


def _remove_metadata(bv: Any, key: str) -> None:
    try:
        bv.remove_metadata(key)
    except KeyError:
        pass


_MAX_IMAGE_BASE = (1 << 64) - 1


def _image_base(bv: Any) -> Optional[int]:
    """The image base of ``bv`` (it changes when the view is rebased), or None when unavailable."""
    try:
        base = bv.image_base
    except Exception:
        return None
    if isinstance(base, bool) or not isinstance(base, int) or not 0 <= base <= _MAX_IMAGE_BASE:
        return None
    return base


#: Per view (by :func:`view_key`): the image base the view had when this session first read a stored
#: marks document that records none (one written before the base was stored).  Its constant marks
#: belong to that base, so they still move when the view is rebased later in the session.
_UNRECORDED_BASES: Dict[Hashable, int] = {}
_UNRECORDED_BASES_LOCK = threading.Lock()
_MAX_UNRECORDED_BASES = 256


def _unrecorded_base(bv: Any, base: int) -> int:
    """The image base of a stored document without one: ``base`` the first time, the remembered one after."""
    key = view_key(bv)
    try:
        with _UNRECORDED_BASES_LOCK:
            known = _UNRECORDED_BASES.get(key)
            if known is not None:
                return known
            _UNRECORDED_BASES[key] = base
            while len(_UNRECORDED_BASES) > _MAX_UNRECORDED_BASES:
                _UNRECORDED_BASES.pop(next(iter(_UNRECORDED_BASES)))
    except TypeError:  # an unhashable key is never remembered
        pass
    return base


def _parse_marks(bv: Any, raw: Any) -> MarkSet:
    """Parse a stored marks document and move its constant marks to the current image base of ``bv``."""
    marks = MarkSet.from_json(raw)
    base = _image_base(bv)
    if base is not None and marks.base is None and marks.has_addresses:
        marks = marks.at_base(_unrecorded_base(bv, base))
    return marks.at_base(base)


def _read_marks(bv: Any, strict: bool) -> MarkSet:
    try:
        stored = _stored_marks(bv)
    except Exception as exc:
        if strict:
            raise RuntimeError(f"could not read the stored marks, so nothing was changed: {exc}") from exc
        log("warn", f"could not read stored marks: {exc}")
        return MarkSet()
    if stored is None:
        return MarkSet().at_base(_image_base(bv))
    try:
        return _parse_marks(bv, stored[1])
    except ParseError as exc:
        if strict:
            raise RuntimeError(
                f"the stored marks cannot be read ({exc}), so nothing was changed; if a newer version of this "
                f"plugin wrote them, update it, otherwise 'Clear all marks' discards them (a copy is kept under "
                f"{MARKS_BACKUP_KEY})"
            ) from exc
        log("warn", f"ignoring unreadable stored marks: {exc}")
        return MarkSet()


def stored_marks_unreadable(bv: Any) -> Optional[str]:
    """Why the marks stored in ``bv`` cannot be parsed, or None when there are none or they parse.

    A failure to query the metadata itself (other than "no marks stored")
    propagates, so a caller never mistakes a transient read error for marks
    that can be discarded.
    """
    stored = _stored_marks(bv)
    if stored is None:
        return None
    try:
        _parse_marks(bv, stored[1])
    except ParseError as exc:
        return str(exc)
    return None


def discard_unreadable_marks(bv: Any) -> bool:
    """Remove stored marks that cannot be parsed, keeping a copy under :data:`MARKS_BACKUP_KEY`.

    The stored value is read again under the marks lock; nothing happens (and
    False is returned) when there is none or it parses after all.  The copy is
    stored before the original is removed, so a failure leaves the original.
    Afterwards the renderer sees whatever is still stored (normally nothing).
    """
    with _MARKS_LOCK:
        stored = _stored_marks(bv)
        if stored is None:
            return False
        key, raw = stored
        try:
            _parse_marks(bv, raw)
        except ParseError:
            pass
        else:
            return False
        bv.store_metadata(MARKS_BACKUP_KEY, raw)
        _remove_metadata(bv, key)
        REGISTRY.set(view_key(bv), load_marks(bv))
    return True


def load_marks(bv: Any) -> MarkSet:
    """The marks stored in ``bv`` (empty when absent or unreadable)."""
    return _read_marks(bv, strict=False)


def save_marks(bv: Any, marks: MarkSet) -> None:
    """Store ``marks`` in ``bv`` under :data:`MARKS_KEY` (removing the entry when there are none).

    The first release's entry (:data:`LEGACY_MARKS_KEY`) is removed after the
    marks are stored, which completes their move to the current key and keeps
    marks that were cleared from coming back from the old entry.
    """
    if marks:
        # Records the image base with the constant marks, so a rebased view can move them.
        bv.store_metadata(MARKS_KEY, marks.at_base(_image_base(bv)).to_json())
    else:
        _remove_metadata(bv, MARKS_KEY)
    _remove_metadata(bv, LEGACY_MARKS_KEY)


def marks_for(bv: Any) -> MarkSet:
    """The marks of ``bv``, loaded from its metadata the first time.

    The renderer calls this on analysis threads.  A lazily loaded set is only
    stored when no marks were published meanwhile, so a slow load can never
    replace marks that :func:`update_marks` saved in the meantime.
    """
    key = view_key(bv)
    marks = REGISTRY.get(key)
    if marks is None:
        marks = REGISTRY.setdefault(key, load_marks(bv))
    elif marks.has_addresses and marks.base is not None:
        base = _image_base(bv)
        if base is not None and base != marks.base:
            # A rebased view keeps its session and view type, so the cached constant marks still
            # hold the old addresses: move them in memory (no lock, no metadata read on this thread)
            # and publish the result only while the cached set is still the one published.
            try:
                rebased = marks.at_base(base)
            except ParseError as exc:
                log("warn", f"could not move the constant marks to image base {base:#x}: {exc}")
                rebased = MarkSet().at_base(base)  # what loading them at this base gives
            marks = REGISTRY.replace(key, marks, rebased)
    return marks


def update_marks(bv: Any, change: Callable[[MarkSet], MarkSet]) -> MarkSet:
    """Apply ``change`` to the stored marks of ``bv``, save them and publish them to the renderer.

    The stored marks are read again first.  When they cannot be read (an error
    other than "no marks stored") or cannot be parsed (corrupt, too large, or
    written by a newer version), RuntimeError is raised and nothing is saved,
    so neither a transient read failure nor an unknown format can overwrite
    the user's marks.  :func:`discard_unreadable_marks` removes such marks.
    """
    with _MARKS_LOCK:
        # The published set carries the image base, so the renderer can move it after a rebase.
        updated = change(_read_marks(bv, strict=True)).at_base(_image_base(bv))
        save_marks(bv, updated)
        REGISTRY.set(view_key(bv), updated)
    return updated


def on_view_ready(bv: Any) -> None:
    """View event: make the stored marks of a newly opened view visible to the renderer.

    Preloading matters for marks on single constants: the renderer skips
    constants without other context unless some loaded view has such marks.
    Like :func:`marks_for`, the event only fills in a view that has no marks
    loaded yet, so it can never replace marks a command published meanwhile.
    It takes no lock while it calls into Binary Ninja: view events run on
    analysis threads, and waiting there for a command could stall analysis.
    """
    try:
        key = view_key(bv)
        if REGISTRY.get(key) is None:
            REGISTRY.setdefault(key, load_marks(bv))
    except Exception as exc:
        log("warn", f"could not load marks: {exc}")


# ---------------------------------------------------------------------------
# types
# ---------------------------------------------------------------------------

def _add(names: List[str], name: object) -> None:
    text = str(name)
    if text and text not in names:
        names.append(text)


def _definition(view: Any, ntr: Any) -> Any:
    """The type a named type reference points at (one hop), or None.

    The reference's type id is tried first; a reference whose id the view does
    not know (an empty id, or a type imported under another id) is looked up
    by its name.
    """
    if view is None:
        return None
    try:
        found = view.get_type_by_id(ntr.type_id)
    except Exception:
        found = None
    if found is None:
        try:
            found = view.get_type_by_name(ntr.name)
        except Exception:
            found = None
    return found


def type_names(t: Any, view: Any = None) -> Tuple[str, ...]:
    """Names of ``t`` and of the typedefs it goes through: ``my_port_t`` -> ``in_port_t`` -> ...

    A named type reference contributes its name and is followed one hop at a
    time through ``view``; a resolved type contributes its registered name.
    """
    names: List[str] = []
    for _ in range(_MAX_TYPE_HOPS):
        if t is None:
            break
        if isinstance(t, _NamedTypeReferenceType):
            _add(names, t.name)
            t = _definition(view, t)
            continue
        try:
            registered = t.registered_name
        except Exception:
            registered = None
        if registered is not None:
            _add(names, registered.name)
        break
    return tuple(names)


def _resolve_struct(t: Any, view: Any) -> Tuple[Tuple[str, ...], Any]:
    """Names along the typedef chain of ``t`` and the structure it ends in (or None)."""
    names: List[str] = []
    for _ in range(_MAX_TYPE_HOPS + 2):
        if isinstance(t, _NamedTypeReferenceType):
            _add(names, t.name)
            t = _definition(view, t)
            continue
        if isinstance(t, _StructureType):
            try:
                registered = t.registered_name
            except Exception:
                registered = None
            if registered is not None:
                _add(names, registered.name)
            return tuple(names), t
        break
    return tuple(names), None


def _pointee(t: Any, view: Any) -> Any:
    """What a pointer type (possibly behind typedefs such as ``PSOCKADDR_IN``) points at."""
    for _ in range(_MAX_TYPE_HOPS):
        if isinstance(t, _PointerType):
            return t.target
        if isinstance(t, _NamedTypeReferenceType):
            t = _definition(view, t)
            continue
        return None
    return None


def _function_type(t: Any, view: Any) -> Any:
    for _ in range(_MAX_TYPE_HOPS):
        if isinstance(t, _FunctionType):
            return t
        if isinstance(t, _PointerType):
            t = t.target
        elif isinstance(t, _NamedTypeReferenceType):
            t = _definition(view, t)
        else:
            return None
    return None


def _width_of(t: Any) -> int:
    try:
        return int(t.width)
    except Exception:
        return 0


def _is_anonymous(name: str) -> bool:
    """Whether ``name`` is one generated for an anonymous aggregate, not a real name such as ``AnonymousPipeInfo``."""
    return (not name or name.startswith(("$", "<", "__anon", "__unnamed"))
            or _ANONYMOUS_NAME.fullmatch(name) is not None)


def _named(names: Tuple[str, ...]) -> Tuple[str, ...]:
    return tuple(name for name in names if not _is_anonymous(name))


# ---------------------------------------------------------------------------
# HLIL context
# ---------------------------------------------------------------------------

def _view_of(instr: Any) -> Any:
    try:
        return instr.function.view
    except Exception:
        return None


def _parent(instr: Any) -> Any:
    try:
        return instr.parent
    except Exception:
        return None


def _size(expr: Any) -> int:
    try:
        return int(expr.size)
    except Exception:
        return 0


def _strip_casts(expr: Any) -> Any:
    for _ in range(_MAX_CAST_HOPS):
        if expr is None or expr.operation not in _CASTS:
            break
        expr = expr.src
    return expr


def _aggregate(field_expr: Any, view: Any, depth: int = 0) -> Tuple[Tuple[str, ...], Any]:
    """Names and type of the structure holding the field that ``field_expr`` accesses.

    An anonymous union or structure (``in_addr.S_un``, ``in6_addr.__in6_u``)
    borrows the name of the nearest named structure around it.
    """
    source = field_expr.src
    source_type = source.expr_type
    if field_expr.operation == _OP.HLIL_DEREF_FIELD:
        source_type = _pointee(source_type, view)
    names, struct = _resolve_struct(source_type, view)
    named = _named(names)
    if named or depth >= _MAX_ENCLOSING:
        return named, struct
    inner = _strip_casts(source)
    if inner is not None and inner.operation in _FIELDS:
        outer, _ = _aggregate(inner, view, depth + 1)
        return outer, struct
    return named, struct


def _is_union(struct: Any) -> bool:
    """Whether ``struct`` is a union; an unreadable variant counts as one (it keeps the exact index lookup)."""
    try:
        return struct.type == _UNION
    except Exception:
        return True


def _members_of(struct: Any) -> Optional[Sequence[Any]]:
    try:
        return struct.members
    except Exception:
        return None


def _indexed_member(members: Optional[Sequence[Any]], offset: int, member_index: int) -> Any:
    if members is not None and 0 <= member_index < len(members) and members[member_index].offset == offset:
        return members[member_index]
    return None


def _member(struct: Any, offset: int, member_index: Optional[int]) -> Tuple[Any, Optional[Sequence[Any]]]:
    """The member an access at ``offset`` reaches, and the member list when it had to be fetched.

    Listing the members builds a Python object for every member on each call,
    so a structure is asked for the member at ``offset`` (one core call)
    first.  A union is the exception: its members all start at 0 and
    ``member_at_offset`` cannot tell them apart, so there the index is used
    when it agrees with the offset (checking the offset guards against an
    index that counts members this structure does not list itself).  The
    member list is the last resort when ``member_at_offset`` finds nothing.
    """
    members: Optional[Sequence[Any]] = None
    listed = False
    if member_index is not None and _is_union(struct):
        members, listed = _members_of(struct), True
        found = _indexed_member(members, offset, member_index)
        if found is not None:
            return found, members
    try:
        member = struct.member_at_offset(offset)
    except Exception:
        member = None
    if member is None and member_index is not None and not listed:
        members = _members_of(struct)
        member = _indexed_member(members, offset, member_index)
    return member, members


def _field_in(names: Tuple[str, ...], struct: Any, offset: int, member_index: Optional[int], width: int,
              view: Any, access_size: int = 0) -> Tuple[Optional[FieldRef], Optional[StoreSpan]]:
    if struct is None:
        return None, None
    member, members = _member(struct, offset, member_index)
    if member is None or getattr(member, "bit_width", 0):
        return None, None
    member_size = _width_of(member.type)
    if offset != member.offset and (access_size <= 0 or offset + access_size > member.offset + member_size):
        # ``member_at_offset`` returns the member that *contains* the offset.  An access that
        # starts inside a member and runs past its end (``x.__offset(0x3).w`` over the second
        # byte of ``sin_port`` and the first of ``sin_addr``) is not an access to that member.
        return None, None
    field = FieldRef(names, member.name, member.offset, member_size)
    if not 0 < member_size < width or offset != member.offset:
        return field, None
    if members is None:
        try:
            members = struct.members
        except Exception:
            return field, None
    covered = tuple(
        MemberInfo(item.name, item.offset, _width_of(item.type), type_names(item.type, view))
        for item in members
        if not getattr(item, "bit_width", 0) and item.offset < offset + width
        and item.offset + _width_of(item.type) > offset
    )
    return field, StoreSpan(names, offset, covered)


def field_context(field_expr: Any, width: int, view: Any) -> Tuple[Optional[FieldRef], Optional[StoreSpan]]:
    """The field a ``STRUCT_FIELD``/``DEREF_FIELD`` expression accesses.

    A :class:`StoreSpan` is added when a ``width``-byte access starts at that
    field but is wider than it (a merged store of several members); pass 0
    for ``width`` to never add one.
    """
    names, struct = _aggregate(field_expr, view)
    return _field_in(names, struct, field_expr.offset, field_expr.member_index, width, view, _size(field_expr))


def _init_field_context(init_field: Any, width: int, view: Any) -> Tuple[Optional[FieldRef], Optional[StoreSpan]]:
    struct_init = init_field.parent
    if struct_init is None:
        return None, None
    names, struct = _resolve_struct(struct_init.expr_type, view)
    return _field_in(_named(names), struct, init_field.offset, init_field.member_index, width, view,
                     _size(init_field))


def _variable_type(variable: Any) -> Any:
    try:
        return variable.type
    except Exception:
        return None


def _parameter_type_names(call: Any, node: Any, view: Any) -> Tuple[str, ...]:
    index = next((i for i, param in enumerate(call.params) if param.expr_index == node.expr_index), None)
    if index is None:
        return ()
    function_type = _function_type(call.dest.expr_type, view)
    if function_type is None:
        return ()
    parameters = function_type.parameters
    if index >= len(parameters):
        return ()
    return type_names(parameters[index].type, view)


def _return_type_names(instr: Any, view: Any) -> Tuple[str, ...]:
    return type_names(instr.function.source_function.return_type, view)


def _switch_condition(case: Any) -> Any:
    switch = case.parent
    if switch is None or switch.operation != _OP.HLIL_SWITCH:
        return None
    return switch.condition


def constant_context(instr: Any, constant_type: Any, width: int) -> ConstantContext:
    """Where the constant ``instr`` appears: type names, the field it meets, and its address.

    Looks through up to two casts to the parent expression and understands
    assignments, variable initializations, ``==``/``!=`` comparisons, structure
    initializers, call arguments, ``return`` and ``switch`` cases.  Failures
    to read any part of the IL simply leave that part out.
    """
    view = _view_of(instr)
    names = list(type_names(constant_type, view))
    field: Optional[FieldRef] = None
    span: Optional[StoreSpan] = None
    try:
        address = instr.address
    except Exception:
        address = None
    try:
        node = instr
        parent = _parent(node)
        hops = 0
        while parent is not None and parent.operation in _CASTS and hops < _MAX_CAST_HOPS:
            node, parent = parent, _parent(parent)
            hops += 1
        target = None
        if parent is not None:
            operation = parent.operation
            if operation == _OP.HLIL_ASSIGN:
                target = parent.dest
            elif operation == _OP.HLIL_VAR_INIT:
                for name in type_names(_variable_type(parent.dest), view):
                    _add(names, name)
            elif operation in _COMPARES:
                target = parent.right if parent.left.expr_index == node.expr_index else parent.left
            elif operation == _OP.HLIL_STRUCT_INIT_FIELD:
                field, span = _init_field_context(parent, width if node is instr else 0, view)
            elif operation in _CALLS:
                for name in _parameter_type_names(parent, node, view):
                    _add(names, name)
            elif operation == _OP.HLIL_RET:
                for name in _return_type_names(instr, view):
                    _add(names, name)
            elif operation == _OP.HLIL_CASE:
                target = _switch_condition(parent)
        target = _strip_casts(target)
        if target is not None:
            if target.operation in _FIELDS:
                # Only an access that is itself wider than the member (``x.__offset(0x0).d``)
                # is a merged store; ``zx.d(x.sin_port) == 0xbb01`` is a plain 2-byte field.
                field, span = field_context(target, width if _size(target) == width else 0, view)
            elif target.operation == _OP.HLIL_ARRAY_INDEX:
                array = _strip_casts(target.src)
                if array is not None and array.operation in _FIELDS:
                    field, _ = field_context(array, 0, view)
            for name in type_names(target.expr_type, view):
                _add(names, name)
    except Exception as exc:
        _report_error("reading the IL around a constant", exc)
    return ConstantContext(address=address, type_names=tuple(names), field=field, span=span)


def host_is_big_endian(instr: Any) -> bool:
    """Whether the function containing ``instr`` runs on a big-endian architecture."""
    try:
        return instr.function.arch.endianness == Endianness.BigEndian
    except Exception:
        return False


def _os_name(instr: Any) -> Optional[str]:
    try:
        return os_from_platform(instr.function.source_function.platform.name)
    except Exception:
        return None


# ---------------------------------------------------------------------------
# rendering
# ---------------------------------------------------------------------------

_OPEN_PAREN: Any = object()
_CLOSE_PAREN: Any = object()


def emit(tokens: Any, rendering: Rendering, precedence: object) -> None:
    """Append the tokens of ``rendering``; every token is built before the first append."""
    steps: List[Any] = []
    for piece in rendering.pieces:
        if piece.role == ROLE_OPEN:
            steps.append(_OPEN_PAREN)
        elif piece.role == ROLE_CLOSE:
            steps.append(_CLOSE_PAREN)
        else:
            steps.append(InstructionTextToken(_TOKEN_TYPES[piece.role], piece.text, value=piece.value, size=piece.size))
    if rendering.needs_parentheses(precedence):
        steps = [_OPEN_PAREN, *steps, _CLOSE_PAREN]
    for step in steps:
        if step is _OPEN_PAREN:
            tokens.append_open_paren()
        elif step is _CLOSE_PAREN:
            tokens.append_close_paren()
        else:
            tokens.append(step)


def accepts_type(t: Any) -> bool:
    """``is_valid_for_type``: 2- and 4-byte integers and integer typedef references only."""
    try:
        if not OPTIONS.get().enabled:
            return False
        if isinstance(t, _EnumerationType):
            return False
        if isinstance(t, _IntegerType):
            return t.width in (2, 4)
        if isinstance(t, _NamedTypeReferenceType):
            return t.width in (2, 4) and t.named_type_class == _TYPEDEF
        return False
    except Exception:
        return False


#: Typedef names whose constant 0 may be shown as ``htonl(INADDR_ANY)`` (read-only).
_IPV4_TYPEDEFS = frozenset(name for name, kind in BUILTIN_TYPE_RULES.items() if kind is Kind.IPV4)


def _zero_may_render(instr: Any, constant_type: Any, width: int) -> bool:
    """Whether a constant 0 is worth a full context lookup: it may be ``htonl(INADDR_ANY)``.

    0 is everywhere, so this is a cheap pre-check: a 4-byte constant typed
    with a built-in IPv4 typedef (``in_addr_t``, ``IPAddr``...), or one that
    is assigned to or compared with a structure field (the parent expression,
    through up to two casts, and its other operand are read; nothing else).
    """
    if width != 4:
        return False
    if isinstance(constant_type, _NamedTypeReferenceType):
        try:
            if str(constant_type.name) in _IPV4_TYPEDEFS:
                return True
        except Exception:
            pass
    node = instr
    parent = _parent(node)
    hops = 0
    while parent is not None and parent.operation in _CASTS and hops < _MAX_CAST_HOPS:
        node, parent = parent, _parent(parent)
        hops += 1
    if parent is None:
        return False
    operation = parent.operation
    if operation == _OP.HLIL_ASSIGN:
        target = parent.dest
    elif operation in _COMPARES:
        target = parent.right if parent.left.expr_index == node.expr_index else parent.left
    else:
        return False
    target = _strip_casts(target)
    return target is not None and target.operation in _FIELDS


def render_constant(instr: Any, constant_type: Any, value: Any, tokens: Any, precedence: object) -> bool:
    """``render_constant``: emit the network-order form of a constant when a rule matches."""
    try:
        options = OPTIONS.get()
        if not options.enabled:
            return False
        width = constant_type.width
        if width not in (2, 4):
            return False
        unsigned = try_unsigned(value, width)
        if unsigned is None:
            return False
        if unsigned == 0 and options.plausibility is not Plausibility.OFF and not _zero_may_render(
                instr, constant_type, width):
            return False
        context = constant_context(instr, constant_type, width)
        if not context.has_context and not REGISTRY.any_addresses():
            return False
        marks = marks_for(instr.function.view)
        if not context.has_context and not marks.has_addresses:
            return False
        rendering = decide(
            unsigned,
            width,
            context,
            marks,
            options,
            host_big_endian=host_is_big_endian(instr),
            os_name=_os_name(instr) if context.span is not None else None,
        )
        if rendering is None:
            return False
        emit(tokens, rendering, precedence)
        return True
    except Exception as exc:
        _report_error("rendering a constant", exc)
        return False


_RendererBase = getattr(binaryninja, "ConstantRenderer", None)

if _RendererBase is not None:

    class NetworkOrderRenderer(_RendererBase):  # type: ignore[misc, valid-type]
        """Shows network-order constants as ``htons(443)``, ``htonl(0x...)`` or ``inet_addr("10.0.0.5")``."""

        renderer_name = RENDERER_NAME

        def is_valid_for_type(self, func: Any, type: Any) -> bool:  # noqa: A002 - Binary Ninja's signature
            return accepts_type(type)

        def render_constant(self, instr: Any, type: Any, val: int, tokens: Any, settings: Any,  # noqa: A002
                            precedence: Any) -> bool:
            return render_constant(instr, type, val, tokens, precedence)

else:  # pragma: no cover - Binary Ninja builds without constant renderers
    NetworkOrderRenderer = None  # type: ignore[assignment, misc]


_RENDERER: List[object] = []


def register_renderer() -> bool:
    """Register the constant renderer once; False when this Binary Ninja has no renderer API."""
    if _RENDERER:
        return True
    if NetworkOrderRenderer is None:  # pragma: no cover - see above
        log("warn", "this Binary Ninja build has no ConstantRenderer API; constants are not rendered")
        return False
    renderer = NetworkOrderRenderer()
    renderer.register()
    _RENDERER.append(renderer)
    return True


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------

def _typedef_target(t: Any) -> Optional[Target]:
    if not isinstance(t, _NamedTypeReferenceType):
        return None
    try:
        if t.named_type_class != _TYPEDEF or t.width not in (2, 4):
            return None
        return Target.for_type(str(t.name), t.width)
    except Exception:
        return None


def _named_type_targets(names: Iterable[str], width: int) -> List[Target]:
    targets = []
    for name in names:
        try:
            targets.append(Target.for_type(name, width))
        except ParseError:
            continue
    return targets


def _type_targets(t: Any, view: Any, all_spellings: bool) -> List[Optional[Target]]:
    # A new mark goes on the outermost typedef.  The renderer matches a type mark on any name
    # along the typedef chain, so finding the marks that apply lists every name on it.
    first = _typedef_target(t)
    width = _width_of(t)
    if not all_spellings or width not in (2, 4):  # only 2- and 4-byte values are ever rendered
        return [first]
    return [first, *_named_type_targets(type_names(t, view), width)]


def _field_targets(field: FieldRef, all_spellings: bool) -> List[Target]:
    # The names run from the outermost typedef to the structure itself (``SOCKADDR_IN``,
    # ``sockaddr_in``).  Every access to the structure, whatever typedef it goes through,
    # carries the structure's own name, so a new mark goes on that name.  To find the marks
    # that apply to the field, every spelling and the ``*`` wildcard are listed.
    if all_spellings:
        names = canonical_struct_names(field.struct_names) + (WILDCARD,)
    else:
        names = field.struct_names[-1:]
    targets = []
    for name in names:
        try:
            targets.append(Target.for_field(name, field.field_name, field.field_size))
        except ParseError:
            continue
    return targets


def _targets_of(node: Any, view: Any, all_spellings: bool = False) -> Optional[List[Target]]:
    found: List[Optional[Target]] = []
    operation = node.operation
    if operation in _FIELDS:
        field, _ = field_context(node, 0, view)
        if field is not None and field.struct_names:
            found.extend(_field_targets(field, all_spellings))
        found.extend(_type_targets(node.expr_type, view, all_spellings))
    elif operation == _OP.HLIL_CONST:
        size = node.size
        if size in (2, 4):
            try:
                found.append(Target.for_constant(node.address, node.constant, size))
            except ParseError:
                pass
            if all_spellings:
                # The type names the renderer matches for this constant: its own type, the
                # variable, field or comparison it meets, a call parameter or the return type.
                found.extend(_named_type_targets(constant_context(node, node.expr_type, size).type_names, size))
    elif operation == _OP.HLIL_VAR:
        found.extend(_type_targets(_variable_type(node.var), view, all_spellings))
    elif operation == _OP.HLIL_VAR_INIT:
        found.extend(_type_targets(_variable_type(node.dest), view, all_spellings))
    targets = [target for target in found if target is not None]
    return targets or None


def targets_at(instr: Any, limit: int = MAX_TARGETS, all_spellings: bool = False) -> List[Target]:
    """What the user can mark on one HLIL line: fields, typedef names and 2-/4-byte constants.

    With ``all_spellings`` a field is listed under every name a mark on it can
    use (each typedef and alias of its structure, and ``*``), which is what
    removing the marks that apply to a line needs.
    """
    view = _view_of(instr)
    result: List[Target] = []
    labels: Set[str] = set()
    try:
        for found in instr.traverse(_targets_of, view, all_spellings):
            for target in found:
                # A type name met through targets of different widths is one mark, listed once.
                if target in result or (all_spellings and target.label in labels):
                    continue
                result.append(target)
                labels.add(target.label)
            if len(result) >= limit:
                break
    except Exception as exc:
        log("warn", f"could not read this line: {exc}")
    return result[:limit]


def current_function(instr: Any) -> Any:
    """The function an HLIL instruction belongs to (None when unavailable)."""
    try:
        return instr.function.source_function
    except Exception:
        return None


_BRACKETS = {"<": 1, "(": 1, "[": 1, ">": -1, ")": -1, "]": -1}


def _split_qualified(name: str) -> List[str]:
    """``ns::Config`` -> ``["ns", "Config"]``; a ``::`` inside template or other brackets does not split."""
    parts: List[str] = []
    depth = 0
    start = 0
    index = 0
    while index < len(name):
        char = name[index]
        if char in _BRACKETS:
            depth = max(0, depth + _BRACKETS[char])
        elif depth == 0 and name.startswith("::", index):
            parts.append(name[start:index])
            index += 2
            start = index
            continue
        index += 1
    parts.append(name[start:])
    return parts


def _type_queries(name: str) -> List[Any]:
    """How to ask Binary Ninja for the type ``name``, most precise first.

    Type names are kept as flat text (``str`` of a QualifiedName), but Binary
    Ninja turns a plain string into a one-component QualifiedName, which does
    not match a namespaced type stored as ``["ns", "Config"]``.  Such a name is
    therefore asked for by its components first, then as the plain string.
    """
    parts = _split_qualified(name)
    if len(parts) > 1 and all(parts):
        try:
            return [binaryninja.QualifiedName(parts), name]
        except Exception:
            pass
    return [name]


def type_exists(bv: Any, name: str) -> bool:
    """Whether ``bv`` defines a type called ``name`` (False when the lookup fails)."""
    for query in _type_queries(name):
        try:
            if bv.get_type_by_name(query) is not None:
                return True
        except Exception:
            continue
    return False


def _type_query(target: Target) -> Optional[str]:
    """The type name whose code references a mark on ``target`` affects (None for constants and ``*``)."""
    name = target.struct if target.scope == SCOPE_FIELD else target.name
    if not name or name == WILDCARD:
        return None
    return name


def _collect_referencing_functions(references: Any, functions: List[Any], seen: Set[Any], limit: int) -> None:
    try:
        for reference in references:
            function = reference.function
            if function is None:
                continue
            try:
                start = function.start
            except Exception:
                continue
            if start in seen:
                continue
            seen.add(start)
            functions.append(function)
            if len(functions) >= limit:
                break
    finally:
        close = getattr(references, "close", None)
        if callable(close):
            close()  # frees the core's reference list now instead of at garbage collection


def functions_for_target(bv: Any, target: Target, limit: int = MAX_REFRESH,
                         status: Optional[Dict[str, Any]] = None) -> List[Any]:
    """Functions whose rendering a mark on ``target`` may change (best effort, at most ``limit`` distinct ones).

    At most ``limit * 8`` code references are read, and reading stops as soon
    as ``limit`` distinct functions were found.  When ``limit`` may have left
    functions out, ``status["truncated"]`` is set to True.
    """
    try:
        if target.scope == SCOPE_ADDRESS:
            containing = list(bv.get_functions_containing(target.address))
            if len(containing) > limit and status is not None:
                status["truncated"] = True
            return containing[:limit]
        name = _type_query(target)
        if name is None or limit <= 0:
            return []
        functions: List[Any] = []
        seen: Set[Any] = set()
        for query in _type_queries(name):
            _collect_referencing_functions(bv.get_code_refs_for_type(query, max_items=limit * 8), functions, seen,
                                           limit)
            if status is not None and len(functions) >= limit:
                status["truncated"] = True
            if functions:
                break  # the fallback spelling is only asked when the precise one found nothing
        return functions
    except Exception as exc:
        log("debug", f"could not list functions using {target.label}: {exc}")
        return []


def _add_function(found: Dict[Any, Any], function: Any) -> None:
    if function is None:
        return
    try:
        start = function.start
    except Exception:
        return
    found.setdefault(start, function)


def functions_for_targets(bv: Any, targets: Iterable[Target], extra: Iterable[Any] = (), limit: int = MAX_REFRESH,
                          max_queries: int = MAX_REFRESH * 4, stop: Optional[Callable[[], bool]] = None,
                          on_query: Optional[Callable[[int], None]] = None,
                          status: Optional[Dict[str, Any]] = None) -> List[Any]:
    """Distinct functions whose rendering a change of the marks on ``targets`` may change.

    ``extra`` functions (the one at the cursor) come first.  Each type or
    structure name and each constant address is queried once, at most
    ``max_queries`` queries run, and collecting stops at ``limit`` functions,
    so clearing thousands of marks stays bounded.  A background task passes
    ``stop`` (polled before each query; True ends the search) and
    ``on_query`` (called with the number of queries run so far).  When a cap
    or ``stop`` may have left functions out, ``status["truncated"]`` is set
    to True (and ``status["cancelled"]`` when ``stop`` ended it).
    """
    found: Dict[Any, Any] = {}
    for function in extra:
        if len(found) >= limit:
            if status is not None:
                status["truncated"] = True
            break
        _add_function(found, function)
    queried: Set[Any] = set()
    for target in targets:
        if len(found) >= limit or len(queried) >= max_queries:
            if status is not None:
                status["truncated"] = True
            break
        if stop is not None and stop():
            if status is not None:
                status["truncated"] = status["cancelled"] = True
            break
        if target.scope == SCOPE_ADDRESS:
            key: Any = (SCOPE_ADDRESS, target.address)
        else:
            name = _type_query(target)
            if name is None:
                continue
            key = ("type", name)
        if key in queried:
            continue
        queried.add(key)
        for function in functions_for_target(bv, target, limit, status):
            if len(found) >= limit:
                if status is not None:
                    status["truncated"] = True
                break
            _add_function(found, function)
        if on_query is not None:
            on_query(len(queried))
    return list(found.values())


def refresh_functions(functions: Iterable[Any], limit: int = MAX_REFRESH, stop: Optional[Callable[[], bool]] = None,
                      status: Optional[Dict[str, Any]] = None) -> int:
    """Re-analyze each function once so open views pick up changed marks; returns the count.

    ``stop`` is polled before each function (True ends the loop); when it or
    ``limit`` leaves functions out, ``status["truncated"]`` is set to True
    (and ``status["cancelled"]`` when ``stop`` ended it).
    """
    seen = set()
    count = 0
    for function in functions:
        if function is None:
            continue
        try:
            start = function.start
        except Exception:
            continue
        if start in seen:
            continue
        if count >= limit:
            if status is not None:
                status["truncated"] = True
            break
        if stop is not None and stop():
            if status is not None:
                status["truncated"] = status["cancelled"] = True
            break
        seen.add(start)
        try:
            function.reanalyze()
            count += 1
        except Exception as exc:
            log("debug", f"could not refresh the function at {start:#x}: {exc}")
    return count


#: Bytes read and scanned at a time by :func:`scan_view`.
SCAN_CHUNK = 1 << 20
_MAX_ADDRESS = (1 << 64) - 1


def _segment_range(segment: Any) -> Optional[Tuple[int, int]]:
    """``(start, end)`` of the file-backed bytes of a readable, non-executable segment, or None."""
    try:
        if not segment.readable or segment.executable:
            return None
        start, end, backed = segment.start, segment.end, segment.data_length
    except Exception:
        return None
    for number in (start, end, backed):
        if isinstance(number, bool) or not isinstance(number, int) or not 0 <= number <= _MAX_ADDRESS:
            return None
    end = min(end, start + backed)  # the rest is zero-filled (.bss), never a stored address
    return (start, end) if end > start else None


def scan_ranges(bv: Any) -> List[Tuple[int, int]]:
    """``(start, end)`` of every readable, non-executable segment of ``bv`` that has bytes in the file.

    Overlapping ranges are merged, so no byte is scanned (or counted) twice.
    """
    try:
        segments = list(bv.segments)
    except Exception as exc:
        log("warn", f"could not list the segments: {exc}")
        return []
    ranges: List[Tuple[int, int]] = []
    for start, end in sorted(set(found for found in (_segment_range(segment) for segment in segments)
                                 if found is not None)):
        if ranges and start < ranges[-1][1]:
            ranges[-1] = (ranges[-1][0], max(ranges[-1][1], end))
        else:
            ranges.append((start, end))
    return ranges


def scan_view(bv: Any, limit: int = DEFAULT_SCAN_LIMIT, chunk: int = SCAN_CHUNK,
              stop: Optional[Callable[[], bool]] = None, on_progress: Optional[Callable[[int, int], None]] = None,
              status: Optional[Dict[str, Any]] = None) -> List[FoundSockaddr]:
    """Socket addresses stored in the readable, non-executable segments of ``bv`` (at most ``limit``).

    Each segment is read ``chunk`` bytes at a time (plus the few bytes a
    structure starting at the end of a chunk needs), so neither memory nor
    one call into the core grows with the size of the binary.  ``stop`` is
    polled before each chunk; ``on_progress`` gets the bytes done so far
    (scanned or unread) and the total.  ``status["scanned"]`` receives the
    bytes scanned (up to the first structure beyond ``limit`` when the limit
    stopped the scan), ``status["unread"]`` the bytes that could not be read
    (a failed or short read; absent when there were none), and
    ``status["truncated"]`` (plus ``status["cancelled"]`` when ``stop`` ended
    the scan) is set when the scan ended early.
    """
    if chunk <= 0:
        raise ValueError("chunk must be positive")
    try:
        big_endian = bv.endianness == Endianness.BigEndian
    except Exception:
        big_endian = False
    try:
        os_name = os_from_platform(bv.platform.name)
    except Exception:
        os_name = None
    ranges = scan_ranges(bv)
    total = sum(end - start for start, end in ranges)
    found: List[FoundSockaddr] = []
    scanned = unread = 0
    covered = 0  # end of the last structure reported: later chunks and overlapping segments start after it
    for start, end in ranges:
        position = max(start, covered)
        while position < end:
            if stop is not None and stop():
                if status is not None:
                    status["truncated"] = status["cancelled"] = True
                    _scan_status(status, scanned, unread)
                return found
            size = min(chunk, end - position)
            # A structure reported from the previous chunk may reach into this one; nothing inside it is a start.
            first = min(max(position, covered), position + size)
            wanted = position + size - first  # bytes of this chunk to read; those before ``first`` are covered
            try:
                data = bv.read(first, min(position + size + SCAN_OVERLAP, end) - first) or b""
            except Exception as exc:
                log("warn", f"could not read {wanted} byte(s) at {first:#x}: {exc}; they were not scanned")
                data = b""
            else:
                if len(data) < wanted:
                    log("warn", f"short read at {first:#x}: {len(data)} of {wanted} byte(s); "
                                f"the other {wanted - len(data)} were not scanned")
            got = min(len(data), wanted)
            remaining = max(0, limit - len(found))
            # One more than the limit allows: the first structure beyond it shows where the scan stopped.
            hits, _ = find_sockaddrs(data, first, end=got, host_big_endian=big_endian, os_name=os_name,
                                     limit=remaining + 1)
            if len(hits) > remaining:  # a structure beyond ``limit`` exists
                stopped = hits[remaining].address
                for hit in hits[:remaining]:
                    found.append(hit)
                scanned += stopped - position
                if on_progress is not None:
                    on_progress(scanned + unread, total)
                if status is not None:
                    status["truncated"] = True
                    _scan_status(status, scanned, unread)
                return found
            for hit in hits:
                found.append(hit)
                covered = hit.address + hit.size
            scanned += size - (wanted - got)
            unread += wanted - got
            position += size
            if on_progress is not None:
                on_progress(scanned + unread, total)
    if status is not None:
        _scan_status(status, scanned, unread)
    return found


def _scan_status(status: Dict[str, Any], scanned: int, unread: int) -> None:
    status["scanned"] = scanned
    if unread:
        status["unread"] = unread


def describe_address(bv: Any, address: int) -> List[str]:
    """Interpretations of the bytes at ``address`` (socket address, port, IPv4, IPv6)."""
    data = bv.read(address, MAX_DECODE_BYTES) or b""
    try:
        big_endian = bv.endianness == Endianness.BigEndian
    except Exception:
        big_endian = False
    try:
        os_name = os_from_platform(bv.platform.name)
    except Exception:
        os_name = None
    return describe_bytes(data, address, host_big_endian=big_endian, os_name=os_name)
