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

import threading
from typing import Any, Callable, Hashable, Iterable, List, Optional, Sequence, Tuple

import binaryninja
from binaryninja import (
    Endianness,
    HighLevelILOperation,
    InstructionTextToken,
    InstructionTextTokenType,
    NamedTypeReferenceClass,
    Settings,
)

from .core.byteorder import try_unsigned
from .core.config import KEY_BUILTIN_RULES, KEY_ENABLED, KEY_PLAUSIBILITY, CachedValue, RenderOptions, options_from_values
from .core.engine import decide
from .core.errors import ParseError
from .core.formatting import ROLE_CLOSE, ROLE_INTEGER, ROLE_NAME, ROLE_OPEN, ROLE_OPERATOR, ROLE_STRING, ROLE_TEXT, Rendering
from .core.marks import SCOPE_ADDRESS, SCOPE_FIELD, WILDCARD, MarkRegistry, MarkSet, Target
from .core.plausibility import Plausibility
from .core.rules import ConstantContext, FieldRef, MemberInfo, StoreSpan, canonical_struct_names
from .core.sockaddr import MAX_DECODE_BYTES, describe_bytes, os_from_platform

__all__ = [
    "LOGGER_NAME",
    "MARKS_KEY",
    "NetworkOrderRenderer",
    "OPTIONS",
    "REGISTRY",
    "RENDERER_NAME",
    "accepts_type",
    "constant_context",
    "current_function",
    "describe_address",
    "emit",
    "field_context",
    "functions_for_target",
    "host_is_big_endian",
    "load_marks",
    "log",
    "marks_for",
    "on_view_ready",
    "read_options",
    "refresh_functions",
    "register_renderer",
    "render_constant",
    "save_marks",
    "targets_at",
    "type_names",
    "update_marks",
    "view_key",
]

LOGGER_NAME = "Network Order"
MARKS_KEY = "netOrder.marks"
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

_TOKEN_TYPES = {
    ROLE_NAME: InstructionTextTokenType.TextToken,
    ROLE_INTEGER: InstructionTextTokenType.IntegerToken,
    ROLE_STRING: InstructionTextTokenType.StringToken,
    ROLE_OPERATOR: InstructionTextTokenType.OperationToken,
    ROLE_TEXT: InstructionTextTokenType.TextToken,
}

#: Marks of every open view (see :func:`view_key`).
REGISTRY = MarkRegistry()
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


# ---------------------------------------------------------------------------
# marks
# ---------------------------------------------------------------------------

def view_key(bv: Any) -> Hashable:
    """Identity of a binary view in :data:`REGISTRY` (session id plus view type)."""
    try:
        return ("session", bv.file.session_id, bv.view_type)
    except Exception:
        return ("object", id(bv))


def _read_marks(bv: Any, strict: bool) -> MarkSet:
    try:
        raw = bv.query_metadata(MARKS_KEY)
    except KeyError:
        return MarkSet()
    except Exception as exc:
        if strict:
            raise RuntimeError(f"could not read the stored marks, so nothing was changed: {exc}") from exc
        log("warn", f"could not read stored marks: {exc}")
        return MarkSet()
    try:
        return MarkSet.from_json(raw)
    except ParseError as exc:
        log("warn", f"ignoring unreadable stored marks: {exc}")
        return MarkSet()


def load_marks(bv: Any) -> MarkSet:
    """The marks stored in ``bv`` (empty when absent or unreadable)."""
    return _read_marks(bv, strict=False)


def save_marks(bv: Any, marks: MarkSet) -> None:
    """Store ``marks`` in ``bv`` (removing the metadata entry when there are none)."""
    if marks:
        bv.store_metadata(MARKS_KEY, marks.to_json())
        return
    try:
        bv.remove_metadata(MARKS_KEY)
    except KeyError:
        pass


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
    return marks


def update_marks(bv: Any, change: Callable[[MarkSet], MarkSet]) -> MarkSet:
    """Apply ``change`` to the stored marks of ``bv``, save them and publish them to the renderer.

    The stored marks are read again first.  When they cannot be read at all
    (an error other than "no marks stored"), RuntimeError is raised and nothing
    is saved, so a transient read failure cannot overwrite the user's marks.
    """
    with _MARKS_LOCK:
        updated = change(_read_marks(bv, strict=True))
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
    lowered = name.lower()
    return not name or "anonymous" in lowered or name.startswith(("$", "__anon", "<"))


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


def _member(struct: Any, offset: int, member_index: Optional[int]) -> Tuple[Any, Optional[Sequence[Any]]]:
    """The member an access at ``offset`` reaches: by index when the index agrees with the offset.

    The index is the only way to tell union members apart (they all start at
    0, and ``member_at_offset`` refuses to choose); checking the offset guards
    against an index that counts members this structure does not list itself.
    """
    members: Optional[Sequence[Any]] = None
    if member_index is not None:
        try:
            members = struct.members
        except Exception:
            members = None
        if members is not None and 0 <= member_index < len(members) and members[member_index].offset == offset:
            return members[member_index], members
    try:
        return struct.member_at_offset(offset), members
    except Exception:
        return None, members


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
        if unsigned is None or (unsigned == 0 and options.plausibility is not Plausibility.OFF):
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
        found.append(_typedef_target(node.expr_type))
    elif operation == _OP.HLIL_CONST:
        size = node.size
        if size in (2, 4):
            try:
                found.append(Target.for_constant(node.address, node.constant, size))
            except ParseError:
                pass
    elif operation == _OP.HLIL_VAR:
        found.append(_typedef_target(_variable_type(node.var)))
    elif operation == _OP.HLIL_VAR_INIT:
        found.append(_typedef_target(_variable_type(node.dest)))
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
    try:
        for found in instr.traverse(_targets_of, view, all_spellings):
            for target in found:
                if target not in result:
                    result.append(target)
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


def functions_for_target(bv: Any, target: Target, limit: int = MAX_REFRESH) -> List[Any]:
    """Functions whose rendering a mark on ``target`` may change (best effort, at most ``limit``)."""
    try:
        if target.scope == SCOPE_ADDRESS:
            return list(bv.get_functions_containing(target.address))[:limit]
        name = target.struct if target.scope == SCOPE_FIELD else target.name
        if not name or name == WILDCARD:
            return []
        functions: List[Any] = []
        for reference in bv.get_code_refs_for_type(name, max_items=limit * 8):
            if reference.function is not None:
                functions.append(reference.function)
        return functions
    except Exception as exc:
        log("debug", f"could not list functions using {target.label}: {exc}")
        return []


def refresh_functions(functions: Iterable[Any], limit: int = MAX_REFRESH) -> int:
    """Re-analyze each function once so open views pick up changed marks; returns the count."""
    seen = set()
    count = 0
    for function in functions:
        if function is None or count >= limit:
            continue
        try:
            start = function.start
        except Exception:
            continue
        if start in seen:
            continue
        seen.add(start)
        try:
            function.reanalyze()
            count += 1
        except Exception as exc:
            log("debug", f"could not refresh the function at {start:#x}: {exc}")
    return count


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
