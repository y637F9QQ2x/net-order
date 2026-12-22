"""User marks: fields, typedefs and single constants the user declared network-order.

A :class:`MarkSet` is immutable; every change returns a new set, so the
renderer (which runs on analysis threads) can keep reading the old one while a
command builds the next.  Marks are stored in the binary view's metadata as
JSON (:meth:`MarkSet.to_json` / :meth:`MarkSet.from_json`).
"""

from __future__ import annotations

import json
import threading
import unicodedata
from dataclasses import dataclass
from typing import Any, Callable, Dict, Hashable, Iterable, List, Optional, Tuple

from .byteorder import to_unsigned
from .checks import check_names, check_str, describe_value, is_int
from .errors import ParseError
from .kinds import Kind, parse_kind

__all__ = (
    "MAX_JSON_LENGTH",
    "MAX_MARKS",
    "MAX_NAME_LENGTH",
    "MarkRegistry",
    "MarkSet",
    "SCOPE_ADDRESS",
    "SCOPE_FIELD",
    "SCOPE_TYPE",
    "Target",
    "WILDCARD",
    "clean_name",
    "parse_name_target",
)

MAX_MARKS = 10_000
MAX_NAME_LENGTH = 256
MAX_JSON_LENGTH = 4 * 1024 * 1024
WILDCARD = "*"
SCOPE_FIELD = "field"
SCOPE_TYPE = "type"
SCOPE_ADDRESS = "address"
_FORMAT_VERSION = 1
#: A stored format version this large or larger is not printed in error messages.
_MAX_SHOWN_VERSION = 10**9
_MAX_ADDRESS = (1 << 64) - 1
_MAX_VALUE = 0xFFFFFFFF
_C_KEYWORDS = frozenset({"struct", "union", "class", "typedef", "enum"})


def clean_name(text: object, what: str = "name", allow_wildcard: bool = False) -> str:
    """Validate a type, structure or field name and collapse runs of whitespace.

    Names must be 1..256 characters without control or format characters.
    The wildcard ``*`` (any structure) is accepted only with ``allow_wildcard``.
    """
    if not isinstance(text, str):
        raise ParseError(f"{what} must be a string, got {type(text).__name__}")
    name = " ".join(text.split())
    if not name:
        raise ParseError(f"{what} is empty")
    if len(name) > MAX_NAME_LENGTH:
        raise ParseError(f"{what} is longer than {MAX_NAME_LENGTH} characters")
    if any(unicodedata.category(char).startswith("C") for char in name):
        raise ParseError(f"{what} contains control characters")
    if name == WILDCARD and not allow_wildcard:
        raise ParseError(f"{what} cannot be the wildcard {WILDCARD!r}")
    return name


def _hex(value: int) -> str:
    return f"{value:#x}"


@dataclass(frozen=True)
class Target:
    """Something the user can mark: a structure field, a typedef name or one constant."""

    scope: str
    struct: str = ""
    name: str = ""
    address: int = 0
    value: int = 0
    width: int = 0

    @classmethod
    def for_field(cls, struct: object, name: object, width: int = 0) -> "Target":
        """Field ``name`` of structure ``struct`` (``*`` for any structure)."""
        return cls(
            SCOPE_FIELD, clean_name(struct, "structure name", allow_wildcard=True), clean_name(name, "field name"),
            width=_width(width),
        )

    @classmethod
    def for_type(cls, name: object, width: int = 0) -> "Target":
        """Every value whose type is (a typedef of) ``name``."""
        return cls(SCOPE_TYPE, name=clean_name(name, "type name"), width=_width(width))

    @classmethod
    def for_constant(cls, address: object, value: object, width: int) -> "Target":
        """The 2- or 4-byte constant ``value`` used by the instruction at ``address``."""
        if width not in (2, 4) or isinstance(width, bool):
            raise ParseError(f"only 2- and 4-byte constants can be marked, got width {describe_value(width)}")
        return cls(SCOPE_ADDRESS, address=_address(address), value=to_unsigned(value, width), width=width)

    @property
    def label(self) -> str:
        if self.scope == SCOPE_FIELD:
            return f"field {self.struct}.{self.name}"
        if self.scope == SCOPE_TYPE:
            return f"type {self.name}"
        return f"constant {_hex(self.value)} at {_hex(self.address)}"

    @property
    def suggested_kind(self) -> Kind:
        """A sensible default kind for the mark dialog: IPv4 for 4 bytes, port otherwise."""
        return Kind.IPV4 if self.width == 4 else Kind.PORT


def _width(width: object) -> int:
    if isinstance(width, bool) or not isinstance(width, int) or width < 0:
        raise ParseError(f"invalid width {describe_value(width)}")
    return width


def _address(address: object) -> int:
    if isinstance(address, bool) or not isinstance(address, int) or not 0 <= address <= _MAX_ADDRESS:
        raise ParseError(f"invalid address {describe_value(address)}")
    return address


def _check_target(target: object) -> Target:
    if not isinstance(target, Target):
        raise ParseError(f"expected a mark target, got {type(target).__name__}")
    return target


def _canonical_target(target: object) -> Target:
    """``target`` validated the way the ``Target.for_*`` constructors and :meth:`MarkSet.from_json` do.

    Every target that enters a :class:`MarkSet` passes through here, so a set
    that serializes can always be read back: a hand-built ``Target`` with an
    empty or non-string name, or an out-of-range constant, raises
    :class:`ParseError` instead of corrupting the stored marks.  (A set whose
    JSON would exceed :data:`MAX_JSON_LENGTH` does not serialize at all; see
    :meth:`MarkSet.to_json`.)
    """
    target = _check_target(target)
    if target.scope == SCOPE_FIELD:
        return Target.for_field(target.struct, target.name, target.width)
    if target.scope == SCOPE_TYPE:
        return Target.for_type(target.name, target.width)
    if target.scope == SCOPE_ADDRESS:
        if not is_int(target.value) or not 0 <= target.value <= _MAX_VALUE:
            raise ParseError(f"invalid constant value {describe_value(target.value)}")
        return Target(SCOPE_ADDRESS, address=_address(target.address), value=target.value, width=_width(target.width))
    raise ParseError(f"unknown mark scope {describe_value(target.scope)}")


def _is_type_name(is_type_name: Callable[[str], bool], name: str) -> bool:
    try:
        return bool(is_type_name(name))
    except Exception as exc:
        raise ParseError(f"could not look up the type {name[:80]!r}: {type(exc).__name__}") from None


def parse_name_target(text: object, *, is_type_name: Optional[Callable[[str], bool]] = None) -> Target:
    """Parse what a user typed: ``in_port_t`` (a type) or ``sockaddr_in.sin_port`` (a field).

    A leading C keyword (``struct``, ``union``...) is ignored and ``*.port``
    marks the field ``port`` of every structure.  Only the structure that
    directly contains the field may be named, so ``a.b.c`` is rejected.

    Type names may contain dots themselves (Go's ``main.Port``).  When
    ``is_type_name`` tells which names are types, a dotted name that is a
    type is marked as that type, and ``main.Config.c2_port`` is read as the
    field ``c2_port`` of the type ``main.Config``; every other name is parsed
    as above.  A failing ``is_type_name`` raises :class:`ParseError`.
    """
    if not isinstance(text, str):
        raise ParseError(f"expected text, got {type(text).__name__}")
    if is_type_name is not None and not callable(is_type_name):
        raise ParseError(f"is_type_name must be callable, got {type(is_type_name).__name__}")
    name = " ".join(text.split())
    first, _, rest = name.partition(" ")
    if first in _C_KEYWORDS:
        if not rest:
            raise ParseError(f"enter a name after {first!r}")
        name = rest
    if is_type_name is not None and "." in name:
        if _is_type_name(is_type_name, name):
            return Target.for_type(name)
        prefix, _, field_name = name.rpartition(".")
        if name.count(".") > 1 and _is_type_name(is_type_name, prefix):
            return Target.for_field(prefix, field_name)
    if "." not in name:
        return Target.for_type(name)
    if name.count(".") > 1:
        raise ParseError(
            "name only the structure that directly contains the field, for example in_addr.s_addr"
        )
    struct, _, field_name = name.partition(".")
    return Target.for_field(struct, field_name)


class MarkSet:
    """An immutable collection of user marks with O(1) lookups.

    :attr:`base` is the image base the constant marks' addresses belong to
    (None when unknown).  It records where the addresses come from rather than
    what is marked, so equality and hashing ignore it.
    """

    __slots__ = ("_fields", "_types", "_addresses", "_base")

    def __init__(self) -> None:
        self._fields: Dict[Tuple[str, str], Kind] = {}
        self._types: Dict[str, Kind] = {}
        self._addresses: Dict[Tuple[int, int], Kind] = {}
        self._base: Optional[int] = None

    # -- construction -----------------------------------------------------

    def _copy(self) -> "MarkSet":
        clone = MarkSet()
        clone._fields = dict(self._fields)
        clone._types = dict(self._types)
        clone._addresses = dict(self._addresses)
        clone._base = self._base
        return clone

    @property
    def base(self) -> Optional[int]:
        """The image base the addresses of the constant marks belong to (None when unknown)."""
        return self._base

    def at_base(self, base: Optional[int]) -> "MarkSet":
        """This set for a view whose image base is ``base`` (a rebased view, for example).

        When both bases are known and differ, every constant mark moves by their
        difference; an address that would leave the valid range raises
        :class:`ParseError`.  An unknown :attr:`base` is taken to be ``base``
        already, and an unknown ``base`` (None) returns the set unchanged.
        """
        if base is None:
            return self
        if not is_int(base) or not 0 <= base <= _MAX_ADDRESS:
            raise ParseError(f"invalid image base {describe_value(base)}")
        clone = self._copy()
        clone._base = base
        if self._base is None or self._base == base:
            return clone
        delta = base - self._base
        clone._addresses = {}
        for (address, value), kind in self._addresses.items():
            moved = address + delta
            if not 0 <= moved <= _MAX_ADDRESS:
                raise ParseError(f"constant mark at {_hex(address)} cannot move to image base {_hex(base)}")
            clone._addresses[(moved, value)] = kind
        return clone

    def with_mark(self, target: Target, kind: Kind) -> "MarkSet":
        """A copy with ``target`` marked as ``kind`` (replacing an existing mark).

        The target is validated like the ``Target.for_*`` constructors validate
        their arguments (names are cleaned, constants range-checked); a
        malformed target or kind raises :class:`ParseError`.
        """
        kind = parse_kind(kind)
        target = _canonical_target(target)
        clone = self._copy()
        replacing = clone.kind_for(target) is not None
        if not replacing and len(clone) >= MAX_MARKS:
            raise ParseError(f"a binary can hold at most {MAX_MARKS} marks")
        clone._store(target, kind)
        return clone

    def without(self, target: Target) -> "MarkSet":
        """A copy without the mark on ``target`` (unchanged if there is none)."""
        target = _check_target(target)
        clone = self._copy()
        try:
            target = _canonical_target(target)
        except ParseError:
            return clone  # a malformed target is never stored
        if target.scope == SCOPE_FIELD:
            clone._fields.pop((target.struct, target.name), None)
        elif target.scope == SCOPE_TYPE:
            clone._types.pop(target.name, None)
        else:  # SCOPE_ADDRESS, the only other scope a canonical target has
            clone._addresses.pop((target.address, target.value), None)
        return clone

    def _store(self, target: Target, kind: Kind) -> None:
        """Store a mark; ``target`` is already validated (see :func:`_canonical_target`)."""
        if target.scope == SCOPE_FIELD:
            self._fields[(target.struct, target.name)] = kind
        elif target.scope == SCOPE_TYPE:
            self._types[target.name] = kind
        else:
            self._addresses[(target.address, target.value)] = kind

    # -- lookups ------------------------------------------------------------

    def kind_for(self, target: Target) -> Optional[Kind]:
        """The kind ``target`` itself is marked with (no wildcard matching)."""
        target = _check_target(target)
        try:
            target = _canonical_target(target)
        except ParseError:
            return None  # a malformed target is never stored
        if target.scope == SCOPE_FIELD:
            return self._fields.get((target.struct, target.name))
        if target.scope == SCOPE_TYPE:
            return self._types.get(target.name)
        return self._addresses.get((target.address, target.value))

    def field_kind(self, struct_names: Iterable[str], field_name: str) -> Optional[Kind]:
        """Kind of ``field_name`` in the first matching structure name, then in ``*``.

        ``struct_names`` is one name or an iterable of names; other types, and
        a non-string ``field_name``, raise :class:`ParseError`.
        """
        names = check_names(struct_names, "structure names")
        check_str(field_name, "field name")
        if not self._fields:
            return None
        for struct in names:
            kind = self._fields.get((struct, field_name))
            if kind is not None:
                return kind
        return self._fields.get((WILDCARD, field_name))

    def type_kind(self, type_names: Iterable[str]) -> Optional[Kind]:
        """Kind of the first marked name in ``type_names`` (one name or an iterable of names)."""
        names = check_names(type_names, "type names")
        if not self._types:
            return None
        for name in names:
            kind = self._types.get(name)
            if kind is not None:
                return kind
        return None

    def address_kind(self, address: int, value: int) -> Optional[Kind]:
        """Kind of the constant ``value`` at instruction ``address`` (both ints, else ParseError)."""
        if not is_int(address) or not is_int(value):
            raise ParseError(f"address and value must be ints, got {type(address).__name__} and "
                             f"{type(value).__name__}")
        if not self._addresses:
            return None
        return self._addresses.get((address, value))

    @property
    def has_addresses(self) -> bool:
        return bool(self._addresses)

    def entries(self) -> List[Tuple[Target, Kind]]:
        """Every mark, sorted: fields, then types, then constants."""
        result: List[Tuple[Target, Kind]] = []
        for (struct, name), kind in sorted(self._fields.items()):
            result.append((Target(SCOPE_FIELD, struct=struct, name=name), kind))
        for name, kind in sorted(self._types.items()):
            result.append((Target(SCOPE_TYPE, name=name), kind))
        for (address, value), kind in sorted(self._addresses.items()):
            result.append((Target(SCOPE_ADDRESS, address=address, value=value), kind))
        return result

    def __len__(self) -> int:
        return len(self._fields) + len(self._types) + len(self._addresses)

    def __bool__(self) -> bool:
        return len(self) > 0

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, MarkSet):
            return NotImplemented
        return (self._fields, self._types, self._addresses) == (other._fields, other._types, other._addresses)

    def __hash__(self) -> int:
        return hash((frozenset(self._fields.items()), frozenset(self._types.items()),
                     frozenset(self._addresses.items())))

    def __repr__(self) -> str:
        return f"MarkSet(fields={len(self._fields)}, types={len(self._types)}, addresses={len(self._addresses)})"

    # -- persistence ----------------------------------------------------------

    def to_json(self) -> str:
        """Stable JSON form for the binary view's metadata.

        A set whose JSON would be longer than :data:`MAX_JSON_LENGTH` (which
        :meth:`from_json` refuses) raises :class:`ParseError`, so every
        document this returns can be read back.  The size is checked here
        rather than in :meth:`with_mark`, where serializing on every call
        would make building a large set quadratic.
        """
        document = {
            "version": _FORMAT_VERSION,
            "fields": [
                {"struct": struct, "field": name, "kind": kind.value}
                for (struct, name), kind in sorted(self._fields.items())
            ],
            "types": [{"name": name, "kind": kind.value} for name, kind in sorted(self._types.items())],
            "addresses": [
                {"address": address, "value": value, "kind": kind.value}
                for (address, value), kind in sorted(self._addresses.items())
            ],
        }
        if self._addresses and self._base is not None:
            # Optional: lets a rebased view move the constant marks (older readers ignore it).
            document["base"] = self._base
        text = json.dumps(document, sort_keys=True, separators=(",", ":"))
        if len(text) > MAX_JSON_LENGTH:
            raise ParseError(f"the marks would take more than {MAX_JSON_LENGTH} characters to store")
        return text

    @classmethod
    def from_json(cls, raw: object) -> "MarkSet":
        """Parse :meth:`to_json` output; any malformed input raises :class:`ParseError`."""
        if isinstance(raw, (bytes, bytearray)):
            # More than 4 bytes per allowed character is too long whatever the text: reject it
            # before decoding (UTF-8 needs at most 4 bytes per character).
            if len(raw) > 4 * MAX_JSON_LENGTH:
                raise ParseError(f"marks exceed {MAX_JSON_LENGTH} characters")
            try:
                raw = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ParseError(f"marks are not valid UTF-8: {exc.reason}") from None
        if not isinstance(raw, str):
            raise ParseError(f"marks must be a JSON string, got {type(raw).__name__}")
        if len(raw) > MAX_JSON_LENGTH:
            raise ParseError(f"marks exceed {MAX_JSON_LENGTH} characters")
        try:
            document = json.loads(raw)
        except (ValueError, RecursionError) as exc:
            raise ParseError(f"marks are not valid JSON: {type(exc).__name__}") from None
        if not isinstance(document, dict):
            raise ParseError("marks must be a JSON object")
        version = document.get("version")
        if version is None:
            raise ParseError("marks have no format version")
        if type(version) is not int:
            # Only the type: the value comes from the stored document and can be megabytes long.
            raise ParseError(f"marks format version must be an integer, got {type(version).__name__}")
        if version != _FORMAT_VERSION:
            if abs(version) >= _MAX_SHOWN_VERSION:
                raise ParseError("unsupported marks format version (out of range)")
            raise ParseError(f"unsupported marks format version {version}")
        sections = {name: _section(document, name) for name in ("fields", "types", "addresses")}
        if sum(len(items) for items in sections.values()) > MAX_MARKS:
            raise ParseError(f"more than {MAX_MARKS} marks")
        base = document.get("base")
        if base is not None and (type(base) is not int or not 0 <= base <= _MAX_ADDRESS):
            raise ParseError("invalid image base of the constant marks")
        marks = cls()
        marks._base = base
        for item in sections["fields"]:
            marks._store(Target.for_field(_get(item, "struct", str), _get(item, "field", str)), _kind(item))
        for item in sections["types"]:
            marks._store(Target.for_type(_get(item, "name", str)), _kind(item))
        for item in sections["addresses"]:
            address = _get(item, "address", int)
            value = _get(item, "value", int)
            if not 0 <= address <= _MAX_ADDRESS or not 0 <= value <= _MAX_VALUE:
                raise ParseError("constant mark out of range")
            marks._store(Target(SCOPE_ADDRESS, address=address, value=value), _kind(item))
        return marks


def _section(document: Dict[str, Any], name: str) -> List[Dict[str, Any]]:
    items = document.get(name, [])
    if not isinstance(items, list):
        raise ParseError(f"marks section {name!r} must be a list")
    for item in items:
        if not isinstance(item, dict):
            raise ParseError(f"entries of {name!r} must be objects")
    return items


def _get(item: Dict[str, Any], key: str, expected: type) -> Any:
    value = item.get(key)
    if isinstance(value, bool) or not isinstance(value, expected):
        raise ParseError(f"mark entry needs {key!r} of type {expected.__name__}")
    return value


def _kind(item: Dict[str, Any]) -> Kind:
    return parse_kind(_get(item, "kind", str))


class MarkRegistry:
    """Marks of every open binary view, keyed by a view identity chosen by the adapter.

    Lookups are lock-free (a dict read); updates replace whole :class:`MarkSet`
    objects under a lock.  At most :attr:`max_views` views are kept; the least
    recently stored ones are dropped first.  A dropped view is never silent:
    ``on_evict(key, marks)`` is called for it (outside the lock), and once a
    view with constant marks was dropped :meth:`any_addresses` stays True
    until :meth:`clear`, so a renderer keeps looking its marks up and loads
    them again instead of skipping them.
    """

    def __init__(self, max_views: int = 256, *,
                 on_evict: Optional[Callable[[Hashable, MarkSet], None]] = None) -> None:
        if not is_int(max_views):
            raise ParseError(f"max_views must be an int, got {type(max_views).__name__}")
        if on_evict is not None and not callable(on_evict):
            raise ParseError(f"on_evict must be callable, got {type(on_evict).__name__}")
        self.max_views = max(1, max_views)
        self._views: Dict[Hashable, MarkSet] = {}
        self._lock = threading.Lock()
        self._any_addresses = False
        self._evicted_addresses = False
        self._on_evict = on_evict

    @staticmethod
    def _check(key: object, marks: object) -> None:
        try:
            hash(key)
        except TypeError:
            raise ParseError(f"view key must be hashable, got {type(key).__name__}") from None
        if not isinstance(marks, MarkSet):
            raise ParseError(f"marks must be a MarkSet, got {type(marks).__name__}")

    def get(self, key: Hashable) -> Optional[MarkSet]:
        """The marks of view ``key``, or None when they were never loaded."""
        try:
            return self._views.get(key)
        except TypeError:  # an unhashable key is never stored
            return None

    def _refresh_any_addresses(self) -> None:
        self._any_addresses = self._evicted_addresses or any(view.has_addresses for view in self._views.values())

    def _insert(self, key: Hashable, marks: MarkSet) -> List[Tuple[Hashable, MarkSet]]:
        self._views.pop(key, None)
        self._views[key] = marks
        evicted: List[Tuple[Hashable, MarkSet]] = []
        while len(self._views) > self.max_views:
            oldest = next(iter(self._views))
            evicted.append((oldest, self._views.pop(oldest)))
        if any(view.has_addresses for _, view in evicted):
            self._evicted_addresses = True
        self._refresh_any_addresses()
        return evicted

    def _notify(self, evicted: List[Tuple[Hashable, MarkSet]]) -> None:
        if self._on_evict is None:
            return
        for key, marks in evicted:
            try:
                self._on_evict(key, marks)
            except Exception:  # a failing callback never undoes or blocks the update
                continue

    def set(self, key: Hashable, marks: MarkSet) -> None:
        """Publish ``marks`` as the marks of view ``key`` (replacing what was there)."""
        self._check(key, marks)
        with self._lock:
            evicted = self._insert(key, marks)
        self._notify(evicted)

    def setdefault(self, key: Hashable, marks: MarkSet) -> MarkSet:
        """Store ``marks`` for view ``key`` unless some are stored already; return the stored marks.

        A reader that loaded marks lazily uses this so that it can never
        replace marks that a writer published while it was loading.
        """
        self._check(key, marks)
        with self._lock:
            current = self._views.get(key)
            if current is not None:
                return current
            evicted = self._insert(key, marks)
        self._notify(evicted)
        return marks

    def replace(self, key: Hashable, expected: MarkSet, marks: MarkSet) -> MarkSet:
        """Store ``marks`` for view ``key`` unless marks other than ``expected`` are stored; return the stored marks.

        A reader that derived ``marks`` from ``expected`` uses this so that it
        can never replace marks that a writer published after it read them.
        """
        self._check(key, marks)
        with self._lock:
            current = self._views.get(key)
            if current is not None and current is not expected:
                return current
            evicted = self._insert(key, marks)
        self._notify(evicted)
        return marks

    def forget(self, key: Hashable) -> None:
        try:
            hash(key)
        except TypeError:  # an unhashable key is never stored
            return
        with self._lock:
            self._views.pop(key, None)
            self._refresh_any_addresses()

    def clear(self) -> None:
        with self._lock:
            self._views.clear()
            self._evicted_addresses = False
            self._any_addresses = False

    def any_addresses(self) -> bool:
        """Whether any loaded view marks a single constant (lets the renderer skip view lookups)."""
        return self._any_addresses

    def __contains__(self, key: Hashable) -> bool:
        try:
            return key in self._views
        except TypeError:  # an unhashable key is never stored
            return False

    def __len__(self) -> int:
        return len(self._views)
