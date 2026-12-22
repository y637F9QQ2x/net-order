"""Minimal stand-in for the Binary Ninja Python API, used only by the tests.

Only the names Network Order touches exist here.  Signatures, property names
and enum values follow the Binary Ninja 6.0 Python API
(``tests/test_api_conformance.py`` compares them with a local installation
when one is available).  State that tests inspect (registered commands, log
lines, prompts, reports) is recorded on module-level lists and classes; call
:func:`_reset` between tests.
"""

from __future__ import annotations

import enum
import json
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple, Union

__version__ = "6.0.0-fake"

# ---------------------------------------------------------------------------
# logging
# ---------------------------------------------------------------------------

LOG: List[Tuple[str, str, str]] = []


def _log(level: str, text: Any, logger: str = "") -> None:
    LOG.append((level, str(text), logger))


def log_debug(text: Any, logger: str = "") -> None:
    _log("debug", text, logger)


def log_info(text: Any, logger: str = "") -> None:
    _log("info", text, logger)


def log_warn(text: Any, logger: str = "") -> None:
    _log("warn", text, logger)


def log_error(text: Any, logger: str = "") -> None:
    _log("error", text, logger)


# ---------------------------------------------------------------------------
# enums (values copied from binaryninja/enums.py)
# ---------------------------------------------------------------------------


class InstructionTextTokenType(enum.IntEnum):
    TextToken = 0
    InstructionToken = 1
    OperandSeparatorToken = 2
    RegisterToken = 3
    IntegerToken = 4
    PossibleAddressToken = 5
    StringToken = 17
    KeywordToken = 19
    TypeNameToken = 20
    FieldNameToken = 21
    CommentToken = 29
    EnumerationMemberToken = 35
    OperationToken = 36
    BraceToken = 39
    CodeSymbolToken = 64


class HighLevelILOperation(enum.IntEnum):
    HLIL_NOP = 0
    HLIL_BLOCK = 1
    HLIL_IF = 2
    HLIL_SWITCH = 6
    HLIL_CASE = 7
    HLIL_RET = 11
    HLIL_VAR_INIT = 16
    HLIL_ASSIGN = 17
    HLIL_VAR = 21
    HLIL_STRUCT_FIELD = 22
    HLIL_ARRAY_INDEX = 23
    HLIL_DEREF = 25
    HLIL_DEREF_FIELD = 26
    HLIL_ADDRESS_OF = 27
    HLIL_CONST = 30
    HLIL_CONST_PTR = 32
    HLIL_ADD = 36
    HLIL_SX = 63
    HLIL_ZX = 64
    HLIL_LOW_PART = 65
    HLIL_CALL = 66
    HLIL_CMP_E = 67
    HLIL_CMP_NE = 68
    HLIL_CMP_ULT = 70
    HLIL_TAILCALL = 81
    HLIL_STRUCT_INIT = 88
    HLIL_STRUCT_INIT_FIELD = 89


class Endianness(enum.IntEnum):
    LittleEndian = 0
    BigEndian = 1


class OperatorPrecedence(enum.IntEnum):
    TopLevelOperatorPrecedence = 0
    AssignmentOperatorPrecedence = 1
    TernaryOperatorPrecedence = 2
    LogicalOrOperatorPrecedence = 3
    LogicalAndOperatorPrecedence = 4
    BitwiseOrOperatorPrecedence = 5
    BitwiseXorOperatorPrecedence = 6
    BitwiseAndOperatorPrecedence = 7
    EqualityOperatorPrecedence = 8
    CompareOperatorPrecedence = 9
    ShiftOperatorPrecedence = 10
    AddOperatorPrecedence = 11
    SubOperatorPrecedence = 12
    MultiplyOperatorPrecedence = 13
    DivideOperatorPrecedence = 14
    LowUnaryOperatorPrecedence = 15
    UnaryOperatorPrecedence = 16
    HighUnaryOperatorPrecedence = 17
    MemberAndFunctionOperatorPrecedence = 18
    ScopeOperatorPrecedence = 19


class NamedTypeReferenceClass(enum.IntEnum):
    UnknownNamedTypeClass = 0
    TypedefNamedTypeClass = 1
    ClassNamedTypeClass = 2
    StructNamedTypeClass = 3
    UnionNamedTypeClass = 4
    EnumNamedTypeClass = 5


class TypeClass(enum.IntEnum):
    VoidTypeClass = 0
    BoolTypeClass = 1
    IntegerTypeClass = 2
    FloatTypeClass = 3
    StructureTypeClass = 4
    EnumerationTypeClass = 5
    PointerTypeClass = 6
    ArrayTypeClass = 7
    FunctionTypeClass = 8
    VarArgsTypeClass = 9
    ValueTypeClass = 10
    NamedTypeReferenceClass = 11
    WideCharTypeClass = 12
    FragmentTypeClass = 13


class StructureVariant(enum.IntEnum):
    ClassStructureType = 0
    StructStructureType = 1
    UnionStructureType = 2


class FunctionUpdateType(enum.IntEnum):
    UserFunctionUpdate = 0
    FullAutoFunctionUpdate = 1
    IncrementalAutoFunctionUpdate = 2


class MessageBoxButtonSet(enum.IntEnum):
    OKButtonSet = 0
    YesNoButtonSet = 1
    YesNoCancelButtonSet = 2


class MessageBoxIcon(enum.IntEnum):
    InformationIcon = 0
    QuestionIcon = 1
    WarningIcon = 2
    ErrorIcon = 3


class MessageBoxButtonResult(enum.IntEnum):
    NoButton = 0
    YesButton = 1
    OKButton = 2
    CancelButton = 3


class SettingsScope(enum.IntFlag):
    SettingsInvalidScope = 0
    SettingsAutoScope = 1
    SettingsDefaultScope = 2
    SettingsUserScope = 4
    SettingsProjectScope = 8
    SettingsResourceScope = 16


# ---------------------------------------------------------------------------
# tokens
# ---------------------------------------------------------------------------


@dataclass
class InstructionTextToken:
    type: Any
    text: str
    value: int = 0
    size: int = 0
    operand: int = 0xFFFFFFFF
    context: int = 0
    address: int = 0
    confidence: int = 255
    typeNames: List[str] = field(default_factory=list)
    width: int = 0
    il_expr_index: int = 0xFFFFFFFFFFFFFFFF


# ---------------------------------------------------------------------------
# environment
# ---------------------------------------------------------------------------

UI_ENABLED = False


def core_ui_enabled() -> bool:
    return UI_ENABLED


# ---------------------------------------------------------------------------
# settings
# ---------------------------------------------------------------------------

_SETTING_TYPES = {"array": list, "boolean": bool, "number": (int, float), "string": str, "object": dict}
_ALLOWED_PROPERTIES = {
    "title", "type", "sorted", "isSerialized", "enum", "enumDescriptions", "minValue", "maxValue",
    "precision", "default", "aliases", "description", "ignore", "message", "readOnly", "optional",
    "hidden", "requiresRestart", "uiSelectionAction", "quickSettingsGroup",
}
_SCOPES = {"SettingsDefaultScope", "SettingsUserScope", "SettingsProjectScope", "SettingsResourceScope"}


class Settings:
    """Dictionary-backed settings that validate registrations like the core schema.

    :attr:`values` is the user scope; like a settings file it may also hold
    values of keys nobody has registered.  A key without a value there has its
    schema default (the default scope).  Like the core, registering a setting
    whose schema lists ``"aliases"`` (deprecated keys) carries a user value
    stored under an alias over to the new key, and afterwards an alias key
    names the new setting (Binary Ninja 6.0's ``contains`` answers True for
    it), unless :attr:`honor_aliases` is False (to test the plugin's own
    fallback).
    """

    groups: Dict[str, str] = {}
    schema: Dict[str, Dict[str, Any]] = {}
    values: Dict[str, Any] = {}
    rejected: List[Tuple[str, str]] = []
    fail_reads = False
    honor_aliases = True

    def __init__(self, instance_id: Optional[str] = None, handle: Any = None) -> None:
        self._instance_id = instance_id or "default"

    def register_group(self, group: str, title: str) -> bool:
        Settings.groups[group] = title
        return True

    def register_setting(self, key: str, properties: str) -> bool:
        if key in Settings.schema:
            return False  # like the real core: a key that is already registered is not registered again
        try:
            props = json.loads(properties)
        except ValueError:
            Settings.rejected.append((key, "invalid JSON"))
            return False
        problem = self._validate(key, props)
        if problem:
            Settings.rejected.append((key, problem))
            return False
        Settings.schema[key] = props
        if Settings.honor_aliases and key not in Settings.values:
            for alias in props.get("aliases", []):
                if alias in Settings.values:
                    Settings.values[key] = Settings.values[alias]
                    break
        return True

    @staticmethod
    def _validate(key: str, props: Any) -> Optional[str]:
        if not isinstance(props, dict):
            return "properties must be an object"
        group = key.split(".", 1)[0]
        if "." not in key or group not in Settings.groups:
            return "unknown group"
        for required in ("title", "type", "description"):
            if not isinstance(props.get(required), str):
                return f"missing {required}"
        if props["type"] not in _SETTING_TYPES:
            return "bad type"
        unknown = set(props) - _ALLOWED_PROPERTIES
        if unknown:
            return f"unknown properties {sorted(unknown)}"
        if "default" in props and props["default"] is not None:
            expected = _SETTING_TYPES[props["type"]]
            default = props["default"]
            if isinstance(default, bool) and props["type"] != "boolean":
                return "default has the wrong type"
            if not isinstance(default, expected):
                return "default has the wrong type"
        if "enum" in props:
            choices = props["enum"]
            if props["type"] != "string" or not isinstance(choices, list) or not all(isinstance(c, str) for c in choices):
                return "enum must be a list of strings on a string setting"
            if props.get("default") not in choices:
                return "default is not one of the enum values"
            descriptions = props.get("enumDescriptions")
            if descriptions is not None and (not isinstance(descriptions, list) or len(descriptions) != len(choices)):
                return "enumDescriptions must match enum"
        for scope in props.get("ignore", []):
            if scope not in _SCOPES:
                return f"bad ignore scope {scope}"
        aliases = props.get("aliases", [])
        if not isinstance(aliases, list) or not all(isinstance(alias, str) and "." in alias for alias in aliases):
            return "aliases must be a list of setting keys"
        return None

    @staticmethod
    def _resolve(key: str) -> str:
        """The registered key that ``key`` names: itself, or the setting that lists it as an alias."""
        if key in Settings.schema or not Settings.honor_aliases:
            return key
        for registered, props in Settings.schema.items():
            if key in props.get("aliases", []):
                return registered
        return key

    def contains(self, key: str) -> bool:
        return self._resolve(key) in Settings.schema

    def _get(self, key: str) -> Any:
        if Settings.fail_reads:
            raise RuntimeError("settings backend failure")
        key = self._resolve(key)
        if key in Settings.values:
            return Settings.values[key]
        if key in Settings.schema:
            return Settings.schema[key].get("default")
        return None

    def _scope(self, key: str) -> SettingsScope:
        key = self._resolve(key)
        return SettingsScope.SettingsUserScope if key in Settings.values else SettingsScope.SettingsDefaultScope

    def get_bool(self, key: str, resource: Any = None) -> bool:
        return bool(self._get(key))

    def get_string(self, key: str, resource: Any = None) -> str:
        value = self._get(key)
        return "" if value is None else str(value)

    def get_bool_with_scope(self, key: str, resource: Any = None,
                            scope: SettingsScope = SettingsScope.SettingsAutoScope) -> Tuple[bool, SettingsScope]:
        return self.get_bool(key), self._scope(key)

    def get_string_with_scope(self, key: str, resource: Any = None,
                              scope: SettingsScope = SettingsScope.SettingsAutoScope) -> Tuple[str, SettingsScope]:
        return self.get_string(key), self._scope(key)

    def _set(self, key: str, value: Any, kind: str, scope: SettingsScope) -> bool:
        key = self._resolve(key)
        if key not in Settings.schema or Settings.schema[key]["type"] != kind:
            return False
        if scope not in (SettingsScope.SettingsAutoScope, SettingsScope.SettingsUserScope):
            return False  # only the user scope is modelled
        Settings.values[key] = value
        return True

    def set_bool(self, key: str, value: bool, resource: Any = None,
                 scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return isinstance(value, bool) and self._set(key, value, "boolean", scope)

    def set_string(self, key: str, value: str, resource: Any = None,
                   scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return isinstance(value, str) and self._set(key, value, "string", scope)

    @classmethod
    def _reset(cls) -> None:
        cls.groups = {}
        cls.schema = {}
        cls.values = {}
        cls.rejected = []
        cls.fail_reads = False
        cls.honor_aliases = True


# ---------------------------------------------------------------------------
# plugin commands
# ---------------------------------------------------------------------------


@dataclass
class RegisteredCommand:
    kind: str
    name: str
    description: str
    action: Callable[..., Any]
    is_valid: Optional[Callable[..., bool]]


class PluginCommand:
    registered: List[RegisteredCommand] = []

    @classmethod
    def _add(cls, kind: str, name: str, description: str, action: Callable[..., Any], is_valid: Any) -> None:
        if not callable(action) or (is_valid is not None and not callable(is_valid)):
            raise TypeError("action and is_valid must be callable")
        cls.registered.append(RegisteredCommand(kind, name, description, action, is_valid))

    @classmethod
    def register(cls, name: str, description: str, action: Callable[..., Any],
                 is_valid: Optional[Callable[..., bool]] = None) -> None:
        cls._add("view", name, description, action, is_valid)

    @classmethod
    def register_for_address(cls, name: str, description: str, action: Callable[..., Any],
                             is_valid: Optional[Callable[..., bool]] = None) -> None:
        cls._add("address", name, description, action, is_valid)

    @classmethod
    def register_for_high_level_il_instruction(cls, name: str, description: str, action: Callable[..., Any],
                                               is_valid: Optional[Callable[..., bool]] = None) -> None:
        cls._add("instruction", name, description, action, is_valid)

    @classmethod
    def _reset(cls) -> None:
        cls.registered = []


# ---------------------------------------------------------------------------
# interaction (scripted answers)
# ---------------------------------------------------------------------------

RESPONSES: Dict[str, List[Any]] = {}
PROMPTS: List[Tuple[str, Any]] = []
MESSAGES: List[Tuple[str, str, Any, Any]] = []
REPORTS: List[Tuple[str, str, str]] = []


def queue_response(kind: str, value: Any) -> None:
    """Queue the answer of the next ``form``, ``choice`` or ``message_box`` prompt."""
    RESPONSES.setdefault(kind, []).append(value)


def _answer(kind: str, default: Any = None) -> Any:
    queue = RESPONSES.get(kind)
    return queue.pop(0) if queue else default


class TextLineField:
    def __init__(self, prompt: str, default: Optional[str] = None) -> None:
        self.prompt = prompt
        self.default = default
        self.result: Optional[str] = None


class ChoiceField:
    def __init__(self, prompt: str, choices: List[str], default: Optional[int] = None) -> None:
        self.prompt = prompt
        self.choices = choices
        self.default = default
        self.result: Optional[int] = None


def _check_choices(choices: Sequence[str]) -> None:
    # the real API encodes every choice with the 'charmap' codec
    for choice in choices:
        str(choice).encode("charmap")


def get_form_input(fields: List[Any], title: str) -> bool:
    for item in fields:
        if isinstance(item, ChoiceField):
            _check_choices(item.choices)
    PROMPTS.append(("form", (title, [getattr(item, "prompt", item) for item in fields],
                             [getattr(item, "choices", None) for item in fields],
                             [getattr(item, "default", None) for item in fields])))
    answer = _answer("form")
    if answer is None:
        return False
    inputs = [item for item in fields if not (isinstance(item, str) or item is None)]
    for item, value in zip(inputs, answer):
        item.result = value
    return True


def get_choice_input(prompt: str, title: str, choices: List[str]) -> Optional[int]:
    _check_choices(choices)
    PROMPTS.append(("choice", (prompt, title, list(choices))))
    return _answer("choice")


def show_message_box(title: str, text: str, buttons: Any = MessageBoxButtonSet.OKButtonSet,
                     icon: Any = MessageBoxIcon.InformationIcon) -> Any:
    MESSAGES.append((title, text, buttons, icon))
    return _answer("message_box", MessageBoxButtonResult.OKButton)


def show_markdown_report(title: str, contents: str, plaintext: str = "") -> None:
    REPORTS.append((title, contents, plaintext))


# ---------------------------------------------------------------------------
# types
# ---------------------------------------------------------------------------


class QualifiedName:
    def __init__(self, name: Any = None, join: str = "::") -> None:
        if isinstance(name, str):
            self.name = [name]
        elif isinstance(name, QualifiedName):
            self.name = list(name.name)
        elif isinstance(name, (list, tuple)):
            self.name = [str(item) for item in name]
        else:
            self.name = []
        self.join = join

    def __str__(self) -> str:
        return self.join.join(self.name)

    def __repr__(self) -> str:
        return repr(str(self))

    def __eq__(self, other: object) -> bool:
        if isinstance(other, str):
            return str(self) == other
        if isinstance(other, QualifiedName):
            return self.name == other.name
        return NotImplemented

    def __hash__(self) -> int:
        return hash(str(self))


class Type:
    type_class_value = TypeClass.VoidTypeClass

    def __init__(self, width: int = 0, registered_name: Optional["NamedTypeReferenceType"] = None) -> None:
        self._width = width
        self._registered_name = registered_name

    @property
    def width(self) -> int:
        if isinstance(self._width, Exception):
            raise self._width
        return self._width

    @property
    def type_class(self) -> TypeClass:
        return self.type_class_value

    @property
    def registered_name(self) -> Optional["NamedTypeReferenceType"]:
        if isinstance(self._registered_name, Exception):
            raise self._registered_name
        return self._registered_name


class VoidType(Type):
    pass


class BoolType(Type):
    type_class_value = TypeClass.BoolTypeClass

    def __init__(self) -> None:
        super().__init__(1)


class IntegerType(Type):
    type_class_value = TypeClass.IntegerTypeClass

    def __init__(self, width: int = 4, signed: bool = False, registered_name: Any = None) -> None:
        super().__init__(width, registered_name)
        self.signed = signed


class CharType(IntegerType):
    def __init__(self) -> None:
        super().__init__(1, True)


class EnumerationType(IntegerType):
    type_class_value = TypeClass.EnumerationTypeClass


class FloatType(Type):
    type_class_value = TypeClass.FloatTypeClass


class WideCharType(Type):
    type_class_value = TypeClass.WideCharTypeClass


class PointerType(Type):
    type_class_value = TypeClass.PointerTypeClass

    def __init__(self, target: Any, width: int = 8) -> None:
        super().__init__(width)
        self._target = target

    @property
    def target(self) -> Any:
        return self._target


class ArrayType(Type):
    type_class_value = TypeClass.ArrayTypeClass

    def __init__(self, element_type: Type, count: int) -> None:
        super().__init__(element_type.width * count)
        self._element_type = element_type
        self._count = count

    @property
    def element_type(self) -> Type:
        return self._element_type

    @property
    def count(self) -> int:
        return self._count


@dataclass
class StructureMember:
    type: Any
    name: str
    offset: int
    access: int = 0
    scope: int = 0
    bit_position: int = 0
    bit_width: int = 0


class StructureType(Type):
    type_class_value = TypeClass.StructureTypeClass

    def __init__(self, members: Sequence[StructureMember], width: Optional[int] = None,
                 registered_name: Any = None, union: bool = False) -> None:
        if width is None:
            width = max((member.offset + member.type.width for member in members), default=0)
        super().__init__(width, registered_name)
        self._members = list(members)
        self.union = union
        self.fail_members = False
        self.members_reads = 0  # the real property builds a Python object per member on every read

    @property
    def type(self) -> StructureVariant:
        return StructureVariant.UnionStructureType if self.union else StructureVariant.StructStructureType

    @property
    def members(self) -> List[StructureMember]:
        self.members_reads += 1
        if self.fail_members:
            raise RuntimeError("members unavailable")
        return list(self._members)

    def member_at_offset(self, offset: int) -> StructureMember:
        for member in self._members:
            if member.offset <= offset < member.offset + member.type.width:
                return member
        raise ValueError(f"offset {offset} lies inside no member of this structure")


class NamedTypeReferenceType(Type):
    type_class_value = TypeClass.NamedTypeReferenceClass

    def __init__(self, named_type_class: NamedTypeReferenceClass, type_id: str, name: Any, width: int = 0) -> None:
        super().__init__(width)
        self._named_type_class = named_type_class
        self._type_id = type_id
        self._name = QualifiedName(name)

    @property
    def named_type_class(self) -> NamedTypeReferenceClass:
        return self._named_type_class

    @property
    def type_id(self) -> str:
        return self._type_id

    @property
    def name(self) -> QualifiedName:
        return self._name

    def target(self, bv: "BinaryView") -> Optional[Type]:
        seen = set()
        t: Any = bv.get_type_by_id(self.type_id)
        while isinstance(t, NamedTypeReferenceType):
            if t.type_id in seen:
                raise TypeError("this typedef chain loops back on itself")
            seen.add(t.type_id)
            t = bv.get_type_by_id(t.type_id)
        return t


class FunctionParameter:
    def __init__(self, type: Any, name: str = "") -> None:  # noqa: A002 - real signature
        self.type = type
        self.name = name


class FunctionType(Type):
    type_class_value = TypeClass.FunctionTypeClass

    def __init__(self, return_value: Any = None, parameters: Sequence[FunctionParameter] = ()) -> None:
        super().__init__(0)
        self._return_value = return_value
        self._parameters = list(parameters)

    @property
    def return_value(self) -> Any:
        return self._return_value

    @property
    def parameters(self) -> List[FunctionParameter]:
        return list(self._parameters)


# ---------------------------------------------------------------------------
# architecture, platform, variables
# ---------------------------------------------------------------------------


class Architecture:
    def __init__(self, name: str = "x86_64", endianness: Endianness = Endianness.LittleEndian) -> None:
        self.name = name
        self.endianness = endianness


class Platform:
    def __init__(self, name: str = "linux-x86_64", arch: Optional[Architecture] = None) -> None:
        self._name = name
        self.arch = arch

    @property
    def name(self) -> str:
        if isinstance(self._name, Exception):
            raise self._name
        return self._name


class Variable:
    def __init__(self, name: str, var_type: Any = None) -> None:
        self.name = name
        self._type = var_type

    @property
    def type(self) -> Any:
        if isinstance(self._type, Exception):
            raise self._type
        return self._type


# ---------------------------------------------------------------------------
# High Level IL
# ---------------------------------------------------------------------------


class HighLevelILFunction:
    def __init__(self, arch: Any = None, handle: Any = None, source_func: Any = None) -> None:
        self._source_function = source_func
        self._arch = arch if arch is not None else getattr(source_func, "arch", None)
        self._exprs: List["HighLevelILInstruction"] = []

    @property
    def source_function(self) -> Any:
        return self._source_function

    @property
    def arch(self) -> Any:
        if isinstance(self._arch, Exception):
            raise self._arch
        return self._arch

    @property
    def view(self) -> Any:
        return self._source_function.view

    def _add(self, instr: "HighLevelILInstruction") -> int:
        self._exprs.append(instr)
        return len(self._exprs) - 1

    def get_expr_count(self) -> int:
        return len(self._exprs)

    def get_expr(self, index: int, as_ast: bool = True) -> Optional["HighLevelILInstruction"]:
        if not 0 <= index < len(self._exprs):
            return None
        return self._exprs[index]


class HighLevelILInstruction:
    operation = HighLevelILOperation.HLIL_NOP

    def __init__(self, function: HighLevelILFunction, address: int = 0, size: int = 0, expr_type: Any = None) -> None:
        self.function = function
        self.address = address
        self.size = size
        self._expr_type = expr_type
        self._parent: Any = None
        self.as_ast = True
        self.instr_index = 0
        self.expr_index = function._add(self)

    @property
    def parent(self) -> Optional["HighLevelILInstruction"]:
        if isinstance(self._parent, Exception):
            raise self._parent
        return self._parent

    @property
    def expr_type(self) -> Any:
        if isinstance(self._expr_type, Exception):
            raise self._expr_type
        return self._expr_type

    def _adopt(self, *children: Any) -> None:
        for child in children:
            items = child if isinstance(child, list) else [child]
            for item in items:
                if isinstance(item, HighLevelILInstruction):
                    item._parent = self

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return []

    @property
    def operands(self) -> List[Any]:
        return [operand for _, operand, _ in self.detailed_operands]

    def traverse(self, cb: Callable[..., Any], *args: Any, shallow: bool = True, **kwargs: Any) -> Iterator[Any]:
        result = cb(self, *args, **kwargs)
        if result is not None:
            yield result
        skipped = {"true", "false", "body", "cases", "default"}
        for op_name, op, _ in self.detailed_operands:
            if shallow and op_name in skipped:
                continue
            if isinstance(op, HighLevelILInstruction):
                yield from op.traverse(cb, *args, shallow=shallow, **kwargs)
            elif isinstance(op, list) and all(isinstance(item, HighLevelILInstruction) for item in op):
                for item in op:
                    yield from item.traverse(cb, *args, shallow=shallow, **kwargs)


class Constant:
    """Base class of constant IL instructions (binaryninja.commonil.Constant)."""


class HighLevelILConst(HighLevelILInstruction, Constant):
    operation = HighLevelILOperation.HLIL_CONST

    def __init__(self, function: HighLevelILFunction, constant: int, size: int = 4, address: int = 0,
                 expr_type: Any = None) -> None:
        super().__init__(function, address, size, expr_type if expr_type is not None else IntegerType(size))
        self.constant = constant

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("constant", self.constant, "int")]


class HighLevelILConstPtr(HighLevelILConst):
    operation = HighLevelILOperation.HLIL_CONST_PTR


class HighLevelILVar(HighLevelILInstruction):
    operation = HighLevelILOperation.HLIL_VAR

    def __init__(self, function: HighLevelILFunction, var: Variable, address: int = 0, expr_type: Any = None) -> None:
        var_type = expr_type if expr_type is not None else var._type
        width = var_type.width if isinstance(var_type, Type) else 0
        super().__init__(function, address, width, var_type)
        self.var = var

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("var", self.var, "Variable")]


class HighLevelILUnaryBase(HighLevelILInstruction):
    def __init__(self, function: HighLevelILFunction, src: HighLevelILInstruction, size: int = 4,
                 address: int = 0, expr_type: Any = None) -> None:
        super().__init__(function, address, size, expr_type)
        self.src = src
        self._adopt(src)

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("src", self.src, "HighLevelILInstruction")]


class HighLevelILZx(HighLevelILUnaryBase):
    operation = HighLevelILOperation.HLIL_ZX


class HighLevelILSx(HighLevelILUnaryBase):
    operation = HighLevelILOperation.HLIL_SX


class HighLevelILLowPart(HighLevelILUnaryBase):
    operation = HighLevelILOperation.HLIL_LOW_PART


class HighLevelILDeref(HighLevelILUnaryBase):
    operation = HighLevelILOperation.HLIL_DEREF


class HighLevelILAddressOf(HighLevelILUnaryBase):
    operation = HighLevelILOperation.HLIL_ADDRESS_OF


class HighLevelILBinaryBase(HighLevelILInstruction):
    def __init__(self, function: HighLevelILFunction, left: HighLevelILInstruction, right: HighLevelILInstruction,
                 size: int = 4, address: int = 0, expr_type: Any = None) -> None:
        super().__init__(function, address, size, expr_type)
        self.left = left
        self.right = right
        self._adopt(left, right)

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("left", self.left, "HighLevelILInstruction"), ("right", self.right, "HighLevelILInstruction")]


class HighLevelILCmpE(HighLevelILBinaryBase):
    operation = HighLevelILOperation.HLIL_CMP_E


class HighLevelILCmpNe(HighLevelILBinaryBase):
    operation = HighLevelILOperation.HLIL_CMP_NE


class HighLevelILCmpUlt(HighLevelILBinaryBase):
    operation = HighLevelILOperation.HLIL_CMP_ULT


class HighLevelILAdd(HighLevelILBinaryBase):
    operation = HighLevelILOperation.HLIL_ADD


class HighLevelILAssign(HighLevelILInstruction):
    operation = HighLevelILOperation.HLIL_ASSIGN

    def __init__(self, function: HighLevelILFunction, dest: HighLevelILInstruction, src: HighLevelILInstruction,
                 address: int = 0) -> None:
        super().__init__(function, address, 0)
        self.dest = dest
        self.src = src
        self._adopt(dest, src)

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("dest", self.dest, "HighLevelILInstruction"), ("src", self.src, "HighLevelILInstruction")]


class HighLevelILVarInit(HighLevelILInstruction):
    operation = HighLevelILOperation.HLIL_VAR_INIT

    def __init__(self, function: HighLevelILFunction, dest: Variable, src: HighLevelILInstruction,
                 address: int = 0) -> None:
        super().__init__(function, address, 0)
        self.dest = dest
        self.src = src
        self._adopt(src)

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("dest", self.dest, "Variable"), ("src", self.src, "HighLevelILInstruction")]


class _FieldAccess(HighLevelILInstruction):
    def __init__(self, function: HighLevelILFunction, src: HighLevelILInstruction, offset: int,
                 member_index: Optional[int] = None, size: int = 4, address: int = 0, expr_type: Any = None) -> None:
        super().__init__(function, address, size, expr_type)
        self.src = src
        self.offset = offset
        self.member_index = member_index
        self._adopt(src)

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("src", self.src, "HighLevelILInstruction"), ("offset", self.offset, "int"),
                ("member_index", self.member_index, "Optional[int]")]


class HighLevelILStructField(_FieldAccess):
    operation = HighLevelILOperation.HLIL_STRUCT_FIELD


class HighLevelILDerefField(_FieldAccess):
    operation = HighLevelILOperation.HLIL_DEREF_FIELD


class HighLevelILArrayIndex(HighLevelILInstruction):
    operation = HighLevelILOperation.HLIL_ARRAY_INDEX

    def __init__(self, function: HighLevelILFunction, src: HighLevelILInstruction, index: HighLevelILInstruction,
                 size: int = 4, address: int = 0, expr_type: Any = None) -> None:
        super().__init__(function, address, size, expr_type)
        self.src = src
        self.index = index
        self._adopt(src, index)

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("src", self.src, "HighLevelILInstruction"), ("index", self.index, "HighLevelILInstruction")]


class _CallBase(HighLevelILInstruction):
    def __init__(self, function: HighLevelILFunction, dest: HighLevelILInstruction,
                 params: List[HighLevelILInstruction], address: int = 0, expr_type: Any = None) -> None:
        super().__init__(function, address, 0, expr_type)
        self.dest = dest
        self.params = list(params)
        self._adopt(dest, self.params)

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("dest", self.dest, "HighLevelILInstruction"), ("params", self.params, "List[HighLevelILInstruction]")]


class HighLevelILCall(_CallBase):
    operation = HighLevelILOperation.HLIL_CALL


class HighLevelILTailcall(_CallBase):
    operation = HighLevelILOperation.HLIL_TAILCALL


class HighLevelILRet(HighLevelILInstruction):
    operation = HighLevelILOperation.HLIL_RET

    def __init__(self, function: HighLevelILFunction, src: List[HighLevelILInstruction], address: int = 0) -> None:
        super().__init__(function, address, 0)
        self.src = list(src)
        self._adopt(self.src)

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("src", self.src, "List[HighLevelILInstruction]")]


class HighLevelILBlock(HighLevelILInstruction):
    operation = HighLevelILOperation.HLIL_BLOCK

    def __init__(self, function: HighLevelILFunction, body: List[HighLevelILInstruction], address: int = 0) -> None:
        super().__init__(function, address, 0)
        self.body = list(body)
        self._adopt(self.body)

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("body", self.body, "List[HighLevelILInstruction]")]


class HighLevelILIf(HighLevelILInstruction):
    operation = HighLevelILOperation.HLIL_IF

    def __init__(self, function: HighLevelILFunction, condition: HighLevelILInstruction,
                 true: HighLevelILInstruction, false: HighLevelILInstruction, address: int = 0) -> None:
        super().__init__(function, address, 0)
        self.condition = condition
        self.true = true
        self.false = false
        self._adopt(condition, true, false)

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("condition", self.condition, "HighLevelILInstruction"), ("true", self.true, "HighLevelILInstruction"),
                ("false", self.false, "HighLevelILInstruction")]


class HighLevelILCase(HighLevelILInstruction):
    operation = HighLevelILOperation.HLIL_CASE

    def __init__(self, function: HighLevelILFunction, values: List[HighLevelILInstruction],
                 body: HighLevelILInstruction, address: int = 0) -> None:
        super().__init__(function, address, 0)
        self.values = list(values)
        self.body = body
        self._adopt(self.values, body)

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("values", self.values, "List[HighLevelILInstruction]"), ("body", self.body, "HighLevelILInstruction")]


class HighLevelILSwitch(HighLevelILInstruction):
    operation = HighLevelILOperation.HLIL_SWITCH

    def __init__(self, function: HighLevelILFunction, condition: HighLevelILInstruction,
                 default: HighLevelILInstruction, cases: List[HighLevelILInstruction], address: int = 0) -> None:
        super().__init__(function, address, 0)
        self.condition = condition
        self.default = default
        self.cases = list(cases)
        self._adopt(condition, default, self.cases)

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("condition", self.condition, "HighLevelILInstruction"),
                ("default", self.default, "HighLevelILInstruction"),
                ("cases", self.cases, "List[HighLevelILInstruction]")]


class HighLevelILStructInit(HighLevelILInstruction):
    operation = HighLevelILOperation.HLIL_STRUCT_INIT

    def __init__(self, function: HighLevelILFunction, fields: List[HighLevelILInstruction], address: int = 0,
                 expr_type: Any = None) -> None:
        super().__init__(function, address, 0, expr_type)
        self.fields = list(fields)
        self._adopt(self.fields)

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("fields", self.fields, "List[HighLevelILInstruction]")]


class HighLevelILStructInitField(HighLevelILInstruction):
    operation = HighLevelILOperation.HLIL_STRUCT_INIT_FIELD

    def __init__(self, function: HighLevelILFunction, offset: int, member_index: Optional[int],
                 src: HighLevelILInstruction, address: int = 0) -> None:
        super().__init__(function, address, 0)
        self.offset = offset
        self.member_index = member_index
        self.src = src
        self._adopt(src)

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("offset", self.offset, "int"), ("member_index", self.member_index, "Optional[int]"),
                ("src", self.src, "HighLevelILInstruction")]


class HighLevelILTokenEmitter:
    def __init__(self, handle: Any = None) -> None:
        self.tokens: List[InstructionTextToken] = []

    def append(self, tokens: Union[InstructionTextToken, List[InstructionTextToken]]) -> None:
        if not isinstance(tokens, list):
            tokens = [tokens]
        for token in tokens:
            if not isinstance(token, InstructionTextToken):
                raise TypeError("expected InstructionTextToken")
        self.tokens.extend(tokens)

    def append_open_paren(self) -> None:
        self.tokens.append(InstructionTextToken(InstructionTextTokenType.BraceToken, "("))

    def append_close_paren(self) -> None:
        self.tokens.append(InstructionTextToken(InstructionTextTokenType.BraceToken, ")"))

    @property
    def text(self) -> str:
        return "".join(token.text for token in self.tokens)


# ---------------------------------------------------------------------------
# constant renderers
# ---------------------------------------------------------------------------


class ConstantRenderer:
    _registered_renderers: List["ConstantRenderer"] = []
    renderer_name: Optional[str] = None

    def __init__(self, handle: Any = None) -> None:
        pass

    def register(self) -> None:
        if self.__class__.renderer_name is None:
            raise ValueError("a constant renderer needs renderer_name set before it is registered")
        ConstantRenderer._registered_renderers.append(self)

    def is_valid_for_type(self, func: Any, type: Any) -> bool:  # noqa: A002 - real signature
        return True

    def render_constant(self, instr: Any, type: Any, val: int, tokens: Any, settings: Any,  # noqa: A002
                        precedence: Any) -> bool:
        return False

    def render_constant_pointer(self, instr: Any, type: Any, val: int, tokens: Any, settings: Any,  # noqa: A002
                                symbol_display: Any, precedence: Any) -> bool:
        return False


# ---------------------------------------------------------------------------
# functions and binary views
# ---------------------------------------------------------------------------


class FileMetadata:
    def __init__(self, filename: str = "sample.bin", session_id: Any = 1) -> None:
        self.filename = filename
        self._session_id = session_id

    @property
    def session_id(self) -> int:
        if isinstance(self._session_id, Exception):
            raise self._session_id
        return self._session_id


class Function:
    def __init__(self, view: "BinaryView", start: int = 0, name: str = "sub", size: int = 0x100,
                 arch: Optional[Architecture] = None, platform: Any = None, return_type: Any = None) -> None:
        self._view = view
        self._start = start
        self._name = name
        self.size = size
        self._arch = arch if arch is not None else view.arch
        self._platform = platform if platform is not None else view.platform
        self._return_type = return_type
        self._hlil: Optional[HighLevelILFunction] = None
        self.reanalyze_count = 0
        self.reanalyze_error: Optional[Exception] = None

    @property
    def view(self) -> "BinaryView":
        return self._view

    @property
    def start(self) -> int:
        if isinstance(self._start, Exception):
            raise self._start
        return self._start

    @property
    def name(self) -> str:
        return self._name

    @property
    def arch(self) -> Any:
        return self._arch

    @property
    def platform(self) -> Any:
        return self._platform

    @property
    def return_type(self) -> Any:
        return self._return_type

    @property
    def hlil(self) -> HighLevelILFunction:
        if self._hlil is None:
            self._hlil = HighLevelILFunction(self._arch, None, self)
        return self._hlil

    def reanalyze(self, update_type: FunctionUpdateType = FunctionUpdateType.UserFunctionUpdate) -> None:
        if self.reanalyze_error is not None:
            raise self.reanalyze_error
        self.reanalyze_count += 1


class ReferenceSource:
    def __init__(self, function: Optional[Function], arch: Any, address: int) -> None:
        self.function = function
        self.arch = arch
        self.address = address


class Segment:
    """A memory region of a view: ``[start, end)``, of which ``data_length`` bytes come from the file."""

    def __init__(self, start: int, length: int, data_length: Optional[int] = None, readable: bool = True,
                 writable: bool = False, executable: bool = False) -> None:
        self._start = start
        self._end = start + length
        self._data_length = length if data_length is None else data_length
        self._readable = readable
        self._writable = writable
        self._executable = executable

    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._end

    @property
    def executable(self) -> bool:
        return self._executable

    @property
    def writable(self) -> bool:
        return self._writable

    @property
    def readable(self) -> bool:
        return self._readable

    @property
    def data_length(self) -> int:
        return self._data_length


class BinaryView:
    """``bytearray``-backed view with a type registry, metadata and functions."""

    def __init__(self, data: bytes = b"", start: int = 0, filename: str = "sample.bin", session_id: Any = 1,
                 view_type: str = "ELF", endianness: Endianness = Endianness.LittleEndian,
                 platform: Any = None, arch: Optional[Architecture] = None) -> None:
        self._data = bytearray(data)
        self._start = start
        self._file = FileMetadata(filename, session_id)
        self._view_type = view_type
        self._endianness = endianness
        self.arch = arch if arch is not None else Architecture(endianness=endianness)
        self._platform = platform if platform is not None else Platform("linux-x86_64", self.arch)
        self._functions: List[Function] = []
        self._types_by_id: Dict[str, Type] = {}
        self._types_by_name: Dict[str, Type] = {}
        self.type_refs: Dict[str, List[Function]] = {}
        self.code_refs_error: Optional[Exception] = None
        self.metadata: Dict[str, Any] = {}
        self.metadata_error: Optional[Exception] = None
        self.store_error: Optional[Exception] = None
        self.reports: List[Tuple[str, str, str]] = []
        #: One readable data segment over all bytes unless a test sets its own (an Exception is raised).
        self._segments: Any = [Segment(start, len(self._data))]
        self.read_error: Optional[Exception] = None

    @property
    def file(self) -> FileMetadata:
        return self._file

    @property
    def view_type(self) -> str:
        return self._view_type

    @property
    def endianness(self) -> Endianness:
        if isinstance(self._endianness, Exception):
            raise self._endianness
        return self._endianness

    @property
    def platform(self) -> Any:
        return self._platform

    @property
    def start(self) -> int:
        return self._start

    @property
    def image_base(self) -> int:
        """The view's start unless a test sets ``_image_base`` (an Exception is raised)."""
        base = getattr(self, "_image_base", None)
        if isinstance(base, Exception):
            raise base
        return self._start if base is None else base

    @property
    def functions(self) -> List[Function]:
        return list(self._functions)

    @property
    def segments(self) -> List[Segment]:
        if isinstance(self._segments, Exception):
            raise self._segments
        return list(self._segments)

    def read(self, addr: int, length: int) -> bytes:
        if self.read_error is not None:
            raise self.read_error
        offset = addr - self._start
        if offset < 0 or offset >= len(self._data) or length <= 0:
            return b""
        return bytes(self._data[offset:offset + length])

    # -- types ---------------------------------------------------------------

    def define_named_type(self, name: str, definition: Type, type_id: Optional[str] = None,
                          named_type_class: Optional[NamedTypeReferenceClass] = None) -> NamedTypeReferenceType:
        """Test helper: register ``definition`` under ``name`` and return a reference to it."""
        type_id = type_id or f"id:{name}"
        if named_type_class is None:
            is_struct = isinstance(definition, StructureType)
            named_type_class = NamedTypeReferenceClass.StructNamedTypeClass if is_struct \
                else NamedTypeReferenceClass.TypedefNamedTypeClass
        reference = NamedTypeReferenceType(named_type_class, type_id, name, definition.width)
        if not isinstance(definition, NamedTypeReferenceType):
            definition._registered_name = reference
        self._types_by_id[type_id] = definition
        self._types_by_name[str(name)] = definition
        return reference

    def get_type_by_id(self, id: str) -> Optional[Type]:  # noqa: A002 - real signature
        return self._types_by_id.get(id)

    def get_type_by_name(self, name: Any) -> Optional[Type]:
        return self._types_by_name.get(str(name))

    def get_code_refs_for_type(self, name: str, max_items: Optional[int] = None) -> Iterator[ReferenceSource]:
        if self.code_refs_error is not None:
            raise self.code_refs_error
        functions = self.type_refs.get(str(name), [])
        if max_items is not None:
            functions = functions[:max_items]
        for function in functions:
            yield ReferenceSource(function, self.arch, function.start)

    # -- functions -------------------------------------------------------------

    def add_function(self, start: int, name: str = "sub", size: int = 0x100, **kwargs: Any) -> Function:
        function = Function(self, start, name, size, **kwargs)
        self._functions.append(function)
        return function

    def get_functions_containing(self, addr: int, plat: Any = None) -> List[Function]:
        return [function for function in self._functions if function.start <= addr < function.start + function.size]

    # -- metadata --------------------------------------------------------------

    def store_metadata(self, key: str, md: Any, flags: Any = None, isAuto: Optional[bool] = None) -> None:
        if self.store_error is not None:
            raise self.store_error
        self.metadata[key] = md

    def query_metadata(self, key: str) -> Any:
        if self.metadata_error is not None:
            raise self.metadata_error
        if key not in self.metadata:
            raise KeyError(key)
        return self.metadata[key]

    def remove_metadata(self, key: str) -> None:
        self.metadata.pop(key, None)

    # -- reports ---------------------------------------------------------------

    def show_markdown_report(self, title: str, contents: str, plaintext: str = "") -> None:
        self.reports.append((title, contents, plaintext))


class BackgroundTask:
    """Stand-in task: progress text and cancellation are plain attributes."""

    #: Test hook: ``cancelled`` turns True once it was read this many times (None: never by itself).
    cancel_after: Optional[int] = None

    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        self._progress = initial_progress_text
        self._can_cancel = can_cancel
        self._cancelled = False
        self._finished = False
        self.progress_history: List[str] = [initial_progress_text]
        self.cancel_polls = 0

    @property
    def progress(self) -> str:
        return self._progress

    @progress.setter
    def progress(self, value: Any) -> None:
        self._progress = str(value)
        self.progress_history.append(self._progress)

    @property
    def can_cancel(self) -> bool:
        return self._can_cancel

    @property
    def finished(self) -> bool:
        return self._finished

    def finish(self) -> None:
        self._finished = True

    @property
    def cancelled(self) -> bool:
        self.cancel_polls += 1
        limit = BackgroundTask.cancel_after
        if limit is not None and self._can_cancel and self.cancel_polls > limit:
            self._cancelled = True
        return self._cancelled

    def cancel(self) -> None:
        self._cancelled = True


class BackgroundTaskThread(BackgroundTask):
    """Runs the task synchronously in ``start`` (the tests need no threads); ``started`` records each task."""

    started: List["BackgroundTaskThread"] = []

    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        super().__init__(initial_progress_text, can_cancel)

    def run(self) -> None:
        pass

    def start(self) -> None:
        BackgroundTaskThread.started.append(self)
        try:
            self.run()
        finally:
            self.finish()

    def join(self, timeout: Optional[float] = None) -> None:
        return None


class BinaryViewType:
    finalized_callbacks: List[Callable[[BinaryView], None]] = []
    initial_analysis_callbacks: List[Callable[[BinaryView], None]] = []

    @staticmethod
    def add_binaryview_finalized_event(callback: Callable[[BinaryView], None]) -> None:
        BinaryViewType.finalized_callbacks.append(callback)

    @staticmethod
    def add_binaryview_initial_analysis_completion_event(callback: Callable[[BinaryView], None]) -> None:
        BinaryViewType.initial_analysis_callbacks.append(callback)


# ---------------------------------------------------------------------------
# test helpers
# ---------------------------------------------------------------------------


def _reset() -> None:
    """Forget everything recorded so far (registrations, logs, prompts)."""
    global UI_ENABLED
    LOG.clear()
    RESPONSES.clear()
    PROMPTS.clear()
    MESSAGES.clear()
    REPORTS.clear()
    Settings._reset()
    PluginCommand._reset()
    ConstantRenderer._registered_renderers = []
    BinaryViewType.finalized_callbacks = []
    BinaryViewType.initial_analysis_callbacks = []
    BackgroundTaskThread.started = []
    BackgroundTask.cancel_after = None
    UI_ENABLED = False
