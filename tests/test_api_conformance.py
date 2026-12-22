"""Check the Binary Ninja API surface the plugin uses against a real installation.

The real ``binaryninja`` package cannot be imported without a licensed core,
so its Python sources are parsed with ``ast`` instead.  The module is skipped
when no installation is found; set ``BN_INSTALL_DIR`` to point at one.
"""

from __future__ import annotations

import ast
import inspect
import os

import binaryninja as fake
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _candidates():
    env = os.environ.get("BN_INSTALL_DIR")
    if env:
        yield env
    local = os.environ.get("LOCALAPPDATA")
    if local:
        yield os.path.join(local, "Programs", "Vector35", "BinaryNinja")
    yield r"C:\Program Files\Vector35\BinaryNinja"
    yield "/Applications/Binary Ninja.app/Contents/Resources"
    yield os.path.expanduser("~/binaryninja")
    yield "/opt/binaryninja"


def _api_dir():
    for base in _candidates():
        path = os.path.join(base, "python", "binaryninja")
        if os.path.isfile(os.path.join(path, "__init__.py")) and os.path.isfile(os.path.join(path, "constantrenderer.py")):
            return path
    return None


API = _api_dir()
if API is None:
    pytest.skip("no Binary Ninja installation found (set BN_INSTALL_DIR)", allow_module_level=True)

_TREES = {}


def tree(module):
    if module not in _TREES:
        with open(os.path.join(API, module), encoding="utf-8") as handle:
            _TREES[module] = ast.parse(handle.read())
    return _TREES[module]


def find_class(module, name):
    for node in tree(module).body:
        if isinstance(node, ast.ClassDef) and node.name == name:
            return node
    raise AssertionError(f"{module}: class {name} not found")


def member(module, class_name, name):
    container = find_class(module, class_name).body if class_name else tree(module).body
    for node in container:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return node
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == name:
            return node
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return node
    raise AssertionError(f"{module}: {class_name or '<module>'}.{name} not found")


def parameters(function):
    args = function.args
    names = [arg.arg for arg in args.posonlyargs + args.args + args.kwonlyargs]
    return [name for name in names if name not in ("self", "cls")]


# (module, class or None, member, expected leading parameters, or None for properties/attributes)
SIGNATURES = [
    ("plugin.py", "PluginCommand", "register", ["name", "description", "action", "is_valid"]),
    ("plugin.py", "PluginCommand", "register_for_address", ["name", "description", "action", "is_valid"]),
    ("plugin.py", "PluginCommand", "register_for_high_level_il_instruction",
     ["name", "description", "action", "is_valid"]),
    ("settings.py", "Settings", "register_group", ["group", "title"]),
    ("settings.py", "Settings", "register_setting", ["key", "properties"]),
    ("settings.py", "Settings", "contains", ["key"]),
    ("settings.py", "Settings", "get_bool", ["key", "resource"]),
    ("settings.py", "Settings", "get_string", ["key", "resource"]),
    ("settings.py", "Settings", "get_bool_with_scope", ["key", "resource", "scope"]),
    ("settings.py", "Settings", "get_string_with_scope", ["key", "resource", "scope"]),
    ("settings.py", "Settings", "set_bool", ["key", "value", "resource", "scope"]),
    ("settings.py", "Settings", "set_string", ["key", "value", "resource", "scope"]),
    ("constantrenderer.py", "ConstantRenderer", "register", []),
    ("constantrenderer.py", "ConstantRenderer", "renderer_name", None),
    ("constantrenderer.py", "ConstantRenderer", "is_valid_for_type", ["func", "type"]),
    ("constantrenderer.py", "ConstantRenderer", "render_constant",
     ["instr", "type", "val", "tokens", "settings", "precedence"]),
    ("languagerepresentation.py", "HighLevelILTokenEmitter", "append", ["tokens"]),
    ("languagerepresentation.py", "HighLevelILTokenEmitter", "append_open_paren", []),
    ("languagerepresentation.py", "HighLevelILTokenEmitter", "append_close_paren", []),
    ("highlevelil.py", "HighLevelILInstruction", "function", None),
    ("highlevelil.py", "HighLevelILInstruction", "expr_index", None),
    ("highlevelil.py", "HighLevelILInstruction", "parent", []),
    ("highlevelil.py", "HighLevelILInstruction", "expr_type", []),
    ("highlevelil.py", "HighLevelILInstruction", "operation", []),
    ("highlevelil.py", "HighLevelILInstruction", "size", []),
    ("highlevelil.py", "HighLevelILInstruction", "address", []),
    ("highlevelil.py", "HighLevelILInstruction", "traverse", ["cb"]),
    ("highlevelil.py", "HighLevelILFunction", "view", []),
    ("highlevelil.py", "HighLevelILFunction", "arch", []),
    ("highlevelil.py", "HighLevelILFunction", "source_function", []),
    ("highlevelil.py", "HighLevelILAssign", "dest", []),
    ("highlevelil.py", "HighLevelILAssign", "src", []),
    ("highlevelil.py", "HighLevelILVarInit", "dest", []),
    ("highlevelil.py", "HighLevelILVar", "var", []),
    ("highlevelil.py", "HighLevelILStructField", "src", []),
    ("highlevelil.py", "HighLevelILStructField", "offset", []),
    ("highlevelil.py", "HighLevelILStructField", "member_index", []),
    ("highlevelil.py", "HighLevelILDerefField", "src", []),
    ("highlevelil.py", "HighLevelILDerefField", "offset", []),
    ("highlevelil.py", "HighLevelILDerefField", "member_index", []),
    ("highlevelil.py", "HighLevelILArrayIndex", "src", []),
    ("highlevelil.py", "HighLevelILBinaryBase", "left", []),
    ("highlevelil.py", "HighLevelILBinaryBase", "right", []),
    ("highlevelil.py", "HighLevelILUnaryBase", "src", []),
    ("highlevelil.py", "HighLevelILCall", "dest", []),
    ("highlevelil.py", "HighLevelILCall", "params", []),
    ("highlevelil.py", "HighLevelILTailcall", "dest", []),
    ("highlevelil.py", "HighLevelILTailcall", "params", []),
    ("highlevelil.py", "HighLevelILSwitch", "condition", []),
    ("highlevelil.py", "HighLevelILStructInitField", "offset", []),
    ("highlevelil.py", "HighLevelILStructInitField", "member_index", []),
    ("highlevelil.py", "HighLevelILConst", "constant", []),
    ("types.py", "Type", "width", []),
    ("types.py", "Type", "registered_name", []),
    ("types.py", "NamedTypeReferenceType", "name", []),
    ("types.py", "NamedTypeReferenceType", "type_id", []),
    ("types.py", "NamedTypeReferenceType", "named_type_class", []),
    ("types.py", "StructureType", "members", []),
    ("types.py", "StructureType", "member_at_offset", ["offset"]),
    ("types.py", "StructureType", "type", []),
    ("types.py", "StructureMember", "type", None),
    ("types.py", "StructureMember", "name", None),
    ("types.py", "StructureMember", "offset", None),
    ("types.py", "StructureMember", "bit_width", None),
    ("types.py", "PointerType", "target", []),
    ("types.py", "FunctionType", "parameters", []),
    ("types.py", "FunctionParameter", "type", None),
    ("variable.py", "Variable", "type", []),
    ("binaryview.py", "BinaryView", "read", ["addr", "length"]),
    ("binaryview.py", "BinaryView", "query_metadata", ["key"]),
    ("binaryview.py", "BinaryView", "store_metadata", ["key", "md"]),
    ("binaryview.py", "BinaryView", "remove_metadata", ["key"]),
    ("binaryview.py", "BinaryView", "get_type_by_id", ["id"]),
    ("binaryview.py", "BinaryView", "get_type_by_name", ["name"]),
    ("binaryview.py", "BinaryView", "get_code_refs_for_type", ["name", "max_items"]),
    ("binaryview.py", "BinaryView", "get_functions_containing", ["addr", "plat"]),
    ("binaryview.py", "BinaryView", "show_markdown_report", ["title", "contents", "plaintext"]),
    ("binaryview.py", "BinaryView", "file", []),
    ("binaryview.py", "BinaryView", "view_type", []),
    ("binaryview.py", "BinaryView", "endianness", []),
    ("binaryview.py", "BinaryView", "platform", []),
    ("binaryview.py", "BinaryView", "image_base", []),
    ("binaryview.py", "BinaryView", "segments", []),
    ("binaryview.py", "Segment", "start", []),
    ("binaryview.py", "Segment", "end", []),
    ("binaryview.py", "Segment", "readable", []),
    ("binaryview.py", "Segment", "executable", []),
    ("binaryview.py", "Segment", "data_length", []),
    ("types.py", "QualifiedName", "__init__", ["name"]),
    ("binaryview.py", "BinaryViewType", "add_binaryview_finalized_event", ["callback"]),
    ("binaryview.py", "BinaryViewType", "add_binaryview_initial_analysis_completion_event", ["callback"]),
    ("binaryview.py", "ReferenceSource", "function", None),
    ("plugin.py", "BackgroundTaskThread", "__init__", ["initial_progress_text", "can_cancel"]),
    ("plugin.py", "BackgroundTaskThread", "run", []),
    ("plugin.py", "BackgroundTaskThread", "start", []),
    ("plugin.py", "BackgroundTask", "progress", []),
    ("plugin.py", "BackgroundTask", "cancelled", []),
    ("plugin.py", "BackgroundTask", "can_cancel", []),
    ("plugin.py", "BackgroundTask", "finished", []),
    ("function.py", "Function", "reanalyze", ["update_type"]),
    ("function.py", "Function", "start", []),
    ("function.py", "Function", "view", []),
    ("function.py", "Function", "arch", []),
    ("function.py", "Function", "platform", []),
    ("function.py", "Function", "return_type", []),
    ("filemetadata.py", "FileMetadata", "session_id", []),
    ("architecture.py", "Architecture", "endianness", None),
    ("architecture.py", "InstructionTextToken", "type", None),
    ("architecture.py", "InstructionTextToken", "text", None),
    ("architecture.py", "InstructionTextToken", "value", None),
    ("architecture.py", "InstructionTextToken", "size", None),
    ("platform.py", "Platform", "name", None),
    ("interaction.py", None, "get_form_input", ["fields", "title"]),
    ("interaction.py", None, "get_choice_input", ["prompt", "title", "choices"]),
    ("interaction.py", None, "show_message_box", ["title", "text", "buttons", "icon"]),
    ("interaction.py", "ChoiceField", "__init__", ["prompt", "choices", "default"]),
    ("interaction.py", "TextLineField", "__init__", ["prompt", "default"]),
    ("interaction.py", "ChoiceField", "result", []),
    ("interaction.py", "TextLineField", "result", []),
    ("__init__.py", None, "core_ui_enabled", []),
    ("log.py", None, "log_debug", ["text", "logger"]),
    ("log.py", None, "log_info", ["text", "logger"]),
    ("log.py", None, "log_warn", ["text", "logger"]),
    ("log.py", None, "log_error", ["text", "logger"]),
]


@pytest.mark.parametrize("module, class_name, name, expected", SIGNATURES, ids=lambda value: str(value))
def test_real_api_signature(module, class_name, name, expected):
    node = member(module, class_name, name)
    if expected is None:
        return
    assert isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)), name
    assert parameters(node)[: len(expected)] == expected


_FAKE_ONLY_ATTRIBUTES = {("ChoiceField", "result"), ("TextLineField", "result")}


@pytest.mark.parametrize("module, class_name, name, expected", [s for s in SIGNATURES if s[3]],
                         ids=lambda value: str(value))
def test_fake_matches_real_signature(module, class_name, name, expected):
    owner = getattr(fake, class_name) if class_name else fake
    if (class_name, name) in _FAKE_ONLY_ATTRIBUTES:
        return
    target = getattr(owner, name)
    target = getattr(target, "fget", target)
    names = [p for p in inspect.signature(target).parameters if p not in ("self", "cls")]
    assert names[: len(expected)] == expected


def _enum_values(module, class_name):
    values = {}
    for node in find_class(module, class_name).body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    values[target.id] = node.value.value
    return values


@pytest.mark.parametrize(
    "name",
    ["InstructionTextTokenType", "HighLevelILOperation", "Endianness", "OperatorPrecedence",
     "NamedTypeReferenceClass", "TypeClass", "FunctionUpdateType", "MessageBoxButtonSet", "MessageBoxIcon",
     "MessageBoxButtonResult", "SettingsScope", "StructureVariant"],
)
def test_fake_enum_values_match(name):
    real = _enum_values("enums.py", name)
    for member_ in getattr(fake, name):
        assert real.get(member_.name) == member_.value, (name, member_.name)


def _star_exports():
    """Names importable as ``binaryninja.<name>`` (star imports and explicit imports in __init__)."""
    init = tree("__init__.py")
    names = {node.name for node in init.body if isinstance(node, (ast.FunctionDef, ast.ClassDef))}
    for node in init.body:
        if isinstance(node, ast.ImportFrom) and node.level == 1:
            if any(alias.name == "*" for alias in node.names):
                module_tree = tree(f"{node.module}.py")
                declared = None
                for item in module_tree.body:
                    if isinstance(item, ast.Assign) and any(getattr(t, "id", None) == "__all__" for t in item.targets):
                        declared = {elt.value for elt in item.value.elts}
                for item in module_tree.body:
                    found = set()
                    if isinstance(item, (ast.FunctionDef, ast.ClassDef)):
                        found = {item.name}
                    elif isinstance(item, ast.ImportFrom):
                        found = {alias.asname or alias.name for alias in item.names}
                    elif isinstance(item, ast.Assign):
                        found = {t.id for t in item.targets if isinstance(t, ast.Name)}
                    names |= {n for n in found if not n.startswith("_") and (declared is None or n in declared)}
            else:
                names |= {alias.asname or alias.name for alias in node.names}
    return names


def test_plugin_uses_only_names_the_real_package_exports():
    """Every ``binaryninja.X`` attribute and ``from binaryninja import X`` in the glue modules exists."""
    referenced = set()
    for name in ("bn_adapter.py", "plugin.py"):
        with open(os.path.join(ROOT, "net_order", name), encoding="utf-8") as handle:
            module_tree = ast.parse(handle.read())
        for node in ast.walk(module_tree):
            if isinstance(node, ast.ImportFrom) and node.module == "binaryninja":
                referenced |= {alias.name for alias in node.names}
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "binaryninja":
                referenced.add(node.attr)
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "getattr"
                    and node.args and isinstance(node.args[0], ast.Name) and node.args[0].id == "binaryninja"
                    and isinstance(node.args[1], ast.Constant)):
                referenced.add(node.args[1].value)
    assert referenced, "the glue modules reference binaryninja"
    assert referenced <= _star_exports(), sorted(referenced - _star_exports())


def test_hlil_operation_names_used_by_the_adapter_exist():
    real = _enum_values("enums.py", "HighLevelILOperation")
    with open(os.path.join(ROOT, "net_order", "bn_adapter.py"), encoding="utf-8") as handle:
        module_tree = ast.parse(handle.read())
    used = {node.attr for node in ast.walk(module_tree)
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "_OP"}
    assert used and used <= set(real), sorted(used - set(real))


def test_settings_properties_follow_the_core_schema():
    from net_order.core.config import SETTINGS

    allowed = {
        "title", "type", "sorted", "isSerialized", "enum", "enumDescriptions", "minValue", "maxValue", "precision",
        "default", "aliases", "description", "ignore", "message", "readOnly", "optional", "hidden",
        "requiresRestart", "uiSelectionAction",
    }
    for key, properties in SETTINGS:
        assert set(properties) <= allowed, key


# --------------------------------------------------------------------------- provenance

#: Shortest text (with at least one space) counted as copied when it appears verbatim in the real API.
MIN_COPIED_TEXT = 24


def _texts(path):
    """The string constants (and the literal parts of f-strings) of a Python file, whitespace-normalized."""
    with open(path, encoding="utf-8") as handle:
        module_tree = ast.parse(handle.read())
    texts = []
    for node in ast.walk(module_tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            text = " ".join(node.value.split())
            if len(text) >= MIN_COPIED_TEXT and " " in text:
                texts.append(text)
    return texts


def test_no_text_is_copied_from_the_real_api():
    """The plugin and the stand-in share names and signatures with the real API, never its messages or docs."""
    corpus = []
    for folder, _, names in os.walk(API):
        for name in sorted(names):
            if name.endswith(".py"):
                with open(os.path.join(folder, name), encoding="utf-8", errors="replace") as handle:
                    corpus.append(" ".join(handle.read().split()))
    real = "\n".join(corpus)
    ours = [os.path.join(ROOT, "tests", "fake_binaryninja", "binaryninja", "__init__.py")]
    for folder, _, names in os.walk(os.path.join(ROOT, "net_order")):
        ours.extend(os.path.join(folder, name) for name in sorted(names) if name.endswith(".py"))
    copied = [(os.path.relpath(path, ROOT), text) for path in ours for text in _texts(path) if text in real]
    assert not copied, f"text found verbatim in the Binary Ninja API sources: {copied}"
