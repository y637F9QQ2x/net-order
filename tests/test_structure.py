"""Static checks of the repository layout and of the engineering rules (AST based)."""

from __future__ import annotations

import ast
import io
import os
import sys
import tokenize

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE_DIR = "net_order"
PACKAGE = os.path.join(ROOT, PACKAGE_DIR)
CORE = os.path.join(PACKAGE, "core")
BN_MODULES = {"bn_adapter.py", "plugin.py"}
FORBIDDEN_MODULES = {
    "subprocess", "socket", "ssl", "urllib", "http", "ftplib", "smtplib", "telnetlib", "xmlrpc",
    "requests", "ctypes", "pickle", "marshal", "shelve", "multiprocessing", "webbrowser", "asyncio",
}
FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__", "breakpoint", "input"}
FORBIDDEN_OS_CALLS = {"system", "popen", "execv", "execve", "execl", "spawnl", "spawnv", "startfile", "fork"}
SKIPPED_DIRECTORIES = {"__pycache__", ".pytest_cache", ".git", "htmlcov"}


def _python_files(base):
    for directory, subdirectories, files in os.walk(base):
        subdirectories[:] = [name for name in subdirectories if name not in SKIPPED_DIRECTORIES]
        for name in sorted(files):
            if name.endswith(".py"):
                yield os.path.join(directory, name)


def _text_files():
    for directory, subdirectories, files in os.walk(ROOT):
        subdirectories[:] = [name for name in subdirectories if name not in SKIPPED_DIRECTORIES]
        for name in files:
            if name.endswith((".py", ".md", ".json", ".toml", ".yml")) or name in ("LICENSE", ".gitignore",
                                                                                  ".gitattributes"):
                yield os.path.join(directory, name)


def _parse(path):
    with open(path, encoding="utf-8") as handle:
        return ast.parse(handle.read(), filename=path, feature_version=(3, 10))


def _imports(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield node, alias.name, 0
        elif isinstance(node, ast.ImportFrom):
            yield node, node.module or "", node.level


def _read(name):
    with open(os.path.join(ROOT, name), encoding="utf-8") as handle:
        return handle.read()


PACKAGE_FILES = list(_python_files(PACKAGE))
CORE_FILES = list(_python_files(CORE))
TEST_FILES = list(_python_files(os.path.join(ROOT, "tests")))


def test_layout():
    for relative in (
        "__init__.py", "plugin.json", "LICENSE", "README.md", "pyproject.toml", ".gitignore", ".gitattributes",
        ".github/workflows/ci.yml", ".github/workflows/release.yml",
        f"{PACKAGE_DIR}/__init__.py", f"{PACKAGE_DIR}/core/__init__.py", f"{PACKAGE_DIR}/bn_adapter.py",
        f"{PACKAGE_DIR}/plugin.py", "tests/conftest.py", "tests/fake_binaryninja/binaryninja/__init__.py",
        "tests/test_adapter.py", "tests/test_plugin.py", "tests/test_registration.py", "tests/test_manifest.py",
        "tests/test_api_conformance.py",
    ):
        assert os.path.isfile(os.path.join(ROOT, relative)), relative
    for module in ("addresses", "byteorder", "checks", "config", "engine", "errors", "formatting", "kinds", "marks",
                   "plausibility", "report", "rules", "sockaddr"):
        assert os.path.isfile(os.path.join(CORE, f"{module}.py")), module


def test_entry_point_contract():
    assert _read("__init__.py") == (
        "try:\n"
        f"    from .{PACKAGE_DIR}.plugin import register as _r\n"
        "    _r()\n"
        "except ImportError as _exc:\n"
        "    # Nothing to register without Binary Ninja, or when a tool (pytest, a linter) imports this file\n"
        "    # on its own.  Any other import failure inside the plugin package is a real error: let it reach\n"
        "    # Binary Ninja's log instead of silently hiding the plugin.\n"
        "    if __package__ and (_exc.name or \"\").partition(\".\")[0] != \"binaryninja\":\n"
        "        raise\n"
    )


@pytest.mark.parametrize("path", CORE_FILES, ids=os.path.basename)
def test_core_imports_only_the_standard_library(path):
    for _, module, level in _imports(_parse(path)):
        if level:
            continue
        top = module.split(".")[0]
        assert top != "binaryninja", path
        assert top == "__future__" or top in sys.stdlib_module_names, (path, module)


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=os.path.basename)
def test_only_glue_modules_import_binaryninja(path):
    uses_bn = any(module.split(".")[0] == "binaryninja" and not level for _, module, level in _imports(_parse(path)))
    if uses_bn:
        assert os.path.basename(path) in BN_MODULES and os.path.dirname(path) == PACKAGE


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=os.path.basename)
def test_package_imports_are_relative(path):
    for node, module, level in _imports(_parse(path)):
        if level:
            continue
        top = module.split(".")[0]
        assert top != PACKAGE_DIR, f"{path}:{node.lineno} imports the package by name"
        assert top in sys.stdlib_module_names or top in ("__future__", "binaryninja"), (path, module)


@pytest.mark.parametrize("path", PACKAGE_FILES + [os.path.join(ROOT, "__init__.py")], ids=os.path.basename)
def test_no_dynamic_code_execution_network_or_processes(path):
    tree = _parse(path)
    for _, module, level in _imports(tree):
        if not level:
            assert module.split(".")[0] not in FORBIDDEN_MODULES, (path, module)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                assert node.func.id not in FORBIDDEN_CALLS, (path, node.lineno)
            if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                if node.func.value.id == "os":
                    assert node.func.attr not in FORBIDDEN_OS_CALLS, (path, node.lineno)
                if node.func.value.id == "importlib":
                    assert node.func.attr != "import_module", (path, node.lineno)


@pytest.mark.parametrize("path", [p for p in PACKAGE_FILES if not p.endswith("__init__.py")
                                  or os.path.dirname(p) == CORE], ids=os.path.basename)
def test_future_annotations(path):
    tree = _parse(path)
    body = [node for node in tree.body if not (isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant))]
    assert body and isinstance(body[0], ast.ImportFrom) and body[0].module == "__future__", path
    assert any(alias.name == "annotations" for alias in body[0].names), path


@pytest.mark.parametrize("path", PACKAGE_FILES + TEST_FILES + [os.path.join(ROOT, "__init__.py")],
                         ids=os.path.basename)
def test_python_310_compatible_constructs(path):
    tree = _parse(path)  # parsing with feature_version=(3, 10) rejects newer syntax
    for _, module, _ in _imports(tree):
        assert module != "tomllib", path
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "typing":
            assert not {alias.name for alias in node.names} & {"Self", "override", "TypeAlias", "LiteralString"}, path
        if isinstance(node, ast.ImportFrom) and node.module == "enum":
            assert not {alias.name for alias in node.names} & {"StrEnum"}, path
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            assert (node.value.id, node.attr) not in {("datetime", "UTC"), ("itertools", "batched"),
                                                      ("enum", "StrEnum")}, path
        assert not isinstance(node, ast.Match), path


@pytest.mark.skipif(not hasattr(tokenize, "FSTRING_START"), reason="older Pythons reject such f-strings when parsing")
@pytest.mark.parametrize("path", PACKAGE_FILES + TEST_FILES + [os.path.join(ROOT, "__init__.py")],
                         ids=os.path.basename)
def test_f_strings_parse_on_python_310(path):
    # ``feature_version=(3, 10)`` does not undo PEP 701: on Python 3.12+ an f-string that reuses its
    # quote or holds a backslash inside ``{}`` parses, but it is a SyntaxError on 3.10 and 3.11.
    with open(path, encoding="utf-8") as handle:
        source = handle.read()
    quotes = []
    for token in tokenize.generate_tokens(io.StringIO(source).readline):
        if token.type == tokenize.FSTRING_START:
            quote = token.string.lstrip("rRfFbBuU")[:1]
            assert not (quotes and quotes[-1] == quote), (path, token.start)
            quotes.append(quote)
        elif token.type == tokenize.FSTRING_END:
            quotes.pop()
        elif quotes and token.type == tokenize.STRING:
            assert token.string.lstrip("rRfFbBuU")[:1] != quotes[-1], (path, token.start)
            assert "\\" not in token.string, (path, token.start)
        elif quotes and token.type == tokenize.COMMENT:
            raise AssertionError((path, token.start))


def test_text_files_are_utf8_without_bom_or_carriage_returns():
    for path in _text_files():
        with open(path, "rb") as handle:
            raw = handle.read()
        assert not raw.startswith(b"\xef\xbb\xbf"), path
        assert b"\r" not in raw, path
        raw.decode("utf-8")


def test_no_ai_attribution_anywhere():
    banned = ("co-authored" + "-by", "generated with " + "claude", "anthrop" + "ic", "claude" + ".com")
    for path in _text_files():
        with open(path, encoding="utf-8") as handle:
            text = handle.read().lower()
        for phrase in banned:
            assert phrase not in text, (path, phrase)


def test_readme_has_no_author_byline():
    readme = _read("README.md")
    assert "Kazuma" not in readme and "Matsumoto" not in readme


def test_readme_documents_commands_settings_kinds_and_rules():
    from net_order import plugin
    from net_order.core.config import SETTINGS
    from net_order.core.kinds import Kind
    from net_order.core.rules import BUILTIN_FIELD_RULES, BUILTIN_TYPE_RULES

    readme = _read("README.md")
    for _, name, _, _, _ in plugin.COMMANDS:
        assert name.split("\\")[-1] in readme, name
    for key, _ in SETTINGS:
        assert f"`{key}`" in readme, key
    for kind in Kind:
        assert f"`{kind.value}`" in readme, kind
    for name in BUILTIN_TYPE_RULES:
        assert f"`{name}`" in readme, name
    for struct, field in BUILTIN_FIELD_RULES:
        assert struct in readme and field in readme, (struct, field)
    assert "6061" in readme and "6676" in readme
    assert readme.startswith("# Network Order Constants\n")
