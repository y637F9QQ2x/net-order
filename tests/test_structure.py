"""Static checks of the repository layout and of the engineering rules (AST based)."""

from __future__ import annotations

import ast
import io
import os
import re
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
FORBIDDEN_OS_CALLS = {
    "system", "popen", "execv", "execve", "execl", "spawnl", "spawnv", "startfile", "fork", "forkpty",
    "remove", "unlink", "rmdir", "removedirs", "posix_spawn", "posix_spawnp",
}
#: Every ``os.exec*`` and ``os.spawn*`` variant (execvp, execlpe, spawnvpe...) is forbidden too.
FORBIDDEN_OS_PREFIXES = ("exec", "spawn")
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


def _is_forbidden_os_name(name):
    return name in FORBIDDEN_OS_CALLS or name.startswith(FORBIDDEN_OS_PREFIXES)


def _forbidden_os_uses(tree):
    """``(line, what)`` for every forbidden ``os`` call: ``os.unlink(...)``, ``from os import system``,
    ``import os as o`` (an alias would hide later calls from the attribute check)."""
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if (alias.name == "os" or alias.name.startswith("os.")) and alias.asname:
                    found.append((node.lineno, f"import {alias.name} as {alias.asname}"))
        elif isinstance(node, ast.ImportFrom) and node.module == "os" and not node.level:
            for alias in node.names:
                if alias.name == "*" or _is_forbidden_os_name(alias.name):
                    found.append((node.lineno, f"from os import {alias.name}"))
        elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
              and isinstance(node.func.value, ast.Name) and node.func.value.id == "os"
              and _is_forbidden_os_name(node.func.attr)):
            found.append((node.lineno, f"os.{node.func.attr}()"))
    return found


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
    for path in CORE_FILES:
        module = os.path.splitext(os.path.basename(path))[0]
        if module != "__init__":
            assert os.path.isfile(os.path.join(ROOT, "tests", f"test_core_{module}.py")), module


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
            assert module.split(".")[0] != "os", (path, "the plugin needs no os module")
    assert _forbidden_os_uses(tree) == [], path
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                assert node.func.id not in FORBIDDEN_CALLS, (path, node.lineno)
            if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                if node.func.value.id == "importlib":
                    assert node.func.attr != "import_module", (path, node.lineno)


@pytest.mark.parametrize("snippet", [
    "os.unlink(p)", "os.remove(p)", "os.execvp(a, b)", "os.spawnvpe(m, a, b, e)", "os.posix_spawn(a, b, c)",
    "from os import system", "from os import *", "import os as o; o.execvp(a, b)",
])
def test_the_os_rule_catches_every_spelling(snippet):
    assert _forbidden_os_uses(ast.parse(snippet))


def test_the_os_rule_allows_harmless_uses():
    assert _forbidden_os_uses(ast.parse("import os\nos.path.join(a, b)\nfrom os import path")) == []


@pytest.mark.parametrize("path", CORE_FILES, ids=os.path.basename)
def test_core_has_no_module_level_mutable_state(path):
    """Module-level names in the core are bound once to immutable values (or functions/classes)."""
    tree = _parse(path)
    for node in tree.body:
        targets = []
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets, value = [node.target], node.value
        else:
            continue
        assert not isinstance(value, (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp)), (
            f"{path}:{node.lineno} binds a mutable container at module level"
        )
        if isinstance(value, ast.Call) and isinstance(value.func, ast.Name):
            assert value.func.id not in {"list", "dict", "set", "bytearray", "defaultdict"}, (path, node.lineno)
        for target in targets:
            assert isinstance(target, ast.Name), (path, node.lineno)
    for node in ast.walk(tree):
        assert not isinstance(node, (ast.Global, ast.Nonlocal)), (path, node.lineno)


def test_core_lookup_tables_are_read_only():
    from net_order.core import formatting, kinds, rules
    from net_order.core.kinds import Kind

    for table in (rules.BUILTIN_TYPE_RULES, rules.BUILTIN_FIELD_RULES, rules.STRUCT_ALIASES,
                  rules.ALIASES_BY_CANONICAL, formatting.AF_INET6_BY_OS, formatting._CALL_NAMES, kinds._INFO):
        with pytest.raises(TypeError):
            table["x"] = None
    with pytest.raises(TypeError):
        rules.BUILTIN_FIELD_RULES[("my_struct", "port")] = Kind.PORT
    assert rules.builtin_field_kind(["my_struct"], "port") is None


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
        if path.endswith(".py"):
            assert not raw.endswith(b"\n\n"), f"{path} ends with a blank line"


def test_no_ai_attribution_anywhere():
    banned = ("co-authored" + "-by", "generated with " + "cl" + "aude", "anthrop" + "ic", "cl" + "aude" + ".com")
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
    from net_order.core.formatting import AF_INET6_BY_OS
    from net_order.core.kinds import Kind
    from net_order.core.rules import BUILTIN_FIELD_RULES, BUILTIN_TYPE_RULES

    readme = _read("README.md")
    for _, name, _, _, _ in plugin.COMMANDS:
        assert name.split("\\")[-1] in readme, name
    assert "Plugins > Network Order > Decode network-order data at address" in readme
    for key, properties in SETTINGS:
        assert f"`{key}`" in readme, key
        assert f"| `{key}` | {properties['title']} |" in readme, key
    merged = " ".join(readme.split("### Merged stores", 1)[1].split("\n## ", 1)[0].split())
    shown = {"linux": "Linux", "windows": "Windows", "darwin": "macOS", "freebsd": "FreeBSD",
             "dragonfly": "DragonFly", "openbsd": "OpenBSD", "netbsd": "NetBSD", "solaris": "Solaris"}
    assert set(shown) == set(AF_INET6_BY_OS)
    for os_name, value in AF_INET6_BY_OS.items():
        assert f"{value} on " in merged and shown[os_name] in merged, os_name
    for kind in Kind:
        assert f"`{kind.value}`" in readme, kind
    for name in BUILTIN_TYPE_RULES:
        assert f"`{name}`" in readme, name
    for struct, field in BUILTIN_FIELD_RULES:
        assert struct in readme and field in readme, (struct, field)
    assert "6061" in readme and "6676" in readme
    assert readme.startswith("# Network Order Constants\n")


def test_readme_decode_example_is_real_output():
    """The *Decoding data* example is exactly what the command prints for its bytes.

    The command reads :data:`MAX_DECODE_BYTES` (28) bytes, so the example shows
    the sockaddr_in of its first line followed by readable zero bytes.
    """
    from net_order.core.sockaddr import MAX_DECODE_BYTES, describe_bytes

    section = _read("README.md").split("\n## Decoding data\n", 1)[1].split("\n## ", 1)[0]
    blocks = re.findall(r"\n```\n(.*?)\n```\n", section, re.DOTALL)
    assert len(blocks) == 1
    data = bytes.fromhex("0200115c0a000005") + bytes(MAX_DECODE_BYTES - 8)
    assert blocks[0].split("\n") == describe_bytes(data, 0x404000, os_name="linux")
    assert len(blocks[0].split("\n")[0].split(": ", 1)[1].split()) == MAX_DECODE_BYTES == 28
    assert "Reads 28 bytes" in _read("README.md")


def test_readme_credits_prior_art():
    readme = _read("README.md")
    assert "\n## Prior art\n" in readme
    section = " ".join(readme.split("\n## Prior art\n", 1)[1].split("\n## ", 1)[0].split())
    for needle in ("radare2", "radareorg", "Rizin", "rizinorg", "Cutter", "LGPL-3.0", "(rizinorg, GPL-3.0)",
                   "Ghidra", "National Security Agency", "Apache-2.0", "IDA", "Hex-Rays", "Binary Ninja",
                   "Vector 35", "bid64_constant", "IOC Harvester",
                   "No code from these projects is used; this implementation follows the public",
                   "not affiliated with or endorsed by"):
        assert needle in section, needle
    assert re.search(r"\b(the )?(first|only) (plugin|tool|extension)\b", readme, re.IGNORECASE) is None
    # credit without comparison: the section claims nothing over the tools it names
    assert re.search(r"\b(first|best|better|faster|superior|unlike)\b", section, re.IGNORECASE) is None


def test_third_party_material_carries_its_notice():
    readme = _read("README.md")
    section = " ".join(readme.split("\n## License\n", 1)[1].split())
    for needle in (".github/workflows/release.yml", "Vector35/sample_plugin", ".github/PROVENANCE.md",
                   "tests/fake_binaryninja/", "Vector35/binaryninja-api", "tests/fake_binaryninja/PROVENANCE.md",
                   "MIT License"):
        assert needle in section, needle
    assert readme.endswith("\nMIT, see [LICENSE](LICENSE).\n")
    workflow = " ".join(_read(".github/PROVENANCE.md").split())
    assert "https://github.com/Vector35/sample_plugin" in workflow and "copied unmodified" in workflow
    stand_in = " ".join(_read("tests/fake_binaryninja/PROVENANCE.md").split())
    assert "https://github.com/Vector35/binaryninja-api" in stand_in
    assert "Copyright (c) 2015-2026 Vector 35 Inc" in stand_in
    for notice in (workflow, stand_in):
        assert "Permission is hereby granted, free of charge" in notice
        assert "not affiliated with or endorsed by Vector 35" in notice
