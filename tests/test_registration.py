"""Load the plugin exactly as Binary Ninja does: the repository folder imported as a package.

The Extension Manager chooses the install folder name, so the entry point is
imported under a random package name here.  An absolute import of the inner
package would either fail or load a second copy under its plain name, which
these tests detect.
"""

from __future__ import annotations

import importlib.util
import os
import sys
import uuid

import binaryninja as bn
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE_DIR = "net_order"
EXPECTED_COMMANDS = {
    "Network Order\\Mark at cursor...": "instruction",
    "Network Order\\Unmark at cursor...": "instruction",
    "Network Order\\Mark type or field by name...": "view",
    "Network Order\\Unmark...": "view",
    "Network Order\\Show rules and marks": "view",
    "Network Order\\Clear all marks": "view",
    "Network Order\\Decode network-order data at address": "address",
    "Network Order\\Find embedded socket addresses": "view",
}


def _load_entry(name=None):
    name = name or "bnplugin_" + uuid.uuid4().hex[:12]
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, "__init__.py"),
                                                  submodule_search_locations=[ROOT])
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return name


def _plain_package_modules():
    return {m for m in sys.modules if m == PACKAGE_DIR or m.startswith(PACKAGE_DIR + ".")}


@pytest.fixture
def unload():
    names = []
    yield names
    for name in names:
        for module_name in [m for m in sys.modules if m == name or m.startswith(name + ".")]:
            del sys.modules[module_name]


def test_entry_point_registers_under_a_random_package_name(unload):
    before = _plain_package_modules()
    name = _load_entry()
    unload.append(name)
    plugin = sys.modules[f"{name}.{PACKAGE_DIR}.plugin"]
    assert f"{name}.{PACKAGE_DIR}.bn_adapter" in sys.modules
    assert sys.modules[f"{name}.{PACKAGE_DIR}.bn_adapter"] is plugin.adapter
    assert f"{name}.{PACKAGE_DIR}.core.engine" in sys.modules
    assert _plain_package_modules() == before  # no second copy under the plain name

    registered = {command.name: command.kind for command in bn.PluginCommand.registered}
    assert registered == EXPECTED_COMMANDS
    assert [command.name for command in bn.PluginCommand.registered] == [entry[1] for entry in plugin.COMMANDS]
    assert all(command.description for command in bn.PluginCommand.registered)
    assert all(callable(command.action) and callable(command.is_valid) for command in bn.PluginCommand.registered)
    assert bn.Settings.groups == {"net_order": "Network Order Constants"}
    assert set(bn.Settings.schema) == {"net_order.enabled", "net_order.builtinRules", "net_order.plausibility"}
    # the keys of the first release are aliases, so values stored under them carry over
    assert {key: properties["aliases"] for key, properties in bn.Settings.schema.items()} == {
        "net_order.enabled": ["netOrder.enabled"],
        "net_order.builtinRules": ["netOrder.builtinRules"],
        "net_order.plausibility": ["netOrder.plausibility"],
    }
    assert bn.Settings.rejected == []
    assert len(bn.ConstantRenderer._registered_renderers) == 1
    assert len(bn.BinaryViewType.finalized_callbacks) == 1
    assert len(bn.BinaryViewType.initial_analysis_callbacks) == 1

    assert plugin.register() is False  # a second call is a no-op
    assert len(bn.PluginCommand.registered) == len(EXPECTED_COMMANDS)
    assert len(bn.ConstantRenderer._registered_renderers) == 1


def test_every_registered_command_has_a_working_validity_check(unload):
    unload.append(_load_entry())
    bv = bn.BinaryView(b"\x00" * 16)
    func = bv.add_function(0, "f")
    instr = bn.HighLevelILConst(func.hlil, 1, 4)
    for command in bn.PluginCommand.registered:
        if command.kind == "instruction":
            assert command.is_valid(bv, instr) is True
            assert command.is_valid(bv, None) is False and command.is_valid(None, instr) is False
        elif command.kind == "address":
            assert command.is_valid(bv, 0x10) is True
            assert command.is_valid(None, 0x10) is False and command.is_valid(bv, None) is False
        else:
            assert command.is_valid(bv) is True and command.is_valid(None) is False


def test_entry_point_is_silent_without_binary_ninja(unload, monkeypatch):
    monkeypatch.setitem(sys.modules, "binaryninja", None)  # "import binaryninja" now raises ImportError
    name = _load_entry()
    unload.append(name)
    assert bn.PluginCommand.registered == []
    assert f"{name}.{PACKAGE_DIR}.plugin" not in sys.modules


def test_import_errors_inside_the_plugin_are_not_hidden(unload, monkeypatch):
    # Inside Binary Ninja a broken plugin module must reach the log instead of silently dropping the commands.
    name = "bnplugin_" + uuid.uuid4().hex[:12]
    unload.append(name)
    monkeypatch.setitem(sys.modules, f"{name}.{PACKAGE_DIR}.core.report", None)
    with pytest.raises(ImportError, match="core.report"):
        _load_entry(name)
    assert bn.PluginCommand.registered == []


def test_entry_point_imported_as_a_plain_module_is_silent():
    # pytest (--import-mode=importlib) or a linter may import the repository's __init__.py on its own,
    # without a parent package, so the relative import cannot work there.
    spec = importlib.util.spec_from_file_location("__init__", os.path.join(ROOT, "__init__.py"))
    module = importlib.util.module_from_spec(spec)
    assert not module.__package__
    spec.loader.exec_module(module)
    assert bn.PluginCommand.registered == []


def test_registered_actions_work_through_the_wrappers(unload):
    unload.append(_load_entry())
    commands = {command.name: command for command in bn.PluginCommand.registered}
    data = bytes.fromhex("020001bb0a000005") + bytes(8)
    bv = bn.BinaryView(data, start=0x404000)
    lines = commands["Network Order\\Decode network-order data at address"].action(bv, 0x404000)
    assert "port 443" in lines[1]
    assert commands["Network Order\\Mark at cursor..."].action(bv, object()) is None  # nothing to mark
    # a failing action is logged, not raised
    assert commands["Network Order\\Decode network-order data at address"].action(None, 0) is None
    assert any("cmd_decode_at_address failed" in text for level, text, _ in bn.LOG if level == "error")
