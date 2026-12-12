from __future__ import annotations

import json

from net_order.core import Plausibility, RenderOptions
from net_order.core import config as c

_SCHEMA_PROPERTIES = {
    "title", "type", "sorted", "isSerialized", "enum", "enumDescriptions", "minValue", "maxValue", "precision",
    "default", "aliases", "description", "ignore", "message", "readOnly", "optional", "hidden",
    "requiresRestart", "uiSelectionAction",
}


def test_settings_schema():
    keys = [key for key, _ in c.SETTINGS]
    assert keys == [c.KEY_ENABLED, c.KEY_BUILTIN_RULES, c.KEY_PLAUSIBILITY]
    for key, properties in c.SETTINGS:
        assert key.startswith(c.SETTINGS_GROUP + ".")
        assert set(properties) <= _SCHEMA_PROPERTIES, key
        assert {"title", "type", "description", "default"} <= set(properties)
        assert properties["ignore"] == ["SettingsProjectScope", "SettingsResourceScope"]
        json.dumps(properties)
    plausibility = dict(c.SETTINGS)[c.KEY_PLAUSIBILITY]
    assert plausibility["enum"] == ["normal", "strict", "off"]
    assert plausibility["default"] in plausibility["enum"]
    assert len(plausibility["enumDescriptions"]) == len(plausibility["enum"])
    assert dict(c.SETTINGS)[c.KEY_ENABLED]["default"] is True
    assert dict(c.SETTINGS)[c.KEY_BUILTIN_RULES]["default"] is True


def test_keys_follow_the_package_name_and_alias_the_keys_of_the_first_release():
    assert c.SETTINGS_GROUP == "net_order"
    assert (c.KEY_ENABLED, c.KEY_BUILTIN_RULES, c.KEY_PLAUSIBILITY) == (
        "net_order.enabled", "net_order.builtinRules", "net_order.plausibility")
    assert c.LEGACY_SETTINGS_GROUP == "netOrder"
    assert c.LEGACY_KEYS == (
        ("net_order.enabled", "netOrder.enabled"),
        ("net_order.builtinRules", "netOrder.builtinRules"),
        ("net_order.plausibility", "netOrder.plausibility"),
    )
    assert [key for key, _ in c.LEGACY_KEYS] == [key for key, _ in c.SETTINGS]
    for (key, legacy), (_, properties) in zip(c.LEGACY_KEYS, c.SETTINGS):
        assert properties["aliases"] == [legacy], key
        assert legacy.startswith(c.LEGACY_SETTINGS_GROUP + ".") and legacy.split(".", 1)[1] == key.split(".", 1)[1]


def test_defaults_without_values():
    assert c.options_from_values({}) == (RenderOptions(), ())
    assert RenderOptions() == RenderOptions(True, True, Plausibility.NORMAL)


def test_valid_values():
    options, warnings = c.options_from_values(
        {c.KEY_ENABLED: False, c.KEY_BUILTIN_RULES: False, c.KEY_PLAUSIBILITY: "strict"}
    )
    assert options == RenderOptions(False, False, Plausibility.STRICT)
    assert warnings == ()


def test_invalid_values_fall_back_with_warnings():
    options, warnings = c.options_from_values({c.KEY_ENABLED: "yes", c.KEY_BUILTIN_RULES: 1, c.KEY_PLAUSIBILITY: "loose"})
    assert options == RenderOptions()
    assert len(warnings) == 3
    assert warnings[0].startswith(c.KEY_ENABLED) and "using true" in warnings[0]
    assert "unknown plausibility level" in warnings[2]


def test_cached_value_respects_the_ttl():
    calls = []
    now = [100.0]
    cache = c.CachedValue(lambda: calls.append(1) or len(calls), ttl=1.0, clock=lambda: now[0])
    assert cache.get() == 1
    now[0] += 0.5
    assert cache.get() == 1
    now[0] += 0.5
    assert cache.get() == 2
    cache.invalidate()
    assert cache.get() == 3
    now[0] -= 10  # a clock that went backwards reloads instead of serving stale values forever
    assert cache.get() == 4
    assert len(calls) == 4


def test_cached_value_default_clock():
    cache = c.CachedValue(lambda: "value")
    assert cache.get() == "value" == cache.get()
