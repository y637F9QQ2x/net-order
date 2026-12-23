from __future__ import annotations

import binaryninja as bn
import pytest

from net_order import bn_adapter as adapter
from net_order.core import Kind, MarkSet, Plausibility, Target
from net_order.core.config import KEY_BUILTIN_RULES, KEY_ENABLED, KEY_PLAUSIBILITY, LEGACY_KEYS, SETTINGS, SETTINGS_GROUP
from net_order.core.formatting import Piece, Rendering, render, render_composite
from net_order.core.formatting import MemberSlot
from netviews import const, field, socket_view, var, windows_in_addr

T = bn.InstructionTextTokenType


def register_settings():
    settings = bn.Settings()
    settings.register_group(SETTINGS_GROUP, "Network Order Constants")
    import json

    for key, properties in SETTINGS:
        assert settings.register_setting(key, json.dumps(properties))


def logged(level):
    return [text for lvl, text, logger in bn.LOG if lvl == level and logger == adapter.LOGGER_NAME]


def render_text(instr, value=None, precedence=1):
    tokens = bn.HighLevelILTokenEmitter()
    value = instr.constant if value is None else value
    ok = adapter.render_constant(instr, instr.expr_type, value, tokens, precedence)
    return tokens.text if ok else None


def sin_port_assignment(h, t, value=0xBB01, address=0x401010):
    c = const(h, value, 2, address)
    dest = field(h, var(h, "addr", t.sockaddr_in), 2, 1, t.in_port_t, size=2)
    bn.HighLevelILAssign(h, dest, c, address=address)
    return c


# --------------------------------------------------------------------------- logging and settings


def test_log_levels():
    for level in ("debug", "info", "warn", "error", "other"):
        adapter.log(level, f"message {level}")
    assert [(lvl, text) for lvl, text, _ in bn.LOG] == [
        ("debug", "message debug"), ("info", "message info"), ("warn", "message warn"),
        ("error", "message error"), ("info", "message other"),
    ]
    assert all(logger == "Network Order" for _, _, logger in bn.LOG)


def test_read_options_defaults_and_values():
    assert adapter.read_options() == adapter.RenderOptions()
    register_settings()
    bn.Settings.values.update({KEY_ENABLED: False, KEY_BUILTIN_RULES: False, KEY_PLAUSIBILITY: "strict"})
    options = adapter.read_options()
    assert (options.enabled, options.builtin_rules, options.plausibility) == (False, False, Plausibility.STRICT)


def test_invalid_settings_are_logged_once():
    register_settings()
    bn.Settings.values[KEY_PLAUSIBILITY] = "loose"
    assert adapter.read_options().plausibility is Plausibility.NORMAL
    adapter.read_options()
    assert len([text for text in logged("warn") if "plausibility" in text]) == 1


def test_settings_read_failures_fall_back_to_defaults():
    register_settings()
    bn.Settings.fail_reads = True
    assert adapter.read_options() == adapter.RenderOptions()


def test_options_cache_is_shared_and_invalidated():
    register_settings()
    assert adapter.OPTIONS.get().enabled
    bn.Settings.values[KEY_ENABLED] = False
    assert adapter.OPTIONS.get().enabled  # cached
    adapter.OPTIONS.invalidate()
    assert not adapter.OPTIONS.get().enabled


# --------------------------------------------------------------------------- marks storage


def test_view_key():
    bv, _, _ = socket_view(session_id=7, view_type="PE")
    assert adapter.view_key(bv) == ("session", 7, "PE")
    broken = bn.BinaryView(session_id=RuntimeError("closed"))
    assert adapter.view_key(broken) == ("object", id(broken))


def test_load_and_save_marks():
    bv, _, _ = socket_view()
    assert adapter.load_marks(bv) == MarkSet()
    marks = MarkSet().with_mark(Target.for_type("my_port_t"), Kind.PORT)
    adapter.save_marks(bv, marks)
    assert bv.metadata[adapter.MARKS_KEY] == marks.to_json()
    assert adapter.load_marks(bv) == marks
    adapter.save_marks(bv, MarkSet())
    assert adapter.MARKS_KEY not in bv.metadata
    adapter.save_marks(bv, MarkSet())  # removing twice is fine


def test_unreadable_marks_are_ignored_with_a_warning():
    bv, _, _ = socket_view()
    bv.metadata[adapter.MARKS_KEY] = "{broken"
    assert adapter.load_marks(bv) == MarkSet()
    bv.metadata[adapter.MARKS_KEY] = 42
    assert adapter.load_marks(bv) == MarkSet()
    bv.metadata_error = RuntimeError("database closed")
    assert adapter.load_marks(bv) == MarkSet()
    warnings = logged("warn")
    assert len(warnings) == 3 and "database closed" in warnings[-1]


def test_marks_for_caches_per_view():
    bv, _, _ = socket_view(session_id=3)
    marks = MarkSet().with_mark(Target.for_type("t"), Kind.PORT)
    bv.metadata[adapter.MARKS_KEY] = marks.to_json()
    assert adapter.marks_for(bv) == marks
    bv.metadata.clear()
    assert adapter.marks_for(bv) == marks  # served from the registry
    other, _, _ = socket_view(session_id=4)
    assert adapter.marks_for(other) == MarkSet()


def test_update_marks_reads_saves_and_publishes():
    bv, _, _ = socket_view()
    target = Target.for_field("sockaddr_in", "sin_port")
    updated = adapter.update_marks(bv, lambda marks: marks.with_mark(target, Kind.HOST))
    assert updated.kind_for(target) is Kind.HOST
    assert MarkSet.from_json(bv.metadata[adapter.MARKS_KEY]) == updated
    assert adapter.REGISTRY.get(adapter.view_key(bv)) == updated
    assert adapter.update_marks(bv, lambda marks: marks.without(target)) == MarkSet()
    assert adapter.MARKS_KEY not in bv.metadata


def test_metadata_keys_follow_the_package_name():
    assert adapter.MARKS_KEY == "net_order.state"
    assert adapter.LEGACY_MARKS_KEY == "netOrder.marks"  # where the first release stored the same document
    assert adapter.MARKS_BACKUP_KEY == "net_order.state.corrupt"


def test_marks_of_the_first_release_are_read_and_moved_on_the_next_save():
    bv, _, _ = socket_view()
    old = MarkSet().with_mark(Target.for_field("my_config", "c2_port"), Kind.PORT)
    bv.metadata[adapter.LEGACY_MARKS_KEY] = old.to_json()
    assert adapter.load_marks(bv) == old
    assert adapter.marks_for(bv) == old
    assert adapter.stored_marks_unreadable(bv) is None
    adapter.on_view_ready(bv)
    assert bv.metadata == {adapter.LEGACY_MARKS_KEY: old.to_json()}  # opening a database writes nothing
    added = Target.for_type("my_port_t")
    updated = adapter.update_marks(bv, lambda marks: marks.with_mark(added, Kind.PORT))
    assert updated == old.with_mark(added, Kind.PORT)
    assert bv.metadata == {adapter.MARKS_KEY: updated.to_json()}  # moved, and the old entry is gone
    assert adapter.load_marks(bv) == updated


def test_the_current_key_wins_and_cleared_marks_do_not_come_back_from_the_old_key():
    bv, _, _ = socket_view()
    old = MarkSet().with_mark(Target.for_type("old_t"), Kind.PORT)
    new = MarkSet().with_mark(Target.for_type("new_t"), Kind.IPV4)
    bv.metadata[adapter.LEGACY_MARKS_KEY] = old.to_json()
    bv.metadata[adapter.MARKS_KEY] = new.to_json()
    assert adapter.load_marks(bv) == new
    assert adapter.update_marks(bv, lambda _current: MarkSet()) == MarkSet()
    assert bv.metadata == {}
    assert adapter.load_marks(bv) == MarkSet()


def test_saving_keeps_the_old_entry_when_the_new_one_cannot_be_stored():
    bv, _, _ = socket_view()
    old = MarkSet().with_mark(Target.for_type("old_t"), Kind.PORT)
    bv.metadata[adapter.LEGACY_MARKS_KEY] = old.to_json()
    bv.store_error = RuntimeError("read-only database")
    with pytest.raises(RuntimeError, match="read-only"):
        adapter.update_marks(bv, lambda marks: marks.with_mark(Target.for_type("t"), Kind.PORT))
    assert bv.metadata == {adapter.LEGACY_MARKS_KEY: old.to_json()}


def test_unreadable_marks_of_the_first_release_are_kept_until_discarded():
    bv, _, _ = socket_view()
    bv.metadata[adapter.LEGACY_MARKS_KEY] = "{broken"
    assert adapter.load_marks(bv) == MarkSet()
    with pytest.raises(RuntimeError, match="nothing was changed"):
        adapter.update_marks(bv, lambda marks: marks.with_mark(Target.for_type("t"), Kind.PORT))
    assert bv.metadata == {adapter.LEGACY_MARKS_KEY: "{broken"}
    assert "not valid JSON" in adapter.stored_marks_unreadable(bv)
    assert adapter.discard_unreadable_marks(bv) is True
    assert bv.metadata == {adapter.MARKS_BACKUP_KEY: "{broken"}
    assert adapter.marks_for(bv) == MarkSet()


def test_discarding_the_current_entry_exposes_readable_marks_of_the_old_key():
    bv, _, _ = socket_view()
    old = MarkSet().with_mark(Target.for_type("old_t"), Kind.PORT)
    bv.metadata[adapter.LEGACY_MARKS_KEY] = old.to_json()
    bv.metadata[adapter.MARKS_KEY] = "{broken"
    assert adapter.discard_unreadable_marks(bv) is True
    assert bv.metadata == {adapter.LEGACY_MARKS_KEY: old.to_json(), adapter.MARKS_BACKUP_KEY: "{broken"}
    assert adapter.REGISTRY.get(adapter.view_key(bv)) == old  # the renderer sees what is stored now


def test_a_failed_read_of_the_old_key_is_reported_not_ignored():
    bv, _, _ = socket_view()

    def query(key):
        if key == adapter.LEGACY_MARKS_KEY:
            raise RuntimeError("database locked")
        raise KeyError(key)

    bv.query_metadata = query
    with pytest.raises(RuntimeError, match="database locked"):
        adapter.update_marks(bv, lambda marks: marks.with_mark(Target.for_type("t"), Kind.PORT))
    assert bv.metadata == {}
    assert adapter.load_marks(bv) == MarkSet()
    assert any("database locked" in text for text in logged("warn"))


# --------------------------------------------------------------------------- settings of the first release


def _register_legacy_settings():
    """What an older copy of the plugin (the first release) registers in the same session."""
    import json

    settings = bn.Settings()
    settings.register_group("netOrder", "Network Order Constants")
    for (_, legacy), (_, properties) in zip(LEGACY_KEYS, SETTINGS):
        old = {name: value for name, value in properties.items() if name != "aliases"}
        assert settings.register_setting(legacy, json.dumps(old))


def test_binary_ninja_carries_values_of_the_old_keys_over_through_the_aliases():
    bn.Settings.values.update({"netOrder.enabled": False, "netOrder.builtinRules": False,
                               "netOrder.plausibility": "strict"})
    register_settings()
    options = adapter.read_options()
    assert (options.enabled, options.builtin_rules, options.plausibility) == (False, False, Plausibility.STRICT)
    assert adapter.migrate_settings() == []  # nothing left to do


def test_migrate_settings_copies_user_values_of_registered_old_keys():
    bn.Settings.honor_aliases = False
    _register_legacy_settings()
    bn.Settings.values.update({"netOrder.enabled": False, "netOrder.plausibility": "off"})
    register_settings()
    assert adapter.read_options() == adapter.RenderOptions()  # not carried over by the (simulated) core
    assert adapter.migrate_settings() == [KEY_ENABLED, KEY_PLAUSIBILITY]
    options = adapter.read_options()
    assert (options.enabled, options.builtin_rules, options.plausibility) == (False, True, Plausibility.OFF)
    # the old values stay, so an older copy keeps its settings; a second run changes nothing
    assert bn.Settings.values["netOrder.enabled"] is False and bn.Settings.values["netOrder.plausibility"] == "off"
    assert adapter.migrate_settings() == []


def test_migrate_settings_never_overwrites_a_value_of_the_new_key():
    bn.Settings.honor_aliases = False
    _register_legacy_settings()
    register_settings()
    bn.Settings.values.update({"netOrder.enabled": False, KEY_ENABLED: True})
    assert adapter.migrate_settings() == []  # and old keys without a user value have nothing to carry over
    assert bn.Settings.values[KEY_ENABLED] is True
    assert KEY_BUILTIN_RULES not in bn.Settings.values and KEY_PLAUSIBILITY not in bn.Settings.values


def test_migrate_settings_skips_unregistered_keys_and_never_raises():
    assert adapter.migrate_settings() == []  # nothing registered at all
    register_settings()
    # Binary Ninja 6.0 answers contains() for an alias key, which then names the new setting: nothing to copy
    assert bn.Settings().contains("netOrder.enabled")
    assert adapter.migrate_settings() == [] and KEY_ENABLED not in bn.Settings.values
    _register_legacy_settings()
    bn.Settings.values["netOrder.enabled"] = False
    bn.Settings.fail_reads = True
    assert adapter.migrate_settings() == []


def test_on_view_ready_loads_stored_marks(monkeypatch):
    bv, _, _ = socket_view()
    marks = MarkSet().with_mark(Target.for_constant(0x401010, 0xBB01, 2), Kind.PORT)
    bv.metadata[adapter.MARKS_KEY] = marks.to_json()
    adapter.on_view_ready(bv)
    assert adapter.REGISTRY.get(adapter.view_key(bv)) == marks and adapter.REGISTRY.any_addresses()

    def explode(_bv):
        raise RuntimeError("boom")

    monkeypatch.setattr(adapter, "load_marks", explode)
    adapter.on_view_ready(bv)  # already loaded: nothing to do
    assert not logged("warn")
    adapter.REGISTRY.forget(adapter.view_key(bv))
    adapter.on_view_ready(bv)
    assert "could not load marks: boom" in logged("warn")


# --------------------------------------------------------------------------- type names


def test_type_names():
    bv, _, t = socket_view()
    assert adapter.type_names(None) == ()
    assert adapter.type_names(bn.IntegerType(2)) == ()
    assert adapter.type_names(t.in_port_t) == ("in_port_t",)  # no view: only the reference's own name
    assert adapter.type_names(t.in_port_t, bv) == ("in_port_t",)
    assert adapter.type_names(t.my_port_t, bv) == ("my_port_t", "in_port_t")
    assert adapter.type_names(bv.get_type_by_id("id:in_port_t")) == ("in_port_t",)  # registered name
    broken = bn.IntegerType(2, registered_name=RuntimeError("gone"))
    assert adapter.type_names(broken) == ()


def test_type_names_survive_lookup_failures():
    bv, _, t = socket_view()

    def fail(_id):
        raise RuntimeError("no types")

    bv.get_type_by_id = fail
    # the id lookup fails, the lookup by name still follows the typedef chain
    assert adapter.type_names(t.my_port_t, bv) == ("my_port_t", "in_port_t")
    bv.get_type_by_name = fail
    assert adapter.type_names(t.my_port_t, bv) == ("my_port_t",)
    looping = bn.NamedTypeReferenceType(bn.NamedTypeReferenceClass.TypedefNamedTypeClass, "id:loop", "loop", 2)
    other, _, _ = socket_view()
    other._types_by_id["id:loop"] = looping
    assert adapter.type_names(looping, other) == ("loop",)


# --------------------------------------------------------------------------- context extraction


def test_context_of_a_struct_field_assignment():
    bv, func, t = socket_view()
    c = sin_port_assignment(func.hlil, t)
    context = adapter.constant_context(c, c.expr_type, 2)
    assert context.address == 0x401010
    assert context.type_names == ("in_port_t",)
    assert context.field.struct_names == ("sockaddr_in",)
    assert (context.field.field_name, context.field.field_offset, context.field.field_size) == ("sin_port", 2, 2)
    assert context.span is None


def test_context_through_pointers_and_typedefs():
    bv, func, t = socket_view()
    h = func.hlil
    c = const(h, 0xBB01, 2)
    dest = field(h, var(h, "p", bn.PointerType(t.SOCKADDR_IN)), 2, 1, t.in_port_t, size=2, deref=True)
    bn.HighLevelILAssign(h, dest, c)
    context = adapter.constant_context(c, c.expr_type, 2)
    assert context.field.struct_names == ("SOCKADDR_IN", "sockaddr_in")
    c2 = const(h, 0xBB01, 2)
    dest2 = field(h, var(h, "q", t.PSOCKADDR_IN), 2, 1, None, size=2, deref=True)
    bn.HighLevelILAssign(h, dest2, c2)
    assert adapter.constant_context(c2, c2.expr_type, 2).field.field_name == "sin_port"
    c3 = const(h, 0xBB01, 2)
    dest3 = field(h, var(h, "r", bn.IntegerType(8)), 2, 1, None, size=2, deref=True)
    bn.HighLevelILAssign(h, dest3, c3)
    assert adapter.constant_context(c3, c3.expr_type, 2).field is None


def test_context_of_nested_fields_and_anonymous_unions():
    bv, func, t = socket_view(platform="windows-x86_64")
    h = func.hlil
    in_addr = windows_in_addr(bv)
    sin = bv.define_named_type("sockaddr_in_w", bn.StructureType([
        bn.StructureMember(bn.IntegerType(2), "sin_family", 0),
        bn.StructureMember(bn.IntegerType(2), "sin_port", 2),
        bn.StructureMember(in_addr, "sin_addr", 4),
    ]), type_id="id:sockaddr_in_w")
    union_type = bv.get_type_by_id("id:win_in_addr").members[0].type
    c = const(h, 0x0500000A, 4)
    sin_addr = field(h, var(h, "addr", sin), 4, 2, in_addr)
    s_un = field(h, sin_addr, 0, 0, union_type)
    s_addr = field(h, s_un, 0, 1, bn.IntegerType(4))
    bn.HighLevelILAssign(h, s_addr, c)
    context = adapter.constant_context(c, c.expr_type, 4)
    assert context.field.struct_names == ("IN_ADDR",)
    assert context.field.field_name == "S_addr"
    tokens = bn.HighLevelILTokenEmitter()
    assert adapter.render_constant(c, c.expr_type, c.constant, tokens, 1)
    assert tokens.text == 'inet_addr("10.0.0.5")'


def test_anonymous_aggregate_without_a_named_parent():
    bv, func, _ = socket_view()
    h = func.hlil
    anonymous = bn.StructureType([bn.StructureMember(bn.IntegerType(2), "port", 0)])
    c = const(h, 0xBB01, 2)
    bn.HighLevelILAssign(h, field(h, var(h, "x", anonymous), 0, 0, None, size=2), c)
    context = adapter.constant_context(c, c.expr_type, 2)
    assert context.field.struct_names == () and context.field.field_name == "port"


@pytest.mark.parametrize("name", ["AnonymousPipeInfo", "anonymous_login_cfg", "my_anonymous_cfg"])
def test_real_names_that_mention_anonymous_are_kept(name):
    assert adapter._named((name,)) == (name,)


@pytest.mark.parametrize("name", ["AnonDB", "UnnamedFeed", "anon_cafe", "AnonymousBad", "anonymousAdded",
                                  "AnonDB1", "anon_struct_face"])
def test_real_names_spelled_with_hex_letters_are_kept(name):
    assert adapter._named((name,)) == (name,)


@pytest.mark.parametrize("name", ["", "$S1", "<anonymous>", "<unnamed-tag>", "__anonymous_struct_3",
                                  "__anon_union_0x10", "__unnamed", "anonymous", "anonymous_struct_12",
                                  "anon1", "unnamed_0x1a", "anon_union_3f", "anonymous0x10",
                                  "anon_union_0xc", "anon_union_0xff", "anon_struct_0xFFFF", "anon_0xabcd",
                                  "anon-0xbeef", "anon0xff"])
def test_generated_anonymous_names_are_dropped(name):
    assert adapter._named((name,)) == ()


def test_a_structure_named_like_anonymous_can_be_marked():
    bv, func, _ = socket_view()
    h = func.hlil
    pipe = bv.define_named_type("AnonymousPipeInfo", bn.StructureType([
        bn.StructureMember(bn.IntegerType(2), "handle", 0),
        bn.StructureMember(bn.IntegerType(2), "port", 2),
    ]))
    statement = bn.HighLevelILAssign(h, field(h, var(h, "p", pipe), 2, 1, None, size=2), const(h, 0xBB01, 2))
    targets = adapter.targets_at(statement)
    assert targets[0] == Target.for_field("AnonymousPipeInfo", "port", 2)
    assert render_text(statement.src) is None  # no rule yet
    adapter.update_marks(bv, lambda marks: marks.with_mark(targets[0], Kind.PORT))
    assert render_text(statement.src) == "htons(443)"


def test_context_of_an_array_element_in_in6_addr():
    bv, func, t = socket_view()
    h = func.hlil
    c = const(h, 0xB80D0120, 4)
    in6_u = field(h, var(h, "a6", t.in6_addr), 0, 0, t.in6_union, size=16)
    words = field(h, in6_u, 0, 2, bn.ArrayType(bn.IntegerType(4), 4), size=16)
    element = bn.HighLevelILArrayIndex(h, words, const(h, 0, 4, address=0), expr_type=bn.IntegerType(4))
    bn.HighLevelILAssign(h, element, c)
    context = adapter.constant_context(c, c.expr_type, 4)
    assert context.field.struct_names == ("in6_addr",) and context.field.field_name == "__u6_addr32"
    assert context.span is None
    assert render_text(c) == "htonl(0x20010db8)"
    plain = const(h, 1, 4)
    bn.HighLevelILAssign(h, bn.HighLevelILArrayIndex(h, var(h, "arr", bn.ArrayType(bn.IntegerType(4), 4)),
                                                     const(h, 0, 4)), plain)
    assert adapter.constant_context(plain, plain.expr_type, 4).field is None


def test_context_of_variable_initialization_and_assignment():
    bv, func, t = socket_view()
    h = func.hlil
    c = const(h, 0xBB01, 2)
    bn.HighLevelILVarInit(h, bn.Variable("port", t.my_port_t), c)
    assert adapter.constant_context(c, c.expr_type, 2).type_names == ("my_port_t", "in_port_t")
    assert render_text(c) == "htons(443)"
    c2 = const(h, 0xBB01, 2)
    bn.HighLevelILAssign(h, var(h, "port2", t.in_port_t), c2)
    assert adapter.constant_context(c2, c2.expr_type, 2).type_names == ("in_port_t",)
    c3 = const(h, 0xBB01, 2)
    bn.HighLevelILVarInit(h, bn.Variable("broken", RuntimeError("no type")), c3)
    assert adapter.constant_context(c3, c3.expr_type, 2).type_names == ()


@pytest.mark.parametrize("constant_on_the_left", [False, True])
@pytest.mark.parametrize("comparison", [bn.HighLevelILCmpE, bn.HighLevelILCmpNe])
def test_context_of_comparisons(comparison, constant_on_the_left):
    bv, func, t = socket_view()
    h = func.hlil
    c = const(h, 0xBB01, 2)
    port = field(h, var(h, "addr", t.sockaddr_in), 2, 1, t.in_port_t, size=2)
    comparison(h, c, port) if constant_on_the_left else comparison(h, port, c)
    assert adapter.constant_context(c, c.expr_type, 2).field.field_name == "sin_port"
    assert render_text(c) == "htons(443)"


def test_ordering_comparisons_give_no_field():
    bv, func, t = socket_view()
    h = func.hlil
    c = const(h, 0xBB01, 2)
    bn.HighLevelILCmpUlt(h, field(h, var(h, "addr", t.sockaddr_in), 2, 1, None, size=2), c)
    assert adapter.constant_context(c, c.expr_type, 2).field is None


def test_context_looks_through_casts():
    bv, func, t = socket_view()
    h = func.hlil
    c = const(h, 0xBB01, 4)
    port = field(h, var(h, "addr", t.sockaddr_in), 2, 1, t.in_port_t, size=2)
    bn.HighLevelILCmpE(h, bn.HighLevelILZx(h, port, size=4), c)
    assert render_text(c) == "htons(443)"
    c2 = const(h, 0xBB01, 2)
    port2 = field(h, var(h, "addr2", t.sockaddr_in), 2, 1, t.in_port_t, size=2)
    bn.HighLevelILAssign(h, port2, bn.HighLevelILLowPart(h, bn.HighLevelILSx(h, c2, size=4), size=2))
    assert render_text(c2) == "htons(443)"


def test_context_of_a_structure_initializer():
    bv, func, t = socket_view()
    h = func.hlil
    family = const(h, 2, 2)
    port = const(h, 0xBB01, 2, address=0x401020)
    address = const(h, 0x0500000A, 4, address=0x401030)
    fields = [bn.HighLevelILStructInitField(h, 0, 0, family), bn.HighLevelILStructInitField(h, 2, 1, port),
              bn.HighLevelILStructInitField(h, 4, 2, address)]
    bn.HighLevelILStructInit(h, fields, expr_type=t.sockaddr_in)
    assert render_text(port) == "htons(443)"
    assert render_text(address) == 'inet_addr("10.0.0.5")'
    assert render_text(family) is None
    orphan = const(h, 0xBB01, 2)
    bn.HighLevelILStructInitField(h, 2, 1, orphan)  # no STRUCT_INIT around it
    assert adapter.constant_context(orphan, orphan.expr_type, 2).field is None


def test_context_of_call_arguments():
    bv, func, t = socket_view()
    h = func.hlil
    callee = bn.FunctionType(bn.IntegerType(4), [bn.FunctionParameter(t.in_addr_t, "ip"),
                                                 bn.FunctionParameter(t.in_port_t, "port")])
    ip = const(h, 0x0500000A, 4)
    port = const(h, 0xBB01, 4)
    extra = const(h, 0xBB01, 2)
    dest = bn.HighLevelILConstPtr(h, 0x402000, 8, expr_type=bn.PointerType(callee))
    bn.HighLevelILCall(h, dest, [ip, port, extra])
    assert render_text(ip) == 'inet_addr("10.0.0.5")'
    assert render_text(port) == "htons(443)"
    assert adapter.constant_context(extra, extra.expr_type, 2).type_names == ()  # beyond the prototype
    typedef_callee = bv.define_named_type("connect_fn", callee)
    port2 = const(h, 0xBB01, 2)
    bn.HighLevelILTailcall(h, bn.HighLevelILConstPtr(h, 0x402000, 8, expr_type=bn.PointerType(typedef_callee)),
                           [const(h, 1, 4), port2])
    assert render_text(port2) == "htons(443)"


def test_call_arguments_without_a_prototype():
    bv, func, t = socket_view()
    h = func.hlil
    target = const(h, 0x402000, 4)
    argument = const(h, 0xBB01, 2)
    bn.HighLevelILCall(h, target, [argument])  # the constant is the call target, not an argument
    assert adapter.constant_context(target, target.expr_type, 4).type_names == ()
    assert adapter.constant_context(argument, argument.expr_type, 2).type_names == ()


def test_context_of_return_values():
    bv, _, t = socket_view()
    func = bv.add_function(0x402000, "get_port", return_type=t.in_port_t)
    h = func.hlil
    c = const(h, 0xBB01, 2)
    bn.HighLevelILRet(h, [c])
    assert render_text(c) == "htons(443)"


def test_context_of_switch_cases():
    bv, func, t = socket_view()
    h = func.hlil
    ipv4 = const(h, 0x0008, 2)
    ipv6 = const(h, 0xDD86, 2)
    proto = field(h, var(h, "eth", bn.PointerType(t.ethhdr)), 12, 2, t.be16, size=2, deref=True)
    case = bn.HighLevelILCase(h, [ipv4, ipv6], bn.HighLevelILBlock(h, []))
    bn.HighLevelILSwitch(h, bn.HighLevelILZx(h, proto), bn.HighLevelILBlock(h, []), [case])
    assert render_text(ipv4) == "htons(0x800)"
    assert render_text(ipv6) == "htons(0x86dd)"
    lonely = const(h, 0x0008, 2)
    bn.HighLevelILCase(h, [lonely], bn.HighLevelILBlock(h, []))
    assert adapter.constant_context(lonely, lonely.expr_type, 2).field is None


def test_context_of_other_parents():
    bv, func, t = socket_view()
    h = func.hlil
    lone = const(h, 0xBB01, 2, expr_type=t.in_port_t)
    assert adapter.constant_context(lone, lone.expr_type, 2).type_names == ("in_port_t",)
    added = const(h, 0xBB01, 2)
    bn.HighLevelILAdd(h, var(h, "x", t.in_port_t), added)
    context = adapter.constant_context(added, added.expr_type, 2)
    assert context.type_names == () and context.field is None


def test_member_lookup_fallbacks():
    bv, func, t = socket_view()
    h = func.hlil
    c = const(h, 0xBB01, 2)
    bn.HighLevelILAssign(h, field(h, var(h, "a", t.sockaddr_in), 2, 99, None, size=2), c)  # bad member index
    assert adapter.constant_context(c, c.expr_type, 2).field.field_name == "sin_port"
    c2 = const(h, 0xBB01, 2)
    bn.HighLevelILAssign(h, field(h, var(h, "b", t.sockaddr_in), 40, None, None, size=2), c2)  # no member there
    assert adapter.constant_context(c2, c2.expr_type, 2).field is None
    c3 = const(h, 0xBB01, 2)
    bn.HighLevelILAssign(h, field(h, var(h, "c", t.flags), 0, 0, None, size=2), c3)  # bit field
    assert adapter.constant_context(c3, c3.expr_type, 2).field is None
    unknown = bn.NamedTypeReferenceType(bn.NamedTypeReferenceClass.StructNamedTypeClass, "id:missing", "missing", 16)
    c4 = const(h, 0xBB01, 2)
    bn.HighLevelILAssign(h, field(h, var(h, "d", unknown), 2, 1, None, size=2), c4)
    assert adapter.constant_context(c4, c4.expr_type, 2).field is None


def test_member_index_must_agree_with_the_offset():
    bv, func, t = socket_view()
    h = func.hlil
    c = const(h, 0xBB01, 2)
    bn.HighLevelILAssign(h, field(h, var(h, "a", t.sockaddr_in), 2, 0, None, size=2), c)  # index 0 is sin_family
    assert adapter.constant_context(c, c.expr_type, 2).field.field_name == "sin_port"


def test_collapsed_ipv6_address_access():
    bv, func, t = socket_view()
    h = func.hlil
    union = field(h, var(h, "a6", t.in6_addr), 0, 0, t.in6_union, size=16)
    word = const(h, 0xB80D0120, 4)
    bn.HighLevelILAssign(h, bn.HighLevelILArrayIndex(h, union, const(h, 0, 4, address=0)), word)
    assert adapter.constant_context(word, word.expr_type, 4).field.field_name == "__in6_u"
    assert render_text(word) == "htonl(0x20010db8)"
    union2 = field(h, var(h, "b6", t.in6_addr), 0, 0, t.in6_union, size=16)
    half = const(h, 0x0120, 2)
    bn.HighLevelILAssign(h, bn.HighLevelILArrayIndex(h, union2, const(h, 1, 4, address=0)), half)
    assert render_text(half) == "htons(0x2001)"


def test_members_failure_falls_back_to_offsets():
    bv, func, t = socket_view()
    h = func.hlil
    t.sockaddr_in_struct.fail_members = True
    c = const(h, 0xBB01, 2)
    bn.HighLevelILAssign(h, field(h, var(h, "a", t.sockaddr_in), 2, 1, None, size=2), c)
    assert adapter.constant_context(c, c.expr_type, 2).field.field_name == "sin_port"
    head = const(h, 0x5C110002, 4)
    bn.HighLevelILAssign(h, field(h, var(h, "b", t.sockaddr_in), 0, None, None), head)
    context = adapter.constant_context(head, head.expr_type, 4)
    assert context.field.field_name == "sin_family" and context.span is None


def test_wide_store_context_and_rendering():
    bv, func, t = socket_view()
    h = func.hlil
    head = const(h, 0x5C110002, 4)
    bn.HighLevelILAssign(h, field(h, var(h, "addr", t.sockaddr_in), 0, None, None), head)
    context = adapter.constant_context(head, head.expr_type, 4)
    assert context.field.field_name == "sin_family" and context.field.field_size == 2
    assert [(m.name, m.offset, m.size) for m in context.span.members] == [("sin_family", 0, 2), ("sin_port", 2, 2)]
    assert context.span.members[1].type_names == ("in_port_t",)
    assert render_text(head) == "AF_INET | htons(4444) << 16"
    assert render_text(head, precedence=bn.OperatorPrecedence.EqualityOperatorPrecedence) == (
        "(AF_INET | htons(4444) << 16)"
    )


def test_wide_store_on_a_big_endian_target():
    bv, func, t = socket_view(endianness=bn.Endianness.BigEndian, platform="linux-mips")
    h = func.hlil
    head = const(h, 0x0002115C, 4)
    bn.HighLevelILAssign(h, field(h, var(h, "addr", t.sockaddr_in), 0, None, None), head)
    assert render_text(head) == "AF_INET << 16 | htons(4444)"


def test_il_failures_leave_a_partial_context():
    bv, func, t = socket_view()
    h = func.hlil
    c = const(h, 0xBB01, 2, expr_type=t.in_port_t)
    dest = field(h, var(h, "addr", t.sockaddr_in), 2, 1, RuntimeError("expr type failed"), size=2)
    bn.HighLevelILAssign(h, dest, c)
    context = adapter.constant_context(c, c.expr_type, 2)
    assert context.type_names == ("in_port_t",)
    assert context.field.field_name == "sin_port"  # read before the failure
    assert any("reading the IL around a constant failed" in text for text in logged("warn"))
    c.function = None  # the HLIL function went away
    assert adapter.constant_context(c, c.expr_type, 2).type_names == ("in_port_t",)


def test_parent_failures_are_tolerated():
    bv, func, t = socket_view()
    c = const(func.hlil, 0xBB01, 2, expr_type=t.in_port_t)
    c._parent = RuntimeError("no parent")
    assert adapter.constant_context(c, c.expr_type, 2).type_names == ("in_port_t",)


def test_error_logging_is_capped():
    for index in range(10):
        adapter._report_error("rendering", RuntimeError(str(index)))
    assert len([text for text in logged("warn") if text.startswith("rendering failed")]) == 3


class _NoAddress:
    """An instruction whose address cannot be read."""

    function = None
    parent = None

    @property
    def address(self):
        raise RuntimeError("no address")


def test_context_without_an_address():
    assert adapter.constant_context(_NoAddress(), bn.IntegerType(2), 2).address is None


# --------------------------------------------------------------------------- target properties


def test_host_endianness_and_os():
    bv, func, _ = socket_view()
    c = const(func.hlil, 1, 2)
    assert adapter.host_is_big_endian(c) is False
    assert adapter._os_name(c) == "linux"
    big, big_func, _ = socket_view(endianness=bn.Endianness.BigEndian, platform="windows-ppc")
    assert adapter.host_is_big_endian(const(big_func.hlil, 1, 2)) is True
    assert adapter.host_is_big_endian(object()) is False
    assert adapter._os_name(object()) is None


# --------------------------------------------------------------------------- tokens


def test_emit_simple_rendering():
    tokens = bn.HighLevelILTokenEmitter()
    adapter.emit(tokens, render(Kind.PORT, 0xBB01, 2), 1)
    assert [(token.type, token.text) for token in tokens.tokens] == [
        (T.TextToken, "htons"), (T.BraceToken, "("), (T.IntegerToken, "443"), (T.BraceToken, ")"),
    ]
    assert (tokens.tokens[2].value, tokens.tokens[2].size) == (443, 2)
    tokens = bn.HighLevelILTokenEmitter()
    adapter.emit(tokens, render(Kind.IPV4, 0x0500000A, 4), 1)
    assert tokens.tokens[2].type == T.StringToken and tokens.tokens[2].text == '"10.0.0.5"'


def test_emit_composite_with_parentheses():
    slots = [MemberSlot("sin_family", 0, 2, None, True), MemberSlot("sin_port", 2, 2, Kind.PORT)]
    rendering = render_composite(slots, 0, 0x5C110002, 4)
    tokens = bn.HighLevelILTokenEmitter()
    adapter.emit(tokens, rendering, bn.OperatorPrecedence.AddOperatorPrecedence)
    assert tokens.text == "(AF_INET | htons(4444) << 16)"
    operators = [token.text for token in tokens.tokens if token.type == T.OperationToken]
    assert operators == ["|", "<<"]


def test_emit_builds_every_token_before_appending():
    class FailingEmitter(bn.HighLevelILTokenEmitter):
        def append(self, tokens):
            raise RuntimeError("emitter closed")

    bad = Rendering(Kind.PORT, (Piece("unknown-role", "x"),), 1)
    tokens = bn.HighLevelILTokenEmitter()
    with pytest.raises(KeyError):
        adapter.emit(tokens, bad, 1)
    assert tokens.tokens == []  # nothing was appended
    with pytest.raises(RuntimeError):
        adapter.emit(FailingEmitter(), render(Kind.PORT, 0xBB01, 2), 1)


# --------------------------------------------------------------------------- renderer


def test_accepts_type():
    bv, _, t = socket_view()
    assert adapter.accepts_type(bn.IntegerType(2)) and adapter.accepts_type(bn.IntegerType(4))
    assert not adapter.accepts_type(bn.IntegerType(1)) and not adapter.accepts_type(bn.IntegerType(8))
    assert not adapter.accepts_type(bn.EnumerationType(4))
    assert not adapter.accepts_type(bn.CharType())
    assert not adapter.accepts_type(bn.PointerType(bn.IntegerType(4), 4))
    assert not adapter.accepts_type(bn.WideCharType(2))
    assert adapter.accepts_type(t.in_port_t) and adapter.accepts_type(t.in_addr_t)
    assert not adapter.accepts_type(t.wide_t)
    assert not adapter.accepts_type(t.in_addr)  # a structure reference
    assert not adapter.accepts_type(None)
    exploding = bn.IntegerType(2)
    exploding._width = RuntimeError("width")
    assert not adapter.accepts_type(exploding)
    register_settings()
    bn.Settings.values[KEY_ENABLED] = False
    adapter.OPTIONS.invalidate()
    assert not adapter.accepts_type(bn.IntegerType(2))


def test_renderer_class_end_to_end():
    bv, func, t = socket_view()
    c = sin_port_assignment(func.hlil, t)
    renderer = adapter.NetworkOrderRenderer()
    assert renderer.renderer_name == adapter.RENDERER_NAME
    assert renderer.is_valid_for_type(func.hlil, c.expr_type)
    tokens = bn.HighLevelILTokenEmitter()
    assert renderer.render_constant(c, c.expr_type, -17663, tokens, None, 1)
    assert tokens.text == "htons(443)"


def test_render_constant_early_exits():
    bv, func, t = socket_view()
    h = func.hlil
    c = sin_port_assignment(h, t)
    tokens = bn.HighLevelILTokenEmitter()
    assert not adapter.render_constant(c, bn.IntegerType(8), 0xBB01, tokens, 1)
    assert not adapter.render_constant(c, c.expr_type, 1 << 20, tokens, 1)
    assert not adapter.render_constant(c, c.expr_type, 0, tokens, 1)
    plain = const(h, 0x1234, 4)
    bn.HighLevelILAdd(h, var(h, "x", bn.IntegerType(4)), plain)
    assert not adapter.render_constant(plain, plain.expr_type, 0x1234, tokens, 1)
    assert adapter.view_key(bv) not in adapter.REGISTRY  # no rule could match, the marks were never read
    assert tokens.tokens == []


def test_render_constant_respects_the_settings():
    bv, func, t = socket_view()
    c = sin_port_assignment(func.hlil, t, value=0)
    register_settings()
    assert render_text(c, 0) is None
    bn.Settings.values[KEY_PLAUSIBILITY] = "off"
    adapter.OPTIONS.invalidate()
    assert render_text(c, 0) == "htons(0)"
    bn.Settings.values[KEY_ENABLED] = False
    adapter.OPTIONS.invalidate()
    assert render_text(c, 0) is None
    bn.Settings.values.update({KEY_ENABLED: True, KEY_BUILTIN_RULES: False})
    adapter.OPTIONS.invalidate()
    assert render_text(c, 0xBB01) is None


def test_render_constant_with_marks():
    bv, func, t = socket_view()
    h = func.hlil
    c = sin_port_assignment(h, t)
    adapter.update_marks(bv, lambda marks: marks.with_mark(Target.for_field("sockaddr_in", "sin_port"), Kind.HOST))
    assert render_text(c) is None
    plain = const(h, 0x0500000A, 4, address=0x401200)
    bn.HighLevelILAdd(h, var(h, "x", bn.IntegerType(4)), plain)
    assert render_text(plain) is None
    adapter.update_marks(bv, lambda marks: marks.with_mark(Target.for_constant(0x401200, 0x0500000A, 4), Kind.IPV4))
    assert render_text(plain) == 'inet_addr("10.0.0.5")'
    other = const(h, 0x0600000A, 4, address=0x401200)
    bn.HighLevelILAdd(h, var(h, "y", bn.IntegerType(4)), other)
    assert render_text(other) is None


def test_address_marks_of_other_views_do_not_leak():
    bv, func, _ = socket_view(session_id=1)
    other, _, _ = socket_view(session_id=2)
    adapter.update_marks(other, lambda marks: marks.with_mark(Target.for_constant(0x401200, 1, 4), Kind.NET32))
    plain = const(func.hlil, 1, 4, address=0x401200)
    assert adapter.REGISTRY.any_addresses()
    assert render_text(plain) is None
    assert adapter.view_key(bv) in adapter.REGISTRY  # loaded (empty) on the way


def test_constant_marks_of_an_evicted_view_still_render_and_the_eviction_is_logged():
    bv, func, _ = socket_view(session_id=1)
    adapter.update_marks(bv, lambda marks: marks.with_mark(Target.for_constant(0x401200, 0x0500000A, 4), Kind.IPV4))
    plain = const(func.hlil, 0x0500000A, 4, address=0x401200)
    bn.HighLevelILAdd(func.hlil, var(func.hlil, "x", bn.IntegerType(4)), plain)
    assert render_text(plain) == 'inet_addr("10.0.0.5")'
    for session in range(2, adapter.REGISTRY.max_views + 2):  # many more views opened in this session
        adapter.on_view_ready(socket_view(session_id=session)[0])
    assert adapter.view_key(bv) not in adapter.REGISTRY
    warnings = [text for text in logged("warn") if "were dropped from memory" in text]
    assert len(warnings) == 1 and "(1 mark(s))" in warnings[0]  # views without marks are dropped quietly
    # No loaded view has constant marks any more, yet the evicted view's marks are loaded again and shown.
    assert render_text(plain) == 'inet_addr("10.0.0.5")'
    assert adapter.REGISTRY.get(adapter.view_key(bv)).has_addresses


def test_functions_for_targets_reports_caps_and_stops_when_asked():
    bv, func, _ = socket_view()
    other = bv.add_function(0x403000, "other")
    for index in range(4):
        bv.type_refs[f"t{index}"] = [other]
    targets = [Target.for_type(f"t{index}") for index in range(4)]
    status, queried = {}, []
    assert adapter.functions_for_targets(bv, targets, [func], on_query=queried.append, status=status) == [func, other]
    assert queried == [1, 2, 3, 4] and status == {}
    status = {}
    assert adapter.functions_for_targets(bv, targets, [func], max_queries=2, status=status) == [func, other]
    assert status == {"truncated": True}
    status = {}
    assert adapter.functions_for_targets(bv, targets, [func, other], limit=1, status=status) == [func]
    assert status == {"truncated": True}
    status, polls = {}, []

    def stop():
        polls.append(1)
        return len(polls) > 1

    assert adapter.functions_for_targets(bv, targets, stop=stop, status=status) == [other]
    assert status == {"truncated": True, "cancelled": True} and len(polls) == 2
    many = [bv.add_function(0x500000 + index * 0x1000, f"f{index}") for index in range(5)]
    bv.type_refs["wide"] = many
    status = {}
    assert len(adapter.functions_for_targets(bv, [Target.for_type("wide")], limit=3, status=status)) == 3
    assert status == {"truncated": True}
    status = {}
    assert len(adapter.functions_for_target(bv, Target.for_constant(0x500000, 1, 2), limit=0, status=status)) == 0
    assert status == {"truncated": True}


def test_refresh_functions_reports_caps_and_stops_when_asked():
    bv, func, _ = socket_view()
    second = bv.add_function(0x403000, "second")
    status = {}
    assert adapter.refresh_functions([func, func, second], status=status) == 2 and status == {}
    status = {}
    assert adapter.refresh_functions([func, func, second], limit=1, status=status) == 1
    assert status == {"truncated": True}
    status = {}
    assert adapter.refresh_functions([func, second], stop=lambda: True, status=status) == 0
    assert status == {"truncated": True, "cancelled": True}
    assert (func.reanalyze_count, second.reanalyze_count) == (2, 1)


def test_render_constant_on_a_big_endian_target():
    bv, func, t = socket_view(endianness=bn.Endianness.BigEndian, platform="linux-mips")
    h = func.hlil
    c = sin_port_assignment(h, t, value=0x01BB)
    assert render_text(c) == "htons(443)"
    be = const(h, 0x0800, 2, expr_type=t.be16)
    assert render_text(be) is None  # already readable on a big-endian target


def test_render_constant_failures_are_contained():
    bv, func, t = socket_view()
    c = sin_port_assignment(func.hlil, t)

    class FailingEmitter(bn.HighLevelILTokenEmitter):
        def append(self, tokens):
            raise RuntimeError("emitter closed")

    assert not adapter.render_constant(c, c.expr_type, 0xBB01, FailingEmitter(), 1)
    assert any("rendering a constant failed" in text for text in logged("warn"))


def test_register_renderer_once():
    assert adapter.register_renderer() is True
    assert adapter.register_renderer() is True
    assert len(bn.ConstantRenderer._registered_renderers) == 1
    assert bn.ConstantRenderer._registered_renderers[0].renderer_name == "NetworkOrderConstants"


# --------------------------------------------------------------------------- command support


def test_targets_at_an_assignment():
    bv, func, t = socket_view()
    h = func.hlil
    c = const(h, 0xBB01, 2)
    port = field(h, var(h, "addr", t.sockaddr_in), 2, 1, t.in_port_t, size=2)
    statement = bn.HighLevelILAssign(h, port, c)
    targets = adapter.targets_at(statement)
    assert [target.label for target in targets] == [
        "field sockaddr_in.sin_port", "type in_port_t", "constant 0xbb01 at 0x401010",
    ]
    assert [target.width for target in targets] == [2, 2, 2]


def test_targets_of_variables_and_limits():
    bv, func, t = socket_view()
    h = func.hlil
    init = bn.HighLevelILVarInit(h, bn.Variable("port", t.my_port_t), const(h, 0x50, 1))
    assert [target.label for target in adapter.targets_at(init)] == ["type my_port_t"]
    statement = bn.HighLevelILAssign(h, var(h, "p", t.in_port_t), var(h, "q", t.in_port_t))
    assert [target.label for target in adapter.targets_at(statement)] == ["type in_port_t"]
    calls = bn.HighLevelILCall(h, const(h, 0x402000, 8), [const(h, value, 4, address=value) for value in range(1, 50)])
    assert len(adapter.targets_at(calls)) == adapter.MAX_TARGETS
    assert len(adapter.targets_at(calls, limit=3)) == 3


def test_targets_skip_unmarkable_things():
    bv, func, t = socket_view()
    h = func.hlil
    anonymous = bn.StructureType([bn.StructureMember(bn.IntegerType(2), "port", 0)])
    statement = bn.HighLevelILAssign(h, field(h, var(h, "x", anonymous), 0, 0, None, size=2),
                                     var(h, "w", t.wide_t))
    assert adapter.targets_at(statement) == []
    weird = bv.define_named_type("weird", bn.StructureType([bn.StructureMember(bn.IntegerType(2), "bad\x01name", 0)]))
    statement2 = bn.HighLevelILAssign(h, field(h, var(h, "y", weird), 0, 0, None, size=2), const(h, 1 << 20, 2))
    assert adapter.targets_at(statement2) == []
    structure_ref = bn.HighLevelILAssign(h, var(h, "z", t.in_addr), var(h, "z2", None))
    assert adapter.targets_at(structure_ref) == []


def test_targets_at_survive_traversal_errors():
    class Broken:
        def traverse(self, *args, **kwargs):
            raise RuntimeError("stale instruction")

    assert adapter.targets_at(Broken()) == []
    assert any("could not read this line" in text for text in logged("warn"))


def test_typedef_target_edge_cases():
    assert adapter._typedef_target(bn.IntegerType(2)) is None
    struct_ref = bn.NamedTypeReferenceType(bn.NamedTypeReferenceClass.StructNamedTypeClass, "id:s", "s", 2)
    assert adapter._typedef_target(struct_ref) is None
    bad_name = bn.NamedTypeReferenceType(bn.NamedTypeReferenceClass.TypedefNamedTypeClass, "id:b", "b\x00", 2)
    assert adapter._typedef_target(bad_name) is None


def test_current_function():
    bv, func, _ = socket_view()
    assert adapter.current_function(const(func.hlil, 1, 2)) is func
    assert adapter.current_function(object()) is None


def test_functions_for_target():
    bv, func, _ = socket_view()
    user = bv.add_function(0x403000, "user")
    bv.type_refs["sockaddr_in"] = [func, user]
    bv.type_refs["in_port_t"] = [user]
    assert adapter.functions_for_target(bv, Target.for_field("sockaddr_in", "sin_port")) == [func, user]
    assert adapter.functions_for_target(bv, Target.for_type("in_port_t")) == [user]
    assert adapter.functions_for_target(bv, Target.for_field("*", "port")) == []
    assert adapter.functions_for_target(bv, Target.for_constant(0x401010, 1, 2)) == [func]
    assert adapter.functions_for_target(bv, Target.for_constant(0x500000, 1, 2)) == []
    bv.code_refs_error = RuntimeError("no refs")
    assert adapter.functions_for_target(bv, Target.for_type("in_port_t")) == []
    assert any("could not list functions" in text for text in logged("debug"))


def test_functions_for_target_skips_references_without_functions():
    class View:
        def get_code_refs_for_type(self, name, max_items=None):
            return [bn.ReferenceSource(None, None, 0x10)]

    assert adapter.functions_for_target(View(), Target.for_type("t")) == []


def _counting_references(bv, queries, consumed):
    original = bv.get_code_refs_for_type

    def counting(name, max_items=None):
        queries.append(str(name))
        for reference in original(name, max_items=max_items):
            consumed[0] += 1
            yield reference

    bv.get_code_refs_for_type = counting


def test_functions_for_target_stops_at_the_limit():
    bv, _, _ = socket_view()
    functions = [bv.add_function(0x410000 + 0x100 * index, f"f{index}") for index in range(10)]
    bv.type_refs["t"] = [functions[index % 10] for index in range(100)]
    queries, consumed = [], [0]
    _counting_references(bv, queries, consumed)
    assert adapter.functions_for_target(bv, Target.for_type("t"), limit=4) == functions[:4]
    assert consumed[0] == 4  # reading stopped at the fourth distinct function
    assert adapter.functions_for_target(bv, Target.for_type("t"), limit=0) == []
    for limit in (1, 3, 10, 50, adapter.MAX_REFRESH):
        found = adapter.functions_for_target(bv, Target.for_type("t"), limit=limit)
        assert len(found) == min(limit, 10) and len({function.start for function in found}) == len(found)
    duplicates = bv.add_function(0x420000, "dup")
    bv.type_refs["d"] = [duplicates] * 50
    assert adapter.functions_for_target(bv, Target.for_field("d", "x")) == [duplicates]


def test_functions_for_targets_dedupes_and_caps_the_queries():
    bv, func, _ = socket_view()
    other = bv.add_function(0x403000, "other")
    for index in range(10):
        bv.type_refs[f"t{index}"] = [other]
    queries, consumed = [], [0]
    _counting_references(bv, queries, consumed)
    targets = ([Target.for_type(f"t{index}") for index in range(10)]
               + [Target.for_field("t0", "x"), Target.for_field("*", "port"),
                  Target.for_constant(0x401010, 1, 2), Target.for_constant(0x401010, 2, 2)])
    assert adapter.functions_for_targets(bv, targets, [func, None, func], max_queries=3) == [func, other]
    assert queries == ["t0", "t1", "t2"]
    queries.clear()
    assert adapter.functions_for_targets(bv, targets, [func]) == [func, other]
    assert queries == [f"t{index}" for index in range(10)]  # "t0.x" reuses the "t0" query; "*" is never queried
    queries.clear()
    assert adapter.functions_for_targets(bv, targets, [func], limit=1) == [func]
    assert queries == []  # the limit was reached before any query
    assert adapter.functions_for_targets(bv, [Target.for_constant(0x401010, 1, 2)]) == [func]


def test_type_exists():
    bv, _, _ = socket_view()
    assert adapter.type_exists(bv, "in_port_t") and not adapter.type_exists(bv, "missing_t")

    def fail(name):
        raise RuntimeError("no types")

    bv.get_type_by_name = fail
    assert adapter.type_exists(bv, "in_port_t") is False


def test_refresh_functions():
    bv, func, _ = socket_view()
    second = bv.add_function(0x403000, "second")
    failing = bv.add_function(0x404000, "failing")
    failing.reanalyze_error = RuntimeError("locked")
    nameless = bv.add_function(0x405000, "nameless")
    nameless._start = RuntimeError("deleted")
    assert adapter.refresh_functions([func, None, func, second, failing, nameless]) == 2
    assert (func.reanalyze_count, second.reanalyze_count) == (1, 1)
    assert any("could not refresh" in text for text in logged("debug"))
    assert adapter.refresh_functions([func, second], limit=1) == 1


def test_describe_address():
    data = bytes.fromhex("020001bb0a000005") + bytes(8)
    bv = bn.BinaryView(data, start=0x404000)
    lines = adapter.describe_address(bv, 0x404000)
    assert lines[1] == "sockaddr_in (16-bit family): AF_INET (2), port 443, address 10.0.0.5"
    assert adapter.describe_address(bv, 0x500000) == ["No readable bytes at 0x500000."]
    big = bn.BinaryView(bytes.fromhex("000201bb0a000005"), start=0, endianness=bn.Endianness.BigEndian)
    assert "port 443" in adapter.describe_address(big, 0)[1]
    broken = bn.BinaryView(data, start=0, endianness=RuntimeError("closed"), platform=bn.Platform(RuntimeError("x")))
    assert "port 443" in adapter.describe_address(broken, 0)[1]


# --------------------------------------------------------------------------- INADDR_ANY


def s_addr_field(h, t, deref=False):
    sin_addr = field(h, var(h, "addr", t.sockaddr_in), 4, 2, t.in_addr, size=4)
    return field(h, sin_addr, 0, 0, t.in_addr_t, size=4)


def test_zero_stored_to_an_address_field_is_inaddr_any():
    bv, func, t = socket_view()
    h = func.hlil
    zero = const(h, 0, 4)
    bn.HighLevelILAssign(h, s_addr_field(h, t), zero)
    assert render_text(zero) == "htonl(INADDR_ANY)"
    compared = const(h, 0, 4)
    bn.HighLevelILCmpE(h, bn.HighLevelILZx(h, s_addr_field(h, t), size=4), compared)
    assert render_text(compared) == "htonl(INADDR_ANY)"
    typed = const(h, 0, 4, expr_type=t.in_addr_t)
    bn.HighLevelILAdd(h, var(h, "x", bn.IntegerType(4)), typed)
    assert render_text(typed) == "htonl(INADDR_ANY)"


def test_zero_fast_path_stays_for_everything_else():
    bv, func, t = socket_view()
    h = func.hlil
    plain = const(h, 0, 4)
    bn.HighLevelILAdd(h, var(h, "x", bn.IntegerType(4)), plain)
    assert render_text(plain) is None
    port_zero = const(h, 0, 2)
    bn.HighLevelILAssign(h, field(h, var(h, "addr", t.sockaddr_in), 2, 1, t.in_port_t, size=2), port_zero)
    assert render_text(port_zero) is None  # 2-byte zeros never get a context
    to_variable = const(h, 0, 4)
    bn.HighLevelILAssign(h, var(h, "a", t.in_addr_t), to_variable)
    assert render_text(to_variable) is None  # not a field: the fast path skips it
    orphan = const(h, 0, 4)
    assert render_text(orphan) is None
    other_typedef = const(h, 0, 4, expr_type=bv.define_named_type("DWORD", bn.IntegerType(4)))
    bn.HighLevelILAdd(h, var(h, "y", bn.IntegerType(4)), other_typedef)
    assert render_text(other_typedef) is None
    assert adapter.view_key(bv) not in adapter.REGISTRY  # none of them read the marks


def test_zero_pre_check_reads_little():
    bv, func, t = socket_view()
    h = func.hlil

    class BadName(bn.NamedTypeReferenceType):
        @property
        def name(self):
            raise RuntimeError("no name")

    weird = BadName(bn.NamedTypeReferenceClass.TypedefNamedTypeClass, "id:x", "x", 4)
    zero = const(h, 0, 4)
    assert not adapter._zero_may_render(zero, weird, 4)
    assert not adapter._zero_may_render(zero, bn.IntegerType(4), 2)
    cast = const(h, 0, 4)
    bn.HighLevelILAssign(h, s_addr_field(h, t), bn.HighLevelILZx(h, cast, size=4))
    assert adapter._zero_may_render(cast, cast.expr_type, 4)
    left = const(h, 0, 4)
    bn.HighLevelILCmpNe(h, left, s_addr_field(h, t))
    assert adapter._zero_may_render(left, left.expr_type, 4)
    assert render_text(left) == "htonl(INADDR_ANY)"


def test_ip_helper_rows_render():
    bv, func, t = socket_view(platform="windows-x86_64")
    h = func.hlil
    row = bn.StructureType([
        bn.StructureMember(bn.IntegerType(4), "dwState", 0),
        bn.StructureMember(bn.IntegerType(4), "dwLocalAddr", 4),
        bn.StructureMember(bn.IntegerType(4), "dwLocalPort", 8),
        bn.StructureMember(bn.IntegerType(4), "dwRemoteAddr", 12),
        bn.StructureMember(bn.IntegerType(4), "dwRemotePort", 16),
    ])
    tag = bv.define_named_type("_MIB_TCPROW_LH", row)
    typedef = bv.define_named_type("MIB_TCPROW", tag)
    port = const(h, 0x5C11, 4)
    bn.HighLevelILAssign(h, field(h, var(h, "row", typedef), 16, 4, None, size=4), port)
    assert render_text(port) == "htons(4444)"
    address = const(h, 0x0500000A, 4)
    bn.HighLevelILAssign(h, field(h, var(h, "row", typedef), 12, 3, None, size=4), address)
    assert render_text(address) == 'inet_addr("10.0.0.5")'
    ipaddr = bv.define_named_type("IPAddr", bn.IntegerType(4))
    destination = const(h, 0x0100007F, 4, expr_type=ipaddr)
    bn.HighLevelILAdd(h, var(h, "x", bn.IntegerType(4)), destination)
    assert render_text(destination) == 'inet_addr("127.0.0.1")'


# --------------------------------------------------------------------------- embedded socket addresses


C2 = bytes.fromhex("0200115c0a000005") + bytes(8)


def scan_view_with(data, segments=None, **kwargs):
    bv = bn.BinaryView(data, start=0x404000, **kwargs)
    if segments is not None:
        bv._segments = segments
    return bv


def test_scan_ranges_keep_readable_data_segments_only():
    bv = scan_view_with(bytes(0x100), [
        bn.Segment(0x404000, 0x40, executable=True),
        bn.Segment(0x404040, 0x40),
        bn.Segment(0x404080, 0x40, data_length=0x10),
        bn.Segment(0x4040C0, 0x40, readable=False),
        bn.Segment(0x404100, 0x40, data_length=0),
        bn.Segment(0x404040, 0x40),  # listed twice
    ])
    assert adapter.scan_ranges(bv) == [(0x404040, 0x404080), (0x404080, 0x404090)]


def test_scan_ranges_tolerate_broken_segments():
    class Broken:
        @property
        def readable(self):
            raise RuntimeError("gone")

    class Odd:
        readable, executable, start, end, data_length = True, False, -1, 5, 5

    bv = scan_view_with(bytes(16), [Broken(), Odd(), bn.Segment(0x404000, 16)])
    assert adapter.scan_ranges(bv) == [(0x404000, 0x404010)]
    bv._segments = RuntimeError("no segments")
    assert adapter.scan_ranges(bv) == []
    assert any("could not list the segments" in text for text in logged("warn"))


def test_scan_view_finds_structures_across_chunks():
    data = bytes(30) + C2 + bytes(7) + C2 + bytes(40)
    bv = scan_view_with(data, platform=bn.Platform("linux-x86_64"))
    progress = []
    status = {}
    found = adapter.scan_view(bv, chunk=32, on_progress=lambda done, total: progress.append((done, total)),
                              status=status)
    assert [(item.address, item.sockaddr.port) for item in found] == [(0x404000 + 30, 4444), (0x404000 + 53, 4444)]
    assert progress[-1] == (len(data), len(data)) and len(progress) == 4
    assert status == {"scanned": len(data)}


def test_scan_view_limit_cancel_and_read_errors():
    data = (C2 + bytes(4)) * 5
    bv = scan_view_with(data)
    status = {}
    found = adapter.scan_view(bv, limit=2, status=status)
    assert len(found) == 2 and status["truncated"] and "cancelled" not in status
    status = {}
    assert len(adapter.scan_view(bv, limit=5, chunk=20, status=status)) == 5 and "truncated" not in status
    status = {}
    assert adapter.scan_view(bv, stop=lambda: True, status=status) == []
    assert status == {"truncated": True, "cancelled": True, "scanned": 0}
    bv.read_error = RuntimeError("unreadable")
    assert adapter.scan_view(bv) == []
    assert any("could not read" in text and "not scanned" in text for text in logged("warn"))
    with pytest.raises(ValueError):
        adapter.scan_view(bv, chunk=0)


def test_scan_view_follows_the_target_byte_order_and_os():
    big = bytes.fromhex("0002115c0a000005") + bytes(8)
    bv = scan_view_with(bytes(3) + big, endianness=bn.Endianness.BigEndian,
                        platform=bn.Platform("linux-mips", bn.Architecture("mips32", bn.Endianness.BigEndian)))
    assert [item.address for item in adapter.scan_view(bv)] == [0x404003]
    bsd = bytes.fromhex("100201bbc0a80101") + bytes(8)
    assert [item.sockaddr.port for item in adapter.scan_view(scan_view_with(bsd, platform=bn.Platform("freebsd-x86_64")))] == [443]

    class NoPlatform(bn.BinaryView):
        @property
        def platform(self):
            raise RuntimeError("no platform")

        @property
        def endianness(self):
            raise RuntimeError("no endianness")

    bv = NoPlatform(bsd, start=0x404000)
    assert [item.sockaddr.port for item in adapter.scan_view(bv)] == [443]  # unknown system: every layout


def test_scan_view_reports_unread_bytes_as_not_scanned():
    data = C2 * 4
    bv = scan_view_with(data)
    bv.read_error = RuntimeError("unreadable")
    status = {}
    progress = []
    assert adapter.scan_view(bv, status=status, on_progress=lambda done, total: progress.append((done, total))) == []
    assert status == {"scanned": 0, "unread": 64}
    assert progress[-1] == (64, 64)
    assert any("could not read" in text and "not scanned" in text for text in logged("warn"))


def test_scan_view_detects_a_short_read():
    # the segment claims 64 file-backed bytes but the view returns only 32
    data = C2 * 2
    bv = scan_view_with(data, [bn.Segment(0x404000, 64)], platform=bn.Platform("linux-x86_64"))
    status = {}
    found = adapter.scan_view(bv, status=status)
    assert [item.address for item in found] == [0x404000, 0x404010]
    assert status == {"scanned": 32, "unread": 32}
    assert any("short read" in text and "not scanned" in text for text in logged("warn"))
    status = {}
    assert len(adapter.scan_view(bv, chunk=16, status=status)) == 2
    assert status == {"scanned": 32, "unread": 32}


def test_scan_view_counts_only_the_bytes_scanned_before_the_limit():
    data = (C2 + bytes(4)) * 5
    bv = scan_view_with(data)
    status = {}
    assert len(adapter.scan_view(bv, limit=2, status=status)) == 2
    assert status == {"truncated": True, "scanned": 40}  # the third structure starts at offset 40
    status = {}
    assert adapter.scan_view(bv, limit=0, status=status) == []
    assert status == {"truncated": True, "scanned": 0}


def test_scan_view_scans_overlapping_segments_once():
    data = bytes(0x30) + C2 + bytes(0x40)
    bv = scan_view_with(data, [bn.Segment(0x404000, 0x40), bn.Segment(0x404020, 0x60)],
                        platform=bn.Platform("linux-x86_64"))
    assert adapter.scan_ranges(bv) == [(0x404000, 0x404080)]
    status = {}
    found = adapter.scan_view(bv, chunk=0x18, status=status)
    assert [item.address for item in found] == [0x404030]
    assert status == {"scanned": 0x80}
