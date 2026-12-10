"""Adapter behavior that the real Binary Ninja API forces on us, and failure handling around marks."""

from __future__ import annotations

import binaryninja as bn
import pytest

from net_order import bn_adapter as adapter
from net_order import plugin
from net_order.core import Kind, MarkSet, Target
from net_order.core import marks as core_marks
from netviews import U16, U32, const, field, socket_view, var


def render_text(instr, value=None, precedence=1):
    tokens = bn.HighLevelILTokenEmitter()
    value = instr.constant if value is None else value
    ok = adapter.render_constant(instr, instr.expr_type, value, tokens, precedence)
    return tokens.text if ok else None


def assign_to_field(h, struct_type, offset, size, value, member_index=None, address=0x401010):
    c = const(h, value, size, address)
    bn.HighLevelILAssign(h, field(h, var(h, "addr", struct_type), offset, member_index, None, size=size), c,
                         address=address)
    return c


def sockaddr_in6(bv, t):
    return bv.define_named_type("sockaddr_in6", bn.StructureType([
        bn.StructureMember(U16, "sin6_family", 0),
        bn.StructureMember(t.in_port_t, "sin6_port", 2),
        bn.StructureMember(U32, "sin6_flowinfo", 4),
        bn.StructureMember(t.in6_addr, "sin6_addr", 8),
        bn.StructureMember(U32, "sin6_scope_id", 24),
    ]))


# --------------------------------------------------------------------------- member_at_offset returns the
# member that *contains* an offset (real core behavior, mirrored by the fake)


def test_fake_member_lookup_matches_the_real_core():
    _, _, t = socket_view()
    assert t.sockaddr_in_struct.member_at_offset(3).name == "sin_port"  # inside sin_port, as the real core
    with pytest.raises(ValueError):
        t.sockaddr_in_struct.member_at_offset(16)


def test_an_access_straddling_two_members_is_not_a_field_access():
    bv, func, t = socket_view()
    h = func.hlil
    # bytes 3..4: the second byte of sin_port and the first byte of sin_addr
    straddling = assign_to_field(h, t.sockaddr_in, 3, 2, 0x0A5C)
    assert adapter.constant_context(straddling, straddling.expr_type, 2).field is None
    assert render_text(straddling) is None  # it used to show as htons(23562)
    wide = assign_to_field(h, t.sockaddr_in, 6, 4, 0x0500000A)  # bytes 6..9 run past sin_addr
    assert adapter.constant_context(wide, wide.expr_type, 4).field is None
    aligned = assign_to_field(h, t.sockaddr_in, 2, 2, 0xBB01)
    assert render_text(aligned) == "htons(443)"


def test_an_access_inside_an_ipv6_address_still_counts():
    bv, func, t = socket_view()
    h = func.hlil
    s6 = sockaddr_in6(bv, t)
    tail = assign_to_field(h, s6, 20, 4, 0x01000000)  # the last four bytes of 2001:db8::1
    context = adapter.constant_context(tail, tail.expr_type, 4)
    assert context.field.field_name == "sin6_addr" and context.field.field_offset == 8
    assert render_text(tail) == "htonl(1)"
    half = assign_to_field(h, s6, 10, 2, 0xB80D)
    assert render_text(half) == "htons(0xdb8)"
    past_the_end = assign_to_field(h, s6, 22, 4, 0x01000000)  # bytes 22..25 run into sin6_scope_id
    assert adapter.constant_context(past_the_end, past_the_end.expr_type, 4).field is None
    assert render_text(past_the_end) is None


def test_mark_targets_skip_straddling_accesses():
    bv, func, t = socket_view()
    h = func.hlil
    statement = bn.HighLevelILAssign(h, field(h, var(h, "addr", t.sockaddr_in), 3, None, None, size=2),
                                     const(h, 0x0A5C, 2))
    assert [target.scope for target in adapter.targets_at(statement)] == ["address"]


# --------------------------------------------------------------------------- type lookups by name


def test_named_references_with_an_unknown_id_are_resolved_by_name():
    bv, func, t = socket_view()
    h = func.hlil
    by_name_only = bn.NamedTypeReferenceType(bn.NamedTypeReferenceClass.StructNamedTypeClass, "", "sockaddr_in", 16)
    c = assign_to_field(h, by_name_only, 2, 2, 0xBB01, member_index=1)
    assert adapter.constant_context(c, c.expr_type, 2).field.struct_names == ("sockaddr_in",)
    assert render_text(c) == "htons(443)"
    typedef = bn.NamedTypeReferenceType(bn.NamedTypeReferenceClass.TypedefNamedTypeClass, "id:stale", "my_port_t", 2)
    assert adapter.type_names(typedef, bv) == ("my_port_t", "in_port_t")


# --------------------------------------------------------------------------- the struct name a field mark uses


def test_field_marks_at_the_cursor_use_the_structure_name_itself():
    bv, func, t = socket_view()
    h = func.hlil
    statement = bn.HighLevelILAssign(h, field(h, var(h, "w", t.SOCKADDR_IN), 2, 1, t.in_port_t, size=2),
                                     const(h, 0xBB01, 2))
    targets = adapter.targets_at(statement)
    assert targets[0] == Target.for_field("sockaddr_in", "sin_port", 2)
    adapter.update_marks(bv, lambda marks: marks.with_mark(targets[0], Kind.HOST))
    assert render_text(statement.src) is None
    plain_use = assign_to_field(h, t.sockaddr_in, 2, 2, 0xBB01, member_index=1)  # spelled without the typedef
    assert render_text(plain_use) is None


def test_a_mark_under_the_windows_spelling_applies_to_the_unix_one():
    bv, func, t = socket_view()
    h = func.hlil
    adapter.update_marks(bv, lambda marks: marks.with_mark(Target.for_field("SOCKADDR_IN", "sin_port"), Kind.HOST))
    assert render_text(assign_to_field(h, t.sockaddr_in, 2, 2, 0xBB01, member_index=1)) is None


def test_all_spellings_of_a_field_are_listed_for_unmarking():
    bv, func, t = socket_view()
    h = func.hlil
    statement = bn.HighLevelILAssign(h, field(h, var(h, "w", t.SOCKADDR_IN), 2, 1, None, size=2), const(h, 0xBB01, 2))
    assert [target.label for target in adapter.targets_at(statement)] == [
        "field sockaddr_in.sin_port", "constant 0xbb01 at 0x401010"]
    assert [target.label for target in adapter.targets_at(statement, all_spellings=True)] == [
        "field SOCKADDR_IN.sin_port", "field sockaddr_in.sin_port", "field *.sin_port",
        "constant 0xbb01 at 0x401010"]


@pytest.mark.parametrize("struct_name", ["SOCKADDR_IN", "*"])
def test_unmark_at_cursor_finds_marks_under_other_spellings(monkeypatch, struct_name):
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    plugin._register_settings()
    bv, func, t = socket_view()
    h = func.hlil
    target = Target.for_field(struct_name, "sin_port")
    adapter.update_marks(bv, lambda marks: marks.with_mark(target, Kind.HOST))
    statement = bn.HighLevelILAssign(h, field(h, var(h, "a", t.sockaddr_in), 2, 1, None, size=2), const(h, 0xBB01, 2))
    assert render_text(statement.src) is None  # the mark applies here...
    removed = plugin.cmd_unmark_at_cursor(bv, statement)  # ...so it can be removed here
    assert (removed.scope, removed.struct, removed.name) == (target.scope, target.struct, target.name)
    assert adapter.load_marks(bv) == MarkSet()
    assert render_text(statement.src) == "htons(443)"


# --------------------------------------------------------------------------- marks: races and read failures


def test_a_slow_lazy_load_cannot_replace_published_marks(monkeypatch):
    bv, _, _ = socket_view()
    published = MarkSet().with_mark(Target.for_type("my_port_t"), Kind.PORT)
    original = adapter.load_marks

    def slow_load(view):
        stale = original(view)  # read before the user's command saves
        adapter.update_marks(view, lambda marks: published)  # the command saves and publishes meanwhile
        return stale

    monkeypatch.setattr(adapter, "load_marks", slow_load)
    assert adapter.marks_for(bv) == published
    assert adapter.REGISTRY.get(adapter.view_key(bv)) == published


def test_a_view_event_never_replaces_published_marks(monkeypatch):
    bv, _, _ = socket_view()
    published = MarkSet().with_mark(Target.for_type("my_port_t"), Kind.PORT)
    original = adapter.load_marks

    def slow_load(view):
        stale = original(view)
        adapter.update_marks(view, lambda marks: published)  # a command publishes during the event
        return stale

    monkeypatch.setattr(adapter, "load_marks", slow_load)
    adapter.on_view_ready(bv)
    assert adapter.REGISTRY.get(adapter.view_key(bv)) == published
    monkeypatch.setattr(adapter, "load_marks", lambda view: pytest.fail("loaded twice"))
    adapter.on_view_ready(bv)  # the second event (analysis complete) finds the marks loaded
    assert adapter.REGISTRY.get(adapter.view_key(bv)) == published


def test_view_events_take_no_lock_while_calling_binary_ninja(monkeypatch):
    bv, _, _ = socket_view()

    class ForbiddenLock:
        def __enter__(self):
            raise AssertionError("on_view_ready must not wait for a command")

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr(adapter, "_MARKS_LOCK", ForbiddenLock())
    adapter.on_view_ready(bv)
    assert adapter.view_key(bv) in adapter.REGISTRY
    assert not [text for lvl, text, _ in bn.LOG if lvl == "warn"]


def test_a_failed_read_never_overwrites_stored_marks():
    bv, _, _ = socket_view()
    stored = MarkSet().with_mark(Target.for_type("a"), Kind.PORT).with_mark(Target.for_type("b"), Kind.IPV4)
    adapter.update_marks(bv, lambda marks: stored)
    before = dict(bv.metadata)
    bv.metadata_error = RuntimeError("database locked")
    with pytest.raises(RuntimeError, match="nothing was changed"):
        adapter.update_marks(bv, lambda marks: marks.with_mark(Target.for_type("c"), Kind.PORT))
    assert bv.metadata == before
    assert adapter.REGISTRY.get(adapter.view_key(bv)) == stored
    assert adapter.load_marks(bv) == MarkSet()  # the renderer's read path still degrades to "no marks"
    bv.metadata_error = None
    assert adapter.load_marks(bv) == stored


def test_commands_report_a_failed_read_and_keep_the_marks(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    plugin._register_settings()
    bv, _, _ = socket_view()
    adapter.update_marks(bv, lambda marks: marks.with_mark(Target.for_type("a"), Kind.PORT))
    before = dict(bv.metadata)
    bv.metadata_error = RuntimeError("database locked")
    bn.queue_response("form", ["my_port_t", 0])
    assert plugin._safe(plugin.cmd_mark_by_name)(bv) is None
    assert bv.metadata == before
    assert any("could not read the stored marks" in text for lvl, text, _ in bn.LOG if lvl == "error")


def test_the_mark_limit_is_reported_cleanly(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    plugin._register_settings()
    monkeypatch.setattr(core_marks, "MAX_MARKS", 1)
    bv, func, t = socket_view()
    adapter.update_marks(bv, lambda marks: marks.with_mark(Target.for_type("a"), Kind.PORT))
    before = dict(bv.metadata)
    bn.queue_response("form", ["my_port_t", 0])
    assert plugin.cmd_mark_by_name(bv) is None
    statement = bn.HighLevelILAssign(func.hlil, field(func.hlil, var(func.hlil, "x", t.sockaddr_in), 2, 1,
                                                      t.in_port_t, size=2), const(func.hlil, 0xBB01, 2))
    bn.queue_response("form", [0, 0])
    assert plugin.cmd_mark_at_cursor(bv, statement) is None
    errors = [text for lvl, text, _ in bn.LOG if lvl == "error"]
    assert len([text for text in errors if text.startswith("Cannot mark") and "at most 1" in text]) == 2
    assert bv.metadata == before


# --------------------------------------------------------------------------- malformed data from the API


def test_malformed_members_degrade_to_no_field():
    bv, func, _ = socket_view()
    h = func.hlil
    odd = bv.define_named_type("odd", bn.StructureType([bn.StructureMember(U16, None, 0),
                                                         bn.StructureMember(U16, "port", 2)]))
    c = assign_to_field(h, odd, 0, 2, 0xBB01, member_index=0)
    context = adapter.constant_context(c, c.expr_type, 2)
    assert context.field is None
    assert render_text(c) is None
    assert any("reading the IL around a constant failed" in text for lvl, text, _ in bn.LOG if lvl == "warn")


@pytest.mark.parametrize("value", [None, "0xbb01", 1.5, [1], 1 << 80, -(1 << 80)])
def test_render_constant_ignores_hostile_values(value):
    bv, func, t = socket_view()
    h = func.hlil
    c = assign_to_field(h, t.sockaddr_in, 2, 2, 0xBB01, member_index=1)
    tokens = bn.HighLevelILTokenEmitter()
    assert adapter.render_constant(c, c.expr_type, value, tokens, 1) is False
    assert tokens.tokens == []
