"""Adapter behavior that the real Binary Ninja API forces on us, and failure handling around marks."""

from __future__ import annotations

import binaryninja as bn
import pytest

from net_order import bn_adapter as adapter
from net_order import plugin
from net_order.core import Kind, MarkSet, ParseError, Target
from net_order.core import marks as core_marks
from netviews import U16, U32, const, field, socket_view, var, windows_in_addr

#: Stored marks this version cannot parse: a newer format, corrupt JSON, a wrong type and an oversize document.
UNPARSEABLE_MARKS = [
    '{"version": 2, "types": [{"name": "a", "kind": "port"}]}',
    "{broken",
    42,
    " " * (core_marks.MAX_JSON_LENGTH + 1),
]
UNPARSEABLE_IDS = ["newer-version", "corrupt-json", "not-a-string", "oversize"]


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


@pytest.mark.parametrize("raw", UNPARSEABLE_MARKS, ids=UNPARSEABLE_IDS)
def test_update_marks_never_overwrites_unparseable_stored_marks(raw):
    bv, _, _ = socket_view()
    bv.metadata[adapter.MARKS_KEY] = raw
    assert adapter.marks_for(bv) == MarkSet()  # the renderer's read path ignores them with a warning
    published = adapter.REGISTRY.get(adapter.view_key(bv))
    before = dict(bv.metadata)
    for change in (lambda marks: marks.with_mark(Target.for_type("c"), Kind.PORT),
                   lambda marks: marks.without(Target.for_type("a")),
                   lambda marks: MarkSet()):
        with pytest.raises(RuntimeError, match="nothing was changed"):
            adapter.update_marks(bv, change)
        assert bv.metadata == before
        assert adapter.REGISTRY.get(adapter.view_key(bv)) is published
    assert adapter.stored_marks_unreadable(bv)


def test_commands_keep_unparseable_marks(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    plugin._register_settings()
    bv, func, t = socket_view()
    raw = UNPARSEABLE_MARKS[0]
    bv.metadata[adapter.MARKS_KEY] = raw
    before = dict(bv.metadata)
    bn.queue_response("form", ["my_port_t", 0])
    assert plugin._safe(plugin.cmd_mark_by_name)(bv) is None
    statement = bn.HighLevelILAssign(func.hlil, field(func.hlil, var(func.hlil, "x", t.sockaddr_in), 2, 1,
                                                      t.in_port_t, size=2), const(func.hlil, 0xBB01, 2))
    bn.queue_response("form", [0, 0])
    assert plugin._safe(plugin.cmd_mark_at_cursor)(bv, statement) is None
    assert bv.metadata == before
    errors = [text for lvl, text, _ in bn.LOG if lvl == "error"]
    refused = [text for text in errors if "stored marks cannot be read" in text and "nothing was changed" in text]
    assert len(refused) == 2
    assert any("unsupported marks format version 2" in text for text in errors)


@pytest.mark.parametrize("raw", UNPARSEABLE_MARKS, ids=UNPARSEABLE_IDS)
def test_clear_all_discards_unparseable_marks_with_a_backup(raw):
    bv, _, _ = socket_view()
    bv.metadata[adapter.MARKS_KEY] = raw
    assert plugin.cmd_clear_marks(bv) == 0
    assert adapter.MARKS_KEY not in bv.metadata
    assert adapter.MARKS_BACKUP_KEY == adapter.MARKS_KEY + ".corrupt"
    assert bv.metadata[adapter.MARKS_KEY + ".corrupt"] == raw
    assert adapter.marks_for(bv) == MarkSet()
    assert any("discarded the unreadable stored marks" in text for lvl, text, _ in bn.LOG if lvl == "info")
    adapter.update_marks(bv, lambda marks: marks.with_mark(Target.for_type("a"), Kind.PORT))  # marking works again
    assert adapter.load_marks(bv) == MarkSet().with_mark(Target.for_type("a"), Kind.PORT)
    assert bv.metadata[adapter.MARKS_BACKUP_KEY] == raw


def test_clear_all_asks_before_discarding_unparseable_marks():
    bv, _, _ = socket_view()
    raw = "{broken"
    bv.metadata[adapter.MARKS_KEY] = raw
    bn.UI_ENABLED = True
    bn.queue_response("message_box", bn.MessageBoxButtonResult.NoButton)
    assert plugin.cmd_clear_marks(bv) == 0
    assert bv.metadata == {adapter.MARKS_KEY: raw}
    title, text, buttons, icon = bn.MESSAGES[-1]
    assert text.startswith("The stored marks cannot be read (marks are not valid JSON")
    assert "Discard them? A copy is kept under net_order.state.corrupt." in text
    assert buttons == bn.MessageBoxButtonSet.YesNoButtonSet and icon == bn.MessageBoxIcon.QuestionIcon
    bn.queue_response("message_box", bn.MessageBoxButtonResult.YesButton)
    assert plugin.cmd_clear_marks(bv) == 0
    assert bv.metadata == {adapter.MARKS_BACKUP_KEY: raw}


def test_discarding_leaves_readable_missing_or_unreachable_marks_alone():
    bv, _, _ = socket_view()
    assert adapter.stored_marks_unreadable(bv) is None
    assert adapter.discard_unreadable_marks(bv) is False
    assert plugin.cmd_clear_marks(bv) == 0
    assert any("This binary has no marks" in text for lvl, text, _ in bn.LOG if lvl == "info")
    adapter.update_marks(bv, lambda marks: marks.with_mark(Target.for_type("a"), Kind.PORT))
    before = dict(bv.metadata)
    assert adapter.stored_marks_unreadable(bv) is None
    assert adapter.discard_unreadable_marks(bv) is False
    assert bv.metadata == before
    bv.metadata[adapter.MARKS_KEY] = "{broken"
    bv.store_error = RuntimeError("read-only database")
    with pytest.raises(RuntimeError, match="read-only"):
        adapter.discard_unreadable_marks(bv)  # the copy could not be kept, so the original stays
    assert bv.metadata[adapter.MARKS_KEY] == "{broken" and adapter.MARKS_BACKUP_KEY not in bv.metadata
    bv.store_error = None
    bv.metadata_error = RuntimeError("database locked")
    with pytest.raises(RuntimeError, match="database locked"):
        adapter.stored_marks_unreadable(bv)  # a failed read is not mistaken for discardable marks
    adapter.REGISTRY.set(adapter.view_key(bv), MarkSet())
    assert plugin._safe(plugin.cmd_clear_marks)(bv) is None
    assert bv.metadata[adapter.MARKS_KEY] == "{broken"


def test_marks_too_large_to_store_are_refused_cleanly(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    plugin._register_settings()
    monkeypatch.setattr(core_marks, "MAX_JSON_LENGTH", 400)
    bv, _, _ = socket_view()
    adapter.update_marks(bv, lambda marks: marks.with_mark(Target.for_type("a"), Kind.PORT))
    published = adapter.REGISTRY.get(adapter.view_key(bv))
    before = dict(bv.metadata)
    long_field = Target.for_field("s" * 256, "f" * 256)
    with pytest.raises(ParseError, match="more than 400 characters"):
        adapter.update_marks(bv, lambda marks: marks.with_mark(long_field, Kind.PORT))
    assert bv.metadata == before
    assert adapter.REGISTRY.get(adapter.view_key(bv)) is published
    bn.queue_response("form", ["s" * 256 + "." + "f" * 256, 0])
    assert plugin.cmd_mark_by_name(bv) is None
    assert any(text.startswith("Cannot mark") and "more than 400 characters" in text
               for lvl, text, _ in bn.LOG if lvl == "error")
    assert bv.metadata == before
    assert MarkSet.from_json(bv.metadata[adapter.MARKS_KEY]) == published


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


def test_field_constants_do_not_list_all_members():
    # Real StructureType.members builds a Python object for every member on each read; the renderer runs
    # for every constant on screen, so a plain structure is resolved through member_at_offset instead.
    bv, func, _ = socket_view()
    h = func.hlil
    big_struct = bn.StructureType([bn.StructureMember(U16, f"m{index}", 2 * index) for index in range(5000)])
    big_struct.fail_members = True
    big = bv.define_named_type("big", big_struct)
    adapter.update_marks(bv, lambda marks: marks.with_mark(Target.for_field("big", "m4999"), Kind.PORT))
    c = assign_to_field(h, big, 2 * 4999, 2, 0xBB01, member_index=4999)
    assert render_text(c) == "htons(443)"
    statement = bn.HighLevelILAssign(h, field(h, var(h, "y", big), 2 * 17, 17, None, size=2), const(h, 0xBB01, 2))
    assert adapter.targets_at(statement)[0] == Target.for_field("big", "m17", 2)
    assert big_struct.members_reads == 0  # resolved without listing the members


def test_union_members_are_still_told_apart_by_index():
    bv, func, _ = socket_view(platform="windows-x86_64")
    h = func.hlil
    in_addr = windows_in_addr(bv)
    union_type = bv.get_type_by_id("id:win_in_addr").members[0].type
    assert union_type.type == bn.StructureVariant.UnionStructureType

    def s_addr_store(address):
        c = const(h, 0x0500000A, 4, address)
        s_un = field(h, var(h, "a", in_addr), 0, 0, union_type)
        bn.HighLevelILAssign(h, field(h, s_un, 0, 1, U32), c, address=address)
        return c

    assert render_text(s_addr_store(0x401010)) == 'inet_addr("10.0.0.5")'
    assert union_type.members_reads >= 1  # the index picked S_addr, not S_un_b, out of the union
    union_type.fail_members = True
    assert render_text(s_addr_store(0x401020)) is None  # without the member list S_addr cannot be chosen
    assert not [text for lvl, text, _ in bn.LOG if lvl == "warn"]


@pytest.mark.parametrize("value", [None, "0xbb01", 1.5, [1], 1 << 80, -(1 << 80)])
def test_render_constant_ignores_hostile_values(value):
    bv, func, t = socket_view()
    h = func.hlil
    c = assign_to_field(h, t.sockaddr_in, 2, 2, 0xBB01, member_index=1)
    tokens = bn.HighLevelILTokenEmitter()
    assert adapter.render_constant(c, c.expr_type, value, tokens, 1) is False
    assert tokens.tokens == []
