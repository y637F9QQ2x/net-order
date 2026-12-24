from __future__ import annotations

import json

import binaryninja as bn
import pytest

from net_order import bn_adapter as adapter
from net_order import plugin
from net_order.core import KIND_ORDER, Kind, MarkSet, Target
from net_order.core.config import KEY_BUILTIN_RULES
from netviews import const, field, socket_view, var


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    plugin._register_settings()
    bv, func, t = socket_view()
    return bv, func, t


def statement_with_port(func, t, value=0xBB01, address=0x401010):
    h = func.hlil
    c = const(h, value, 2, address)
    dest = field(h, var(h, "addr", t.sockaddr_in), 2, 1, t.in_port_t, size=2)
    return bn.HighLevelILAssign(h, dest, c, address=address)


def stored(bv):
    return adapter.load_marks(bv)


def logged(level):
    return [text for lvl, text, _ in bn.LOG if lvl == level]


# --------------------------------------------------------------------------- helpers


def test_choice_labels_are_latin1_and_bounded():
    assert plugin._choice_label("field sockaddr_in.sin_port") == "field sockaddr_in.sin_port"
    assert plugin._choice_label("type \u4e2d\u6587_t") == "type ??_t"
    long = plugin._choice_label("x" * 500)
    assert len(long) == 120 and long.endswith("...")


def test_index_validation():
    assert plugin._index(1, 2) == 1
    for bad in (-1, 2, True, None, "1"):
        with pytest.raises(plugin.ParseError):
            plugin._index(bad, 2)


def test_validity_checks():
    bv, func, _ = socket_view()
    assert plugin._valid_view(bv) and not plugin._valid_view(None)
    assert plugin._valid_instruction(bv, object()) and not plugin._valid_instruction(bv, None)
    assert not plugin._valid_instruction(None, object())
    assert plugin._valid_address(bv, 0x401000) and not plugin._valid_address(bv, None)
    assert not plugin._valid_address(bv, True) and not plugin._valid_address(None, 0)


def test_safe_wrapper_reports_failures():
    def broken(bv):
        raise RuntimeError("kaputt")

    assert plugin._safe(broken)(None) is None
    assert any("broken failed" in text and "kaputt" in text for text in logged("error"))
    bn.UI_ENABLED = True
    plugin._safe(broken)(None)
    assert bn.MESSAGES and bn.MESSAGES[-1][3] == bn.MessageBoxIcon.ErrorIcon


# --------------------------------------------------------------------------- mark at cursor


def test_mark_at_cursor(env):
    bv, func, t = env
    user = bv.add_function(0x403000, "user")
    bv.type_refs["sockaddr_in"] = [func, user]
    statement = statement_with_port(func, t)
    bn.queue_response("form", [0, KIND_ORDER.index(Kind.HOST)])
    target, kind = plugin.cmd_mark_at_cursor(bv, statement)
    assert target == Target.for_field("sockaddr_in", "sin_port", 2) and kind is Kind.HOST
    assert stored(bv).kind_for(target) is Kind.HOST
    assert func.reanalyze_count == 1 and user.reanalyze_count == 1
    title, prompts, choices, defaults = bn.PROMPTS[-1][1]
    assert title == "Network Order: mark"
    assert choices[0] == ["field sockaddr_in.sin_port", "type in_port_t", "constant 0xbb01 at 0x401010"]
    assert defaults == [0, KIND_ORDER.index(Kind.PORT)]
    assert any("marked field sockaddr_in.sin_port as host" in text for text in logged("info"))


def test_mark_at_cursor_defaults_to_the_existing_kind(env):
    bv, func, t = env
    adapter.update_marks(bv, lambda marks: marks.with_mark(Target.for_field("sockaddr_in", "sin_port"), Kind.NET16))
    bn.queue_response("form", None)
    assert plugin.cmd_mark_at_cursor(bv, statement_with_port(func, t)) is None
    assert bn.PROMPTS[-1][1][3] == [0, KIND_ORDER.index(Kind.NET16)]


def test_mark_a_constant_at_cursor(env):
    bv, func, t = env
    statement = statement_with_port(func, t)
    bn.queue_response("form", [2, KIND_ORDER.index(Kind.PORT)])
    target, kind = plugin.cmd_mark_at_cursor(bv, statement)
    assert target.scope == "address" and stored(bv).address_kind(0x401010, 0xBB01) is Kind.PORT
    assert adapter.REGISTRY.any_addresses()


def test_mark_at_cursor_without_targets(env):
    bv, func, _ = env
    h = func.hlil
    empty = bn.HighLevelILAssign(h, var(h, "x", bn.IntegerType(8)), const(h, 1, 1))
    assert plugin.cmd_mark_at_cursor(bv, empty) is None
    assert any("Nothing to mark" in text for text in logged("info"))
    bn.UI_ENABLED = True
    plugin.cmd_mark_at_cursor(bv, empty)
    assert bn.MESSAGES[-1][3] == bn.MessageBoxIcon.InformationIcon


def test_mark_at_cursor_rejects_bad_answers(env):
    bv, func, t = env
    bn.queue_response("form", [7, 0])
    assert plugin.cmd_mark_at_cursor(bv, statement_with_port(func, t)) is None
    bn.queue_response("form", [0, 99])
    assert plugin.cmd_mark_at_cursor(bv, statement_with_port(func, t)) is None
    assert len([text for text in logged("error") if text.startswith("Cannot mark")]) == 2
    assert stored(bv) == MarkSet()


# --------------------------------------------------------------------------- unmark at cursor


def test_unmark_at_cursor_single(env):
    bv, func, t = env
    statement = statement_with_port(func, t)
    target = Target.for_field("sockaddr_in", "sin_port", 2)
    adapter.update_marks(bv, lambda marks: marks.with_mark(target, Kind.HOST))
    assert plugin.cmd_unmark_at_cursor(bv, statement) == target
    assert stored(bv) == MarkSet() and not bn.PROMPTS
    assert func.reanalyze_count == 1


def test_unmark_at_cursor_several(env):
    bv, func, t = env
    statement = statement_with_port(func, t)
    adapter.update_marks(bv, lambda marks: marks.with_mark(Target.for_field("sockaddr_in", "sin_port"), Kind.HOST)
                         .with_mark(Target.for_constant(0x401010, 0xBB01, 2), Kind.NET16))
    bn.queue_response("choice", None)
    assert plugin.cmd_unmark_at_cursor(bv, statement) is None
    assert bn.PROMPTS[-1][1][2] == ["field sockaddr_in.sin_port -> host", "constant 0xbb01 at 0x401010 -> net16"]
    bn.queue_response("choice", 5)
    assert plugin.cmd_unmark_at_cursor(bv, statement) is None
    assert any(text.startswith("Cannot unmark") for text in logged("error"))
    bn.queue_response("choice", 1)
    removed = plugin.cmd_unmark_at_cursor(bv, statement)
    assert removed.scope == "address" and len(stored(bv)) == 1


def test_unmark_at_cursor_with_nothing_marked(env):
    bv, func, t = env
    assert plugin.cmd_unmark_at_cursor(bv, statement_with_port(func, t)) is None
    assert any("Nothing on this line is marked" in text for text in logged("info"))


# --------------------------------------------------------------------------- mark by name, unmark


def test_mark_by_name(env):
    bv, func, _ = env
    user = bv.add_function(0x403000, "user")
    bv.type_refs["my_conf"] = [user]
    bn.queue_response("form", ["struct my_conf.c2_port", KIND_ORDER.index(Kind.PORT)])
    target, kind = plugin.cmd_mark_by_name(bv)
    assert target == Target.for_field("my_conf", "c2_port") and kind is Kind.PORT
    assert stored(bv).kind_for(target) is Kind.PORT and user.reanalyze_count == 1
    bn.queue_response("form", ["my_ip_t", KIND_ORDER.index(Kind.IPV4)])
    assert plugin.cmd_mark_by_name(bv)[0] == Target.for_type("my_ip_t")
    assert len(stored(bv)) == 2


def test_mark_by_name_rejects_bad_input(env):
    bv, _, _ = env
    for answer in (["a.b.c", 0], ["", 0], [None, 0], ["ok_t", 42]):
        bn.queue_response("form", answer)
        assert plugin.cmd_mark_by_name(bv) is None
    assert len([text for text in logged("error") if text.startswith("Cannot mark")]) == 4
    bn.queue_response("form", None)
    assert plugin.cmd_mark_by_name(bv) is None
    assert stored(bv) == MarkSet()


def test_mark_by_name_resolves_dotted_type_names(env):
    bv, _, _ = env
    bv.define_named_type("main.Port", bn.IntegerType(2))
    bv.define_named_type("main.Config", bn.StructureType([bn.StructureMember(bn.IntegerType(2), "c2_port", 0)]))
    bn.queue_response("form", ["main.Port", KIND_ORDER.index(Kind.PORT)])
    target, kind = plugin.cmd_mark_by_name(bv)
    assert target == Target.for_type("main.Port") and kind is Kind.PORT
    assert stored(bv).kind_for(Target.for_type("main.Port")) is Kind.PORT
    bn.queue_response("form", ["struct main.Config.c2_port", KIND_ORDER.index(Kind.PORT)])
    assert plugin.cmd_mark_by_name(bv)[0] == Target.for_field("main.Config", "c2_port")
    bn.queue_response("form", ["other.Port", KIND_ORDER.index(Kind.PORT)])
    assert plugin.cmd_mark_by_name(bv)[0] == Target.for_field("other", "Port")  # not a type: a field, as before
    bn.queue_response("form", ["other.Config.c2_port", 0])
    assert plugin.cmd_mark_by_name(bv) is None
    assert any(text.startswith("Cannot mark") for text in logged("error"))
    assert len(stored(bv)) == 3


def test_unmark(env):
    bv, _, _ = env
    assert plugin.cmd_unmark(bv) is None
    assert any("This binary has no marks" in text for text in logged("info"))
    adapter.update_marks(bv, lambda marks: marks.with_mark(Target.for_type("a_t"), Kind.PORT)
                         .with_mark(Target.for_type("b_t"), Kind.IPV4))
    bn.queue_response("choice", None)
    assert plugin.cmd_unmark(bv) is None
    bn.queue_response("choice", -1)
    assert plugin.cmd_unmark(bv) is None
    bn.queue_response("choice", 1)
    assert plugin.cmd_unmark(bv) == Target.for_type("b_t")
    assert stored(bv).entries() == [(Target.for_type("a_t"), Kind.PORT)]
    assert bn.PROMPTS[-1][1][2] == ["type a_t -> port", "type b_t -> ipv4"]


# --------------------------------------------------------------------------- reports


def test_show_rules(env):
    bv, _, _ = env
    report = plugin.cmd_show_rules(bv)
    assert "No marks in this binary" in report and "sockaddr\\_in\\.sin\\_port" in report
    assert not bv.reports and any("# Network Order" in text for text in logged("info"))
    bn.UI_ENABLED = True
    bn.Settings.values[KEY_BUILTIN_RULES] = False
    report = plugin.cmd_show_rules(bv)
    assert "Built-in rules are switched off" in report
    assert bv.reports[-1][0] == "Network Order: rules and marks"


def test_decode_at_address(env):
    data = bytes.fromhex("020001bb0a000005") + bytes(8)
    bv = bn.BinaryView(data, start=0x404000)
    lines = plugin.cmd_decode_at_address(bv, 0x404000)
    assert "port 443" in lines[1] and not bv.reports
    assert any("address 10.0.0.5" in text for text in logged("info"))
    bn.UI_ENABLED = True
    plugin.cmd_decode_at_address(bv, 0x404002)
    title, markdown, plain = bv.reports[-1]
    assert title == "Network Order: data at 0x404002"
    assert markdown.startswith("# Network\\-order data at 0x404002") and "port (2 bytes): 443" in plain


# --------------------------------------------------------------------------- clear


def test_clear_marks_without_ui(env):
    bv, func, _ = env
    assert plugin.cmd_clear_marks(bv) == 0
    bv.type_refs["in_port_t"] = [func]
    adapter.update_marks(bv, lambda marks: marks.with_mark(Target.for_type("in_port_t"), Kind.HOST)
                         .with_mark(Target.for_constant(0x401010, 1, 2), Kind.PORT))
    assert plugin.cmd_clear_marks(bv) == 2
    assert stored(bv) == MarkSet() and adapter.MARKS_KEY not in bv.metadata
    assert func.reanalyze_count == 1  # referenced by both marks, refreshed once
    assert not bn.MESSAGES


def test_clear_marks_asks_in_the_ui(env):
    bv, _, _ = env
    bn.UI_ENABLED = True
    adapter.update_marks(bv, lambda marks: marks.with_mark(Target.for_type("t"), Kind.PORT))
    bn.queue_response("message_box", bn.MessageBoxButtonResult.NoButton)
    assert plugin.cmd_clear_marks(bv) == 0 and len(stored(bv)) == 1
    title, text, buttons, icon = bn.MESSAGES[-1]
    assert "Remove all 1 marks" in text and buttons == bn.MessageBoxButtonSet.YesNoButtonSet
    bn.queue_response("message_box", bn.MessageBoxButtonResult.YesButton)
    assert plugin.cmd_clear_marks(bv) == 1 and stored(bv) == MarkSet()


def test_clearing_many_marks_queries_each_structure_once(env):
    bv, func, _ = env
    functions = [func, bv.add_function(0x403000, "second"), bv.add_function(0x404000, "third")]
    bv.type_refs["s"] = [functions[index % 3] for index in range(5000)]
    document = {"version": 1,
                "fields": [{"struct": "s", "field": f"f{index}", "kind": "port"} for index in range(5000)]}
    marks = MarkSet.from_json(json.dumps(document))
    assert len(marks) == 5000
    bv.metadata[adapter.MARKS_KEY] = marks.to_json()
    queries, consumed = [], [0]
    original = bv.get_code_refs_for_type

    def counting(name, max_items=None):
        queries.append(str(name))
        for reference in original(name, max_items=max_items):
            consumed[0] += 1
            yield reference

    bv.get_code_refs_for_type = counting
    assert plugin.cmd_clear_marks(bv) == 5000
    assert queries == ["s"]
    assert consumed[0] <= adapter.MAX_REFRESH * 8
    assert [function.reanalyze_count for function in functions] == [1, 1, 1]
    assert any("removed 5000 mark(s); re-analyzing 3 function(s)" in text for text in logged("info"))
    assert stored(bv) == MarkSet()


# --------------------------------------------------------------------------- background refresh


def test_reference_queries_and_reanalysis_run_in_a_cancellable_background_task(env, monkeypatch):
    bv, func, _ = env
    bv.type_refs["s"] = [func]
    calls = []
    original = adapter.functions_for_targets

    def recording(*args, **kwargs):
        calls.append(len(bn.BackgroundTaskThread.started))
        return original(*args, **kwargs)

    monkeypatch.setattr(adapter, "functions_for_targets", recording)
    bn.queue_response("form", ["struct s.f", KIND_ORDER.index(Kind.PORT)])
    assert plugin.cmd_mark_by_name(bv)[0] == Target.for_field("s", "f")
    assert calls == [1]  # queried only from inside the started task
    (task,) = bn.BackgroundTaskThread.started
    assert isinstance(task, bn.BackgroundTaskThread) and task.can_cancel and task.finished
    assert task.progress_history[0].startswith("Network Order: finding the functions")
    assert any("(1 query)" in text for text in task.progress_history)
    assert task.progress == "Network Order: re-analyzing 1 function(s)"
    assert task.refreshed == 1 and func.reanalyze_count == 1
    assert "marked field s.f as port; re-analyzing 1 function(s)" in logged("info")


def test_a_cancelled_refresh_says_at_least(env):
    bv, func, _ = env
    functions = [func] + [bv.add_function(0x403000 + index * 0x1000, f"f{index}") for index in range(3)]
    for index, function in enumerate(functions):
        bv.type_refs[f"t{index}"] = [function]
    adapter.update_marks(bv, lambda marks: MarkSet.from_json(json.dumps(
        {"version": 1, "types": [{"name": f"t{index}", "kind": "port"} for index in range(4)]})))
    bn.BackgroundTask.cancel_after = 2  # the user cancels while the third query is due
    assert plugin.cmd_clear_marks(bv) == 4
    assert stored(bv) == MarkSet()  # the marks themselves are cleared right away
    assert [function.reanalyze_count for function in functions] == [0, 0, 0, 0]
    warnings = [text for text in logged("warn") if text.startswith("removed 4 mark(s)")]
    assert warnings == ["removed 4 mark(s); re-analyzing 0 of at least 2 affected function(s) (the task was "
                        "cancelled; any others keep the old rendering until they are re-analyzed)"]
    assert not [text for text in logged("info") if text.startswith("removed 4 mark(s)")]


def test_a_capped_refresh_says_at_least(env, monkeypatch):
    bv, func, _ = env
    functions = [func] + [bv.add_function(0x403000 + index * 0x1000, f"f{index}") for index in range(4)]
    bv.type_refs["wide"] = functions
    original = adapter.functions_for_targets
    monkeypatch.setattr(adapter, "functions_for_targets", lambda *args, **kwargs: original(*args, limit=3, **kwargs))
    bn.queue_response("form", ["wide", KIND_ORDER.index(Kind.PORT)])
    plugin.cmd_mark_by_name(bv)
    assert sum(function.reanalyze_count for function in functions) == 3
    assert any(text.startswith("marked type wide as port; re-analyzing 3 of at least 3 affected function(s) (a limit "
                               "was reached") for text in logged("warn"))


def test_a_failing_refresh_is_logged_and_keeps_the_marks(env, monkeypatch):
    bv, _, _ = env

    def explode(*args, **kwargs):
        raise RuntimeError("view closed")

    monkeypatch.setattr(adapter, "refresh_functions", explode)
    bn.queue_response("form", ["my_ip_t", KIND_ORDER.index(Kind.IPV4)])
    assert plugin.cmd_mark_by_name(bv)[0] == Target.for_type("my_ip_t")
    assert stored(bv).kind_for(Target.for_type("my_ip_t")) is Kind.IPV4
    errors = [text for text in logged("error") if "re-analyzing the affected functions failed" in text]
    assert len(errors) == 1 and "view closed" in errors[0]
    assert bn.BackgroundTaskThread.started[0].finished


def test_a_rejected_mark_starts_no_background_task(env, monkeypatch):
    bv, _, _ = env

    def refuse(_bv, _change):
        raise plugin.ParseError("too many marks")

    monkeypatch.setattr(adapter, "update_marks", refuse)
    bn.queue_response("form", ["my_ip_t", KIND_ORDER.index(Kind.IPV4)])
    assert plugin.cmd_mark_by_name(bv) is None
    assert bn.BackgroundTaskThread.started == []
    assert any("too many marks" in text for text in logged("error"))


# --------------------------------------------------------------------------- registration


def test_register_is_idempotent_and_complete(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    assert plugin.register() is True
    assert plugin.register() is False
    assert [command.name for command in bn.PluginCommand.registered] == [entry[1] for entry in plugin.COMMANDS]
    kinds = {command.name: command.kind for command in bn.PluginCommand.registered}
    assert kinds["Network Order\\Mark at cursor..."] == "instruction"
    assert kinds["Network Order\\Decode network-order data at address"] == "address"
    assert bn.Settings.rejected == [] and set(bn.Settings.schema) == {key for key, _ in plugin.SETTINGS}
    assert len(bn.ConstantRenderer._registered_renderers) == 1
    assert bn.BinaryViewType.finalized_callbacks == [adapter.on_view_ready]
    assert bn.BinaryViewType.initial_analysis_callbacks == [adapter.on_view_ready]


def test_register_survives_optional_failures(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)

    def fail(*args, **kwargs):
        raise RuntimeError("unavailable")

    monkeypatch.setattr(bn.Settings, "register_group", fail)
    monkeypatch.setattr(adapter, "register_renderer", fail)
    monkeypatch.setattr(bn.BinaryViewType, "add_binaryview_finalized_event", staticmethod(fail))
    assert plugin.register() is True
    assert len(bn.PluginCommand.registered) == len(plugin.COMMANDS)
    warnings = logged("warn")
    assert any("settings unavailable" in text for text in warnings)
    assert any("constant rendering unavailable" in text for text in warnings)
    assert any("load on first use" in text for text in warnings)


def test_rejected_settings_are_logged(monkeypatch):
    monkeypatch.setattr(bn.Settings, "register_setting", lambda self, key, properties: False)
    plugin._register_settings()
    assert len([text for text in logged("warn") if text.startswith("could not register setting")]) == 3


def test_registering_the_settings_twice_is_quiet():
    plugin._register_settings()
    key, properties = plugin.SETTINGS[0]
    assert bn.Settings().register_setting(key, json.dumps(properties)) is False  # the core refuses duplicates
    plugin._register_settings()  # a second copy of the plugin, or a reload
    assert not [text for text in logged("warn") if text.startswith("could not register setting")]
    assert bn.Settings.rejected == []
    assert set(bn.Settings.schema) == {key for key, _ in plugin.SETTINGS}


def test_settings_of_the_first_release_carry_over_when_registering(monkeypatch):
    # Binary Ninja carries values of the alias keys over by itself (modelled by the fake) ...
    bn.Settings.values.update({"netOrder.enabled": False, "netOrder.plausibility": "strict"})
    plugin._register_settings()
    options = adapter.read_options()
    assert (options.enabled, options.plausibility.value) == (False, "strict")
    # ... and the plugin copies them itself when an older copy still has the old keys registered.
    bn._reset()
    bn.Settings.honor_aliases = False
    settings = bn.Settings()
    settings.register_group("netOrder", "Network Order Constants")
    for key, properties in plugin.SETTINGS:
        legacy = properties["aliases"][0]
        old = {name: value for name, value in properties.items() if name != "aliases"}
        assert settings.register_setting(legacy, json.dumps(old))
    bn.Settings.values["netOrder.builtinRules"] = False
    plugin._register_settings()
    assert adapter.read_options().builtin_rules is False
    assert "settings carried over from netOrder.*: net_order.builtinRules" in logged("info")
    plugin._register_settings()  # a reload: nothing more to carry over, nothing logged again
    assert logged("info").count("settings carried over from netOrder.*: net_order.builtinRules") == 1


def test_registered_actions_are_wrapped(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    plugin.register()
    commands = {command.name: command for command in bn.PluginCommand.registered}
    show = commands["Network Order\\Show rules and marks"]
    bn.UI_ENABLED = True
    assert show.action(None) is None  # failure logged, not raised
    assert any("cmd_show_rules failed" in text for text in logged("error"))
    bv, func, t = socket_view()
    assert "Network Order" in show.action(bv)


def test_find_sockaddrs_command(env):
    bv, func, t = env
    data = bytes(5) + bytes.fromhex("0200115c0a000005") + bytes(8 + 11)
    bv = bn.BinaryView(data, start=0x404000)
    task = plugin.cmd_find_sockaddrs(bv)
    assert task.finished and task.can_cancel
    assert task.lines == [
        "Found 1 embedded socket address(es) in 32 byte(s) of readable non-code segments.",
        "0x404005: sockaddr_in (16-bit family): AF_INET (2), port 4444, address 10.0.0.5",
    ]
    assert any("0x404005: sockaddr_in" in text for text in logged("info"))
    assert bv.reports == []  # headless: the log only
    assert task.progress_history[-1].endswith("(100%)")
    bn.UI_ENABLED = True
    plugin.cmd_find_sockaddrs(bv)
    title, markdown, plain = bv.reports[-1]
    assert title == "Network Order: embedded socket addresses"
    assert "# Embedded socket addresses" in markdown and "port 4444" in plain


def test_find_sockaddrs_reports_cancellation_and_failures(env, monkeypatch):
    bv, func, t = env
    bn.BackgroundTask.cancel_after = 0
    task = plugin.cmd_find_sockaddrs(bn.BinaryView(bytes(64), start=0x404000))
    bn.BackgroundTask.cancel_after = None
    assert task.lines[0].startswith("Found at least 0 ") and "cancelled" in task.lines[0]
    assert any("cancelled" in text for text in logged("warn"))
    empty = plugin.cmd_find_sockaddrs(bn.BinaryView(b"", start=0x404000))
    assert empty.lines == ["Found 0 embedded socket address(es) in 0 byte(s) of readable non-code segments."]
    assert empty._scanned(0, 0) is None and empty.progress.endswith("(100%)")

    def broken(*args, **kwargs):
        raise RuntimeError("scan exploded")

    monkeypatch.setattr(adapter, "scan_view", broken)
    failed = plugin.cmd_find_sockaddrs(bv)
    assert failed.lines is None and failed.finished
    assert any("scanning for socket addresses failed" in text and "scan exploded" in text for text in logged("error"))


def test_find_sockaddrs_reports_unread_bytes(env):
    bv = bn.BinaryView(bytes.fromhex("0200115c0a000005") * 8, start=0x404000)
    bv.read_error = RuntimeError("unreadable")
    task = plugin.cmd_find_sockaddrs(bv)
    assert task.lines == ["Found at least 0 embedded socket address(es) in 0 byte(s) of readable non-code segments. "
                          "64 byte(s) could not be read and were not scanned."]
    assert any("64 byte(s) could not be read" in text for text in logged("warn"))
