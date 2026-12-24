from __future__ import annotations

import json
import threading

import pytest

from net_order.core import Kind, MarkRegistry, MarkSet, ParseError, Target, parse_name_target
from net_order.core import marks as m

PORT_FIELD = Target.for_field("sockaddr_in", "sin_port", 2)
ANY_PORT = Target.for_field("*", "port")
PORT_TYPE = Target.for_type("my_port_t", 2)
CONSTANT = Target.for_constant(0x401000, 0xBB01, 2)


# --------------------------------------------------------------------------- names and targets


def test_clean_name():
    assert m.clean_name("  in_port_t ") == "in_port_t"
    assert m.clean_name("unsigned \t short") == "unsigned short"
    assert m.clean_name("ns::conf") == "ns::conf"
    assert m.clean_name("*", allow_wildcard=True) == "*"
    for bad in ("", "   ", "a\x00b", "a\u200bb", "x" * 257, None, 5):
        with pytest.raises(ParseError):
            m.clean_name(bad)
    with pytest.raises(ParseError):
        m.clean_name("*")
    assert m.clean_name("x" * 256) == "x" * 256


def test_target_constructors_and_labels():
    assert PORT_FIELD.label == "field sockaddr_in.sin_port"
    assert ANY_PORT.label == "field *.port"
    assert PORT_TYPE.label == "type my_port_t"
    assert CONSTANT.label == "constant 0xbb01 at 0x401000"
    assert Target.for_constant(0x401000, -17663, 2) == CONSTANT
    assert Target.for_constant(0x401000, 0x0500000A, 4).width == 4


def test_suggested_kinds():
    assert PORT_FIELD.suggested_kind is Kind.PORT
    assert Target.for_constant(1, 0x0500000A, 4).suggested_kind is Kind.IPV4
    assert Target.for_field("a", "b").suggested_kind is Kind.PORT


@pytest.mark.parametrize("width", [1, 8, 3, True, 2.0, None])
def test_constants_must_be_two_or_four_bytes(width):
    with pytest.raises(ParseError):
        Target.for_constant(0x401000, 1, width)


def test_target_validation():
    for bad in ((0x401000, 1 << 16, 2), (-1, 1, 2), (1 << 64, 1, 4), ("0x401000", 1, 2)):
        with pytest.raises(ParseError):
            Target.for_constant(*bad)
    with pytest.raises(ParseError):
        Target.for_field("a", "*")
    with pytest.raises(ParseError):
        Target.for_type("*")
    for width in (-1, True, 1.5):
        with pytest.raises(ParseError):
            Target.for_type("t", width)


@pytest.mark.parametrize(
    "text, expected",
    [
        ("in_port_t", Target.for_type("in_port_t")),
        ("  my  port_t ", Target.for_type("my port_t")),
        ("sockaddr_in.sin_port", Target.for_field("sockaddr_in", "sin_port")),
        ("struct sockaddr_in.sin_port", Target.for_field("sockaddr_in", "sin_port")),
        ("union u . field", Target.for_field("u", "field")),
        ("typedef be16", Target.for_type("be16")),
        ("*.port", Target.for_field("*", "port")),
        ("ns::conf.port", Target.for_field("ns::conf", "port")),
    ],
)
def test_parse_name_target(text, expected):
    assert parse_name_target(text) == expected


@pytest.mark.parametrize("text", ["", "   ", ".port", "conf.", "a.b.c", "struct ", "*", None, 3])
def test_parse_name_target_rejects(text):
    with pytest.raises(ParseError):
        parse_name_target(text)


def test_parse_name_target_with_dotted_type_names():
    is_type = {"main.Port", "main.Config"}.__contains__
    assert parse_name_target("main.Port", is_type_name=is_type) == Target.for_type("main.Port")
    assert parse_name_target("main.Config.c2_port", is_type_name=is_type) == Target.for_field("main.Config", "c2_port")
    assert parse_name_target("struct main.Config.c2_port", is_type_name=is_type) == Target.for_field(
        "main.Config", "c2_port")
    assert parse_name_target("sockaddr_in.sin_port", is_type_name=is_type) == Target.for_field(
        "sockaddr_in", "sin_port")
    assert parse_name_target("in_port_t", is_type_name=is_type) == Target.for_type("in_port_t")
    assert parse_name_target("*.port", is_type_name=is_type) == Target.for_field("*", "port")
    for text in ("in_addr.S_un.S_addr", "main.Config.", "main.Config.a.b"):
        with pytest.raises(ParseError):
            parse_name_target(text, is_type_name=is_type)
    # without the predicate every name parses exactly as before
    assert parse_name_target("main.Port") == Target.for_field("main", "Port")
    with pytest.raises(ParseError):
        parse_name_target("main.Config.c2_port")


def test_parse_name_target_predicate_failures_raise_parse_error():
    def broken(name):
        raise RuntimeError("no view")

    with pytest.raises(ParseError, match="could not look up"):
        parse_name_target("main.Port", is_type_name=broken)
    assert parse_name_target("in_port_t", is_type_name=broken) == Target.for_type("in_port_t")  # never asked
    with pytest.raises(ParseError):
        parse_name_target("main.Port", is_type_name="main.Port")


# --------------------------------------------------------------------------- mark sets


def test_empty_set():
    marks = MarkSet()
    assert len(marks) == 0 and not marks and not marks.has_addresses
    assert marks.entries() == []
    assert marks.field_kind(["sockaddr_in"], "sin_port") is None
    assert marks.type_kind(["in_port_t"]) is None
    assert marks.address_kind(1, 2) is None
    assert repr(marks) == "MarkSet(fields=0, types=0, addresses=0)"


def test_with_mark_is_copy_on_write():
    empty = MarkSet()
    one = empty.with_mark(PORT_FIELD, Kind.PORT)
    assert len(empty) == 0 and len(one) == 1
    two = one.with_mark(PORT_FIELD, Kind.HOST)
    assert one.kind_for(PORT_FIELD) is Kind.PORT and two.kind_for(PORT_FIELD) is Kind.HOST
    assert len(two) == 1
    assert one.with_mark(PORT_FIELD, "net16").kind_for(PORT_FIELD) is Kind.NET16
    with pytest.raises(ParseError):
        one.with_mark(PORT_FIELD, "bogus")


def test_lookups():
    marks = (MarkSet().with_mark(PORT_FIELD, Kind.PORT).with_mark(ANY_PORT, Kind.NET16)
             .with_mark(PORT_TYPE, Kind.BE16).with_mark(CONSTANT, Kind.IPV4))
    assert marks.field_kind(["SOCKADDR_IN", "sockaddr_in"], "sin_port") is Kind.PORT
    assert marks.field_kind(["anything"], "port") is Kind.NET16
    assert marks.field_kind(["anything"], "sin_port") is None
    assert marks.type_kind(["uint16_t", "my_port_t"]) is Kind.BE16
    assert marks.type_kind(["uint16_t"]) is None
    assert marks.address_kind(0x401000, 0xBB01) is Kind.IPV4
    assert marks.address_kind(0x401000, 0xBB02) is None
    assert marks.has_addresses
    for target in (PORT_FIELD, ANY_PORT, PORT_TYPE, CONSTANT):
        assert marks.kind_for(target) is not None
    assert marks.kind_for(Target("bogus")) is None


def test_without():
    marks = MarkSet().with_mark(PORT_FIELD, Kind.PORT).with_mark(PORT_TYPE, Kind.BE16).with_mark(CONSTANT, Kind.IPV4)
    assert marks.without(PORT_FIELD).kind_for(PORT_FIELD) is None
    assert marks.without(PORT_TYPE).kind_for(PORT_TYPE) is None
    assert not marks.without(CONSTANT).has_addresses
    assert marks.without(Target.for_type("never-marked")) == marks
    assert marks.without(Target("bogus")) == marks
    assert len(marks) == 3


def test_entries_are_sorted_by_scope():
    marks = (MarkSet().with_mark(CONSTANT, Kind.IPV4).with_mark(Target.for_type("zeta"), Kind.PORT)
             .with_mark(Target.for_field("b", "x"), Kind.PORT).with_mark(Target.for_field("a", "y"), Kind.HOST))
    entries = marks.entries()
    assert [target.scope for target, _ in entries] == ["field", "field", "type", "address"]
    assert entries[0][0].struct == "a"


def test_equality_and_hash():
    a = MarkSet().with_mark(PORT_FIELD, Kind.PORT)
    b = MarkSet().with_mark(PORT_FIELD, Kind.PORT)
    assert a == b and hash(a) == hash(b)
    assert a != MarkSet()
    assert (a == "not a mark set") is False


def test_store_rejects_unknown_scopes():
    with pytest.raises(ParseError):
        MarkSet().with_mark(Target("bogus", name="x"), Kind.PORT)


def test_mark_limit(monkeypatch):
    monkeypatch.setattr(m, "MAX_MARKS", 2)
    marks = MarkSet().with_mark(Target.for_type("a"), Kind.PORT).with_mark(Target.for_type("b"), Kind.PORT)
    with pytest.raises(ParseError):
        marks.with_mark(Target.for_type("c"), Kind.PORT)
    assert marks.with_mark(Target.for_type("a"), Kind.HOST).kind_for(Target.for_type("a")) is Kind.HOST


# --------------------------------------------------------------------------- JSON


def test_json_round_trip_and_stable_form():
    marks = (MarkSet().with_mark(PORT_FIELD, Kind.PORT).with_mark(ANY_PORT, Kind.NET16)
             .with_mark(PORT_TYPE, Kind.BE16).with_mark(CONSTANT, Kind.IPV4))
    text = marks.to_json()
    assert MarkSet.from_json(text) == marks
    assert MarkSet.from_json(text.encode("utf-8")) == marks
    document = json.loads(text)
    assert document["version"] == 1
    assert document["fields"][0] == {"field": "port", "kind": "net16", "struct": "*"}
    assert document["addresses"] == [{"address": 0x401000, "kind": "ipv4", "value": 0xBB01}]
    assert MarkSet().to_json() == '{"addresses":[],"fields":[],"types":[],"version":1}'


def test_json_ignores_unknown_keys_and_accepts_missing_sections():
    assert MarkSet.from_json('{"version": 1, "future": true}') == MarkSet()
    loaded = MarkSet.from_json('{"version": 1, "types": [{"name": "t", "kind": "port", "note": "x"}]}')
    assert loaded.kind_for(Target.for_type("t")) is Kind.PORT


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "not json",
        "[]",
        '{"version": 2}',
        '{"version": true}',
        '{"version": "1"}',
        '{"fields": []}',
        '{"version": 1, "fields": {}}',
        '{"version": 1, "fields": [1]}',
        '{"version": 1, "fields": [{"struct": "a", "kind": "port"}]}',
        '{"version": 1, "fields": [{"struct": "a", "field": "*", "kind": "port"}]}',
        '{"version": 1, "fields": [{"struct": "a", "field": "b", "kind": "bogus"}]}',
        '{"version": 1, "types": [{"name": 5, "kind": "port"}]}',
        '{"version": 1, "types": [{"name": "", "kind": "port"}]}',
        '{"version": 1, "addresses": [{"address": -1, "value": 1, "kind": "port"}]}',
        '{"version": 1, "addresses": [{"address": 1, "value": 4294967296, "kind": "port"}]}',
        '{"version": 1, "addresses": [{"address": true, "value": 1, "kind": "port"}]}',
        '{"version": 1, "addresses": [{"address": 1.5, "value": 1, "kind": "port"}]}',
        "[" * 100000 + "]" * 100000,
        None,
        5,
        b"\xff\xfe",
    ],
)
def test_json_rejects_malformed_input(raw):
    with pytest.raises(ParseError):
        MarkSet.from_json(raw)


def test_json_size_and_count_limits(monkeypatch):
    with pytest.raises(ParseError):
        MarkSet.from_json(" " * (m.MAX_JSON_LENGTH + 1))
    monkeypatch.setattr(m, "MAX_MARKS", 1)
    with pytest.raises(ParseError):
        MarkSet.from_json('{"version": 1, "types": [{"name": "a", "kind": "port"}, {"name": "b", "kind": "port"}]}')


def test_to_json_refuses_sets_too_large_to_read_back(monkeypatch):
    monkeypatch.setattr(m, "MAX_JSON_LENGTH", 400)
    marks = MarkSet()
    refused = False
    for index in range(20):
        marks = marks.with_mark(Target.for_field(f"s{index}" + "x" * 40, "f" * 40), Kind.PORT)
        try:
            text = marks.to_json()
        except ParseError as exc:
            assert "more than 400 characters" in str(exc)
            refused = True
            break
        assert len(text) <= 400
        assert MarkSet.from_json(text) == marks
    assert refused


def test_astral_names_round_trip_or_are_refused(monkeypatch):
    name = "\U0001F600" * 256  # each character becomes a 12-character surrogate pair escape in the JSON
    marks = MarkSet().with_mark(Target.for_field(name, name), Kind.PORT)
    assert MarkSet.from_json(marks.to_json()) == marks
    monkeypatch.setattr(m, "MAX_JSON_LENGTH", 400)
    with pytest.raises(ParseError):
        marks.to_json()


def test_json_bytes_are_capped_before_decoding(monkeypatch):
    with pytest.raises(ParseError, match="exceed"):
        MarkSet.from_json(b" " * (4 * m.MAX_JSON_LENGTH + 1))
    marks = MarkSet().with_mark(PORT_FIELD, Kind.PORT).with_mark(CONSTANT, Kind.IPV4)
    assert MarkSet.from_json(bytearray(marks.to_json().encode("utf-8"))) == marks
    assert MarkSet.from_json(marks.to_json().encode("utf-8")) == marks
    monkeypatch.setattr(m, "MAX_JSON_LENGTH", 10)
    with pytest.raises(ParseError, match="exceed"):
        MarkSet.from_json(b"\xff" * 41)  # rejected by size before it is decoded
    with pytest.raises(ParseError, match="UTF-8"):
        MarkSet.from_json(b"\xff" * 40)


# --------------------------------------------------------------------------- registry


def test_registry_basics():
    registry = MarkRegistry()
    assert registry.get("v") is None and "v" not in registry and len(registry) == 0
    registry.set("v", MarkSet())
    assert "v" in registry and registry.get("v") == MarkSet() and not registry.any_addresses()
    registry.set("w", MarkSet().with_mark(CONSTANT, Kind.PORT))
    assert registry.any_addresses()
    registry.forget("w")
    assert not registry.any_addresses() and len(registry) == 1
    registry.forget("missing")
    registry.clear()
    assert len(registry) == 0 and not registry.any_addresses()


def test_registry_evicts_least_recently_stored_views():
    registry = MarkRegistry(max_views=2)
    registry.set("a", MarkSet().with_mark(CONSTANT, Kind.PORT))
    registry.set("b", MarkSet())
    registry.set("a", MarkSet().with_mark(CONSTANT, Kind.PORT))  # refreshes "a"
    registry.set("c", MarkSet())
    assert "b" not in registry and "a" in registry and "c" in registry
    assert registry.any_addresses()
    assert MarkRegistry(max_views=0).max_views == 1


def test_registry_reports_every_evicted_view_and_keeps_constant_lookups_on():
    evicted = []
    registry = MarkRegistry(max_views=2, on_evict=lambda key, marks: evicted.append((key, marks)))
    constant = MarkSet().with_mark(CONSTANT, Kind.PORT)
    registry.set("a", constant)
    registry.set("b", MarkSet())
    assert evicted == []
    assert registry.setdefault("c", MarkSet()) == MarkSet()
    assert evicted == [("a", constant)] and "a" not in registry
    # No loaded view has constant marks now, but the dropped one did: lookups must not be skipped,
    # or its constant marks would silently stop rendering instead of being loaded again.
    assert registry.any_addresses()
    registry.forget("b")
    registry.forget("c")
    assert registry.any_addresses() and len(registry) == 0
    registry.set("b", MarkSet())
    registry.set("c", MarkSet())
    assert registry.replace("d", None, MarkSet()) == MarkSet()
    assert [key for key, _ in evicted] == ["a", "b"]
    registry.clear()
    assert not registry.any_addresses()


def test_registry_eviction_without_constant_marks_keeps_the_fast_path():
    evicted = []
    registry = MarkRegistry(max_views=1, on_evict=lambda key, marks: evicted.append(key))
    registry.set("a", MarkSet().with_mark(PORT_FIELD, Kind.PORT))
    registry.set("b", MarkSet())
    assert evicted == ["a"] and not registry.any_addresses()


def test_registry_survives_a_failing_eviction_callback():
    def explode(key, marks):
        raise RuntimeError("logger gone")

    registry = MarkRegistry(max_views=1, on_evict=explode)
    registry.set("a", MarkSet().with_mark(CONSTANT, Kind.PORT))
    registry.set("b", MarkSet())  # the update still happens
    assert "b" in registry and "a" not in registry and registry.any_addresses()
    with pytest.raises(ParseError):
        MarkRegistry(on_evict="not callable")


def test_registry_is_safe_under_concurrent_updates():
    registry = MarkRegistry(max_views=8)
    errors = []

    def worker(index):
        try:
            for step in range(200):
                registry.set((index, step % 10), MarkSet())
                registry.get((index, step % 10))
                registry.any_addresses()
        except Exception as exc:  # pragma: no cover - would be a bug
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not errors and len(registry) <= 8


# --------------------------------------------------------------------------- image base of constant marks


def test_constant_marks_move_with_the_image_base():
    marks = MarkSet().with_mark(Target.for_constant(0x140001234, 0x5C11, 2), Kind.PORT)
    assert marks.base is None
    at_old = marks.at_base(0x140000000)
    assert at_old.base == 0x140000000 and at_old == marks  # an unknown base is taken as the given one
    stored = json.loads(at_old.to_json())
    assert stored["base"] == 0x140000000
    loaded = MarkSet.from_json(at_old.to_json())
    assert loaded.base == 0x140000000
    rebased = loaded.at_base(0x180000000)
    assert rebased.address_kind(0x180001234, 0x5C11) is Kind.PORT
    assert rebased.address_kind(0x140001234, 0x5C11) is None
    assert rebased.base == 0x180000000 and rebased.at_base(0x180000000) == rebased
    assert rebased.with_mark(Target.for_type("t"), Kind.PORT).base == 0x180000000
    assert loaded.at_base(None) is loaded


def test_image_base_is_written_only_for_constant_marks():
    types_only = MarkSet().with_mark(Target.for_type("t"), Kind.PORT).at_base(0x400000)
    assert "base" not in json.loads(types_only.to_json())
    assert MarkSet.from_json(types_only.to_json()).base is None


def test_documents_without_an_image_base_load_unchanged():
    raw = '{"addresses":[{"address":4198416,"kind":"port","value":47873}],"fields":[],"types":[],"version":1}'
    marks = MarkSet.from_json(raw)
    assert marks.base is None
    assert marks.at_base(0x10000000).address_kind(0x401010, 0xBB01) is Kind.PORT


@pytest.mark.parametrize("base", ["0x400000", -1, 1 << 64, True, 1.5])
def test_invalid_stored_image_base_is_a_parse_error(base):
    document = {"version": 1, "fields": [], "types": [], "addresses": [], "base": base}
    with pytest.raises(ParseError):
        MarkSet.from_json(json.dumps(document))


@pytest.mark.parametrize("base", [-1, 1 << 64, True, "0"])
def test_invalid_image_base_to_move_to_is_a_parse_error(base):
    with pytest.raises(ParseError):
        MarkSet().at_base(base)


def test_moving_a_constant_mark_out_of_range_is_a_parse_error():
    marks = MarkSet.from_json(
        '{"addresses":[{"address":16,"kind":"port","value":1}],"base":4096,"fields":[],"types":[],"version":1}')
    with pytest.raises(ParseError):
        marks.at_base(0)


def test_registry_replace_publishes_only_over_the_expected_marks():
    registry = MarkRegistry()
    first = MarkSet().with_mark(Target.for_constant(0x401000, 1, 4), Kind.PORT)
    moved = first.at_base(0x400000)
    assert registry.replace("v", first, moved) is moved  # nothing stored yet
    assert registry.get("v") is moved and registry.any_addresses()
    other = MarkSet().with_mark(Target.for_type("t"), Kind.PORT)
    assert registry.replace("v", first, other) is moved  # a writer published meanwhile: kept
    assert registry.get("v") is moved
    assert registry.replace("v", moved, other) is other
    assert registry.get("v") is other and not registry.any_addresses()
    with pytest.raises(ParseError):
        registry.replace("v", other, "not marks")


# --------------------------------------------------------------------------- bounded error messages


@pytest.mark.parametrize("raw", [
    '{"version": "' + "A" * 1_000_000 + '"}',
    '{"version": [' + ",".join(["0"] * 200_000) + "]}",
    '{"version": ' + "9" * 4000 + "}",
    '{"version": -' + "9" * 4000 + "}",
    '{"version": {"a": "' + "B" * 100_000 + '"}}',
    '{"version": 1e308}',
    '{"version": 1000000000}',
])
def test_a_huge_stored_version_gives_a_short_error(raw):
    # The stored document is untrusted: the error text reaches message boxes and the log,
    # so it is built from the version's type or a bounded number, never its full text.
    assert len(raw) <= m.MAX_JSON_LENGTH
    with pytest.raises(ParseError) as caught:
        MarkSet.from_json(raw)
    assert len(str(caught.value)) < 200
    assert "AAAA" not in str(caught.value) and "9999" not in str(caught.value)


@pytest.mark.parametrize("raw, message", [
    ('{"version": 2}', "unsupported marks format version 2"),
    ('{"version": -3}', "unsupported marks format version -3"),
    ('{"version": 999999999}', "unsupported marks format version 999999999"),
    ('{"version": 1000000000}', "unsupported marks format version (out of range)"),
    ('{"version": "1"}', "marks format version must be an integer, got str"),
    ('{"version": true}', "marks format version must be an integer, got bool"),
    ('{"version": 1.0}', "marks format version must be an integer, got float"),
    ('{"fields": []}', "marks have no format version"),
    ('{"version": null}', "marks have no format version"),
])
def test_unsupported_versions_are_named_when_short(raw, message):
    with pytest.raises(ParseError) as caught:
        MarkSet.from_json(raw)
    assert str(caught.value) == message


@pytest.mark.parametrize("call", [
    lambda: Target.for_constant(10**5000, 1, 2),
    lambda: Target.for_constant(1, 1, 10**5000),
    lambda: Target.for_constant(1, 10**5000, 2),
    lambda: Target.for_constant("x" * 1_000_000, 1, 2),
    lambda: Target.for_field("a", "b", -(10**5000)),
    lambda: Target.for_field("a", "b", "w" * 1_000_000),
    lambda: MarkSet().with_mark(Target(m.SCOPE_ADDRESS, address=1, value=10**5000), Kind.PORT),
    lambda: MarkSet().with_mark(Target(m.SCOPE_ADDRESS, address=1, value="v" * 1_000_000), Kind.PORT),
    lambda: MarkSet().with_mark(Target(10**5000), Kind.PORT),
    lambda: MarkSet().with_mark(Target("s" * 1_000_000), Kind.PORT),
    lambda: MarkSet().at_base(10**5000),
    lambda: MarkSet().at_base(-(10**5000)),
    lambda: MarkSet().at_base("b" * 1_000_000),
])
def test_hostile_arguments_give_short_parse_errors(call):
    with pytest.raises(ParseError) as caught:
        call()
    assert len(str(caught.value)) < 200


def test_lookups_of_hostile_hand_built_targets_find_nothing():
    for target in (Target(10**5000), Target(m.SCOPE_ADDRESS, address=1, value=-(10**5000)),
                   Target(m.SCOPE_FIELD, struct="a", name="b", width=10**5000)):
        assert MarkSet().kind_for(target) is None
        assert MarkSet().without(target) == MarkSet()
