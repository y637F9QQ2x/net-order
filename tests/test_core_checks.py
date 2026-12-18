"""The argument checks shared by the core modules."""

from __future__ import annotations

import pytest

from net_order.core import ParseError, checks


def test_checks():
    assert checks.is_int(3) and not checks.is_int(True) and not checks.is_int(3.0)
    assert checks.check_int(-2, "x") == -2
    assert checks.check_optional_int(None, "x") is None and checks.check_optional_int(4, "x") == 4
    assert checks.check_str("s", "x") == "s"
    assert checks.check_names("a", "x") == ("a",) and checks.check_names(["a", "b"], "x") == ("a", "b")
    assert checks.check_names(iter(()), "x") == ()
    assert checks.os_name_or_none("linux") == "linux" and checks.os_name_or_none(3) is None
    for call in (lambda: checks.check_int("1", "x"), lambda: checks.check_optional_int(1.5, "x"),
                 lambda: checks.check_str(None, "x"), lambda: checks.check_names(None, "x"),
                 lambda: checks.check_names(b"ab", "x"), lambda: checks.check_names({"a": 1}, "x"),
                 lambda: checks.check_names(["a", 1], "x")):
        with pytest.raises(ParseError):
            call()


def test_describe_value_is_short_for_any_value():
    from net_order.core import Kind

    assert checks.describe_value(None) == "None" and checks.describe_value(True) == "True"
    assert checks.describe_value(3) == "3" and checks.describe_value(-(1 << 63)) == repr(-(1 << 63))
    assert checks.describe_value((1 << 64) - 1) == repr((1 << 64) - 1)
    assert checks.describe_value(1 << 64) == "an int of 65 bits"
    assert checks.describe_value(10**5000) == "an int of 16610 bits"
    assert checks.describe_value(-(10**5000)) == "an int of 16610 bits"
    assert checks.describe_value(1.5) == "1.5"
    assert checks.describe_value("abc") == "'abc'" and checks.describe_value(b"ab") == "b'ab'"
    assert checks.describe_value(Kind.PORT) == "'port'"  # a str enum is shown by its text
    assert checks.describe_value([0] * 1_000_000) == "list" and checks.describe_value(object()) == "object"
    for huge in ("x" * 1_000_000, b"y" * 1_000_000, bytearray(1_000_000), "\x00" * 100):
        text = checks.describe_value(huge)
        assert len(text) <= checks.MAX_DESCRIBED_LENGTH and text.endswith("...")

    class Loud(int):
        def __repr__(self):
            raise AssertionError("never called")

    assert checks.describe_value(Loud(7)) == "7"
