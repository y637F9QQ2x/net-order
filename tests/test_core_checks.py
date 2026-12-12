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
