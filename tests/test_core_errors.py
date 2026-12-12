"""The core's single error type."""

from __future__ import annotations

import pytest

from net_order import core
from net_order.core import MarkSet, ParseError, Target, parse_kind
from net_order.core import errors


def test_parse_error_is_a_value_error():
    assert issubclass(ParseError, ValueError)
    assert core.ParseError is errors.ParseError
    assert errors.__all__ == ("ParseError",)


@pytest.mark.parametrize("call", [
    lambda: parse_kind("bogus"),
    lambda: MarkSet.from_json("{broken"),
    lambda: Target.for_type(""),
    lambda: core.parse_name_target("a.b.c"),
])
def test_the_core_raises_parse_error(call):
    with pytest.raises(ParseError) as caught:
        call()
    assert type(caught.value) is ParseError
