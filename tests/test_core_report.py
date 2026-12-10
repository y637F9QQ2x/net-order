from __future__ import annotations

from net_order.core import Kind, MarkSet, Target
from net_order.core import report as r
from net_order.core.rules import BUILTIN_FIELD_RULES, BUILTIN_TYPE_RULES


def test_escape_markdown():
    assert r.escape_markdown("sockaddr_in.sin_port") == "sockaddr\\_in\\.sin\\_port"
    assert r.escape_markdown("a|b`c*<d>[e](f)") == "a\\|b\\`c\\*\\<d\\>\\[e\\]\\(f\\)"
    assert r.escape_markdown("line\nbreak\ttab") == "line break tab"
    assert r.escape_markdown(42) == "42"


def test_report_without_marks():
    text = r.rules_report(MarkSet())
    assert text.startswith("# Network Order\n")
    assert "No marks in this binary" in text
    assert "## Kinds" in text and "| `port` |" in text and "| `host` |" in text
    assert "## Built-in rules" in text
    for (struct, field), kind in BUILTIN_FIELD_RULES.items():
        assert f"| field | {r.escape_markdown(f'{struct}.{field}')} | `{kind.value}` |" in text
    for name, kind in BUILTIN_TYPE_RULES.items():
        assert f"| type | {r.escape_markdown(name)} | `{kind.value}` |" in text
    assert "SOCKADDR\\_IN = sockaddr\\_in" in text
    assert text.endswith("\n")


def test_report_with_marks():
    marks = (MarkSet().with_mark(Target.for_field("conf", "c2_port"), Kind.PORT)
             .with_mark(Target.for_type("my_ip_t"), Kind.IPV4)
             .with_mark(Target.for_constant(0x401000, 0xBB01, 2), Kind.HOST))
    text = r.rules_report(marks, builtin_rules=False, title="Network Order: sample|bin")
    assert text.startswith("# Network Order: sample\\|bin\n")
    assert "| field | conf\\.c2\\_port | `port` |" in text
    assert "| type | my\\_ip\\_t | `ipv4` |" in text
    assert "| constant | 0xbb01 at 0x401000 | `host` |" in text
    assert "Built-in rules are switched off" in text
    assert "| field | sockaddr" not in text


def test_decode_report():
    text = r.decode_report(["Bytes: 01 02", "evil ``` fence"], "Data at 0x10")
    assert text.startswith("# Data at 0x10\n\n```\n")
    assert "evil ''' fence" in text
    assert text.endswith("```\n")
