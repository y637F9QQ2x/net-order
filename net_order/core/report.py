"""Markdown reports: the active rules and marks, and decoded bytes."""

from __future__ import annotations

from typing import Iterable, List, Tuple

from .checks import describe_value
from .errors import ParseError
from .kinds import KIND_ORDER
from .marks import SCOPE_ADDRESS, SCOPE_FIELD, MarkSet
from .rules import ALIASES_BY_CANONICAL, builtin_rule_rows

__all__ = ("decode_report", "escape_markdown", "rules_report")

_MARKDOWN_SPECIAL = "\\`*_{}[]<>()#+-.!|"


def _text(value: object, what: str) -> str:
    """``str(value)``; ParseError when the conversion fails (an int of more than 4300 digits, for example)."""
    try:
        return str(value)
    except (TypeError, ValueError):
        raise ParseError(f"cannot convert {what} to text: {describe_value(value)}") from None


def escape_markdown(text: object) -> str:
    """``text`` with every Markdown control character backslash-escaped and newlines flattened.

    ``text`` is converted with ``str``; a value that cannot be converted
    raises :class:`ParseError`.
    """
    flat = " ".join(_text(text, "the value").split())
    return "".join("\\" + char if char in _MARKDOWN_SPECIAL else char for char in flat)


def _table(header: Tuple[str, ...], rows: Iterable[Tuple[str, ...]]) -> List[str]:
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines.extend("| " + " | ".join(row) + " |" for row in rows)
    return lines


def rules_report(marks: MarkSet, *, builtin_rules: bool = True, title: str = "Network Order") -> str:
    """Markdown listing of the user's marks, the kinds and the built-in rules."""
    if not isinstance(marks, MarkSet):
        raise ParseError(f"marks must be a MarkSet, got {type(marks).__name__}")
    lines = [f"# {escape_markdown(title)}", "", "## Your marks", ""]
    entries = marks.entries()
    if entries:
        rows = []
        for target, kind in entries:
            if target.scope == SCOPE_FIELD:
                what = ("field", f"{target.struct}.{target.name}")
            elif target.scope == SCOPE_ADDRESS:
                what = ("constant", f"{target.value:#x} at {target.address:#x}")
            else:
                what = ("type", target.name)
            rows.append((what[0], escape_markdown(what[1]), f"`{kind.value}`"))
        lines.extend(_table(("Scope", "Target", "Kind"), rows))
    else:
        lines.append("No marks in this binary. Use *Mark at cursor...* or *Mark type or field by name...*.")
    lines.extend(["", "## Kinds", ""])
    lines.extend(_table(("Kind", "Shown as"), ((f"`{kind.value}`", kind.summary) for kind in KIND_ORDER)))
    lines.extend(["", "## Built-in rules", ""])
    if builtin_rules:
        lines.extend(_table(
            ("Scope", "Name", "Kind"),
            ((scope, escape_markdown(name), f"`{kind.value}`") for scope, name, kind in builtin_rule_rows()),
        ))
        aliases = ", ".join(
            f"{escape_markdown(alias)} = {escape_markdown(canonical)}"
            for canonical, names in sorted(ALIASES_BY_CANONICAL.items()) for alias in names
        )
        lines.extend(["", f"Structure aliases: {aliases}."])
    else:
        lines.append("Built-in rules are switched off (setting *Built-in rules*); only your marks apply.")
    lines.append("")
    return "\n".join(lines)


def decode_report(lines: Iterable[str], title: str = "Network-order data") -> str:
    """Markdown wrapper for :func:`~net_order.core.sockaddr.describe_bytes` output.

    Each line is converted with ``str``; ``lines`` that is not iterable (or is
    a single string), and a line that cannot be converted, raise
    :class:`ParseError`.
    """
    if isinstance(lines, (str, bytes, bytearray)):
        raise ParseError("lines must be a sequence of strings, not a single string")
    try:
        items = [_text(line, "a line") for line in lines]
    except TypeError:
        raise ParseError(f"lines must be a sequence of strings, got {type(lines).__name__}") from None
    body = [f"# {escape_markdown(title)}", "", "```"]
    body.extend(line.replace("```", "'''") for line in items)
    body.extend(["```", ""])
    return "\n".join(body)
