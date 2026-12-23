"""Network Order plugin registration: settings, commands, the constant renderer and view events.

:func:`register` is idempotent; the package entry point calls it once when
Binary Ninja loads the plugin.
"""

from __future__ import annotations

import functools
import json
import traceback
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import binaryninja
from binaryninja import (
    BackgroundTaskThread,
    BinaryViewType,
    ChoiceField,
    MessageBoxButtonResult,
    MessageBoxButtonSet,
    MessageBoxIcon,
    PluginCommand,
    Settings,
    TextLineField,
)

from . import bn_adapter as adapter
from .core.config import LEGACY_SETTINGS_GROUP, SETTINGS, SETTINGS_GROUP, SETTINGS_TITLE
from .core.errors import ParseError
from .core.kinds import KIND_ORDER, Kind, kind_choices, kind_from_choice
from .core.marks import MarkSet, Target, parse_name_target
from .core.report import decode_report, rules_report
from .core.scan import scan_lines

__all__ = [
    "COMMANDS",
    "MENU",
    "cmd_clear_marks",
    "cmd_decode_at_address",
    "cmd_find_sockaddrs",
    "cmd_mark_at_cursor",
    "cmd_mark_by_name",
    "cmd_show_rules",
    "cmd_unmark",
    "cmd_unmark_at_cursor",
    "register",
]

TITLE = "Network Order"
MENU = "Network Order\\"
_MAX_CHOICE_LABEL = 120

_REGISTERED = False


# ---------------------------------------------------------------------------
# user interface helpers
# ---------------------------------------------------------------------------

def _ui() -> bool:
    try:
        return bool(binaryninja.core_ui_enabled())
    except Exception:  # pragma: no cover - defensive
        return False


def _message(text: str, icon: Any = MessageBoxIcon.InformationIcon) -> None:
    adapter.log("error" if icon == MessageBoxIcon.ErrorIcon else "info", text)
    if _ui():
        binaryninja.show_message_box(TITLE, text, MessageBoxButtonSet.OKButtonSet, icon)


def _error(text: str) -> None:
    _message(text, MessageBoxIcon.ErrorIcon)


def _show(bv: Any, title: str, markdown: str) -> None:
    if _ui():
        bv.show_markdown_report(title, markdown, markdown)
    else:
        adapter.log("info", markdown)


def _choice_label(text: str) -> str:
    """A label the choice widgets can encode (they use the Latin-1 'charmap' codec)."""
    label = text.encode("latin-1", "replace").decode("latin-1")
    if len(label) > _MAX_CHOICE_LABEL:
        label = label[:_MAX_CHOICE_LABEL - 3] + "..."
    return label


def _index(value: Any, count: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < count:
        raise ParseError(f"invalid choice {value!r}")
    return value


def _mark_label(target: Target, kind: Kind) -> str:
    return _choice_label(f"{target.label} -> {kind.value}")


def _safe(action: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(action)
    def wrapper(*args: Any) -> Any:
        try:
            return action(*args)
        except Exception:
            _error(f"{action.__name__} failed:\n{traceback.format_exc()}")
            return None

    return wrapper


def _valid_view(bv: Any) -> bool:
    return bv is not None


def _valid_instruction(bv: Any, instr: Any) -> bool:
    return bv is not None and instr is not None


def _valid_address(bv: Any, address: Any) -> bool:
    return bv is not None and isinstance(address, int) and not isinstance(address, bool)


class _RefreshTask(BackgroundTaskThread):
    """Finds and re-analyzes the functions a mark change affects, off the user interface thread.

    The reference queries and re-analysis requests run in a cancellable
    background task that shows its progress; when it finishes it logs
    ``"<summary>; re-analyzing N function(s)"``.  When it was cancelled or a
    cap may have left functions out, the line is a warning that gives the
    number found as "at least".
    """

    def __init__(self, bv: Any, targets: Sequence[Target], extra_functions: Sequence[Any], summary: str) -> None:
        super().__init__(f"{TITLE}: finding the functions to re-analyze", True)
        self.bv = bv
        self.targets = list(targets)
        self.extra_functions = list(extra_functions)
        self.summary = summary
        self.refreshed: Optional[int] = None
        self.status: Dict[str, Any] = {}

    def _stopped(self) -> bool:
        return bool(self.cancelled)

    def _queried(self, count: int) -> None:
        self.progress = f"{TITLE}: finding the functions to re-analyze ({count} quer{'y' if count == 1 else 'ies'})"

    def run(self) -> None:
        try:
            functions = adapter.functions_for_targets(self.bv, self.targets, self.extra_functions, stop=self._stopped,
                                                      on_query=self._queried, status=self.status)
            self.progress = f"{TITLE}: re-analyzing {len(functions)} function(s)"
            self.refreshed = adapter.refresh_functions(functions, stop=self._stopped, status=self.status)
        except Exception:
            adapter.log("error", f"{self.summary}; re-analyzing the affected functions failed:\n{traceback.format_exc()}")
            return
        if self.status.get("truncated"):
            reason = "the task was cancelled" if self.status.get("cancelled") else "a limit was reached"
            adapter.log("warn", f"{self.summary}; re-analyzing {self.refreshed} of at least {len(functions)} affected "
                                f"function(s) ({reason}; any others keep the old rendering until they are re-analyzed)")
        else:
            adapter.log("info", f"{self.summary}; re-analyzing {self.refreshed} function(s)")


def _apply(bv: Any, change: Callable[[MarkSet], MarkSet], targets: Sequence[Target], summary: str,
           extra_functions: Sequence[Any] = ()) -> _RefreshTask:
    """Store a mark change, then re-analyze the functions it affects in a background task; returns the task.

    Storing the marks is quick and happens right away (errors such as the
    mark limit propagate before anything else runs).  The reference queries
    and re-analysis can take long on a large database, so :class:`_RefreshTask`
    runs them, cancellable and with progress, and logs ``summary`` with the
    number of functions when it finishes.
    """
    adapter.update_marks(bv, change)
    task = _RefreshTask(bv, targets, extra_functions, summary)
    task.start()
    return task


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------

def cmd_mark_at_cursor(bv: Any, instr: Any) -> Optional[Tuple[Target, Kind]]:
    """Mark a field, typedef or constant of the current HLIL line as network order."""
    targets = adapter.targets_at(instr)
    if not targets:
        _message("Nothing to mark on this line: it has no structure field, typedef value or 2- or 4-byte constant.")
        return None
    first = targets[0]
    default = adapter.marks_for(bv).kind_for(first) or first.suggested_kind
    target_field = ChoiceField("Mark", [_choice_label(target.label) for target in targets], 0)
    kind_field = ChoiceField("Display as", kind_choices(), KIND_ORDER.index(default))
    if not binaryninja.get_form_input([target_field, kind_field], "Network Order: mark"):
        return None
    try:
        target = targets[_index(target_field.result, len(targets))]
        kind = kind_from_choice(kind_field.result)
    except ParseError as exc:
        _error(f"Cannot mark: {exc}")
        return None
    try:
        _apply(bv, lambda marks: marks.with_mark(target, kind), [target], f"marked {target.label} as {kind.value}",
               [adapter.current_function(instr)])
    except ParseError as exc:  # for example the mark limit; nothing was saved
        _error(f"Cannot mark: {exc}")
        return None
    return target, kind


def cmd_unmark_at_cursor(bv: Any, instr: Any) -> Optional[Target]:
    """Remove a mark from a field, typedef or constant of the current HLIL line."""
    marks = adapter.marks_for(bv)
    marked = [(target, marks.kind_for(target)) for target in adapter.targets_at(instr, all_spellings=True)]
    present = [(target, kind) for target, kind in marked if kind is not None]
    if not present:
        _message("Nothing on this line is marked.")
        return None
    if len(present) == 1:
        target = present[0][0]
    else:
        choice = binaryninja.get_choice_input(
            "Remove the mark of", "Network Order: unmark", [_mark_label(target, kind) for target, kind in present]
        )
        if choice is None:
            return None
        try:
            target = present[_index(choice, len(present))][0]
        except ParseError as exc:
            _error(f"Cannot unmark: {exc}")
            return None
    _apply(bv, lambda current: current.without(target), [target], f"unmarked {target.label}",
           [adapter.current_function(instr)])
    return target


def cmd_mark_by_name(bv: Any) -> Optional[Tuple[Target, Kind]]:
    """Mark a typedef (``in_port_t``) or a structure field (``sockaddr_in.sin_port``) by name."""
    name_field = TextLineField("Type name, or structure.field (for example my_port_t or my_config.c2_port)")
    kind_field = ChoiceField("Display as", kind_choices(), 0)
    if not binaryninja.get_form_input([name_field, kind_field], "Network Order: mark by name"):
        return None
    try:
        target = parse_name_target(name_field.result or "", is_type_name=lambda name: adapter.type_exists(bv, name))
        kind = kind_from_choice(kind_field.result)
    except ParseError as exc:
        _error(f"Cannot mark: {exc}")
        return None
    try:
        _apply(bv, lambda marks: marks.with_mark(target, kind), [target], f"marked {target.label} as {kind.value}")
    except ParseError as exc:  # for example the mark limit; nothing was saved
        _error(f"Cannot mark: {exc}")
        return None
    return target, kind


def cmd_unmark(bv: Any) -> Optional[Target]:
    """Choose any mark of this binary and remove it."""
    entries = adapter.marks_for(bv).entries()
    if not entries:
        _message("This binary has no marks.")
        return None
    choice = binaryninja.get_choice_input(
        "Remove the mark of", "Network Order: unmark", [_mark_label(target, kind) for target, kind in entries]
    )
    if choice is None:
        return None
    try:
        target = entries[_index(choice, len(entries))][0]
    except ParseError as exc:
        _error(f"Cannot unmark: {exc}")
        return None
    _apply(bv, lambda marks: marks.without(target), [target], f"unmarked {target.label}")
    return target


def cmd_show_rules(bv: Any) -> str:
    """Show the marks of this binary, the kinds and the built-in rules."""
    options = adapter.read_options()
    report = rules_report(adapter.marks_for(bv), builtin_rules=options.builtin_rules)
    _show(bv, "Network Order: rules and marks", report)
    return report


def _discard_unreadable_marks(bv: Any) -> int:
    """Offer to discard stored marks that cannot be parsed (a copy is kept); always returns 0."""
    reason = adapter.stored_marks_unreadable(bv)
    if reason is None:
        _message("This binary has no marks.")
        return 0
    if _ui():
        answer = binaryninja.show_message_box(
            TITLE, f"The stored marks cannot be read ({reason}). Discard them? A copy is kept under "
                   f"{adapter.MARKS_BACKUP_KEY}.",
            MessageBoxButtonSet.YesNoButtonSet, MessageBoxIcon.QuestionIcon,
        )
        if answer != MessageBoxButtonResult.YesButton:
            return 0
    if adapter.discard_unreadable_marks(bv):
        adapter.log("info", f"discarded the unreadable stored marks ({reason}); a copy is kept under "
                            f"{adapter.MARKS_BACKUP_KEY}")
    else:
        adapter.log("info", "the stored marks changed meanwhile; nothing was discarded")
    return 0


def cmd_clear_marks(bv: Any) -> int:
    """Remove every mark from this binary (asks first in the user interface).

    When the binary has no readable marks but stores marks that cannot be
    parsed (corrupt, or written by a newer version), it offers to discard
    them, keeping a copy under :data:`bn_adapter.MARKS_BACKUP_KEY`.
    """
    marks = adapter.marks_for(bv)
    if not marks:
        return _discard_unreadable_marks(bv)
    if _ui():
        answer = binaryninja.show_message_box(
            TITLE, f"Remove all {len(marks)} marks from this binary?",
            MessageBoxButtonSet.YesNoButtonSet, MessageBoxIcon.QuestionIcon,
        )
        if answer != MessageBoxButtonResult.YesButton:
            return 0
    targets = [target for target, _ in marks.entries()]
    _apply(bv, lambda _current: MarkSet(), targets, f"removed {len(targets)} mark(s)")
    return len(targets)


def cmd_decode_at_address(bv: Any, address: int) -> List[str]:
    """Show the bytes at an address as a socket address, port, IPv4 and IPv6 address."""
    lines = adapter.describe_address(bv, address)
    adapter.log("info", "\n".join(lines))
    if _ui():
        bv.show_markdown_report(
            f"Network Order: data at {address:#x}", decode_report(lines, f"Network-order data at {address:#x}"),
            "\n".join(lines),
        )
    return lines


class _ScanTask(BackgroundTaskThread):
    """Scans the readable, non-executable segments for embedded socket addresses, off the user interface thread.

    The scan is cancellable and shows its progress.  When it ends, the result
    is logged (a warning that says "at least" when it was cancelled, the
    result limit was reached or bytes could not be read) and, in the user interface, shown as a report.
    """

    def __init__(self, bv: Any) -> None:
        super().__init__(f"{TITLE}: scanning for socket addresses", True)
        self.bv = bv
        self.lines: Optional[List[str]] = None
        self.status: Dict[str, Any] = {}

    def _stopped(self) -> bool:
        return bool(self.cancelled)

    def _scanned(self, done: int, total: int) -> None:
        percent = 100 * done // total if total else 100
        self.progress = f"{TITLE}: scanning for socket addresses ({percent}%)"

    def run(self) -> None:
        try:
            found = adapter.scan_view(self.bv, stop=self._stopped, on_progress=self._scanned, status=self.status)
            lines = scan_lines(found, truncated=bool(self.status.get("truncated")),
                               cancelled=bool(self.status.get("cancelled")), scanned=int(self.status.get("scanned", 0)),
                               unread=int(self.status.get("unread", 0)))
        except Exception:
            adapter.log("error", f"scanning for socket addresses failed:\n{traceback.format_exc()}")
            return
        self.lines = lines
        adapter.log("warn" if self.status.get("truncated") or self.status.get("unread") else "info", "\n".join(lines))
        if _ui():
            self.bv.show_markdown_report("Network Order: embedded socket addresses",
                                         decode_report(lines, "Embedded socket addresses"), "\n".join(lines))


def cmd_find_sockaddrs(bv: Any) -> _ScanTask:
    """Scan the binary's data for embedded ``sockaddr_in`` and ``sockaddr_in6`` structures (in the background)."""
    task = _ScanTask(bv)
    task.start()
    return task


#: ``(context, menu path, description, action, is_valid)`` for every command, in menu order.
COMMANDS: Tuple[Tuple[str, str, str, Callable[..., Any], Callable[..., bool]], ...] = (
    ("instruction", MENU + "Mark at cursor...",
     "Show a field, typedef or constant of this line in network order", cmd_mark_at_cursor, _valid_instruction),
    ("instruction", MENU + "Unmark at cursor...",
     "Remove a network-order mark from this line", cmd_unmark_at_cursor, _valid_instruction),
    ("view", MENU + "Mark type or field by name...",
     "Show every value of a typedef or structure field in network order", cmd_mark_by_name, _valid_view),
    ("view", MENU + "Unmark...",
     "Remove one of this binary's network-order marks", cmd_unmark, _valid_view),
    ("view", MENU + "Show rules and marks",
     "List the built-in rules and this binary's marks", cmd_show_rules, _valid_view),
    ("view", MENU + "Clear all marks",
     "Remove every network-order mark from this binary", cmd_clear_marks, _valid_view),
    ("address", MENU + "Decode network-order data at address",
     "Show the bytes here as a sockaddr, port, IPv4 and IPv6 address", cmd_decode_at_address, _valid_address),
    ("view", MENU + "Find embedded socket addresses",
     "Scan the data segments for stored sockaddr_in and sockaddr_in6 structures", cmd_find_sockaddrs, _valid_view),
)


# ---------------------------------------------------------------------------
# registration
# ---------------------------------------------------------------------------

def _register_settings() -> None:
    settings = Settings()
    settings.register_group(SETTINGS_GROUP, SETTINGS_TITLE)
    for key, properties in SETTINGS:
        # Binary Ninja returns False for a key that is already registered (a second copy of the
        # plugin, or a reload); only a key that is still missing afterwards is a real failure.
        if not settings.register_setting(key, json.dumps(properties)) and not settings.contains(key):
            adapter.log("warn", f"could not register setting {key}")
    migrated = adapter.migrate_settings()  # values stored under the first release's keys (netOrder.*)
    if migrated:
        adapter.log("info", f"settings carried over from {LEGACY_SETTINGS_GROUP}.*: {', '.join(migrated)}")


def _register_commands() -> None:
    registrars = {
        "view": PluginCommand.register,
        "address": PluginCommand.register_for_address,
        "instruction": PluginCommand.register_for_high_level_il_instruction,
    }
    for context, name, description, action, is_valid in COMMANDS:
        registrars[context](name, description, _safe(action), is_valid)


def register() -> bool:
    """Register settings, commands, the constant renderer and view events (once)."""
    global _REGISTERED
    if _REGISTERED:
        return False
    _REGISTERED = True
    try:
        _register_settings()
    except Exception as exc:
        adapter.log("warn", f"settings unavailable, using defaults: {exc}")
    _register_commands()
    try:
        adapter.register_renderer()
    except Exception as exc:
        adapter.log("warn", f"constant rendering unavailable: {exc}")
    adapter.OPTIONS.invalidate()
    try:
        BinaryViewType.add_binaryview_finalized_event(adapter.on_view_ready)
        BinaryViewType.add_binaryview_initial_analysis_completion_event(adapter.on_view_ready)
    except Exception as exc:
        adapter.log("warn", f"marks of reopened databases load on first use: {exc}")
    return True
