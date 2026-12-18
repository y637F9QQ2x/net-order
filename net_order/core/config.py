"""Settings schema, validated render options and a small time-based cache.

Every key is ``net_order.<name>``.  The first release used the group
:data:`LEGACY_SETTINGS_GROUP` (``netOrder``); each setting lists its old key
under ``"aliases"``, Binary Ninja's way to rename a setting, so a value stored
under the old key is carried over to the new one (see :data:`LEGACY_KEYS`).
"""

from __future__ import annotations

import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

from .checks import describe_value
from .errors import ParseError
from .plausibility import Plausibility, parse_plausibility

__all__ = (
    "CachedValue",
    "KEY_BUILTIN_RULES",
    "KEY_ENABLED",
    "KEY_PLAUSIBILITY",
    "LEGACY_KEYS",
    "LEGACY_SETTINGS_GROUP",
    "RenderOptions",
    "SETTINGS",
    "SETTINGS_GROUP",
    "SETTINGS_TITLE",
    "options_from_values",
)

#: The settings group: the plugin's package name, so every key is ``net_order.<name>``.
SETTINGS_GROUP = "net_order"
#: The settings group of the first release; its keys are the aliases of the current ones.
LEGACY_SETTINGS_GROUP = "netOrder"
SETTINGS_TITLE = "Network Order Constants"
KEY_ENABLED = SETTINGS_GROUP + ".enabled"
KEY_BUILTIN_RULES = SETTINGS_GROUP + ".builtinRules"
KEY_PLAUSIBILITY = SETTINGS_GROUP + ".plausibility"

#: ``(key, key in the first release)`` for every setting, in registration order.
LEGACY_KEYS: Tuple[Tuple[str, str], ...] = (
    (KEY_ENABLED, LEGACY_SETTINGS_GROUP + ".enabled"),
    (KEY_BUILTIN_RULES, LEGACY_SETTINGS_GROUP + ".builtinRules"),
    (KEY_PLAUSIBILITY, LEGACY_SETTINGS_GROUP + ".plausibility"),
)

#: ``(key, properties)`` for every setting, in registration order.
SETTINGS: Tuple[Tuple[str, Dict[str, Any]], ...] = (
    (KEY_ENABLED, {
        "title": "Render network-order constants",
        "type": "boolean",
        "default": True,
        "description": "Show constants of network-order fields and types in High Level IL and its language "
                       "views as htons(N), htonl(N) or inet_addr(\"a.b.c.d\").",
        "aliases": [LEGACY_SETTINGS_GROUP + ".enabled"],
        "ignore": ["SettingsProjectScope", "SettingsResourceScope"],
    }),
    (KEY_BUILTIN_RULES, {
        "title": "Built-in rules",
        "type": "boolean",
        "default": True,
        "description": "Recognize the socket and packet-header structures (sockaddr_in, in_addr, tcphdr...) and "
                       "the network typedefs (in_port_t, in_addr_t, __be16...). Your own marks apply either way.",
        "aliases": [LEGACY_SETTINGS_GROUP + ".builtinRules"],
        "ignore": ["SettingsProjectScope", "SettingsResourceScope"],
    }),
    (KEY_PLAUSIBILITY, {
        "title": "Plausibility filter",
        "type": "string",
        "default": Plausibility.NORMAL.value,
        "enum": [level.value for level in Plausibility],
        "enumDescriptions": [
            "Skip 0, ports outside 1-65535 and the IPv4 addresses 0.0.0.0/8 and 255.255.255.255.",
            "Also skip ports that are multiples of 256 and IPv4 addresses in 240.0.0.0/4 or ending in .0.0.0.",
            "Render every value a rule matches.",
        ],
        "description": "Render a converted value only when it looks like a sane port or address.",
        "aliases": [LEGACY_SETTINGS_GROUP + ".plausibility"],
        "ignore": ["SettingsProjectScope", "SettingsResourceScope"],
    }),
)


@dataclass(frozen=True)
class RenderOptions:
    """A validated snapshot of the settings.

    ``enabled`` and ``builtin_rules`` must be booleans; ``plausibility`` may be
    a :class:`Plausibility` or its string value (it is stored as the enum).
    Anything else raises :class:`ParseError`.
    """

    enabled: bool = True
    builtin_rules: bool = True
    plausibility: Plausibility = Plausibility.NORMAL

    def __post_init__(self) -> None:
        for name in ("enabled", "builtin_rules"):
            if not isinstance(getattr(self, name), bool):
                raise ParseError(f"{name} must be true or false, got {describe_value(getattr(self, name))}")
        object.__setattr__(self, "plausibility", parse_plausibility(self.plausibility))


def _flag(values: Mapping[str, Any], key: str, default: bool, warnings: List[str]) -> bool:
    if key not in values:
        return default
    value = values[key]
    if isinstance(value, bool):
        return value
    warnings.append(f"{key}: expected true or false, got {describe_value(value)}; using {str(default).lower()}")
    return default


def options_from_values(values: Mapping[str, Any]) -> Tuple[RenderOptions, Tuple[str, ...]]:
    """Validate raw setting values (missing keys take their defaults).

    Returns the options and a warning for every value that was ignored.
    ``values`` that is not a mapping raises :class:`ParseError`.
    """
    if not isinstance(values, Mapping):
        raise ParseError(f"setting values must be a mapping, got {type(values).__name__}")
    warnings: List[str] = []
    enabled = _flag(values, KEY_ENABLED, True, warnings)
    builtin_rules = _flag(values, KEY_BUILTIN_RULES, True, warnings)
    plausibility = Plausibility.NORMAL
    if KEY_PLAUSIBILITY in values:
        try:
            plausibility = parse_plausibility(values[KEY_PLAUSIBILITY])
        except ParseError as exc:
            warnings.append(f"{KEY_PLAUSIBILITY}: {exc}; using {Plausibility.NORMAL.value!r}")
    return RenderOptions(enabled, builtin_rules, plausibility), tuple(warnings)


class CachedValue:
    """The result of ``loader`` cached for ``ttl`` seconds.

    The renderer runs for every constant on screen; reading the settings each
    time would cost several calls into the core, so they are re-read at most
    once per ``ttl``.
    """

    def __init__(self, loader: Callable[[], Any], ttl: float = 1.0,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self._loader = loader
        self._ttl = ttl
        self._clock = clock
        self._value: Any = None
        self._stamp: Optional[float] = None

    def get(self) -> Any:
        now = self._clock()
        if self._stamp is None or now - self._stamp >= self._ttl or now < self._stamp:
            self._value = self._loader()
            self._stamp = now
        return self._value

    def invalidate(self) -> None:
        """Force the next :meth:`get` to call the loader."""
        self._stamp = None
