"""Charter parsing for MeterFuse.

A charter is the declarative budget contract for an agent run:

```json
{
  "version": 1,
  "defaults": {"scope": "day", "receipt_ttl_seconds": 300},
  "rules": [
    {"id": "search-daily",
     "tools": ["web.search", "web.fetch"],
     "max_calls": 120,
     "max_tokens": 400000,
     "max_cost": 2.50},
    {"id": "write-burst",
     "tools": ["fs.write*"],
     "max_calls": 40,
     "window_seconds": 3600},
    {"id": "run-ceiling",
     "tools": ["*"],
     "max_calls": 500,
     "scope": "run"}
  ],
  "max_wall_seconds": 1800,
  "tool_charset": "default"
}
```

Security stance (fail closed):

- Charters are UNTRUSTED DATA. Parsing is strict: duplicate keys, NaN /
  Infinity, unknown keys, oversized files, over-deep nesting and
  out-of-domain values are all hard errors - never defaults.
- The parser never touches the network, never imports user modules, and
  never evaluates anything.
- Rule ids and tool patterns are validated against a strict charset so
  they can be rendered into reports and matched without injection risk.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Any, Dict, List, Optional, Tuple

MAX_CHARTER_BYTES = 1 * 1024 * 1024      # 1 MiB
MAX_RULES = 64
MAX_DEPTH = 8
MAX_NUMBER = 10 ** 15                    # sane ceiling for counters/costs
MAX_WINDOW_SECONDS = 7 * 86400
MAX_TTL_SECONDS = 3600
MAX_WALL_SECONDS = 30 * 86400
MAX_PATTERNS_PER_RULE = 16

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_PATTERN_RE = re.compile(r"^[A-Za-z0-9_*?.\-/:]{1,64}$")

_CHARTER_KEYS = {"version", "defaults", "rules", "max_wall_seconds"}
_DEFAULT_KEYS = {"scope", "receipt_ttl_seconds"}
_RULE_KEYS = {"id", "tools", "scope", "max_calls", "max_tokens", "max_cost",
              "window_seconds"}

VALID_SCOPES = ("run", "day")
VALID_CHARSETS = ("default",)


class CharterError(ValueError):
    """Raised for any invalid charter. Message is safe to display."""


@dataclass(frozen=True)
class Rule:
    id: str
    patterns: Tuple[str, ...]
    scope: str                      # "run" | "day"
    max_calls: Optional[int] = None
    max_tokens: Optional[int] = None
    max_cost: Optional[float] = None
    window_seconds: Optional[int] = None

    def matches(self, tool: str) -> bool:
        return any(fnmatchcase(tool, p) for p in self.patterns)

    def to_json(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {"id": self.id, "tools": list(self.patterns),
                               "scope": self.scope}
        for key in ("max_calls", "max_tokens", "max_cost", "window_seconds"):
            value = getattr(self, key)
            if value is not None:
                out[key] = value
        return out


@dataclass(frozen=True)
class Charter:
    rules: Tuple[Rule, ...]
    max_wall_seconds: Optional[int]
    default_scope: str
    default_receipt_ttl: int

    def rules_for(self, tool: str) -> List[Rule]:
        return [rule for rule in self.rules if rule.matches(tool)]


def _reject_constant(name: str) -> None:
    raise CharterError(f"invalid JSON literal: {name}")


def _pairs_hook(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    seen: Dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            raise CharterError(f"duplicate key in charter: {key!r}")
        seen[key] = value
    return seen


def _check_depth(node: Any, depth: int = 0) -> None:
    if depth > MAX_DEPTH:
        raise CharterError("charter nesting too deep")
    if isinstance(node, dict):
        for value in node.values():
            _check_depth(value, depth + 1)
    elif isinstance(node, list):
        for value in node:
            _check_depth(value, depth + 1)


def _number(value: Any, what: str, *, integer: bool = False,
            maximum: float = MAX_NUMBER) -> Any:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise CharterError(f"{what} must be a number")
    if isinstance(value, float):
        if not math.isfinite(value):
            raise CharterError(f"{what} must be finite")
        if integer:
            if not value.is_integer():
                raise CharterError(f"{what} must be an integer")
            value = int(value)
    if value < 0 or value > maximum:
        raise CharterError(f"{what} out of range (0..{maximum})")
    return value


def _optional_number(raw: Dict[str, Any], key: str, what: str, *,
                     integer: bool = False,
                     maximum: float = MAX_NUMBER) -> Optional[Any]:
    if key not in raw:
        return None
    return _number(raw[key], what, integer=integer, maximum=maximum)


def _load_json(raw: bytes) -> Any:
    if len(raw) > MAX_CHARTER_BYTES:
        raise CharterError("charter file exceeds 1 MiB cap")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CharterError("charter is not valid UTF-8") from exc
    try:
        data = json.loads(text, parse_constant=_reject_constant,
                          object_pairs_hook=_pairs_hook)
    except json.JSONDecodeError as exc:
        raise CharterError(f"charter is not valid JSON: "
                           f"line {exc.lineno} column {exc.colno}") from exc
    _check_depth(data)
    return data


def parse_charter(raw: bytes) -> Charter:
    """Parse and validate charter bytes. Raises CharterError on any fault."""
    data = _load_json(raw)
    if not isinstance(data, dict):
        raise CharterError("charter must be a JSON object")

    unknown = set(data) - _CHARTER_KEYS
    if unknown:
        raise CharterError(f"unknown charter keys: {sorted(unknown)}")

    version = data.get("version")
    if version != 1:
        raise CharterError("charter version must be 1")

    defaults = data.get("defaults", {})
    if not isinstance(defaults, dict):
        raise CharterError("defaults must be an object")
    unknown_defaults = set(defaults) - _DEFAULT_KEYS
    if unknown_defaults:
        raise CharterError(f"unknown defaults keys: {sorted(unknown_defaults)}")

    default_scope = defaults.get("scope", "day")
    if default_scope not in VALID_SCOPES:
        raise CharterError(f"defaults.scope must be one of {VALID_SCOPES}")
    default_ttl = _optional_number(defaults, "receipt_ttl_seconds",
                                   "defaults.receipt_ttl_seconds",
                                   integer=True, maximum=MAX_TTL_SECONDS)
    if default_ttl is None:
        default_ttl = 300
    if default_ttl < 1:
        raise CharterError("defaults.receipt_ttl_seconds must be >= 1")

    max_wall = _optional_number(data, "max_wall_seconds", "max_wall_seconds",
                                integer=True, maximum=MAX_WALL_SECONDS)
    if max_wall is not None and max_wall < 1:
        raise CharterError("max_wall_seconds must be >= 1")

    raw_rules = data.get("rules", [])
    if not isinstance(raw_rules, list):
        raise CharterError("rules must be an array")
    if len(raw_rules) > MAX_RULES:
        raise CharterError(f"too many rules (max {MAX_RULES})")

    rules: List[Rule] = []
    seen_ids: set = set()
    for index, raw_rule in enumerate(raw_rules):
        rules.append(_parse_rule(raw_rule, index, default_scope, seen_ids))
    if not rules:
        raise CharterError("charter must define at least one rule")

    return Charter(rules=tuple(rules), max_wall_seconds=max_wall,
                   default_scope=default_scope, default_receipt_ttl=default_ttl)


def _parse_rule(raw_rule: Any, index: int, default_scope: str,
                seen_ids: set) -> Rule:
    if not isinstance(raw_rule, dict):
        raise CharterError(f"rules[{index}] must be an object")
    unknown = set(raw_rule) - _RULE_KEYS
    if unknown:
        raise CharterError(f"rules[{index}]: unknown keys: {sorted(unknown)}")

    rule_id = raw_rule.get("id")
    if not isinstance(rule_id, str) or not _ID_RE.match(rule_id):
        raise CharterError(f"rules[{index}].id must match [A-Za-z0-9][A-Za-z0-9_.-]{{0,63}}")
    if rule_id in seen_ids:
        raise CharterError(f"duplicate rule id: {rule_id!r}")
    seen_ids.add(rule_id)

    patterns_raw = raw_rule.get("tools")
    if not isinstance(patterns_raw, list) or not patterns_raw:
        raise CharterError(f"rules[{index}].tools must be a non-empty array")
    if len(patterns_raw) > MAX_PATTERNS_PER_RULE:
        raise CharterError(f"rules[{index}].tools: too many patterns "
                           f"(max {MAX_PATTERNS_PER_RULE})")
    patterns = []
    for pattern in patterns_raw:
        if not isinstance(pattern, str) or not _PATTERN_RE.match(pattern):
            raise CharterError(
                f"rules[{index}].tools: invalid pattern {pattern!r} "
                "(charset A-Za-z0-9_*?.-/:, max 64 chars)")
        if ".." in pattern:
            raise CharterError(
                f"rules[{index}].tools: pattern {pattern!r} must not "
                "contain '..' (path-like patterns are refused)")
        patterns.append(pattern)

    scope = raw_rule.get("scope", default_scope)
    if scope not in VALID_SCOPES:
        raise CharterError(f"rules[{index}].scope must be one of {VALID_SCOPES}")
    window = _optional_number(raw_rule, "window_seconds",
                              f"rules[{index}].window_seconds",
                              integer=True, maximum=MAX_WINDOW_SECONDS)
    if window is not None and window < 1:
        raise CharterError(f"rules[{index}].window_seconds must be >= 1")

    max_calls = _optional_number(raw_rule, "max_calls",
                                 f"rules[{index}].max_calls",
                                 integer=True)
    max_tokens = _optional_number(raw_rule, "max_tokens",
                                  f"rules[{index}].max_tokens",
                                  integer=True)
    max_cost = _optional_number(raw_rule, "max_cost",
                                f"rules[{index}].max_cost")

    if max_calls is None and max_tokens is None and max_cost is None:
        raise CharterError(
            f"rules[{index}] ({rule_id}) must set at least one of "
            "max_calls / max_tokens / max_cost")

    return Rule(id=rule_id, patterns=tuple(patterns), scope=scope,
                max_calls=max_calls, max_tokens=max_tokens, max_cost=max_cost,
                window_seconds=window)


def load_charter(path: str) -> Charter:
    """Load a charter from a filesystem path (read-only, capped)."""
    with open(path, "rb") as handle:
        raw = handle.read(MAX_CHARTER_BYTES + 1)
    return parse_charter(raw)
