"""The MeterFuse engine: pre-call budget authorization for agent tool calls.

Trust model (stated honestly):

- MeterFuse is an in-process governor. It cannot stop code that refuses
  to call it; it makes the *correct* path cheap and the verdicts
  authoritative. The persistent ledger lives outside the agent loop's
  memory, so restarts, fresh processes and new runs all inherit the same
  budgets - the property frameworks' per-run `max_turns` counters lack.
- Tool names, token estimates and cost units are supplied by the calling
  program. They are validated (charset / ranges) before use; they are
  never parsed as instructions and never echoed unescaped into reports.
- Every fault (corrupt ledger, unreadable dir, bad charter) resolves to
  FAIL_CLOSED: the call is denied. MeterFuse never guesses open.

Two-phase protocol:

1. ``authorize(tool, est_tokens, est_cost)`` -> ALLOW with a Receipt
   (optimistic reservation counted against every matching rule) or DENY
   with the refusing rule and its numbers. Receipts expire after
   ``receipt_ttl_seconds`` (default 300) so crashes cannot leak budget.
2. ``settle(receipt_id, actual_tokens, actual_cost)`` -> converts the
   reservation into a settled entry. Actuals may exceed estimates: the
   call already happened, so reality is recorded (flagged as overspend)
   rather than silently clipped.

Rule dimensions: max_calls, max_tokens, max_cost, optional
window_seconds (rolling, persistent). Scopes: "day" (UTC calendar day,
survives restarts) and "run" (per run_id). A charter-level
max_wall_seconds deadline applies per run via wall_deadline().
"""

from __future__ import annotations

import os
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from .charter import Charter, CharterError, Rule, parse_charter
from .ledger import (Ledger, LedgerError, validate_run_id, utc_day)
from .verdict import (ALLOW, DENY, FAIL_CLOSED, Receipt, Verdict)

MAX_TOOL_NAME = 96
TOOL_RE_CHARS = set(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    "._-/:")
MAX_EST_TOKENS = 10 ** 15
MAX_EST_COST = 10 ** 12
MAX_RECEIPT_ID_LEN = 64

_CLOCK: Callable[[], float] = time.time       # injected in tests


class EngineFault(Exception):
    """Raised when the engine cannot produce an honest verdict."""


def validate_tool_name(tool: str) -> str:
    if not isinstance(tool, str) or not tool:
        raise EngineFault("tool name must be a non-empty string")
    if len(tool) > MAX_TOOL_NAME:
        raise EngineFault(f"tool name longer than {MAX_TOOL_NAME} chars")
    bad = set(tool) - TOOL_RE_CHARS
    if bad:
        raise EngineFault(f"tool name contains invalid characters: {sorted(bad)!r}")
    if tool.startswith("/"):
        raise EngineFault("tool name must not be path-like (leading '/')")
    if ".." in tool:
        raise EngineFault("tool name must not contain '..' (path-like)")
    return tool


def _new_receipt_id(now: float) -> str:
    return f"r{int(now * 1000):x}-{os.urandom(6).hex()}"


def _clamp_cost(value: float) -> float:
    return round(float(value), 6)


class MeterFuse:
    """Budget governor over a charter + persistent ledger."""

    def __init__(self, charter: Charter, ledger_dir: str, *,
                 run_id: Optional[str] = None,
                 now: Optional[float] = None,
                 use_wall_deadline: bool = True):
        self.charter = charter
        self.ledger = Ledger(ledger_dir, now=now)
        self.run_id = validate_run_id(run_id) if run_id else \
            f"run-{os.urandom(5).hex()}"
        self._now = float(now) if now is not None else None  # frozen test clock
        self._mono = None              # frozen monotonic clock for tests
        self._wall_started: Optional[float] = None
        self._use_wall_deadline = use_wall_deadline

    # ------------------------------------------------------------- clock

    def _time(self) -> float:
        return self._now if self._now is not None else _CLOCK()

    def _monotonic(self) -> float:
        return self._mono if self._mono is not None else time.monotonic()

    # ------------------------------------------------------------ public

    def authorize(self, tool: str, *, est_tokens: int = 0, est_cost: float = 0.0
                  ) -> Verdict:
        """Phase 1: decide BEFORE the call and reserve estimated usage."""
        try:
            tool = validate_tool_name(tool)
            est_tokens = self._validate_est(est_tokens, "est_tokens",
                                            MAX_EST_TOKENS, integer=True)
            est_cost = self._validate_est(est_cost, "est_cost", MAX_EST_COST)
        except EngineFault as exc:
            return Verdict(FAIL_CLOSED, str(exc), tool=str(tool)[:MAX_TOOL_NAME])

        if self._wall_expired():
            return self._fuse(tool, "run wall-clock deadline exhausted",
                              rule_id="max_wall_seconds",
                              usage_line=f"wall deadline "
                                         f"{self.charter.max_wall_seconds}s exceeded")

        try:
            rules = self.charter.rules_for(tool)
            if not rules:
                return self._fuse(
                    tool, "no charter rule matches this tool (fail closed)",
                    rule_id=None,
                    usage_line="unmatched tools are denied by policy")
        except Exception as exc:                       # pragma: no cover
            return self._fuse(tool, f"charter matching failed: "
                                    f"{exc.__class__.__name__}")

        state = self._load_state()
        if state is None:
            return self._fuse(tool, "ledger unreadable (fail closed)",
                              rule_id=None)

        now = self._time()
        for rule in rules:
            verdict = self._check_rule(rule, tool, est_tokens, est_cost, state, now)
            if verdict.decision != ALLOW:
                return self._finalize_fuse(verdict, tool)

        return self._grant(rules, tool, est_tokens, est_cost, state, now)

    def _finalize_fuse(self, verdict: Verdict, tool: str) -> Verdict:
        """Record every blown fuse (any DENY) in the ledger history."""
        if verdict.decision == DENY and not verdict.evidence.get("fuse"):
            self._record_fuse(tool, verdict.reason,
                              verdict.evidence.get("rule_id"))
        return verdict

    def settle(self, receipt_id: str, *, actual_tokens: int = 0,
               actual_cost: float = 0.0, overspent_ok: bool = True) -> Verdict:
        """Phase 2: convert a reservation into settled usage."""
        try:
            if not isinstance(receipt_id, str) or not receipt_id or \
                    len(receipt_id) > MAX_RECEIPT_ID_LEN:
                raise EngineFault("receipt id is malformed")
            actual_tokens = self._validate_est(actual_tokens, "actual_tokens",
                                               MAX_EST_TOKENS, integer=True)
            actual_cost = self._validate_est(actual_cost, "actual_cost",
                                             MAX_EST_COST)
        except EngineFault as exc:
            return Verdict(FAIL_CLOSED, str(exc))

        found: List[Optional[Tuple[Dict[str, Any], Dict[str, Any]]]] = [None]

        def mutate(doc: Dict[str, Any], now: float) -> None:
            res = doc["reservations"].pop(receipt_id, None)
            if res is None:
                found[0] = None
                return
            found[0] = (res, doc)
            entry = {
                "kind": "settle",
                "tool": res["tool"],
                "run_id": res["run_id"],
                "rule_ids": list(res["rule_ids"]),
                "est_tokens": int(res["est_tokens"]),
                "est_cost": _clamp_cost(res["est_cost"]),
                "tokens": int(actual_tokens),
                "cost": _clamp_cost(actual_cost),
                "overspend": bool(
                    actual_tokens > int(res["est_tokens"]) or
                    actual_cost > float(res["est_cost"]) + 1e-9),
                "at": now,
                "receipt": receipt_id,
            }
            doc["entries"].append(entry)
            doc["totals"]["calls"] += 1
            doc["totals"]["tokens"] += int(actual_tokens)
            doc["totals"]["cost"] = _clamp_cost(
                doc["totals"]["cost"] + actual_cost)
            run = doc["runs"].setdefault(res["run_id"],
                                         self._fresh_run(res["run_id"], now))
            run["last_seen"] = now
            run["calls"] = int(run["calls"]) + 1
            run["tokens"] = int(run["tokens"]) + int(actual_tokens)
            run["cost"] = _clamp_cost(run["cost"] + actual_cost)

        try:
            self.ledger.update(mutate)
        except LedgerError as exc:
            return Verdict(FAIL_CLOSED, f"ledger fault during settle: {exc}")
        except Exception as exc:  # fail closed on unexpected faults
            return Verdict(FAIL_CLOSED, f"settle fault: {exc.__class__.__name__}")

        if not found or found[0] is None:
            return Verdict(
                DENY, "receipt not found or already settled "
                      "(unknown, expired, or double settle)",
                evidence={"receipt_id": receipt_id})
        res = found[0][0]
        overspent = bool(
            int(actual_tokens) > int(res["est_tokens"]) or
            float(actual_cost) > float(res["est_cost"]) + 1e-9)
        return Verdict(
            ALLOW, "settlement recorded"
            + (" (overspend recorded; next authorize sees it)" if overspent
               else ""),
            tool=res["tool"], run_id=res["run_id"],
            evidence={"receipt_id": receipt_id,
                      "tokens": int(actual_tokens),
                      "cost": _clamp_cost(actual_cost),
                      "overspend": overspent})

    def report(self) -> Dict[str, Any]:
        """Usage snapshot for today (read-only; integrity-checked)."""
        try:
            state = self._load_state()
        except LedgerError as exc:
            return {"status": FAIL_CLOSED, "error": str(exc)}
        if state is None:
            return {"status": FAIL_CLOSED, "error": "ledger unreadable"}
        return {
            "status": "OK",
            "day": state["day"],
            "totals": dict(state["totals"]),
            "runs": {rid: {
                "calls": run["calls"], "tokens": run["tokens"],
                "cost": run["cost"], "last_seen": run["last_seen"]}
                for rid, run in sorted(state["runs"].items())},
            "active_reservations": len(state["reservations"]),
            "settled_entries": len(state["entries"]),
            "fuse_history": list(state["fuse_history"]),
        }

    # ------------------------------------------------------------ helpers

    @staticmethod
    def _validate_est(value: Any, name: str, maximum: float, *,
                      integer: bool = False):
        if isinstance(value, bool):
            raise EngineFault(f"{name} must be a number")
        if integer:
            if isinstance(value, float):
                if not value.is_integer():
                    raise EngineFault(f"{name} must be an integer")
                value = int(value)
            if not isinstance(value, int):
                raise EngineFault(f"{name} must be a number")
        else:
            if not isinstance(value, (int, float)):
                raise EngineFault(f"{name} must be a number")
            if isinstance(value, float) and not (value == value) or \
                    value in (float("inf"), float("-inf")):
                raise EngineFault(f"{name} must be finite")
        if value < 0 or value > maximum:
            raise EngineFault(f"{name} out of range (0..{maximum})")
        return value

    def _wall_expired(self) -> bool:
        limit = self.charter.max_wall_seconds
        if limit is None or not self._use_wall_deadline:
            return False
        # The run wall clock starts at the first budgeted call.
        if self._wall_started is None:
            self._wall_started = self._monotonic()
        elapsed = self._monotonic() - self._wall_started
        return elapsed > limit

    def _load_state(self) -> Optional[Dict[str, Any]]:
        try:
            return self.ledger.load()
        except LedgerError:
            return None

    @staticmethod
    def _fresh_run(run_id: str, now: float) -> Dict[str, Any]:
        return {"started_at": now, "last_seen": now,
                "calls": 0, "tokens": 0, "cost": 0.0}

    def _fuse(self, tool: str, reason: str, *, rule_id: Optional[str] = None,
              usage_line: str = "") -> Verdict:
        """Record a blown fuse and return a DENY verdict (fail closed)."""
        self._record_fuse(str(tool)[:MAX_TOOL_NAME], reason, rule_id)
        return Verdict(DENY, reason, tool=str(tool)[:MAX_TOOL_NAME],
                       run_id=self.run_id,
                       evidence={"fuse": True, "rule_id": rule_id,
                                 "usage_line": usage_line})

    def _record_fuse(self, tool: str, reason: str,
                     rule_id: Optional[str]) -> None:
        entry = {"at": self._time(), "tool": str(tool)[:MAX_TOOL_NAME],
                 "reason": reason}
        if rule_id:
            entry["rule_id"] = rule_id
        try:
            self.ledger.update(lambda doc, now: doc["fuse_history"].append(entry))
        except LedgerError:
            pass  # the verdict stands even if history cannot be written

    # ---------------------------------------------------------- rule math

    def _check_rule(self, rule: Rule, tool: str, est_tokens: int,
                    est_cost: float, doc: Dict[str, Any], now: float
                    ) -> Verdict:
        usage = self._rule_usage(rule, doc, now)
        line = self._usage_line(rule, usage, est_tokens, est_cost)
        evidence = {"rule_id": rule.id, "scope": rule.scope,
                    "usage_line": line}

        if rule.max_calls is not None and usage["calls"] + 1 > rule.max_calls:
            evidence["calls_used"] = usage["calls"]
            evidence["max_calls"] = rule.max_calls
            evidence["resets"] = self._reset_hint(rule, doc, now)
            return Verdict(DENY, f"call budget exhausted for rule {rule.id}",
                           tool=tool, run_id=self.run_id, evidence=evidence)

        if rule.max_tokens is not None and \
                usage["tokens"] + est_tokens > rule.max_tokens:
            evidence["tokens_used"] = usage["tokens"]
            evidence["max_tokens"] = rule.max_tokens
            evidence["est_tokens"] = est_tokens
            return Verdict(DENY, f"token budget exhausted for rule {rule.id}",
                           tool=tool, run_id=self.run_id, evidence=evidence)

        if rule.max_cost is not None and \
                usage["cost"] + est_cost > rule.max_cost + 1e-9:
            evidence["cost_used"] = usage["cost"]
            evidence["max_cost"] = rule.max_cost
            evidence["est_cost"] = est_cost
            return Verdict(DENY, f"cost budget exhausted for rule {rule.id}",
                           tool=tool, run_id=self.run_id, evidence=evidence)
        return Verdict(ALLOW, "within budget", tool=tool,
                       run_id=self.run_id, evidence=evidence)

    def _rule_usage(self, rule: Rule, doc: Dict[str, Any], now: float
                    ) -> Dict[str, Any]:
        """Aggregate committed usage + live reservations for one rule."""
        usage = {"calls": 0, "tokens": 0, "cost": 0.0}
        if rule.window_seconds is not None:
            horizon = now - rule.window_seconds
            for entry in doc["entries"]:
                if entry.get("at", 0) >= horizon and \
                        self._entry_matches_rule(entry, rule):
                    usage["calls"] += 1
                    usage["tokens"] += int(entry.get("tokens", 0))
                    usage["cost"] += float(entry.get("cost", 0.0))
            for res in doc["reservations"].values():
                if res.get("granted_at", 0) >= horizon and \
                        rule.id in res.get("rule_ids", []):
                    usage["calls"] += 1
                    usage["tokens"] += int(res.get("est_tokens", 0))
                    usage["cost"] += float(res.get("est_cost", 0.0))
        elif rule.scope == "day":
            for entry in doc["entries"]:
                if self._entry_matches_rule(entry, rule):
                    usage["calls"] += 1
                    usage["tokens"] += int(entry.get("tokens", 0))
                    usage["cost"] += float(entry.get("cost", 0.0))
            for res in doc["reservations"].values():
                if rule.id in res.get("rule_ids", []):
                    usage["calls"] += 1
                    usage["tokens"] += int(res.get("est_tokens", 0))
                    usage["cost"] += float(res.get("est_cost", 0.0))
        else:  # scope == "run"
            run = doc["runs"].get(self.run_id)
            if run is not None:
                # Run-scope rules match by tool pattern, counted per run.
                for entry in doc["entries"]:
                    if entry.get("run_id") == self.run_id and \
                            self._entry_matches_rule(entry, rule):
                        usage["calls"] += 1
                        usage["tokens"] += int(entry.get("tokens", 0))
                        usage["cost"] += float(entry.get("cost", 0.0))
                for res in doc["reservations"].values():
                    if res.get("run_id") == self.run_id and \
                            rule.id in res.get("rule_ids", []):
                        usage["calls"] += 1
                        usage["tokens"] += int(res.get("est_tokens", 0))
                        usage["cost"] += float(res.get("est_cost", 0.0))
        usage["cost"] = _clamp_cost(usage["cost"])
        return usage

    @staticmethod
    def _entry_matches_rule(entry: Dict[str, Any], rule: Rule) -> bool:
        """A settled entry charges every rule it was granted under.

        For entries written before this rule existed (or hand-replayed
        ledgers), fall back to tool-pattern matching.
        """
        rule_ids = entry.get("rule_ids")
        if rule_ids is not None and entry.get("kind") == "settle":
            return rule.id in rule_ids
        tool = entry.get("tool", "")
        return rule.matches(tool)

    def _reset_hint(self, rule: Rule, doc: Dict[str, Any], now: float) -> str:
        if rule.window_seconds is not None:
            # oldest settled call in window frees the rule again
            times = [e.get("at", 0) for e in doc["entries"]
                     if self._entry_matches_rule(e, rule)]
            times.sort()
            if times:
                free_at = times[0] + rule.window_seconds
                return f"rolling window frees at {utc_day(free_at)} " \
                       f"{time.strftime('%H:%M:%S', time.gmtime(free_at))}Z"
            return "rolling window"
        if rule.scope == "day":
            day_start = now - (now % 86400)
            return f"resets {utc_day(day_start + 86400)}T00:00:00Z"
        return "resets on new run"

    def _usage_line(self, rule: Rule, usage: Dict[str, Any],
                    est_tokens: int, est_cost: float) -> str:
        parts = [f"{usage['calls']} calls"]
        if rule.max_calls is not None:
            parts.append(f"cap {rule.max_calls}")
        if rule.max_tokens is not None:
            parts.append(f"{usage['tokens']}/{rule.max_tokens} tok")
        if rule.max_cost is not None:
            parts.append(f"{usage['cost']}/{rule.max_cost} cost")
        return ", ".join(parts)

    # -------------------------------------------------------------- grant

    def _grant(self, rules: List[Rule], tool: str, est_tokens: int,
               est_cost: float, doc_unused: Dict[str, Any], now: float
               ) -> Verdict:
        ttl = self.charter.default_receipt_ttl
        receipt_id = _new_receipt_id(now)
        rule_ids = tuple(rule.id for rule in rules)
        receipt = Receipt(receipt_id=receipt_id, tool=tool,
                          rule_ids=rule_ids, est_tokens=int(est_tokens),
                          est_cost=_clamp_cost(est_cost),
                          granted_at=now, expires_at=now + ttl,
                          run_id=self.run_id)

        def mutate(doc: Dict[str, Any], commit_now: float) -> None:
            # Re-verify budgets inside the locked transaction to avoid
            # TOCTOU with concurrent processes authorizing at once.
            for rule in rules:
                usage = self._rule_usage(rule, doc, commit_now)
                if rule.max_calls is not None and \
                        usage["calls"] + 1 > rule.max_calls:
                    raise _RaceDenied(rule.id, usage)
                if rule.max_tokens is not None and \
                        usage["tokens"] + est_tokens > rule.max_tokens:
                    raise _RaceDenied(rule.id, usage)
                if rule.max_cost is not None and \
                        usage["cost"] + est_cost > rule.max_cost + 1e-9:
                    raise _RaceDenied(rule.id, usage)
            doc["reservations"][receipt_id] = {
                "receipt_id": receipt_id, "tool": tool,
                "rule_ids": list(rule_ids), "est_tokens": int(est_tokens),
                "est_cost": _clamp_cost(est_cost),
                "granted_at": commit_now, "expires_at": commit_now + ttl,
                "run_id": self.run_id}
            run = doc["runs"].setdefault(self.run_id,
                                         self._fresh_run(self.run_id, commit_now))
            run["last_seen"] = commit_now

        try:
            self.ledger.update(mutate)
        except _RaceDenied as race:
            verdict = Verdict(
                DENY, f"call budget exhausted for rule {race.rule.id} "
                      "(lost authorization race)",
                tool=tool, run_id=self.run_id,
                evidence={"rule_id": race.rule.id,
                          "usage_line": self._usage_line(
                              race.rule, race.usage, est_tokens, est_cost),
                          "race": True})
            return self._finalize_fuse(verdict, tool)
        except LedgerError as exc:
            return self._fuse(tool, f"ledger fault during grant: {exc}")

        line = "; ".join(self._usage_line(rule,
                                          self._rule_usage(
                                              rule, self._last_doc(), now),
                                          est_tokens, est_cost)
                         for rule in rules)
        return Verdict(ALLOW, "reserved; settle with the receipt after the call",
                       tool=tool, run_id=self.run_id, receipt=receipt,
                       evidence={"rule_ids": list(rule_ids),
                                 "usage_line": line,
                                 "expires_at": receipt.expires_at})

    def _last_doc(self) -> Dict[str, Any]:
        try:
            return self.ledger._doc or {"entries": [], "reservations": {},
                                        "runs": {}}
        except Exception:                               # pragma: no cover
            return {"entries": [], "reservations": {}, "runs": {}}

    # ------------------------------------------------------ repair + wall

    def repair(self) -> Verdict:
        """Explicit repair after FAIL_CLOSED. Never called automatically."""
        try:
            doc = self.ledger.repair()
        except LedgerError as exc:
            return Verdict(FAIL_CLOSED, f"repair failed: {exc}")
        return Verdict(ALLOW, "ledger repaired from backup or reset",
                       evidence={"day": doc.get("day", ""),
                                 "entries": len(doc.get("entries", []))})

    def wall_deadline(self) -> Optional[float]:
        """Start (once) and return the absolute monotonic deadline, if any.

        The clock starts at the first budgeted authorize() call (or the
        first call to this method) - never at engine construction.
        """
        limit = self.charter.max_wall_seconds
        if limit is None:
            return None
        if self._wall_started is None:
            self._wall_started = self._monotonic()
        return self._wall_started + limit


class _RaceDenied(Exception):
    def __init__(self, rule: Rule, usage: Dict[str, Any]):
        super().__init__(rule.id)
        self.rule = rule
        self.usage = usage


def load_engine(charter_path: str, ledger_dir: str, *,
                run_id: Optional[str] = None) -> MeterFuse:
    """Convenience: build an engine from a charter file path."""
    try:
        charter = parse_charter(open(charter_path, "rb").read())
    except (OSError, CharterError) as exc:
        raise EngineFault(f"charter load failed: {exc}") from exc
    return MeterFuse(charter, ledger_dir, run_id=run_id)
