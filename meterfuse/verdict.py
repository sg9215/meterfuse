"""Verdicts and evidence for MeterFuse decisions.

Every MeterFuse decision is a Verdict: ALLOW (a reservation receipt is
attached), DENY (the budget that refused is cited with numbers), or
FAIL_CLOSED (an integrity fault - refuse rather than guess). Evidence
strings are built only from validated values (rule ids and tool names
already passed charset checks), so they are safe to embed in reports.
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from typing import Any, Dict, Optional

ALLOW = "ALLOW"
DENY = "DENY"
FAIL_CLOSED = "FAIL_CLOSED"

DECISIONS = (ALLOW, DENY, FAIL_CLOSED)


@dataclass
class Receipt:
    """A granted reservation. settle() consumes it; TTL expires it."""
    receipt_id: str
    tool: str
    rule_ids: tuple
    est_tokens: int
    est_cost: float
    granted_at: float          # unix time, ledger clock
    expires_at: float          # unix time, ledger clock
    run_id: str


@dataclass
class Verdict:
    decision: str
    reason: str
    tool: str = ""
    run_id: str = ""
    evidence: Dict[str, Any] = field(default_factory=dict)
    receipt: Optional[Receipt] = None

    def summary(self) -> str:
        """One-line, report-safe summary. Values are charset-validated."""
        parts = [f"{self.decision} {self.tool}".strip()]
        if self.rule_id():
            parts.append(f"rule={self.rule_id()}")
        usage = self.evidence.get("usage_line")
        if usage:
            parts.append(str(usage))
        return " | ".join(parts)

    def rule_id(self) -> str:
        rule = self.evidence.get("rule_id")
        return str(rule) if rule else ""

    def to_json(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "decision": self.decision,
            "reason": self.reason,
            "evidence": _safe_evidence(self.evidence),
        }
        if self.tool:
            out["tool"] = self.tool
        if self.run_id:
            out["run_id"] = self.run_id
        if self.receipt is not None:
            out["receipt"] = dataclasses.asdict(self.receipt)
        return out


def _safe_evidence(evidence: Dict[str, Any]) -> Dict[str, Any]:
    """Copy evidence, stringifying non-scalar values defensively."""
    out: Dict[str, Any] = {}
    for key, value in evidence.items():
        if isinstance(value, (str, int, float, bool)) or value is None:
            out[key] = value
        elif isinstance(value, (list, tuple)) and all(
                isinstance(item, (str, int, float, bool)) or item is None
                for item in value):
            out[key] = list(value)
        else:
            out[key] = repr(value)
    return out
