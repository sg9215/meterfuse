"""Markdown / text rendering for MeterFuse reports.

Tool names, rule ids and reasons arrive charset-validated from the
engine, but rendering applies an explicit escape pass anyway: reports
are plain-text/Markdown artifacts that must never carry executable
markup. Pipes and backslashes are neutralized, control characters are
dropped, and every line is capped.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List

MAX_LINE = 200


def esc(value: Any) -> str:
    """Neutralize a validated string for Markdown/plain report lines."""
    text = str(value)
    text = "".join(ch for ch in text if ch.isprintable())
    for ch in ("|", "`", "\\", "<", ">", "[", "]", "#", "*"):
        text = text.replace(ch, " " if ch != "\\" else "/")
    return text[:MAX_LINE]


def _fmt_num(value: Any) -> str:
    if isinstance(value, float):
        return f"{value:.4f}".rstrip("0").rstrip(".")
    return str(value)


def render_report(report: Dict[str, Any]) -> str:
    """Human-readable Markdown report from engine.report()."""
    lines: List[str] = []
    status = report.get("status", "UNKNOWN")
    lines.append(f"# MeterFuse ledger report - {esc(status)}")
    lines.append("")
    if status != "OK":
        lines.append(f"Fault: {esc(report.get('error', 'unknown'))}")
        lines.append("")
        lines.append("Run `python3 -m meterfuse repair` to attempt recovery "
                     "from the backup sidecar (fail-closed policy: the "
                     "fault is never hidden).")
        return "\n".join(lines)

    lines.append(f"Ledger day: {esc(report.get('day', ''))}")
    totals = report.get("totals", {})
    lines.append(f"Settled today: {_fmt_num(totals.get('calls', 0))} calls, "
                 f"{_fmt_num(totals.get('tokens', 0))} tokens, "
                 f"{_fmt_num(totals.get('cost', 0.0))} cost units")
    lines.append("")
    runs = report.get("runs", {})
    if runs:
        lines.append("## Runs")
        lines.append("")
        lines.append("| run_id | calls | tokens | cost | last_seen |")
        lines.append("|---|---|---|---|---|")
        for run_id, run in runs.items():
            lines.append(f"| {esc(run_id)} | {_fmt_num(run.get('calls', 0))} "
                         f"| {_fmt_num(run.get('tokens', 0))} "
                         f"| {_fmt_num(run.get('cost', 0.0))} "
                         f"| {float(run.get('last_seen', 0)):.0f} |")
        lines.append("")
    else:
        lines.append("No runs recorded today.")
        lines.append("")

    lines.append(f"Active reservations: "
                 f"{_fmt_num(report.get('active_reservations', 0))}")
    lines.append(f"Settled entries kept: "
                 f"{_fmt_num(report.get('settled_entries', 0))}")

    fuses = report.get("fuse_history", [])
    if fuses:
        lines.append("")
        lines.append("## Blown fuses (most recent last)")
        lines.append("")
        for fuse in fuses:
            rule = fuse.get("rule_id") or "-"
            lines.append(f"- {float(fuse.get('at', 0)):.0f} "
                         f"{esc(fuse.get('tool', ''))}: "
                         f"{esc(fuse.get('reason', ''))} (rule {esc(rule)})")
    return "\n".join(lines)


def render_verdict(verdict_json: Dict[str, Any]) -> str:
    """Single-line verdict for CLI output."""
    decision = esc(verdict_json.get("decision", "?"))
    reason = esc(verdict_json.get("reason", ""))
    tool = esc(verdict_json.get("tool", ""))
    evidence = verdict_json.get("evidence", {})
    usage = esc(evidence.get("usage_line", ""))
    rule = esc(evidence.get("rule_id") or
               ",".join(evidence.get("rule_ids", []) or []))
    parts = [decision]
    if tool:
        parts.append(tool)
    if rule:
        parts.append(f"[{rule}]")
    if usage:
        parts.append(usage)
    parts.append(f"- {reason}")
    receipt = verdict_json.get("receipt")
    if receipt:
        parts.append(f"receipt={esc(receipt.get('receipt_id', ''))}")
    return " ".join(parts)[:MAX_LINE]


def render_verdict_json(verdict_json: Dict[str, Any]) -> str:
    """Machine-readable verdict (full fidelity, one JSON object)."""
    return json.dumps(verdict_json, sort_keys=True, indent=2)
