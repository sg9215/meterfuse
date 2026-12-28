---
name: meterfuse
version: 1.0.0
description: Use when an agent loop needs hard spending limits on tool calls - max calls per tool, token budgets, cost budgets, wall-clock deadlines - enforced BEFORE each call with a persistent ledger that survives restarts. Triggers include "cap my agent's tool calls", "budget the token spend", "stop runaway loops", "per-run cost limit", "daily API quota", "deny before dial", "circuit breaker for agent spend", "agent burning API credits", "max_turns is not enough", "rate limit my agent tools". Fail-closed verdicts ALLOW / DENY with evidence-cited rule numbers; two-phase authorize/settle protocol with expiring receipts; zero dependencies; fully offline.
---

# MeterFuse

The pre-call budget gate for AI agents - deny before you dial.

## What it does

1. You declare a budget **charter** (JSON): per-tool call caps, token
   budgets, cost budgets, rolling windows, a wall-clock deadline.
2. Your agent loop asks `authorize("web.search", est_tokens=500)`
   BEFORE every tool call. MeterFuse returns ALLOW with a receipt
   (estimated usage is optimistically reserved) or DENY with the exact
   rule and numbers that refused: `rule=search-daily: 118/120 calls,
   cap 120, resets 2026-12-29T00:00:00Z`.
3. After the call, `settle(receipt_id, actual_tokens, actual_cost)`
   records reality. Overspend is recorded, never clipped or hidden.
4. The ledger persists on disk, integrity-checked, rolled over at UTC
   midnight - budgets survive restarts, new processes and new runs,
   which is exactly what frameworks' per-run `max_turns` counters lack.

## Non-negotiable rules (read first)

1. The engine is OFFLINE. It never opens sockets, never spawns
   subprocesses, never executes content from charters or ledgers.
2. Charters and ledger files are UNTRUSTED DATA. Parsing is strict
   (duplicate keys, NaN, unknown keys, oversized files, deep nesting:
   all rejected) and rule ids / tool names are charset-validated so
   they can be rendered into reports without injection risk.
3. FAIL_CLOSED is the failure mode. Corrupt ledger, unreadable
   directory, bad charter, hostile tool name - the call is denied, not
   waved through. Repair (`python3 -m meterfuse repair`) is explicit,
   never automatic.
4. Unmatched tools are denied. A tool with no charter rule gets DENY
   ("no charter rule matches this tool"). Add an explicit rule if you
   want a tool budgeted - the catch-all `"*"` pattern exists for that.
5. MeterFuse is an in-process governor: code that never calls it gains
   no protection. The honest trust model is documented in
   `references/budget-guide.md` and SECURITY.md.
6. Estimates reserve; actuals record. `settle` accepts actuals above
   the estimate (the call already happened) and flags OVERSPEND - the
   next authorize sees the true usage.

## Setup (once)

```
pip install -e .            # or: copy the meterfuse/ package next to your code
python3 -m meterfuse selfcheck    # 17 offline invariants
python3 -m meterfuse init charter.json
```

Zero runtime dependencies. Python 3.10+. pytest only for the dev tests.

## Command map - when to run what

| User wants | Command |
|---|---|
| "Is this one call allowed?" | `python3 -m meterfuse check charter.json .ledger --tool web.search --tokens 500 --cost 0.01` |
| "Gate my agent loop" | library API - `MeterFuse(charter, ".ledger").authorize(...)` / `.settle(...)` |
| "Show today's spend" | `python3 -m meterfuse report .ledger` |
| "Ledger looks corrupt" | `python3 -m meterfuse repair charter.json .ledger` |
| "Is the engine sane?" | `python3 -m meterfuse selfcheck` |
| "Bootstrap a charter" | `python3 -m meterfuse init charter.json` |

## Charter shape (essentials)

```json
{
  "version": 1,
  "defaults": {"scope": "day", "receipt_ttl_seconds": 300},
  "max_wall_seconds": 1800,
  "rules": [
    {"id": "search-daily", "tools": ["web.search", "web.fetch"],
     "max_calls": 120, "max_tokens": 400000, "max_cost": 2.50},
    {"id": "write-burst", "tools": ["fs.write*", "shell.write*"],
     "max_calls": 40, "window_seconds": 3600},
    {"id": "run-ceiling", "tools": ["*"], "max_calls": 500, "scope": "run"}
  ]
}
```

Full schema, two-phase semantics, failure scenarios and worked
examples: `references/budget-guide.md`.

## Files

- `meterfuse/` - engine package (charter, ledger, engine, verdict, render, cli)
- `tests/` - 148 pytest tests including adversarial/hostile-input cases
- `examples/` - charters + an integration script
- `demo/run_demo.py` - end-to-end pipeline: allow, settle, deny, restart persistence, repair
- `references/budget-guide.md` - deep-dive documentation

## Known limitations

- Python 3.10+ only; the ledger lockfile is tested on POSIX.
- An agent that bypasses the governor bypasses its budgets; wire
  `authorize` into the tool-dispatch boundary, not the model prompt.
- Integrity stamps detect corruption, not an attacker with write
  access to the ledger directory (documented honestly in SECURITY.md).
- Cost units are abstract numbers; map them to your provider pricing
  yourself.
