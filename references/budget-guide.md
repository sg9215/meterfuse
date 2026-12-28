# MeterFuse Budget Guide

Everything the SKILL.md intentionally leaves out: the full charter
schema, the two-phase protocol in detail, failure scenarios, and
worked recipes. Read this before wiring MeterFuse into a long-running
agent.

## 1. The threat model, stated plainly

MeterFuse defends your budget against the failure modes that actually
happen in production agent loops:

- a confused loop that re-dials a failing tool hundreds of times;
- a sub-agent with an ambitious plan and no sense of cost;
- a nightly job restarted by cron whose "per-run" limits reset every
  launch while the *daily* spend accumulates;
- an integration bug that sends one call ten times.

It does NOT defend against:

- code that never calls `authorize` (it is an in-process governor —
  wire it into the tool-dispatch boundary, not the prompt);
- an attacker with write access to the ledger directory (integrity
  stamps detect corruption and torn writes, not forgery by the
  directory owner);
- provider lag: if your token meter reports usage seconds after the
  call, your estimate is the policy input — settle actuals to keep the
  ledger honest.

## 2. Charter schema

Top-level object. Unknown keys are rejected (fail closed).

| field | type | default | meaning |
|---|---|---|---|
| `version` | `1` | required | schema version, only `1` accepted |
| `defaults.scope` | `"day"` \| `"run"` | `"day"` | default scope for rules |
| `defaults.receipt_ttl_seconds` | int 1..3600 | `300` | reservation lifetime |
| `max_wall_seconds` | int 1..2592000 | none | per-run wall-clock deadline |
| `rules` | array (1..64) | required | the budget rules |

Rule object:

| field | type | default | meaning |
|---|---|---|---|
| `id` | string, `[A-Za-z0-9][A-Za-z0-9_.-]{0,63}` | required | cited in verdicts; must be unique |
| `tools` | 1..16 patterns, charset `A-Za-z0-9_*?.-/:`, max 64 chars, no `..` | required | fnmatch-style patterns against the tool name |
| `scope` | `"day"` \| `"run"` | from defaults | accounting scope |
| `max_calls` | int 0..1e15 | none | call-count cap |
| `max_tokens` | int 0..1e15 | none | token cap (estimates reserve, actuals record) |
| `max_cost` | number 0..1e15 | none | cost-unit cap |
| `window_seconds` | int 1..604800 | none | rolling window (implies persistent accounting) |

A rule must set at least one of `max_calls` / `max_tokens` /
`max_cost`. Every rule that matches a tool must allow the call — one
DENY refuses the call, and the refusing rule is cited.

### Matching semantics

- Tool names are validated: 1..96 chars, charset
  `A-Za-z0-9._-/:`, no leading `/`, no `..` anywhere. They are opaque
  identifiers, never paths, never instructions.
- Patterns use `fnmatch` semantics (`*` and `?`), matched
  case-sensitively. `"web.*"` matches `web.search` and `web.fetch`.
  A rule with `"tools": ["*"]` is a catch-all ceiling — with a
  catch-all present, no tool is ever "unmatched".

### Scope semantics

- `day` — usage keyed by the UTC calendar day, persisted in the
  ledger: every engine on the same ledger directory shares the budget
  across processes and restarts. Resets at 00:00:00 UTC.
- `run` — usage keyed by `run_id`: new runs start fresh, but a run id
  that reappears (a retried nightly job with a stable id) keeps its
  history. Idle runs are reaped from the ledger after 6 hours.
- `window_seconds` — rolling window over settled entries + live
  reservations, persistent (the ledger keeps the timestamps).

## 3. The two-phase protocol

```
verdict = engine.authorize("web.search", est_tokens=500, est_cost=0.01)
if verdict.decision == "ALLOW":
    receipt = verdict.receipt            # r<time>-<random>
    ... perform the real call ...
    engine.settle(receipt.receipt_id, actual_tokens=..., actual_cost=...)
```

1. **authorize** validates the inputs, checks the wall deadline,
   finds matching rules (none → DENY, fail closed), aggregates each
   rule's usage (settled entries + live reservations) and reserves the
   *estimate*. The reservation is counted by every subsequent
   authorize — two parallel calls cannot both squeeze under a cap.
2. **settle** converts the reservation into a settled entry with
   actuals. Actuals above the estimate are recorded and flagged
   `overspend` — reality is never clipped; the next authorize sees it.
   Settling an unknown/expired/settled receipt is a DENY.
3. Reservations expire after `receipt_ttl_seconds` (charter default
   300 s; capped at 3600 s). Expiry frees the reserved budget — a
   crashed call cannot block the ledger forever, and a receipt cannot
   be settled after expiry.

The reservation-then-settle split is what keeps parallel calls and
crashed calls from corrupting the accounting: estimates reserve,
actuals record, and the ledger is the single source of truth.

## 4. Wall-clock deadline

`max_wall_seconds` arms a monotonic clock at the *first budgeted call*
(engine construction does not start it). Every `authorize` checks it;
a tripped deadline DENIES with `rule_id: "max_wall_seconds"`. The
engine also exposes `wall_deadline()` so your loop can poll the same
deadline between calls. It is cooperative: checked at authorize
boundaries, not preemptively inside a blocking call — combine it with
your framework's own timeouts for hard interruption.

## 5. The ledger

One JSON document per UTC day, `day-YYYY-MM-DD.json` in the ledger
directory, each with:

- `entries` — settled calls (tool, run, rule ids, estimate, actuals,
  overspend flag, timestamp), capped at 512/day (oldest dropped);
- `reservations` — live receipts, capped at 256;
- `runs` — per-run aggregates, capped at 64, idle runs reaped at 6 h;
- `fuse_history` — every DENY with its rule and numbers, capped at
  100 (the audit trail of what the fuse stopped);
- `totals` — day totals for calls / tokens / cost;
- `integrity` — SHA-256 stamp over the payload (compared with
  `hmac.compare_digest`).

Writes are atomic: temp file + fsync + `os.replace`, directory fsync,
and a `.bak` sidecar rotated once per session. A concurrent-writer
storm is arbitrated by an O_EXCL lockfile (stale locks are taken over
after 30 s). Old day files expire after 14 days.

**Repair** (`python3 -m meterfuse repair charter.json .ledger` or
`engine.repair()`): restore from the `.bak` sidecar if it verifies,
else start a fresh day file (carrying over only the fuse history).
Repair is explicit — no code path repairs silently.

## 6. Verdicts and evidence

- `ALLOW` — evidence carries `rule_ids`, a `usage_line`
  (`1 calls, cap 120, 500/400000 tok, 0.01/2.5 cost`) and the receipt.
- `DENY` — evidence carries the refusing `rule_id`, its `usage_line`,
  the used/cap numbers and a `resets` hint (UTC reset time for day
  scopes, "freeing" time for windows, "resets on new run" for run
  scopes).
- `FAIL_CLOSED` — integrity faults: malformed tool name, bad receipt,
  charter load failure, settle faults. Fix the cause; repair recovers
  the ledger only when you ask.

Exit codes: `0` ALLOW, `1` DENY, `2` FAIL_CLOSED — CI-friendly.

## 7. Worked recipes

### Recipe A: cap a scraping loop (daily + burst + wall clock)

```json
{"version": 1,
 "rules": [
   {"id": "crawl-day", "tools": ["web.*"], "max_calls": 200,
    "max_tokens": 500000, "max_cost": 1.0},
   {"id": "crawl-burst", "tools": ["web.*"], "max_calls": 30,
    "window_seconds": 300}
 ],
 "max_wall_seconds": 1800}
```

Two rules match `web.*`; both must allow. The burst rule stops a
tight loop within seconds; the day rule bounds the whole job; the
wall clock bounds the run even if the tool is slow.

### Recipe B: nightly cron job with a stable run id

```python
engine = load_engine("charter.json", ".ledger", run_id=f"nightly-{date}")
```

Same run id + same day → the ledger keeps accumulating. Use a fresh
date-stamped run id if each cron fire should start clean, and a `day`
scope rule if the *day's* total must be capped regardless of restarts.

### Recipe C: a "secretary" budget for an expensive sub-agent

```json
{"version": 1,
 "rules": [{"id": "sub-agent", "tools": ["llm.*"],
            "max_tokens": 150000, "max_cost": 0.80, "scope": "run"}]}
```

Hand the sub-agent an engine with its own run id and this charter.
Its engine cannot see rules you did not grant, and every call it
makes is denied once its allowance is gone.

### Recipe D: dry-run accounting (estimate-only)

`python3 -m meterfuse check charter.json .ledger --tool llm.complete
--tokens 12000 --cost 0.30 --settle` reserves and settles the
estimate in one shot — useful to verify a charter's headroom before
the real workload runs.

## 8. Failure scenarios (and what the engine does)

| scenario | behavior |
|---|---|
| charter missing/invalid | `load_engine` raises `EngineFault` — never defaults open |
| ledger corrupted mid-day | authorize → DENY (fail closed); explicit repair restores `.bak` |
| two processes authorize the last slot simultaneously | one ALLOW, others DENY with `race: true` evidence |
| settle called twice | second is DENY ("already settled") |
| reservation never settled | expires after TTL; budget freed |
| clock steps backwards | ledger keys the day by the current clock; settled usage never goes negative; the worst case is an earlier reset |
| tool name with `\n`, ANSI codes, unicode homoglyphs | FAIL_CLOSED at the charset gate |
| pattern `../../etc/passwd` in a charter | CharterError at parse time | <!-- foundry:ignore documents rejection behavior -->
| symlinked day file | refused (`refusing symlinked day file`) |
| ledger directory replaced by a file | DENY, no crash |

## 9. Performance notes

Every `authorize` does one locked ledger load+commit (a JSON file
read/write of at most a few hundred entries) — milliseconds on any
 SSD, well under the latency of the API call it guards. Settles are
the same cost. For hot loops, authorize at the tool-dispatch boundary
(once per real call), not per retry within a tool.
