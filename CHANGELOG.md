# Changelog

All notable changes to MeterFuse are documented here. The format is
based on [Keep a Changelog](https://keepachangelog.com/) and the
project adheres to [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-28

### Added
- Budget charter parser: strict JSON (duplicate keys, NaN/Infinity,
  unknown keys, oversized files, deep nesting all rejected), 64-rule
  cap, charset-validated rule ids and tool patterns, `..` rejection.
- Two-phase authorization protocol: `authorize()` reserves estimated
  usage with a TTL receipt; `settle()` records actuals (overspend
  flagged, never clipped).
- Rule dimensions: `max_calls`, `max_tokens`, `max_cost`, rolling
  `window_seconds`; `day` (persistent, UTC) and `run` (per run id)
  scopes; charter-level `max_wall_seconds` deadline.
- Persistent ledger: atomic commits (tmp+fsync+rename), SHA-256
  integrity stamps via `hmac.compare_digest`, `.bak` sidecar, UTC
  midnight rollover, 14-day history, bounded caps with compaction,
  O_EXCL lockfile with stale takeover.
- Verdicts with evidence: ALLOW / DENY / FAIL_CLOSED, usage lines
  with used/cap numbers and reset hints; blown-fuse history.
- CLI: `check`, `report`, `repair`, `selfcheck`, `init`; exit codes
  0/1/2; JSON and Markdown output with escaped, line-capped rendering.
- 148 pytest tests including an adversarial security suite (hostile
  charters, path-shaped tool names, symlinked day files, corrupted and
  forged ledgers, read-only ledger dirs, double settles, reservation
  storms, clock skew, real concurrent processes racing a shared
  budget) and a static no-network/no-subprocess import audit.
- Demo pipeline (`demo/run_demo.py`) covering allow/settle, deny,
  restart persistence, cross-process races, corruption and repair.
