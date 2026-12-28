# Security Policy

## Supported versions

| version | status |
|---|---|
| 1.0.0 | supported |

## Reporting a vulnerability

Open a GitHub issue marked `security` or email the maintainer. Please
include a reproduction (charter, ledger state, and call sequence).
MeterFuse is a security tool; reports about bypasses, injection, or
fail-open behavior are treated as high priority.

## What MeterFuse guarantees

- **Offline**: the engine never opens sockets, never spawns
  subprocesses, never imports user modules, never evaluates content.
  A static import audit test (`test_no_network_no_subprocess_in_engine`)
  pins this.
- **Fail closed**: every fault — corrupt ledger, unreadable directory,
  invalid charter, hostile tool name, symlinked day file — resolves to
  DENY or FAIL_CLOSED. No code path degrades to open.
- **Untrusted inputs are inert**: charters and ledger files are parsed
  strictly (duplicate keys, NaN/Infinity, unknown keys, >1 MiB files,
  >8-deep nesting: all rejected). Rule ids and tool names are
  charset-validated; reports escape markup (`|`, backticks, backslash,
  angle brackets, control characters) and cap line length, so hostile
  strings cannot become executable content in Markdown/HTML contexts.
- **Atomic, integrity-checked state**: ledger writes are
  temp-file + fsync + rename with a SHA-256 integrity stamp compared
  via `hmac.compare_digest`, a `.bak` sidecar, and bounded growth
  (entry/reservation/run/history caps with compaction).

## What MeterFuse does NOT guarantee (read this)

1. **In-process trust model.** MeterFuse is a library linked into your
   agent process. Code that never calls `authorize` gets no protection.
   Wire it into the tool-dispatch boundary so the loop cannot route
   around it. This is the same trust model every in-process guard has;
   it is stated rather than glossed over.
2. **The ledger directory is a trust boundary.** Integrity stamps
   detect *corruption* (torn writes, bit rot, accidental truncation) —
   not *forgery* by an attacker who can write to the ledger directory.
   If an adversary can write there, they can rewrite the ledger and
   recompute the stamp. Protect the directory like a credential store.
3. **The wall-clock deadline is cooperative.** It is checked at
   `authorize()` boundaries; a single blocking call inside a tool can
   still overrun it. Combine with your framework's timeouts.
4. **Estimates are policy, actuals are truth.** A call whose actual
   usage exceeds its estimate is recorded (flagged `overspend`), not
   prevented — the call already happened. Set realistic estimates.
5. **No secrets handling.** Cost units are abstract numbers. The engine
   never sees or stores credentials.

## Hardening decisions baked into the code

- Tool names and charter patterns reject `..` and leading `/`
  (path-shaped identifiers are refused, not sanitized).
- Unmatched tools are DENIED by default ("no charter rule matches"),
  so adding a new tool to an agent cannot silently escape budgeting.
- Double settles, unknown receipts and expired receipts are DENIED.
- The lost-authorization race is reported honestly
  (`race: true`) instead of being papered over.
- Symlinked day files are refused rather than followed.
- `parse_constant` rejects NaN/Infinity; duplicate JSON keys are
  rejected via an object-pairs hook; file size and nesting depth are
  capped before parsing.

## Known non-issues

- Ledger JSON is parsed with `json.loads` (no object hooks that
  execute, no YAML — no deserialization gadget surface).
- No dynamic code evaluation, no shell process spawning, no pickle
  deserialization, no dynamic imports anywhere in the engine.
- No third-party runtime dependencies; the supply chain is the
  stdlib.
