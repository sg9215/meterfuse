<p align="center"><img src="assets/banner.png" alt="meterfuse" width="880"></p>

# MeterFuse

**The pre-call budget gate for AI agents — deny before you dial.**

MeterFuse sits between an agent loop and its tools and refuses calls
that would blow a budget: per-tool call caps, token budgets, cost
budgets, rolling windows and a wall-clock deadline, all enforced BEFORE
the call happens, all backed by a persistent, integrity-checked ledger
that survives restarts. Framework stopgaps like `max_turns` count
steps inside one run; MeterFuse counts calls, tokens, money and
minutes across every run that shares the ledger — and it fails closed.

<p align="center">
  <a href="https://github.com/sg9215/meterfuse/actions/workflows/ci.yml"><img src="https://github.com/sg9215/meterfuse/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT">
  <img src="https://img.shields.io/badge/python-3.10%2B-blue" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/dependencies-0-blue" alt="Dependencies: 0">
  <img src="https://img.shields.io/badge/tests-148-brightgreen" alt="Tests: 148 passing">
</p>

## Why

Runaway agent loops are a real, expensive failure mode:

- Autonomy engineers have documented an agent loop costing **$47,200 in
  API spend plus engineer time** before anyone noticed
  ([Clyro, "The $47K AI Agent Loop: A Complete Forensic Analysis"](https://clyro.dev/blog/the-47k-loop-a-complete-forensic-analysis)),
  and a stuck coding agent burning **$2,000 in 15 minutes**
  ([Agent Watch](https://agent-watch.dev/blog/runaway-agent-cost)).
- The standard guardrails are step counters: OpenAI Agents SDK's
  `max_turns` ([docs](https://openai.github.io/openai-agents-python/ref/run/))
  and LangChain's `max_iterations` / `recursion_limit`
  ([reference](https://reference.langchain.com/python/langchain-classic/agents/agent/AgentExecutor/))
  count *steps per run* and reset every run — the LangChain community's
  own summary: *"recursion_limit counts steps, not dollars"*
  ([r/LangChain](https://www.reddit.com/r/LangChain/comments/1xnvecs/recursion_limit_counts_steps/)).
- The hardening guides agree on the fix: *"The cap has to sit somewhere
  the loop can't reach, and it has to fire before the call"*
  ([dev.to](https://dev.to/brianrhall/how-to-stop-an-ai-agent-from-burning-47000-in-a-loop-n)), with a per-run budget,
  a step ceiling and a daily cap that holds across restarts
  ([Prune](https://www.withprune.com/guides/stop-ai-agent-runaway-bill)).

MeterFuse is that cap, as a library and CLI: a budget charter compiled
into pre-call verdicts, a persistent ledger as the place the loop can't
reach, and DENY with evidence as the sound a fuse makes.

## What makes it different

| | MeterFuse | framework `max_turns` / `max_iterations` | metering dashboards |
|---|---|---|---|
| Fires | before the call | after the step budget | after the bill |
| Counts | calls, tokens, cost, wall-clock | steps only | provider-reported usage |
| Scope | persistent across restarts | one run | minutes-to-hours lag |
| Verdict | ALLOW / DENY / FAIL_CLOSED + evidence | exception mid-run | chart |
| Offline | yes, zero dependencies | framework-bound | cloud |

No other tool in this portfolio (or among the Python guardrail tools
checked during research) combines pre-call authorization, two-phase
reservation/settlement, and a persistent integrity-checked ledger in a
zero-dependency package.

## Features

- **Two-phase protocol** — `authorize()` reserves estimated usage and
  returns a receipt; `settle()` records actual usage. Reservations
  expire (default 300 s) so crashed calls cannot leak budget forever.
- **Multi-dimensional budgets** — `max_calls`, `max_tokens`, `max_cost`
  per rule, combined freely; optional `window_seconds` rolling windows;
  `day` (UTC calendar day, persistent) and `run` (per run id) scopes.
- **Run wall-clock deadline** — `max_wall_seconds` trips the fuse from
  the first budgeted call, independent of call counts.
- **Persistent ledger** — atomic commits (tmp + fsync + rename),
  SHA-256 integrity stamps with `hmac.compare_digest`, a `.bak`
  sidecar, UTC-midnight rollover, bounded history (14 days).
- **Fail-closed everywhere** — corrupt ledger, unreadable directory,
  invalid charter, hostile tool name: DENY (or FAIL_CLOSED), never a
  silent pass. Repair is an explicit CLI command, never automatic.
- **Hardened input handling** — 1 MiB charter cap, 64-rule cap, depth
  cap, duplicate-key rejection, NaN/Infinity rejection, unknown-key
  rejection, tool-name charset validation, `..` and leading-`/`
  rejection in tool names and patterns, symlink refusal on day files,
  bounded reservations/runs/history with compaction.
- **Concurrency-safe** — O_EXCL lockfile with stale takeover; a lost
  authorization race is reported honestly (`race: true` in evidence).
- **CI-friendly** — exit codes 0 / 1 / 2 (ALLOW / DENY / fault), JSON
  and Markdown reports, `selfcheck` with 17 offline invariants.

## Architecture

```
charter.json ──► charter.py (strict parse: caps, charset, duplicate keys)
                     │
                     ▼
        engine.py  MeterFuse
        authorize(tool, est_tokens, est_cost)
             │  check every matching rule (day/run/window math)
             │  ALLOW: reserve + receipt      DENY: rule + numbers
             ▼
        ledger.py (persistent, integrity-checked, locked, atomic)
             │  entries / reservations / runs / fuse_history / totals
             ▼
        settle(receipt_id, actual_tokens, actual_cost) ─► recorded reality
             │
             ▼
        render.py ─► Markdown / JSON reports (escaped, line-capped)
        cli.py    ─► check / report / repair / selfcheck / init
```

## Installation

```
pip install -e .          # from a clone; runtime dependencies: none
```

or copy the `meterfuse/` package directory next to your code — it is
dependency-free (Python 3.10+ stdlib only).

## Usage

### Library (the intended integration point — your tool dispatcher)

```python
from meterfuse import load_engine

engine = load_engine("charter.json", ".ledger", run_id="nightly-crawl")

def guarded_tool_call(tool, call, est_tokens=0, est_cost=0.0):
    verdict = engine.authorize(tool, est_tokens=est_tokens, est_cost=est_cost)
    if verdict.decision != "ALLOW":
        raise BudgetExceeded(verdict.summary())   # deny before you dial
    receipt = verdict.receipt
    try:
        result = call()                            # the real tool call
        engine.settle(receipt.receipt_id,
                      actual_tokens=result.tokens_used,
                      actual_cost=result.cost)
        return result
    except Exception:
        # the call may still have burned budget; settle what you know
        engine.settle(receipt.receipt_id, actual_tokens=est_tokens)
        raise
```

### CLI

```
$ python3 -m meterfuse init charter.json
$ python3 -m meterfuse check charter.json .ledger --tool web.search --tokens 500 --cost 0.01
ALLOW web.search [search-daily] 1 calls, cap 120, 500/400000 tok, 0.01/2.5 cost - reserved; settle with the receipt after the call
receipt: r1a2ba53d4b5-abcd6bec0a45 (expires 1798422686)
$ python3 -m meterfuse report .ledger          # Markdown usage report
$ python3 -m meterfuse check charter.json .ledger --tool fs.write --settle
DENY fs.write [write-burst] 40 calls, cap 40 - call budget exhausted for rule write-burst
$ echo $?
1
```

### Verdicts

- **ALLOW** — within every matching rule; carry the receipt to `settle`.
- **DENY** — refused by a named rule with its numbers: calls used / cap,
  tokens used / cap, cost used / cap, and when the budget resets.
- **FAIL_CLOSED** — an integrity fault (corrupt ledger, hostile input,
  broken charter). Fix the cause; `repair` recovers from the backup
  sidecar only when you ask for it.

## Configuration

Charters are JSON (schema + worked examples in
`references/budget-guide.md`). `python3 -m meterfuse init` writes a
sane starter: a daily search budget, an hourly write-burst window and a
catch-all per-run ceiling. Scope defaults to `day`; set
`"scope": "run"` for per-run ceilings and add `window_seconds` for
rolling rates. Receipt TTL and the wall-clock deadline are charter
fields, not code constants.

## Security model

Honest boundaries, in one place (details in SECURITY.md):

- **Offline by construction** — no sockets, no subprocesses, no
  `eval`/`exec`; charters and ledgers are inert data (injection
  attempts are carried as text, never followed).
- **Fail-closed** — every fault (corruption, bad input, hostile tool
  name, symlinked day file) denies; nothing silently degrades to open.
- **In-process trust model** — MeterFuse cannot stop code that never
  calls it. Wire `authorize` into the tool-dispatch boundary so the
  loop cannot route around it; the persistent ledger keeps budgets
  honest across restarts and parallel processes.
- **Integrity stamps detect corruption, not a directory attacker** —
  anyone with write access to the ledger directory can forge a ledger;
  the stamps plus atomic commits protect against accidents and torn
  writes, and the design says so instead of overclaiming.
- **No secrets** — cost units are abstract numbers; nothing in the
  engine handles credentials.

## Testing

```
pip install -r requirements-dev.txt
pytest tests/ -q                 # 148 tests: behavior + adversarial security
python3 -m meterfuse selfcheck   # 17 offline engine invariants
python3 demo/run_demo.py         # end-to-end demo writes demo-output/
```

The adversarial suite covers the sixteen hostile-input classes from the
project checklist: malformed and oversized charters, duplicate keys,
NaN/Infinity, path-looking tool names and patterns, symlinked day
files, corrupted and forged ledgers, read-only and non-directory ledger
paths, double settles, reservation storms, clock skew, concurrent
processes racing a shared budget (real subprocesses), and injection
text carried inertly through verdicts and reports.

## Known limitations

- Python 3.10+; the lockfile logic is tested on POSIX (Linux CI).
- The wall-clock deadline is cooperative: it is checked at
  `authorize()` boundaries, not preemptively inside a blocking call.
- Integrity stamps are corruption detection, not tamper-proofing
  against an attacker who owns the ledger directory.
- The window cap counts settled calls and live reservations; provider
  lag between a call and its reported token usage is your model's
  estimate problem — settle actuals to stay honest.

## License

MIT — see [LICENSE](LICENSE).

## Contributing

Bug reports and hardening reviews welcome — see
[CONTRIBUTING.md](CONTRIBUTING.md). Please keep the security posture:
any new input path needs a charset/range check and a fail-closed test.
