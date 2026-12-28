"""Integration example: guard a tool dispatcher with MeterFuse.

Run:  python3 examples/integrate.py
No network, no real tools - the "tool calls" are simulated locally.

This is the pattern to copy into your agent loop: authorize BEFORE the
call, settle AFTER it with actuals, and treat a DENY as a hard stop -
never as a suggestion.
"""
import json
import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from meterfuse import load_engine


class BudgetExceeded(RuntimeError):
    pass


def fake_tool(tokens_used: int, cost: float) -> dict:
    """Stand-in for a real tool call. Offline by definition here."""
    return {"tokens": tokens_used, "cost": cost, "payload": "ok"}


def main() -> int:
    here = os.path.dirname(os.path.abspath(__file__))
    charter_path = os.path.join(here, "charter.json")
    ledger_dir = os.path.join(here, ".example-ledger")
    if os.path.exists(ledger_dir):
        shutil.rmtree(ledger_dir)   # fresh ledger so the demo is repeatable

    engine = load_engine(charter_path, ledger_dir, run_id="integration-demo")

    plan = [
        ("web.search", 800, 0.004),
        ("web.fetch", 1200, 0.006),
        ("llm.complete", 6000, 0.050),
        ("llm.complete", 40000, 0.900),
        ("fs.write-report", 200, 0.0),
        ("shell.exec", 100, 0.0),          # no matching rule -> DENY (fail closed)
        ("llm.complete", 90000, 9.50),     # would blow expensive-model cost
        ("git.push", 100, 0.0),          # no matching rule -> DENY (fail closed)
    ]

    for tool, tokens, cost in plan:
        verdict = engine.authorize(tool, est_tokens=tokens, est_cost=cost)
        if verdict.decision == "DENY":
            print(f"STOP  {verdict.summary()}")
            continue
        if verdict.decision == "FAIL_CLOSED":
            print(f"FAULT {verdict.summary()} - fix the cause, then repair")
            return 2

        result = fake_tool(tokens, cost)          # the real call goes here
        settle = engine.settle(
            verdict.receipt.receipt_id,
            actual_tokens=result["tokens"], actual_cost=result["cost"])
        print(f"CALL  {tool:16s} tokens={result['tokens']:>6} "
              f"cost={result['cost']:.3f}  ->  {settle.decision}")

    report = engine.report()
    print("\nDay totals:", json.dumps(report["totals"], sort_keys=True))
    print("Blown fuses:", len(report["fuse_history"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
