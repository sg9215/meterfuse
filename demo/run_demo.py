#!/usr/bin/env python3
"""MeterFuse end-to-end demo - offline, deterministic, writes demo-output/.

Shows the full story in one run:
1. charter parse + selfcheck
2. allow -> settle round trip with a receipt
3. a budget exhausted -> DENY with evidence, recorded as a blown fuse
4. restart persistence: a NEW engine on the same ledger inherits budgets
5. a concurrent second process racing for the last slot -> one DENY
6. corruption -> FAIL_CLOSED behavior + explicit repair

Exit code 0 iff every stage behaves as designed.
"""
import json
import os
import shutil
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)

from meterfuse import load_engine                     # noqa: E402
from meterfuse.charter import parse_charter           # noqa: E402
from meterfuse.engine import MeterFuse                # noqa: E402
from meterfuse.render import render_report, render_verdict  # noqa: E402

OUT_DIR = os.path.join(REPO, "demo-output")

CHARTER = {
    "version": 1,
    "defaults": {"receipt_ttl_seconds": 120},
    "max_wall_seconds": 900,
    "rules": [
        {"id": "crawl-daily", "tools": ["web.search", "web.fetch"],
         "max_calls": 6, "max_tokens": 30000, "max_cost": 1.0},
        {"id": "run-ceiling", "tools": ["*"], "max_calls": 10,
         "scope": "run"},
    ],
}


def stage(title: str) -> None:
    print(f"\n=== {title} " + "=" * max(0, 66 - len(title)))


def main() -> int:
    if os.path.exists(OUT_DIR):
        shutil.rmtree(OUT_DIR)
    os.makedirs(OUT_DIR)
    ledger_dir = os.path.join(OUT_DIR, "ledger")
    charter_path = os.path.join(OUT_DIR, "charter.json")
    with open(charter_path, "w", encoding="utf-8") as handle:
        json.dump(CHARTER, handle, indent=2)

    stage("1. selfcheck")
    proc = subprocess.run(
        [sys.executable, "-m", "meterfuse", "selfcheck"],
        cwd=REPO, capture_output=True, text=True)
    tail = proc.stdout.strip().splitlines()[-1]
    print(" ", tail)
    assert proc.returncode == 0, "selfcheck must pass"

    stage("2. allow -> settle (two-phase)")
    engine = load_engine(charter_path, ledger_dir, run_id="demo-run")
    verdict = engine.authorize("web.search", est_tokens=900, est_cost=0.008)
    print(" ", render_verdict(verdict.to_json()))
    assert verdict.decision == "ALLOW" and verdict.receipt is not None
    settle = engine.settle(verdict.receipt.receipt_id,
                           actual_tokens=850, actual_cost=0.0075)
    print(" ", render_verdict(settle.to_json()))
    assert settle.decision == "ALLOW"

    stage("3. budget exhausted -> DENY with evidence")
    last = None
    for _ in range(6):
        v = engine.authorize("web.fetch", est_tokens=2000, est_cost=0.05)
        if v.decision == "ALLOW":
            engine.settle(v.receipt.receipt_id,
                          actual_tokens=2000, actual_cost=0.05)
        else:
            last = v
            break
    assert last is not None, "cap of 6 must be reachable"
    print(" ", render_verdict(last.to_json()))
    assert last.decision == "DENY"
    assert last.evidence["rule_id"] == "crawl-daily"

    stage("4. restart persistence - new engine inherits the budget")
    reincarnated = load_engine(charter_path, ledger_dir, run_id="demo-run-2")
    v = reincarnated.authorize("web.search", est_tokens=500)
    print(" ", render_verdict(v.to_json()))
    assert v.decision == "DENY", "day budget already spent"

    stage("5. concurrent processes race the last slot")
    race_charter_path = os.path.join(OUT_DIR, "charter-race.json")
    with open(race_charter_path, "w", encoding="utf-8") as handle:
        json.dump({"version": 1,
                   "rules": [{"id": "last-slot", "tools": ["gpu.book"],
                              "max_calls": 1}]}, handle)
    worker = (
        "import sys; sys.path.insert(0, %r); "
        "from meterfuse import load_engine; "
        "e = load_engine(%r, %r, run_id='race'); "
        "v = e.authorize('gpu.book'); "
        "print(v.decision)"
    ) % (REPO, race_charter_path, ledger_dir)
    procs = [subprocess.Popen([sys.executable, "-c", worker],
                              stdout=subprocess.PIPE, text=True)
             for _ in range(3)]
    decisions = []
    for proc in procs:
        out, _ = proc.communicate(timeout=60)
        decisions.append(out.strip())
    print("  three processes ->", decisions)
    assert decisions.count("ALLOW") == 1, "run-ceiling allows exactly one"

    stage("6. corruption -> fail closed + explicit repair")
    day_files = [n for n in os.listdir(ledger_dir)
                 if n.startswith("day-") and n.endswith(".json")]
    victim = os.path.join(ledger_dir, sorted(day_files)[0])
    with open(victim, "wb") as handle:
        handle.write(b"\x00corrupted-payload")
    broken = MeterFuse(parse_charter(open(charter_path, "rb").read()),
                       ledger_dir, run_id="demo-broken")
    v = broken.authorize("web.search")
    print("  corrupted authorize ->", v.decision, "-", v.reason)
    assert v.decision == "DENY", "fail closed"
    repair = broken.repair()
    print("  repair ->", repair.decision, "-", repair.reason)
    assert repair.decision == "ALLOW"

    stage("7. reports")
    report = reincarnated.report()
    assert report["status"] == "OK", "repaired ledger reports OK"
    markdown = render_report(report)
    with open(os.path.join(OUT_DIR, "report.md"), "w",
              encoding="utf-8") as handle:
        handle.write(markdown)
    with open(os.path.join(OUT_DIR, "verdicts.json"), "w",
              encoding="utf-8") as handle:
        json.dump({
            "allow": verdict.to_json(), "settle": settle.to_json(),
            "deny": last.to_json(), "race": decisions,
        }, handle, indent=2, sort_keys=True)
    print("  wrote demo-output/report.md and demo-output/verdicts.json")
    print("\nDEMO COMPLETE - all six stages behaved as designed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
