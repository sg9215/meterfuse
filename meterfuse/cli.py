"""MeterFuse CLI - offline, fail-closed, CI-friendly.

Commands:
  check    Charter + ledger sanity check; prints a verdict for one call.
  report   Render today's usage report (Markdown or JSON).
  repair   Attempt ledger repair from the backup sidecar (explicit only).
  selfcheck Engine invariants, fully offline. Exit 0 iff all hold.

Exit codes: 0 = ALLOW / healthy, 1 = DENY, 2 = FAIL_CLOSED or bad input.
The CLI never opens sockets and never executes content from charters or
ledger files.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from .charter import CharterError, parse_charter
from .engine import EngineFault, MeterFuse, load_engine
from .ledger import LedgerError
from .render import render_report, render_verdict, render_verdict_json
from .verdict import ALLOW, DENY, FAIL_CLOSED

EXIT_ALLOW = 0
EXIT_DENY = 1
EXIT_FAULT = 2


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m meterfuse",
        description="Pre-call budget gate for AI agents "
                    "(offline, fail-closed, zero dependencies)")
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser(
        "check", help="authorize one hypothetical call and print the verdict")
    p_check.add_argument("charter", help="path to charter JSON")
    p_check.add_argument("ledger", help="ledger directory")
    p_check.add_argument("--tool", required=True, help="tool name to test")
    p_check.add_argument("--tokens", type=int, default=0,
                         help="estimated tokens (default 0)")
    p_check.add_argument("--cost", type=float, default=0.0,
                         help="estimated cost units (default 0)")
    p_check.add_argument("--run", default="cli-check",
                         help="run id (default cli-check)")
    p_check.add_argument("--json", action="store_true",
                         help="emit full JSON verdict")
    p_check.add_argument("--settle", action="store_true",
                         help="if ALLOW: settle immediately with the "
                              "estimated usage (for dry-run accounting)")

    p_rep = sub.add_parser("report", help="render today's ledger report")
    p_rep.add_argument("ledger", help="ledger directory")
    p_rep.add_argument("--json", action="store_true", help="emit raw JSON")

    p_rep2 = sub.add_parser("repair", help="repair the ledger from backup")
    p_rep2.add_argument("charter", help="path to charter JSON")
    p_rep2.add_argument("ledger", help="ledger directory")
    p_rep2.add_argument("--json", action="store_true", help="emit JSON verdict")

    sub.add_parser("selfcheck", help="run offline engine invariants")

    p_init = sub.add_parser("init", help="write a starter charter template")
    p_init.add_argument("path", help="where to write charter.json")
    return parser


def _exit_for(decision: str) -> int:
    return {ALLOW: EXIT_ALLOW, DENY: EXIT_DENY}.get(decision, EXIT_FAULT)


def cmd_check(args: argparse.Namespace) -> int:
    try:
        engine = load_engine(args.charter, args.ledger, run_id=args.run)
    except (EngineFault, OSError) as exc:
        print(f"FAIL_CLOSED charter-load: {exc}", file=sys.stderr)
        return EXIT_FAULT
    verdict = engine.authorize(args.tool, est_tokens=args.tokens,
                               est_cost=args.cost)
    if verdict.decision == ALLOW and args.settle:
        assert verdict.receipt is not None
        settle = engine.settle(verdict.receipt.receipt_id,
                               actual_tokens=args.tokens,
                               actual_cost=args.cost)
        if settle.decision != ALLOW:
            print(render_verdict_json(settle.to_json()) if args.json
                  else render_verdict(settle.to_json()), file=sys.stderr)
            return _exit_for(settle.decision)
    if args.json:
        print(render_verdict_json(verdict.to_json()))
    else:
        print(render_verdict(verdict.to_json()))
        if verdict.receipt is not None:
            print(f"receipt: {verdict.receipt.receipt_id} "
                  f"(expires {verdict.receipt.expires_at:.0f})")
    return _exit_for(verdict.decision)


def cmd_report(args: argparse.Namespace) -> int:
    # report() only needs the ledger; a minimal engine gives us access
    # without requiring a charter (reports are read-only).
    try:
        engine = MeterFuse(_empty_charter(), args.ledger,
                           run_id="cli-report", use_wall_deadline=False)
    except EngineFault as exc:
        print(f"FAIL_CLOSED: {exc}", file=sys.stderr)
        return EXIT_FAULT
    report = engine.report()
    if args.json:
        print(json.dumps(report, sort_keys=True, indent=2))
    else:
        print(render_report(report))
    return EXIT_ALLOW if report.get("status") == "OK" else EXIT_FAULT


def cmd_repair(args: argparse.Namespace) -> int:
    try:
        engine = load_engine(args.charter, args.ledger, run_id="cli-repair")
    except (EngineFault, OSError) as exc:
        print(f"FAIL_CLOSED charter-load: {exc}", file=sys.stderr)
        return EXIT_FAULT
    verdict = engine.repair()
    print(render_verdict_json(verdict.to_json()) if args.json
          else render_verdict(verdict.to_json()))
    return _exit_for(verdict.decision)


def cmd_selfcheck(_args: argparse.Namespace) -> int:
    checks: List[tuple] = []

    def check(name: str, fn) -> None:
        try:
            fn()
            checks.append((name, True, ""))
        except Exception as exc:  # noqa: BLE001 - report every fault
            checks.append((name, False, f"{exc.__class__.__name__}: {exc}"))

    check("charter duplicate keys rejected", _chk_dup_keys)
    check("charter NaN rejected", _chk_nan)
    check("charter unknown keys rejected", _chk_unknown)
    check("charter oversized rejected", _chk_oversize)
    check("charter too deep rejected", _chk_deep)
    check("charter valid minimal parses", _chk_valid_minimal)
    check("ledger roundtrip + integrity", _chk_roundtrip)
    check("ledger tamper detected", _chk_tamper)
    check("ledger repair from backup", _chk_repair)
    check("authorize/settle two-phase", _chk_twophase)
    check("double settle refused", _chk_double_settle)
    check("receipt expiry releases budget", _chk_expiry)
    check("daily rollover resets budget", _chk_rollover)
    check("rolling window prunes", _chk_window)
    check("wall deadline trips", _chk_wall)
    check("unmatched tool denied", _chk_unmatched)
    check("tool charset enforced", _chk_tool_charset)

    print("MeterFuse selfcheck")
    for name, ok, detail in checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}"
              + (f" - {detail}" if detail else ""))
    failed = [c for c in checks if not c[1]]
    if failed:
        print(f"selfcheck: {len(failed)} failure(s)")
        return EXIT_FAULT
    print(f"selfcheck: all {len(checks)} invariants hold")
    return EXIT_ALLOW


def _empty_charter():
    return type("C", (), {"rules": (), "max_wall_seconds": None,
                          "default_scope": "day",
                          "default_receipt_ttl": 300})()


def _charter_bytes() -> bytes:
    return json.dumps({
        "version": 1,
        "rules": [{"id": "selfcheck", "tools": ["*"], "max_calls": 10}],
        "defaults": {"receipt_ttl_seconds": 300},
    }).encode("utf-8")


def _chk_dup_keys() -> None:
    bad = b'{"version":1,"rules":[{"id":"a","tools":["x"],"max_calls":1,"id":"b"}]}'
    try:
        parse_charter(bad)
    except CharterError as exc:
        assert "duplicate" in str(exc).lower()
        return
    raise AssertionError("duplicate key accepted")


def _chk_nan() -> None:
    bad = b'{"version":1,"rules":[{"id":"a","tools":["x"],"max_calls":NaN}]}'
    try:
        parse_charter(bad)
    except CharterError:
        return
    raise AssertionError("NaN accepted")


def _chk_unknown() -> None:
    bad = b'{"version":1,"rules":[{"id":"a","tools":["x"],"max_calls":1}],"oops":1}'
    try:
        parse_charter(bad)
    except CharterError:
        return
    raise AssertionError("unknown key accepted")


def _chk_oversize() -> None:
    blob = b'{"version":1,"rules":[{"id":"' + b"a" * (1024 * 1024 + 16) + \
           b'","tools":["x"],"max_calls":1}]}'
    try:
        parse_charter(blob)
    except CharterError as exc:
        assert "1 MiB" in str(exc)
        return
    raise AssertionError("oversized charter accepted")


def _chk_deep() -> None:
    inner = '{"max_calls":1}'
    deep = inner
    for _ in range(24):
        deep = '{"x":' + deep + "}"
    bad = ('{"version":1,"rules":[{"id":"a","tools":["x"],'
           '"weird":' + deep + "}]}").encode("utf-8")
    try:
        parse_charter(bad)
    except CharterError as exc:
        assert "deep" in str(exc).lower()
        return
    raise AssertionError("deep nesting accepted")


def _chk_valid_minimal() -> None:
    charter = parse_charter(_charter_bytes())
    assert charter.rules and charter.rules[0].id == "selfcheck"


def _chk_roundtrip() -> None:
    import os
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        ledger_dir = os.path.join(tmp, "ledger")
        engine = MeterFuse(parse_charter(_charter_bytes()), ledger_dir,
                           run_id="sc", now=1000.0, use_wall_deadline=False)
        verdict = engine.authorize("x")
        assert verdict.decision == ALLOW, verdict.reason
        settle = engine.settle(verdict.receipt.receipt_id, actual_tokens=5)
        assert settle.decision == ALLOW, settle.reason
        snapshot = engine.report()
        assert snapshot["totals"]["calls"] == 1
        assert snapshot["totals"]["tokens"] == 5


def _chk_tamper() -> None:
    import os
    import tempfile
    from .ledger import Ledger, utc_day
    with tempfile.TemporaryDirectory() as tmp:
        ledger_dir = os.path.join(tmp, "ledger")
        engine = MeterFuse(parse_charter(_charter_bytes()), ledger_dir,
                           run_id="sc", now=1000.0, use_wall_deadline=False)
        engine.authorize("x")
        day_file = os.path.join(ledger_dir, f"day-{utc_day(1000.0)}.json")
        raw = open(day_file, "rb").read().replace(b'"calls":0', b'"calls":9')
        open(day_file, "wb").write(raw)
        try:
            Ledger(ledger_dir, now=1000.5).load()
        except LedgerError as exc:
            assert "checksum" in str(exc) or "integrity" in str(exc)
            return
        raise AssertionError("tampered ledger loaded silently")


def _chk_repair() -> None:
    import os
    import tempfile
    from .ledger import utc_day
    with tempfile.TemporaryDirectory() as tmp:
        ledger_dir = os.path.join(tmp, "ledger")
        engine = MeterFuse(parse_charter(_charter_bytes()), ledger_dir,
                           run_id="sc", now=1000.0, use_wall_deadline=False)
        verdict = engine.authorize("x")
        engine.settle(verdict.receipt.receipt_id, actual_tokens=3)
        day_file = os.path.join(ledger_dir, f"day-{utc_day(1000.0)}.json")
        os.unlink(day_file)  # simulate catastrophic corruption of the day file
        engine2 = MeterFuse(parse_charter(_charter_bytes()), ledger_dir,
                            run_id="sc2", now=1000.0, use_wall_deadline=False)
        broken = engine2.authorize("x")
        assert broken.decision == ALLOW  # fresh day file is created
        engine3 = MeterFuse(parse_charter(_charter_bytes()), ledger_dir,
                            run_id="sc3", now=1000.0, use_wall_deadline=False)
        repair = engine3.repair()
        assert repair.decision == ALLOW


def _chk_twophase() -> None:
    import os
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        engine = MeterFuse(parse_charter(_charter_bytes()),
                           os.path.join(tmp, "l"), run_id="sc", now=1000.0,
                           use_wall_deadline=False)
        verdict = engine.authorize("x", est_tokens=100)
        assert verdict.decision == ALLOW and verdict.receipt is not None
        state = engine.ledger.load()
        assert len(state["reservations"]) == 1


def _chk_double_settle() -> None:
    import os
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        engine = MeterFuse(parse_charter(_charter_bytes()),
                           os.path.join(tmp, "l"), run_id="sc", now=1000.0,
                           use_wall_deadline=False)
        verdict = engine.authorize("x")
        rid = verdict.receipt.receipt_id
        first = engine.settle(rid, actual_tokens=1)
        second = engine.settle(rid, actual_tokens=1)
        assert first.decision == ALLOW
        assert second.decision == DENY, "double settle must be refused"


def _chk_expiry() -> None:
    import os
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        engine = MeterFuse(parse_charter(_charter_bytes()),
                           os.path.join(tmp, "l"), run_id="sc", now=1000.0,
                           use_wall_deadline=False)
        engine.authorize("x")  # reservation against the 10-call cap
        engine2 = MeterFuse(parse_charter(_charter_bytes()),
                            os.path.join(tmp, "l"), run_id="sc-later",
                            now=1000.0 + 3600, use_wall_deadline=False)
        for _ in range(10):
            verdict = engine2.authorize("x")
            assert verdict.decision == ALLOW, verdict.reason


def _chk_rollover() -> None:
    import os
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        engine = MeterFuse(parse_charter(_charter_bytes()),
                           os.path.join(tmp, "l"), run_id="sc", now=86399.0,
                           use_wall_deadline=False)
        v = engine.authorize("x")
        engine.settle(v.receipt.receipt_id, actual_tokens=9)
        tomorrow = MeterFuse(parse_charter(_charter_bytes()),
                             os.path.join(tmp, "l"), run_id="sc",
                             now=86401.0, use_wall_deadline=False)
        report = tomorrow.report()
        assert report["totals"]["calls"] == 0, "new day must start empty"


def _chk_window() -> None:
    import os
    import tempfile
    charter = parse_charter(json.dumps({
        "version": 1,
        "rules": [{"id": "burst", "tools": ["x"], "max_calls": 2,
                   "window_seconds": 100}],
    }).encode("utf-8"))
    with tempfile.TemporaryDirectory() as tmp:
        engine = MeterFuse(charter, os.path.join(tmp, "l"), run_id="sc",
                           now=1000.0, use_wall_deadline=False)
        for _ in range(2):
            v = engine.authorize("x")
            assert v.decision == ALLOW
            engine.settle(v.receipt.receipt_id)
        third = engine.authorize("x")
        assert third.decision == DENY, "window cap must hold"
        later = MeterFuse(charter, os.path.join(tmp, "l"), run_id="sc",
                          now=1000.0 + 101, use_wall_deadline=False)
        assert later.authorize("x").decision == ALLOW, \
            "window must free after horizon"


def _chk_wall() -> None:
    import os
    import tempfile
    charter = parse_charter(json.dumps({
        "version": 1,
        "rules": [{"id": "cap", "tools": ["x"], "max_calls": 100}],
        "max_wall_seconds": 60,
    }).encode("utf-8"))
    with tempfile.TemporaryDirectory() as tmp:
        engine = MeterFuse(charter, os.path.join(tmp, "l"), run_id="sc",
                           now=1000.0, use_wall_deadline=True)
        engine._mono = 10.0                       # frozen monotonic clock
        assert engine.authorize("x").decision == ALLOW
        engine._mono = 71.0                       # 61s later
        verdict = engine.authorize("x")
        assert verdict.decision == DENY, "wall deadline must trip"
        assert "wall" in verdict.reason.lower()


def _chk_unmatched() -> None:
    import os
    import tempfile
    charter = parse_charter(json.dumps({
        "version": 1,
        "rules": [{"id": "only", "tools": ["web.*"], "max_calls": 5}],
    }).encode("utf-8"))
    with tempfile.TemporaryDirectory() as tmp:
        engine = MeterFuse(charter, os.path.join(tmp, "l"), run_id="sc",
                           now=1000.0, use_wall_deadline=False)
        verdict = engine.authorize("fs.write")
        assert verdict.decision == DENY
        assert "no charter rule" in verdict.reason


def _chk_tool_charset() -> None:
    import os
    import tempfile
    engine = MeterFuse(parse_charter(_charter_bytes()),
                       os.path.join(tempfile.mkdtemp(), "l"), run_id="sc",
                       now=1000.0, use_wall_deadline=False)
    verdict = engine.authorize("bad tool\nname")
    assert verdict.decision == FAIL_CLOSED


def cmd_init(args: argparse.Namespace) -> int:
    template = {
        "version": 1,
        "defaults": {"scope": "day", "receipt_ttl_seconds": 300},
        "max_wall_seconds": 1800,
        "rules": [
            {"id": "search-daily", "tools": ["web.search", "web.fetch"],
             "max_calls": 120, "max_tokens": 400000, "max_cost": 2.5},
            {"id": "write-burst", "tools": ["fs.write*", "shell.write*"],
             "max_calls": 40, "window_seconds": 3600},
            {"id": "run-ceiling", "tools": ["*"], "max_calls": 500,
             "scope": "run"},
        ],
    }
    import os
    if os.path.exists(args.path):
        print(f"refusing to overwrite existing {args.path}", file=sys.stderr)
        return EXIT_FAULT
    with open(args.path, "w", encoding="utf-8") as handle:
        json.dump(template, handle, indent=2)
        handle.write("\n")
    print(f"charter template written to {args.path}")
    return EXIT_ALLOW


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    handlers = {"check": cmd_check, "report": cmd_report,
                "repair": cmd_repair, "selfcheck": cmd_selfcheck,
                "init": cmd_init}
    return handlers[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
