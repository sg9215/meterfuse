"""Engine behavior tests - two-phase protocol, budgets, verdicts."""

import json
import os

import pytest

from meterfuse.charter import parse_charter
from meterfuse.engine import (EngineFault, MeterFuse, load_engine,
                              validate_tool_name)
from meterfuse.verdict import ALLOW, DENY, FAIL_CLOSED


def charter(raw):
    return parse_charter(json.dumps(raw).encode("utf-8"))


def make(tmp_path, rules, now=1000.0, run_id="t", **kw):
    return MeterFuse(charter({"version": 1, "rules": rules}),
                     str(tmp_path / "ledger"), run_id=run_id, now=now,
                     use_wall_deadline=False)


def test_allow_then_settle(tmp_path):
    engine = make(tmp_path, [{"id": "r", "tools": ["x"], "max_calls": 5}])
    verdict = engine.authorize("x")
    assert verdict.decision == ALLOW
    assert verdict.receipt is not None
    assert verdict.receipt.tool == "x"
    settle = engine.settle(verdict.receipt.receipt_id, actual_tokens=42,
                           actual_cost=0.2)
    assert settle.decision == ALLOW
    assert settle.evidence["tokens"] == 42
    report = engine.report()
    assert report["totals"]["calls"] == 1
    assert report["totals"]["tokens"] == 42
    assert abs(report["totals"]["cost"] - 0.2) < 1e-9


def test_receipt_reserves_until_settled(tmp_path):
    engine = make(tmp_path, [{"id": "r", "tools": ["x"], "max_calls": 2}])
    assert engine.authorize("x").decision == ALLOW
    assert engine.authorize("x").decision == ALLOW
    # reservation for a third call already counts against the cap of 2
    third = engine.authorize("x")
    assert third.decision == DENY
    assert third.evidence["calls_used"] == 2


def test_call_cap_blocks_and_cites_numbers(tmp_path):
    engine = make(tmp_path, [{"id": "r", "tools": ["x"], "max_calls": 3}])
    for _ in range(3):
        v = engine.authorize("x")
        engine.settle(v.receipt.receipt_id)
    fourth = engine.authorize("x")
    assert fourth.decision == DENY
    assert fourth.evidence["calls_used"] == 3
    assert fourth.evidence["max_calls"] == 3
    assert fourth.evidence["rule_id"] == "r"
    assert "resets" in fourth.evidence


def test_token_budget_blocks(tmp_path):
    engine = make(tmp_path, [{"id": "r", "tools": ["x"], "max_tokens": 100}])
    v = engine.authorize("x", est_tokens=60)
    engine.settle(v.receipt.receipt_id, actual_tokens=60)
    second = engine.authorize("x", est_tokens=60)
    assert second.decision == DENY
    assert second.evidence["tokens_used"] == 60
    assert second.evidence["est_tokens"] == 60


def test_settle_smaller_than_estimate_releases_budget(tmp_path):
    engine = make(tmp_path, [{"id": "r", "tools": ["x"], "max_tokens": 100}])
    v = engine.authorize("x", est_tokens=80)
    engine.settle(v.receipt.receipt_id, actual_tokens=30)
    again = engine.authorize("x", est_tokens=50)
    assert again.decision == ALLOW, "30 used + 50 est = 80 <= 100"


def test_cost_budget_blocks(tmp_path):
    engine = make(tmp_path, [{"id": "r", "tools": ["x"], "max_cost": 1.0}])
    v = engine.authorize("x", est_cost=0.7)
    engine.settle(v.receipt.receipt_id, actual_cost=0.7)
    second = engine.authorize("x", est_cost=0.4)
    assert second.decision == DENY
    assert second.evidence["cost_used"] == pytest.approx(0.7)


def test_overspend_recorded_not_clipped(tmp_path):
    engine = make(tmp_path, [{"id": "r", "tools": ["x"], "max_tokens": 100}])
    v = engine.authorize("x", est_tokens=10)
    settle = engine.settle(v.receipt.receipt_id, actual_tokens=5000)
    assert settle.decision == ALLOW
    assert settle.evidence["overspend"] is True
    assert "overspend" in settle.reason.lower()
    report = engine.report()
    assert report["totals"]["tokens"] == 5000
    # next authorize must see the real usage
    assert engine.authorize("x", est_tokens=1).decision == DENY


def test_double_settle_refused(tmp_path):
    engine = make(tmp_path, [{"id": "r", "tools": ["x"], "max_calls": 10}])
    v = engine.authorize("x")
    rid = v.receipt.receipt_id
    assert engine.settle(rid).decision == ALLOW
    second = engine.settle(rid)
    assert second.decision == DENY
    assert "already settled" in second.reason or "unknown" in second.reason


def test_unknown_receipt_denied(tmp_path):
    engine = make(tmp_path, [{"id": "r", "tools": ["x"], "max_calls": 10}])
    verdict = engine.settle("rdeadbeef-000000")
    assert verdict.decision == DENY


def test_malformed_receipt_fail_closed(tmp_path):
    engine = make(tmp_path, [{"id": "r", "tools": ["x"], "max_calls": 10}])
    verdict = engine.settle("x" * 200)
    assert verdict.decision == FAIL_CLOSED


def test_receipt_expires(tmp_path):
    engine = MeterFuse(
        charter({"version": 1,
                 "rules": [{"id": "r", "tools": ["x"], "max_calls": 1}],
                 "defaults": {"receipt_ttl_seconds": 60}}),
        str(tmp_path / "ledger"), run_id="t", now=1000.0,
        use_wall_deadline=False)
    assert engine.authorize("x").decision == ALLOW
    expired = MeterFuse(
        charter({"version": 1,
                 "rules": [{"id": "r", "tools": ["x"], "max_calls": 1}],
                 "defaults": {"receipt_ttl_seconds": 60}}),
        str(tmp_path / "ledger"), run_id="t", now=1000.0 + 61,
        use_wall_deadline=False)
    verdict = expired.authorize("x")
    assert verdict.decision == ALLOW, "expired reservation must free the slot"
    assert expired.settle("whatever").decision == DENY


def test_settle_expired_receipt_denied(tmp_path):
    engine = MeterFuse(
        charter({"version": 1,
                 "rules": [{"id": "r", "tools": ["x"], "max_calls": 5}],
                 "defaults": {"receipt_ttl_seconds": 60}}),
        str(tmp_path / "ledger"), run_id="t", now=1000.0,
        use_wall_deadline=False)
    v = engine.authorize("x")
    # freeze the ledger clock past the TTL by writing with a later engine
    later = MeterFuse(
        charter({"version": 1,
                 "rules": [{"id": "r", "tools": ["x"], "max_calls": 5}],
                 "defaults": {"receipt_ttl_seconds": 60}}),
        str(tmp_path / "ledger"), run_id="t", now=1000.0 + 120,
        use_wall_deadline=False)
    later.authorize("x")  # update() reaps the expired reservation
    verdict = later.settle(v.receipt.receipt_id)
    assert verdict.decision == DENY


def test_rolling_window(tmp_path):
    rules = [{"id": "w", "tools": ["x"], "max_calls": 2, "window_seconds": 100}]
    engine = make(tmp_path, rules, now=1000.0)
    for _ in range(2):
        v = engine.authorize("x")
        engine.settle(v.receipt.receipt_id)
    assert engine.authorize("x").decision == DENY
    # after the horizon, the oldest settled call leaves the window
    engine2 = MeterFuse(charter({"version": 1, "rules": rules}),
                        str(tmp_path / "ledger"), run_id="t",
                        now=1000.0 + 101, use_wall_deadline=False)
    assert engine2.authorize("x").decision == ALLOW


def test_window_respects_reservations(tmp_path):
    rules = [{"id": "w", "tools": ["x"], "max_calls": 2, "window_seconds": 100}]
    engine = make(tmp_path, rules, now=1000.0)
    engine.authorize("x")   # unsettled reservation counts
    engine.authorize("x")
    assert engine.authorize("x").decision == DENY


def test_day_scope_persists_across_engines(tmp_path):
    engine = make(tmp_path, [{"id": "r", "tools": ["x"], "max_calls": 2}])
    v = engine.authorize("x")
    engine.settle(v.receipt.receipt_id)
    second = MeterFuse(charter({"version": 1,
                                "rules": [{"id": "r", "tools": ["x"],
                                           "max_calls": 2}]}),
                       str(tmp_path / "ledger"), run_id="fresh-run",
                       now=1000.5, use_wall_deadline=False)
    assert second.authorize("x").decision == ALLOW
    assert second.authorize("x").decision == DENY


def test_run_scope_isolated_per_run(tmp_path):
    rules = [{"id": "r", "tools": ["x"], "max_calls": 1, "scope": "run"}]
    engine = make(tmp_path, rules, run_id="run-a")
    v = engine.authorize("x")
    engine.settle(v.receipt.receipt_id)
    assert engine.authorize("x").decision == DENY   # same run: capped
    other = MeterFuse(charter({"version": 1, "rules": rules}),
                      str(tmp_path / "ledger"), run_id="run-b", now=1000.5,
                      use_wall_deadline=False)
    assert other.authorize("x").decision == ALLOW   # new run: fresh


def test_run_scope_replays_persistently(tmp_path):
    rules = [{"id": "r", "tools": ["x"], "max_calls": 1, "scope": "run"}]
    engine = MeterFuse(charter({"version": 1, "rules": rules}),
                       str(tmp_path / "ledger"), run_id="same-id",
                       now=1000.0, use_wall_deadline=False)
    v = engine.authorize("x")
    engine.settle(v.receipt.receipt_id)
    reincarnation = MeterFuse(charter({"version": 1, "rules": rules}),
                              str(tmp_path / "ledger"), run_id="same-id",
                              now=1000.9, use_wall_deadline=False)
    assert reincarnation.authorize("x").decision == DENY


def test_multiple_rules_all_must_allow(tmp_path):
    rules = [{"id": "daily", "tools": ["x"], "max_calls": 5},
             {"id": "ceiling", "tools": ["x"], "max_calls": 2, "scope": "run"}]
    engine = make(tmp_path, rules)
    v1 = engine.authorize("x")
    engine.settle(v1.receipt.receipt_id)
    v2 = engine.authorize("x")
    engine.settle(v2.receipt.receipt_id)
    third = engine.authorize("x")
    assert third.decision == DENY
    assert third.evidence["rule_id"] == "ceiling"


def test_pattern_routing(tmp_path):
    rules = [{"id": "search", "tools": ["web.search", "web.fetch"],
              "max_calls": 1},
             {"id": "write", "tools": ["fs.write*"], "max_calls": 1}]
    engine = make(tmp_path, rules)
    assert engine.authorize("web.search").decision == ALLOW
    assert engine.authorize("web.fetch").decision == DENY  # shared cap
    assert engine.authorize("fs.write-file").decision == ALLOW
    assert engine.authorize("fs.read").decision == DENY    # unmatched -> fuse


def test_unmatched_tool_denied(tmp_path):
    engine = make(tmp_path, [{"id": "r", "tools": ["web.*"], "max_calls": 5}])
    verdict = engine.authorize("shell.exec")
    assert verdict.decision == DENY
    assert "no charter rule" in verdict.reason
    assert verdict.evidence["fuse"] is True


def test_wildcard_catchall_rule(tmp_path):
    engine = make(tmp_path, [{"id": "ceiling", "tools": ["*"],
                              "max_calls": 1}])
    assert engine.authorize("anything").decision == ALLOW
    assert engine.authorize("else").decision == DENY


def test_wall_deadline_trips(tmp_path):
    raw = charter({"version": 1,
                   "rules": [{"id": "r", "tools": ["x"], "max_calls": 100}],
                   "max_wall_seconds": 60})
    engine = MeterFuse(raw, str(tmp_path / "ledger"), run_id="t",
                       use_wall_deadline=True)
    engine._mono = 10.0
    assert engine.authorize("x").decision == ALLOW
    engine._mono = 70.5
    verdict = engine.authorize("x")
    assert verdict.decision == DENY
    assert verdict.evidence["rule_id"] == "max_wall_seconds"


def test_wall_deadline_disabled(tmp_path):
    raw = charter({"version": 1,
                   "rules": [{"id": "r", "tools": ["x"], "max_calls": 100}],
                   "max_wall_seconds": 1})
    engine = MeterFuse(raw, str(tmp_path / "ledger"), run_id="t",
                       use_wall_deadline=False)
    for _ in range(3):
        v = engine.authorize("x")
        engine.settle(v.receipt.receipt_id)
    report = engine.report()
    assert report["status"] == "OK"


def test_wall_deadline_never_starts_before_first_call(tmp_path):
    raw = charter({"version": 1,
                   "rules": [{"id": "r", "tools": ["x"], "max_calls": 100}],
                   "max_wall_seconds": 30})
    engine = MeterFuse(raw, str(tmp_path / "ledger"), run_id="t",
                       use_wall_deadline=True)
    engine._mono = 10.0
    deadline = engine.wall_deadline()
    assert deadline == 40.0
    engine._mono = 39.9
    assert engine._wall_expired() is False
    engine._mono = 40.1
    assert engine._wall_expired() is True


def test_race_loss_reported_honestly(tmp_path):
    """Two engines racing for the last slot: exactly one wins.

    Run three rounds on fresh ledgers so one unlucky thread schedule
    cannot produce a flaky verdict; capture thread faults explicitly.
    """
    import threading
    for round_index in range(3):
        round_dir = os.path.join(str(tmp_path), f"round{round_index}")
        engine = MeterFuse(charter({"version": 1,
                                    "rules": [{"id": "r", "tools": ["x"],
                                               "max_calls": 1}]}),
                           round_dir, run_id="t", use_wall_deadline=False)
        outcomes = []
        faults = []

        def contender():
            try:
                outcomes.append(engine.authorize("x").decision)
            except Exception as exc:            # any fault must be visible
                faults.append(exc)

        threads = [threading.Thread(target=contender) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert faults == [], f"round {round_index}: {faults!r}"
        assert outcomes.count(ALLOW) == 1, \
            f"round {round_index}: {outcomes}"
        assert outcomes.count(DENY) == 7, \
            f"round {round_index}: {outcomes}"


def test_invalid_tool_name_fail_closed(tmp_path):
    engine = make(tmp_path, [{"id": "r", "tools": ["*"], "max_calls": 5}])
    for bad in ("", "has space", "pipe|name", "semi;colon",
                "tab\tname", "newline\nname", "uni\xc3\xa9", "a" * 97):
        verdict = engine.authorize(bad)
        assert verdict.decision == FAIL_CLOSED, f"{bad!r} must fail closed"


def test_negative_estimate_fail_closed(tmp_path):
    engine = make(tmp_path, [{"id": "r", "tools": ["x"], "max_calls": 5}])
    assert engine.authorize("x", est_tokens=-1).decision == FAIL_CLOSED
    assert engine.authorize("x", est_cost=-0.5).decision == FAIL_CLOSED


def test_boolean_estimate_fail_closed(tmp_path):
    engine = make(tmp_path, [{"id": "r", "tools": ["x"], "max_calls": 5}])
    assert engine.authorize("x", est_tokens=True).decision == FAIL_CLOSED
    assert engine.authorize("x", est_cost=False).decision == FAIL_CLOSED


def test_string_estimate_fail_closed(tmp_path):
    engine = make(tmp_path, [{"id": "r", "tools": ["x"], "max_calls": 5}])
    assert engine.authorize("x", est_tokens="100").decision == FAIL_CLOSED


def test_huge_estimate_fail_closed(tmp_path):
    engine = make(tmp_path, [{"id": "r", "tools": ["x"], "max_calls": 5}])
    assert engine.authorize("x", est_tokens=10 ** 16).decision == FAIL_CLOSED
    assert engine.authorize("x", est_cost=10 ** 13).decision == FAIL_CLOSED


def test_float_token_estimate_must_be_integral(tmp_path):
    engine = make(tmp_path, [{"id": "r", "tools": ["x"], "max_calls": 5}])
    assert engine.authorize("x", est_tokens=2.5).decision == FAIL_CLOSED
    assert engine.authorize("x", est_tokens=2.0).decision == ALLOW


def test_tool_name_validation_direct():
    assert validate_tool_name("web.search") == "web.search"
    assert validate_tool_name("mcp:tools/list") == "mcp:tools/list"
    assert validate_tool_name("fs/write") == "fs/write"
    for bad in ("", "a" * 97, "bad name", "bad*glob", "bad[bracket]"):
        with pytest.raises(EngineFault):
            validate_tool_name(bad)


def test_corrupt_ledger_fail_closed_on_authorize(tmp_path):
    engine = make(tmp_path, [{"id": "r", "tools": ["x"], "max_calls": 5}])
    assert engine.authorize("x").decision == ALLOW
    day_file = tmp_path / "ledger" / "day-1970-01-01.json"
    day_file.write_bytes(b"garbage-not-json")
    broken = MeterFuse(charter({"version": 1,
                                "rules": [{"id": "r", "tools": ["x"],
                                           "max_calls": 5}]}),
                       str(tmp_path / "ledger"), run_id="t2", now=1000.0,
                       use_wall_deadline=False)
    verdict = broken.authorize("x")
    assert verdict.decision == DENY
    assert "unreadable" in verdict.reason or "fuse" in verdict.evidence


def test_repair_recovers_and_authorizes(tmp_path):
    engine = make(tmp_path, [{"id": "r", "tools": ["x"], "max_calls": 5}])
    v = engine.authorize("x")
    engine.settle(v.receipt.receipt_id, actual_tokens=9)
    day_file = tmp_path / "ledger" / "day-1970-01-01.json"
    day_file.write_bytes(b"\x00\x01corrupt")
    engine2 = MeterFuse(charter({"version": 1,
                                 "rules": [{"id": "r", "tools": ["x"],
                                            "max_calls": 5}]}),
                        str(tmp_path / "ledger"), run_id="t2", now=1000.0,
                        use_wall_deadline=False)
    assert engine2.authorize("x").decision == DENY   # fail closed
    repair = engine2.repair()
    assert repair.decision == ALLOW
    assert engine2.authorize("x").decision == ALLOW


def test_report_structure(tmp_path):
    engine = make(tmp_path, [{"id": "r", "tools": ["x"], "max_calls": 5}])
    v = engine.authorize("x", est_tokens=10)
    engine.settle(v.receipt.receipt_id, actual_tokens=12)
    report = engine.report()
    assert report["status"] == "OK"
    assert report["day"] == "1970-01-01"
    assert report["totals"]["calls"] == 1
    assert report["totals"]["tokens"] == 12
    assert "t" in report["runs"]
    assert report["active_reservations"] == 0
    assert report["settled_entries"] == 1
    assert report["fuse_history"] == []


def test_fuse_history_recorded(tmp_path):
    engine = make(tmp_path, [{"id": "r", "tools": ["x"], "max_calls": 1}])
    v = engine.authorize("x")
    engine.settle(v.receipt.receipt_id)
    engine.authorize("x")     # DENY -> fuse recorded
    report = engine.report()
    assert len(report["fuse_history"]) == 1
    assert report["fuse_history"][0]["tool"] == "x"
    assert report["fuse_history"][0]["rule_id"] == "r"


def test_load_engine_convenience(tmp_path):
    charter_path = tmp_path / "charter.json"
    charter_path.write_text(json.dumps(
        {"version": 1, "rules": [{"id": "r", "tools": ["x"],
                                  "max_calls": 5}]}))
    engine = load_engine(str(charter_path), str(tmp_path / "ledger"),
                         run_id="t")
    assert engine.authorize("x").decision == ALLOW


def test_load_engine_bad_charter_raises(tmp_path):
    charter_path = tmp_path / "bad.json"
    charter_path.write_text('{"version":1,"rules":[]}')
    with pytest.raises(EngineFault):
        load_engine(str(charter_path), str(tmp_path / "ledger"))


def test_load_engine_missing_file_raises(tmp_path):
    with pytest.raises(EngineFault):
        load_engine(str(tmp_path / "nope.json"), str(tmp_path / "ledger"))


def test_run_id_generated_when_absent(tmp_path):
    engine = MeterFuse(charter({"version": 1,
                                "rules": [{"id": "r", "tools": ["x"],
                                           "max_calls": 5}]}),
                       str(tmp_path / "ledger"), use_wall_deadline=False)
    assert engine.run_id.startswith("run-")


def test_bad_run_id_explicit(tmp_path):
    with pytest.raises(Exception):
        MeterFuse(charter({"version": 1,
                           "rules": [{"id": "r", "tools": ["x"],
                                      "max_calls": 5}]}),
                  str(tmp_path / "ledger"), run_id="bad run id!")


def test_zero_cap_rule_denies_everything(tmp_path):
    engine = make(tmp_path, [{"id": "r", "tools": ["x"], "max_calls": 0}])
    verdict = engine.authorize("x")
    assert verdict.decision == DENY
    assert verdict.evidence["calls_used"] == 0


def test_estimated_usage_line_in_verdict(tmp_path):
    engine = make(tmp_path, [{"id": "r", "tools": ["x"], "max_calls": 5,
                              "max_tokens": 1000, "max_cost": 2.0}])
    verdict = engine.authorize("x", est_tokens=100, est_cost=0.5)
    line = verdict.evidence["usage_line"]
    # usage includes THIS reservation (it is counted optimistically)
    assert "1 calls, cap 5" in line
    assert "100/1000 tok" in line
    assert "0.5/2.0 cost" in line


def test_reservation_inherits_charter_ttl(tmp_path):
    engine = MeterFuse(
        charter({"version": 1,
                 "defaults": {"receipt_ttl_seconds": 120},
                 "rules": [{"id": "r", "tools": ["x"], "max_calls": 5}]}),
        str(tmp_path / "ledger"), run_id="t", now=1000.0,
        use_wall_deadline=False)
    v = engine.authorize("x")
    assert v.receipt.expires_at == pytest.approx(1120.0)


def test_verdict_json_roundtrip(tmp_path):
    engine = make(tmp_path, [{"id": "r", "tools": ["x"], "max_calls": 5}])
    verdict = engine.authorize("x", est_tokens=5)
    blob = json.dumps(verdict.to_json())
    parsed = json.loads(blob)
    assert parsed["decision"] == "ALLOW"
    assert parsed["receipt"]["tool"] == "x"
    assert parsed["evidence"]["rule_ids"] == ["r"]
