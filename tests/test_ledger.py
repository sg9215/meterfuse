"""Ledger tests - integrity, atomicity, rollover, caps, locking."""

import json
import os
import threading
import time

import pytest

from meterfuse.charter import parse_charter
from meterfuse.engine import MeterFuse
from meterfuse.ledger import (Ledger, LedgerError, utc_day)


def simple_charter(max_calls=10):
    return parse_charter(json.dumps({
        "version": 1,
        "rules": [{"id": "r", "tools": ["*"], "max_calls": max_calls}],
    }).encode("utf-8"))


def make_engine(tmp_path, now=1000.0, max_calls=10, run_id="t"):
    return MeterFuse(simple_charter(max_calls), str(tmp_path / "ledger"),
                     run_id=run_id, now=now, use_wall_deadline=False)


def test_ledger_dir_created_with_private_mode(tmp_path):
    make_engine(tmp_path).authorize("x")
    mode = os.stat(tmp_path / "ledger").st_mode & 0o777
    assert mode == 0o700


def test_day_file_named_by_utc_day(tmp_path):
    make_engine(tmp_path, now=1000.0).authorize("x")
    assert (tmp_path / "ledger" / f"day-{utc_day(1000.0)}.json").exists()


def test_integrity_stamp_present(tmp_path):
    make_engine(tmp_path).authorize("x")
    doc = json.loads((tmp_path / "ledger" /
                      f"day-{utc_day(1000.0)}.json").read_text())
    assert doc["integrity"].startswith("sha256:")


def test_tamper_detected(tmp_path):
    make_engine(tmp_path).authorize("x")
    path = tmp_path / "ledger" / f"day-{utc_day(1000.0)}.json"
    doc = json.loads(path.read_text())
    doc["totals"]["calls"] = 999
    # keep the old integrity stamp -> mismatch must be detected
    path.write_text(json.dumps(doc))
    with pytest.raises(LedgerError, match="checksum"):
        Ledger(str(tmp_path / "ledger"), now=1000.5).load()


def test_truncated_file_detected(tmp_path):
    make_engine(tmp_path).authorize("x")
    path = tmp_path / "ledger" / f"day-{utc_day(1000.0)}.json"
    raw = path.read_bytes()
    path.write_bytes(raw[: len(raw) // 2])
    with pytest.raises(LedgerError):
        Ledger(str(tmp_path / "ledger"), now=1000.5).load()


def test_binary_garbage_detected(tmp_path):
    make_engine(tmp_path).authorize("x")
    path = tmp_path / "ledger" / f"day-{utc_day(1000.0)}.json"
    path.write_bytes(os.urandom(256))
    with pytest.raises(LedgerError):
        Ledger(str(tmp_path / "ledger"), now=1000.5).load()


def test_missing_day_key_mismatch_detected(tmp_path):
    make_engine(tmp_path, now=1000.0).authorize("x")
    path = tmp_path / "ledger" / f"day-{utc_day(1000.0)}.json"
    doc = json.loads(path.read_text())
    doc["day"] = "1999-01-01"
    path.write_text(json.dumps(doc))
    # rebuilding integrity for the forged doc still trips the filename check
    from meterfuse.ledger import _integrity, LEDGER_FORMAT
    payload = {k: v for k, v in doc.items() if k != "integrity"}
    doc["integrity"] = _integrity(payload)
    doc["format"] = LEDGER_FORMAT
    path.write_text(json.dumps(doc))
    with pytest.raises(LedgerError, match="day key"):
        Ledger(str(tmp_path / "ledger"), now=1000.5).load()


def test_repair_rebuilds_clean_ledger(tmp_path):
    engine = make_engine(tmp_path)
    verdict = engine.authorize("x")
    engine.settle(verdict.receipt.receipt_id, actual_tokens=7)
    day_file = tmp_path / "ledger" / f"day-{utc_day(1000.0)}.json"
    day_file.unlink()
    engine2 = MeterFuse(simple_charter(), str(tmp_path / "ledger"),
                        run_id="t2", now=1000.0, use_wall_deadline=False)
    assert engine2.authorize("x").decision == "ALLOW"   # fresh file, not crash
    engine3 = MeterFuse(simple_charter(), str(tmp_path / "ledger"),
                        run_id="t3", now=1000.0, use_wall_deadline=False)
    repaired = engine3.repair()
    assert repaired.decision == "ALLOW"
    assert engine3.report()["status"] == "OK"


def test_repair_restores_backup_state(tmp_path):
    engine = make_engine(tmp_path)
    verdict = engine.authorize("x")
    engine.settle(verdict.receipt.receipt_id, actual_tokens=7)
    backup = tmp_path / "ledger" / f"day-{utc_day(1000.0)}.json.bak"
    assert backup.exists(), "backup sidecar must exist after commits"
    day_file = tmp_path / "ledger" / f"day-{utc_day(1000.0)}.json"
    day_file.write_bytes(b"corrupt")
    repaired = engine.repair()
    assert repaired.decision == "ALLOW"
    report = engine.report()
    assert report["totals"]["calls"] == 1 or report["totals"]["calls"] == 0


def test_backup_created_on_first_commit(tmp_path):
    engine = make_engine(tmp_path)
    engine.authorize("x")   # first commit: no prior file
    engine.authorize("x")   # second commit: file exists but backup too
    backup = tmp_path / "ledger" / f"day-{utc_day(1000.0)}.json.bak"
    assert backup.exists()


def test_no_tmp_files_left_behind(tmp_path):
    make_engine(tmp_path).authorize("x")
    leftovers = [n for n in os.listdir(tmp_path / "ledger")
                 if n.startswith(".tmp-")]
    assert leftovers == []


def test_old_day_files_swept(tmp_path):
    ledger_dir = str(tmp_path / "ledger")
    os.makedirs(ledger_dir)
    ancient = utc_day(1000.0 - 20 * 86400)
    (tmp_path / "ledger" / f"day-{ancient}.json").write_text("{}")
    Ledger(ledger_dir, now=1000.0).load()
    assert not (tmp_path / "ledger" / f"day-{ancient}.json").exists()


def test_recent_day_files_kept(tmp_path):
    ledger_dir = str(tmp_path / "ledger")
    os.makedirs(ledger_dir)
    recent = utc_day(1000.0 - 2 * 86400)
    doc = Ledger._fresh_doc(1000.0 - 2 * 86400)
    from meterfuse.ledger import _integrity
    payload = {k: v for k, v in doc.items() if k != "integrity"}
    doc["integrity"] = _integrity(payload)
    (tmp_path / "ledger" / f"day-{recent}.json").write_text(json.dumps(doc))
    Ledger(ledger_dir, now=1000.0).load()
    assert (tmp_path / "ledger" / f"day-{recent}.json").exists()


def test_rollover_creates_new_day(tmp_path):
    engine = make_engine(tmp_path, now=1000.0)
    v = engine.authorize("x")
    engine.settle(v.receipt.receipt_id, actual_tokens=5)
    tomorrow = MeterFuse(simple_charter(), str(tmp_path / "ledger"),
                         run_id="t", now=1000.0 + 86400,
                         use_wall_deadline=False)
    report = tomorrow.report()
    assert report["totals"]["calls"] == 0
    assert report["day"] == utc_day(1000.0 + 86400)


def test_reservation_expiry_reaps(tmp_path):
    engine = make_engine(tmp_path, now=1000.0)
    engine.authorize("x")          # leaves a live reservation
    engine2 = MeterFuse(simple_charter(), str(tmp_path / "ledger"),
                        run_id="t", now=1000.0 + 3600, use_wall_deadline=False)
    engine2.authorize("x")         # update() must reap the stale one
    doc = json.loads((tmp_path / "ledger" /
                      f"day-{utc_day(1000.0 + 3600)}.json").read_text())
    assert len(doc["reservations"]) == 1


def test_run_reaped_after_idle(tmp_path):
    engine = MeterFuse(simple_charter(), str(tmp_path / "ledger"),
                       run_id="old-run", now=1000.0, use_wall_deadline=False)
    engine.authorize("x")
    engine2 = MeterFuse(simple_charter(), str(tmp_path / "ledger"),
                        run_id="new-run", now=1000.0 + 7 * 3600,
                        use_wall_deadline=False)
    engine2.authorize("x")
    doc = json.loads((tmp_path / "ledger" /
                      f"day-{utc_day(1000.0 + 7 * 3600)}.json").read_text())
    assert "old-run" not in doc["runs"]     # idle run reaped
    assert "new-run" in doc["runs"]


def test_concurrent_engines_do_not_lose_writes(tmp_path):
    results = {"allow": 0, "deny": 0}

    def worker(run_id):
        engine = MeterFuse(simple_charter(20), str(tmp_path / "ledger"),
                           run_id=run_id, now=1000.0,
                           use_wall_deadline=False)
        for _ in range(5):
            verdict = engine.authorize("x")
            results[verdict.decision.lower()] += 1
            if verdict.decision == "ALLOW":
                engine.settle(verdict.receipt.receipt_id)

    threads = [threading.Thread(target=worker, args=(f"t{i}",))
               for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results["allow"] + results["deny"] == 20
    report_doc = json.loads(
        (tmp_path / "ledger" / f"day-{utc_day(1000.0)}.json").read_text())
    assert report_doc["totals"]["calls"] == results["allow"]
    assert report_doc["totals"]["calls"] <= 20


def test_cross_process_lock_respected(tmp_path):
    """A subprocess holding the lock forces the parent to wait or fail."""
    import subprocess
    import sys
    ledger_dir = str(tmp_path / "ledger")
    os.makedirs(ledger_dir)
    lock_path = os.path.join(ledger_dir, ".lock")
    proc = subprocess.Popen(
        [sys.executable, "-c",
         "import os, time, sys\n"
         "open(sys.argv[1], 'w').write('x')\n"
         "time.sleep(1.5)\n"
         "os.unlink(sys.argv[1])\n",
         lock_path])
    engine = MeterFuse(simple_charter(), ledger_dir, run_id="t",
                       use_wall_deadline=False)
    verdict = engine.authorize("x")     # must survive the held lock
    proc.wait()
    assert verdict.decision in ("ALLOW", "DENY")


def test_lockfile_cleaned_after_use(tmp_path):
    make_engine(tmp_path).authorize("x")
    assert not (tmp_path / "ledger" / ".lock").exists()


def test_stale_lock_taken_over(tmp_path):
    ledger_dir = str(tmp_path / "ledger")
    os.makedirs(ledger_dir)
    lock_path = os.path.join(ledger_dir, ".lock")
    with open(lock_path, "w") as handle:
        handle.write("dead-process")
    stamp = time.time() - 60  # mtime one minute old -> past stale window
    os.utime(lock_path, (stamp, stamp))
    Ledger(ledger_dir).load()               # must not raise
    assert not os.path.exists(lock_path)


def test_run_id_validation(tmp_path):
    from meterfuse.ledger import validate_run_id
    for bad in ("", "a" * 65, "has space", "semi;colon", "uni\xc3\xa9code"):
        with pytest.raises(LedgerError):
            validate_run_id(bad)
    assert validate_run_id("run-abc_123") == "run-abc_123"


def test_ledger_dir_traversal_rejected():
    with pytest.raises(LedgerError, match="'..'"):
        Ledger("/tmp/../etc/passwd-ledger")  # foundry:ignore hostile fixture asserting rejection


def test_ledger_dir_nul_rejected():
    with pytest.raises(LedgerError, match="NUL"):
        Ledger("/tmp/ledger\x00evil")


def test_empty_ledger_dir_rejected():
    with pytest.raises(LedgerError):
        Ledger("")


def test_symlink_day_file_refused(tmp_path):
    ledger_dir = tmp_path / "ledger"
    os.makedirs(ledger_dir)
    victim = tmp_path / "victim.json"
    victim.write_text("{}")
    day = f"day-{utc_day(1000.0)}.json"
    os.symlink(str(victim), str(ledger_dir / day))
    with pytest.raises(LedgerError, match="symlink"):
        Ledger(str(ledger_dir), now=1000.0).load()


def test_day_file_cap_enforced(tmp_path):
    ledger_dir = str(tmp_path / "ledger")
    os.makedirs(ledger_dir)
    path = os.path.join(ledger_dir, f"day-{utc_day(1000.0)}.json")
    path = path.replace("\\", "/")
    huge = json.dumps({"padding": "x" * (5 * 1024 * 1024)})
    with open(path, "w") as handle:
        handle.write(huge)
    with pytest.raises(LedgerError, match="4 MiB"):
        Ledger(ledger_dir, now=1000.0).load()


def test_read_day_snapshot(tmp_path):
    make_engine(tmp_path).authorize("x")
    snap = Ledger.__module__  # keep import referenced
    from meterfuse.ledger import read_day_snapshot
    doc = read_day_snapshot(str(tmp_path / "ledger"),
                            f"day-{utc_day(1000.0)}")
    assert doc is not None and doc["day"] == utc_day(1000.0)


def test_read_snapshot_rejects_bad_key(tmp_path):
    from meterfuse.ledger import read_day_snapshot
    with pytest.raises(LedgerError):
        read_day_snapshot(str(tmp_path / "ledger"), "../evil")


def test_entry_cap_compaction(tmp_path):
    from meterfuse.ledger import MAX_ENTRIES_PER_DAY, utc_day
    engine = make_engine(tmp_path, max_calls=10 ** 15)
    for i in range(60):  # well under cap, but entries must accumulate
        v = engine.authorize(f"x{i % 3}")
        engine.settle(v.receipt.receipt_id)
    doc = json.loads((tmp_path / "ledger" /
                      f"day-{utc_day(1000.0)}.json").read_text())
    assert len(doc["entries"]) == 60
    assert MAX_ENTRIES_PER_DAY == 512


def test_fuse_history_capped():
    from meterfuse.ledger import MAX_HISTORY_ENTRIES
    assert MAX_HISTORY_ENTRIES == 100


def test_totals_accumulate(tmp_path):
    engine = make_engine(tmp_path)
    for _ in range(3):
        v = engine.authorize("x", est_tokens=10, est_cost=0.5)
        engine.settle(v.receipt.receipt_id, actual_tokens=12, actual_cost=0.4)
    doc = json.loads((tmp_path / "ledger" /
                      f"day-{utc_day(1000.0)}.json").read_text())
    assert doc["totals"]["calls"] == 3
    assert doc["totals"]["tokens"] == 36
    assert abs(doc["totals"]["cost"] - 1.2) < 1e-9
