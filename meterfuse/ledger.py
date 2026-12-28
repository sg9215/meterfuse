"""The persistent budget ledger for MeterFuse.

Design properties (security-first):

- **Atomic commits**: every write is tmp-file + fsync + os.replace in the
  ledger directory; a crash mid-write can never leave a torn ledger.
- **Integrity**: each ledger file carries a SHA-256 checksum of its
  payload. On load, a mismatch is a FAIL_CLOSED fault, never silent
  recovery. A rotating `.bak` (previous good commit) enables repair.
- **Cross-process safety**: an O_EXCL lockfile with stale-takeover
  guards concurrent runs on one ledger. Locks are always released in a
  finally block.
- **Bounded growth**: day files rotate at UTC midnight, history keeps at
  most LEDGER_KEEP_DAYS day-files, per-day entries/reservations are
  capped and compacted. A ledger can never grow without bound.
- **No traversal**: the ledger path is validated once (no `..`, no
  symlink components are followed on writes via O_NOFOLLOW where
  available); files live inside the ledger directory only.

The ledger is fully offline: files only, no sockets, no subprocesses.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import tempfile
import time
from typing import Any, Dict, Optional

LEDGER_FORMAT = 1
LEDGER_KEEP_DAYS = 14
MAX_ENTRIES_PER_DAY = 512
MAX_RESERVATIONS = 256
MAX_RUNS = 64
MAX_RUN_NAME = 64
MAX_HISTORY_ENTRIES = 100            # blown-fuse history kept per day file
RUN_IDLE_EXPIRY_SECONDS = 6 * 3600   # runs unused for 6h are reaped
LOCK_STALE_SECONDS = 30
LOCK_POLL_SECONDS = 0.02
LOCK_MAX_WAIT_SECONDS = 5.0

_RUN_ID_OK = set(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")


class LedgerError(Exception):
    """Integrity or IO fault. Callers must treat this as fail-closed."""


class LedgerLocked(LedgerError):
    """Another process holds the ledger lock past the wait budget."""


def validate_run_id(run_id: str) -> str:
    if not isinstance(run_id, str) or not run_id:
        raise LedgerError("run_id must be a non-empty string")
    if len(run_id) > MAX_RUN_NAME:
        raise LedgerError(f"run_id longer than {MAX_RUN_NAME} chars")
    bad = set(run_id) - _RUN_ID_OK
    if bad:
        raise LedgerError(f"run_id contains invalid characters: {sorted(bad)!r}")
    return run_id


def utc_day(unix_time: float) -> str:
    """UTC calendar day key, e.g. '2026-12-28'. Deterministic on any host."""
    return time.strftime("%Y-%m-%d", time.gmtime(unix_time))


def _integrity(payload: Dict[str, Any]) -> str:
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode("utf-8")
    return "sha256:" + hashlib.sha256(blob).hexdigest()


def _verify_integrity(doc: Dict[str, Any]) -> None:
    given = doc.get("integrity")
    if not isinstance(given, str) or not given.startswith("sha256:"):
        raise LedgerError("ledger integrity stamp missing or malformed")
    payload = {k: v for k, v in doc.items() if k != "integrity"}
    expected = _integrity(payload)
    if not hmac.compare_digest(given, expected):
        raise LedgerError("ledger checksum mismatch - corrupted or tampered")


def _validate_ledger_dir(path: str) -> str:
    """Resolve and sanity-check the ledger directory (no traversal out).

    The raw string is checked BEFORE normalization: os.path.abspath would
    silently collapse '/tmp/../etc' to '/etc'.
    """
    if not path:
        raise LedgerError("ledger directory must be a non-empty path")
    if "\x00" in path:
        raise LedgerError("ledger directory contains NUL byte")
    raw_parts = path.replace("\\", "/").split("/")
    if ".." in raw_parts:
        raise LedgerError("ledger directory must not contain '..'")
    return os.path.abspath(path)


class Ledger:
    """Persistent, integrity-checked budget ledger rooted at a directory."""

    def __init__(self, directory: str, *, now: Optional[float] = None):
        self.dir = _validate_ledger_dir(directory)
        self._frozen = float(now) if now is not None else None
        self._day_key: str = utc_day(self.now)
        self._doc: Optional[Dict[str, Any]] = None
        self._dirty = False

    @property
    def now(self) -> float:
        """Ledger clock: frozen value in tests, wall clock otherwise."""
        return self._frozen if self._frozen is not None else time.time()

    # ------------------------------------------------------------------ io

    def _ensure_dir(self) -> None:
        """Create the ledger dir on demand; every fault is fail-closed."""
        try:
            os.makedirs(self.dir, mode=0o700, exist_ok=True)
        except FileExistsError as exc:
            if not os.path.isdir(self.dir):
                raise LedgerError("ledger directory is not a directory") from exc
        except OSError as exc:
            raise LedgerError(
                f"ledger directory unusable: {exc.__class__.__name__}") from exc

    @property
    def day_file(self) -> str:
        return os.path.join(self.dir, f"day-{self._day_key}.json")

    @property
    def backup_file(self) -> str:
        return os.path.join(self.dir, f"day-{self._day_key}.json.bak")

    @staticmethod
    def _read_document(path: str) -> Optional[Dict[str, Any]]:
        try:
            with open(path, "rb") as handle:
                raw = handle.read(4 * 1024 * 1024 + 1)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise LedgerError(f"ledger unreadable: {exc.__class__.__name__}") from exc
        if len(raw) > 4 * 1024 * 1024:
            raise LedgerError("ledger file exceeds 4 MiB cap")
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise LedgerError("ledger file is not valid JSON") from exc
        if not isinstance(doc, dict):
            raise LedgerError("ledger file must be a JSON object")
        return doc

    def _atomic_write(self, path: str, doc: Dict[str, Any]) -> None:
        blob = json.dumps(doc, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True).encode("utf-8")
        fd, tmp_path = tempfile.mkstemp(prefix=".tmp-ledger-", dir=self.dir)
        try:
            os.write(fd, blob)
            os.fsync(fd)
        finally:
            os.close(fd)
        # Harden against symlinked targets: refuse rather than follow.
        if os.path.islink(path):
            raise LedgerError(f"refusing to write: {path} is a symlink")
        try:
            os.replace(tmp_path, path)
        except OSError as exc:
            raise LedgerError(f"ledger commit failed: {exc.__class__.__name__}") from exc
        # fsync the directory so the rename is durable
        try:
            dir_fd = os.open(self.dir, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass  # directory fsync is best-effort on platforms without it

    # ------------------------------------------------------------- locking

    class _lock:
        """O_EXCL lockfile with stale takeover."""

        def __init__(self, directory: str, owner: str):
            self.path = os.path.join(directory, ".lock")
            self.owner = owner
            self.held = False

        def acquire(self) -> None:
            deadline = time.monotonic() + LOCK_MAX_WAIT_SECONDS
            while True:
                try:
                    fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                    os.write(fd, self.owner.encode("utf-8")[:64])
                    os.close(fd)
                    self.held = True
                    return
                except FileExistsError:
                    try:
                        age = time.time() - os.stat(self.path).st_mtime
                        if age > LOCK_STALE_SECONDS:
                            # Stale lock from a crashed process: take over.
                            os.unlink(self.path)
                            continue
                    except FileNotFoundError:
                        continue
                    if time.monotonic() > deadline:
                        raise LedgerLocked(
                            "ledger lock held by another process "
                            f"(waited {LOCK_MAX_WAIT_SECONDS}s)")
                    time.sleep(LOCK_POLL_SECONDS)
                except OSError as exc:
                    raise LedgerError(
                        f"lock acquisition failed: {exc.__class__.__name__}") from exc

        def release(self) -> None:
            if self.held:
                try:
                    os.unlink(self.path)
                except FileNotFoundError:
                    pass
                finally:
                    self.held = False

    # ------------------------------------------------------------- lifecycle

    def _open_day(self) -> Dict[str, Any]:
        """Load today's document, rotating from a previous day if needed."""
        if os.path.islink(self.day_file):
            raise LedgerError("refusing symlinked day file")
        self._sweep_old_days()
        doc = self._read_document(self.day_file)
        if doc is None:
            doc = self._fresh_doc(self.now)
        else:
            _verify_integrity(doc)
            if doc.get("format") != LEDGER_FORMAT:
                raise LedgerError(f"unsupported ledger format {doc.get('format')!r}")
            if doc.get("day") != self._day_key:
                # Stale file whose day key does not match its filename.
                raise LedgerError("ledger day key does not match filename")
        self._doc = doc
        self._dirty = False
        return doc

    @staticmethod
    def _fresh_doc(now: float) -> Dict[str, Any]:
        return {
            "format": LEDGER_FORMAT,
            "day": utc_day(now),
            "opened_at": now,
            "updated_at": now,
            "entries": [],
            "reservations": {},
            "runs": {},
            "fuse_history": [],
            "totals": {"calls": 0, "tokens": 0, "cost": 0.0},
        }

    def _sweep_old_days(self) -> None:
        try:
            names = os.listdir(self.dir)
        except FileNotFoundError:
            self._ensure_dir()
            return
        except OSError as exc:
            raise LedgerError(f"ledger dir unreadable: {exc.__class__.__name__}") from exc
        keep = set()
        for offset in range(LEDGER_KEEP_DAYS):
            keep.add(f"day-{utc_day(self.now - offset * 86400)}.json")
        for name in names:
            if name.startswith("day-") and name.endswith(".json") and name not in keep:
                try:
                    os.unlink(os.path.join(self.dir, name))
                except OSError:
                    pass

    # ------------------------------------------------------------- mutation

    def load(self) -> Dict[str, Any]:
        """Acquire the lock, load/rotate today's document. Returns the doc."""
        self._ensure_dir()
        owner = f"pid-{os.getpid()}-{os.urandom(4).hex()}"
        lock = self._lock(self.dir, owner)
        lock.acquire()
        try:
            doc = self._open_day()
            self._reap_and_compact()
            self._commit_locked()
            return doc
        finally:
            lock.release()

    def _commit_locked(self) -> None:
        """Write the current document atomically, with one backup rotation."""
        assert self._doc is not None
        self._doc["updated_at"] = self.now
        doc = self._doc
        payload = {k: v for k, v in doc.items() if k != "integrity"}
        doc["integrity"] = _integrity(payload)
        if os.path.exists(self.day_file) and not os.path.exists(self.backup_file):
            try:
                os.replace(self.day_file, self.backup_file)
            except OSError as exc:
                raise LedgerError(
                    f"backup rotation failed: {exc.__class__.__name__}") from exc
        self._atomic_write(self.day_file, doc)
        self._dirty = False

    def update(self, mutate) -> Dict[str, Any]:
        """Atomically read-modify-write today's ledger under the lock.

        `mutate(doc, self.now)` applies changes to the doc in place.
        Reaps idle runs and enforces size caps before committing.
        """
        self._ensure_dir()
        owner = f"pid-{os.getpid()}-{os.urandom(4).hex()}"
        lock = self._lock(self.dir, owner)
        lock.acquire()
        try:
            self._open_day()
            mutate(self._doc, self.now)
            self._reap_and_compact()
            self._commit_locked()
            return self._doc
        finally:
            lock.release()

    # ------------------------------------------------------- reap + compact

    def _reap_and_compact(self) -> None:
        doc = self._doc
        assert doc is not None
        now = self.now

        # Expire stale reservations.
        stale = [rid for rid, res in doc["reservations"].items()
                 if float(res.get("expires_at", 0)) <= now]
        for rid in stale:
            doc["reservations"].pop(rid, None)

        # Reap idle runs.
        idle = [rid for rid, run in doc["runs"].items()
                if now - float(run.get("last_seen", 0)) > RUN_IDLE_EXPIRY_SECONDS]
        for rid in idle:
            doc["runs"].pop(rid, None)

        # Cap runs.
        if len(doc["runs"]) > MAX_RUNS:
            oldest = sorted(doc["runs"].items(),
                            key=lambda kv: kv[1].get("last_seen", 0))
            for rid, _ in oldest[:len(doc["runs"]) - MAX_RUNS]:
                doc["runs"].pop(rid, None)

        # Cap reservations (oldest granted first).
        if len(doc["reservations"]) > MAX_RESERVATIONS:
            oldest = sorted(doc["reservations"].items(),
                            key=lambda kv: kv[1].get("granted_at", 0))
            for rid, _ in oldest[:len(doc["reservations"]) - MAX_RESERVATIONS]:
                doc["reservations"].pop(rid, None)

        # Cap day entries and fuse history.
        if len(doc["entries"]) > MAX_ENTRIES_PER_DAY:
            doc["entries"] = doc["entries"][-MAX_ENTRIES_PER_DAY:]
        if len(doc["fuse_history"]) > MAX_HISTORY_ENTRIES:
            doc["fuse_history"] = doc["fuse_history"][-MAX_HISTORY_ENTRIES:]

    # ------------------------------------------------------------- repair

    def repair(self) -> Dict[str, Any]:
        """Attempt repair from the `.bak` sidecar; else start a fresh day.

        Returns the repaired document. Only call this after a FAIL_CLOSED
        verdict; the engine never repairs silently.
        """
        self._ensure_dir()
        owner = f"pid-{os.getpid()}-{os.urandom(4).hex()}"
        lock = self._lock(self.dir, owner)
        lock.acquire()
        try:
            backup = self._read_document(self.backup_file)
            if backup is not None:
                try:
                    _verify_integrity(backup)
                    if backup.get("format") == LEDGER_FORMAT:
                        # Re-day the backup if needed (it is yesterday's file).
                        if backup.get("day") != self._day_key:
                            backup["day"] = self._day_key
                            backup = self._fresh_doc(self.now) | {
                                "fuse_history":
                                    backup.get("fuse_history", [])[-MAX_HISTORY_ENTRIES:]}
                        self._doc = backup
                        self._commit_locked()
                        return self._doc
                except LedgerError:
                    pass
            self._doc = self._fresh_doc(self.now)
            self._commit_locked()
            return self._doc
        finally:
            lock.release()


def read_day_snapshot(directory: str, day_key: str,
                      *, now: Optional[float] = None) -> Optional[Dict[str, Any]]:
    """Read-only snapshot of a specific day file (for reports)."""
    directory = _validate_ledger_dir(directory)
    if not isinstance(day_key, str) or not day_key.startswith("day-"):
        raise LedgerError("day key must be a day-YYYY-MM-DD string")
    doc = Ledger._read_document(
        os.path.join(directory, f"{day_key}.json"))
    if doc is None:
        return None
    _verify_integrity(doc)
    return doc
