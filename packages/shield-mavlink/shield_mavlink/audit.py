"""Decisions recorded on the aircraft, provable after it lands.

A log an operator writes is a log an operator can edit. The question a drone
engineer should ask about any audit claim is "what stops someone changing it
afterwards", and "we do not do that" is not an answer.

Each record carries the hash of the one before it, so the log is a chain. Change
any record and every hash after it stops matching, which makes tampering
detectable AND localisable: verification reports the exact sequence number where
the chain broke, not merely that something is wrong.

This is the same construction `storage/audit_chain.py` uses centrally, kept
deliberately dependency-free here so it runs on a companion computer with no
Shield install: hashlib and json, nothing else.

What this does and does not prove:

    proves      the log has not been altered since it was written, and where
                it was altered if it has
    proves      no record was deleted from the middle, since sequence and hash
                would both have to be forged
    does NOT    prove the aircraft wrote a record for every decision it made.
                Nothing local can. Central checkpointing on sync closes it, by
                pinning what the aircraft had already committed to.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Optional

GENESIS = "0" * 64

# One lock per spool directory for every chain object in this process, plus a
# file lock for other processes (a CLI `check` beside the running service).
# Without both, two appends at once read the same head and write the same
# seq: the chain forks and verification fails forever after (device agent,
# 2026-12-17, "sequence jumps to 67 at record 68").
_LOCKS: dict[str, threading.Lock] = {}
_LOCKS_GUARD = threading.Lock()


def _thread_lock(d: Path) -> threading.Lock:
    key = str(d.resolve())
    with _LOCKS_GUARD:
        return _LOCKS.setdefault(key, threading.Lock())


@contextmanager
def _file_lock(path: Path):
    f = open(path, "a+b")
    try:
        try:
            import fcntl
            fcntl.flock(f.fileno(), fcntl.LOCK_EX)
        except ImportError:                                  # Windows
            import msvcrt
            f.seek(0)
            while True:
                try:
                    msvcrt.locking(f.fileno(), msvcrt.LK_LOCK, 1)
                    break
                except OSError:                              # LK_LOCK gives up after 10 s
                    continue
        yield
    finally:
        f.close()                                            # releases either lock


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def record_hash(core: dict[str, Any], prev_hash: str) -> str:
    """Hash of a record's content plus its predecessor. The chain link itself."""
    return hashlib.sha256(_canonical({"core": core, "prev": prev_hash})).hexdigest()


@dataclass(frozen=True)
class VerifyResult:
    intact: bool
    records: int
    broken_at: Optional[int] = None
    detail: str = ""


class OfflineAuditChain:
    """An append-only, hash-chained decision log on local disk.

    Two files: the records, and the head. The head exists so a reboot mid-sortie
    continues the chain rather than starting a second one, which would look
    exactly like an attacker having truncated the first.
    """

    def __init__(self, spool_dir: str | Path):
        self.dir = Path(spool_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.records_path = self.dir / "pending.jsonl"
        self.head_path = self.dir / "head.json"
        self.lock_path = self.dir / ".lock"

    @contextmanager
    def locked(self):
        """Hold the chain: no other append, here or in another process."""
        with _thread_lock(self.dir), _file_lock(self.lock_path):
            yield

    # ── writing ────────────────────────────────────────────────────────────

    def _head(self) -> tuple[int, str]:
        if self.head_path.exists():
            h = json.loads(self.head_path.read_text())
            return int(h["seq"]), h["record_hash"]
        return 0, GENESIS

    def _last_record(self) -> Optional[dict[str, Any]]:
        """The last line of the records file, read from the end."""
        try:
            with open(self.records_path, "rb") as f:
                f.seek(0, os.SEEK_END)
                size = f.tell()
                f.seek(max(0, size - 65536))
                lines = [ln for ln in f.read().splitlines() if ln.strip()]
            return json.loads(lines[-1]) if lines else None
        except (OSError, ValueError):
            return None

    def _tail(self) -> tuple[int, str]:
        """Where the next record links. The head, unless a record was written
        and the process stopped before the head was (killed, power cut):
        then the record is the truth, so the next append does not reuse its seq."""
        seq, rh = self._head()
        last = self._last_record()
        if last and isinstance(last.get("seq"), int) and last["seq"] > seq \
                and isinstance(last.get("record_hash"), str):
            return last["seq"], last["record_hash"]
        return seq, rh

    def append(self, core: dict[str, Any]) -> dict[str, Any]:
        """Record one decision. Raises if it cannot be durably written.

        The caller is expected to treat that raise as a refusal to act. An
        unrecordable decision is one nobody can review afterwards, and the
        reviewability is the thing being sold.
        """
        with self.locked():
            return self._append_locked(core)

    def _append_locked(self, core: dict[str, Any]) -> dict[str, Any]:
        seq, prev = self._tail()
        seq += 1
        rh = record_hash(core, prev)
        record = {"seq": seq, "prev_hash": prev, "record_hash": rh, **core}

        line = json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n"
        # fsync both the record and the head: a chain whose head disagrees with
        # its records after a power cut is indistinguishable from a tampered one.
        with open(self.records_path, "a") as f:
            f.write(line)
            f.flush()
            os.fsync(f.fileno())
        tmp = self.head_path.with_suffix(f".{os.getpid()}.{threading.get_ident()}.tmp")
        tmp.write_text(json.dumps({"seq": seq, "record_hash": rh}))
        os.replace(tmp, self.head_path)
        return record

    # ── reading and proving ────────────────────────────────────────────────

    def records(self) -> Iterator[dict[str, Any]]:
        if not self.records_path.exists():
            return iter(())
        with open(self.records_path) as f:
            for line in f:
                line = line.strip()
                if line:
                    yield json.loads(line)

    def _lines(self) -> Iterator[Optional[dict[str, Any]]]:
        """Each record, or None for a line that is not a JSON object (a write
        torn by a crash or by two writers at once)."""
        if not self.records_path.exists():
            return
        with open(self.records_path, "rb") as f:
            for raw in f:
                if not raw.strip():
                    continue
                try:
                    rec = json.loads(raw)
                except ValueError:
                    rec = None
                yield rec if isinstance(rec, dict) else None

    def verify(self) -> VerifyResult:
        """Recompute every link. Reports where it broke, not just that it did.
        Never raises on a damaged file: an unreadable line is a break."""
        prev = GENESIS
        n = 0
        for rec in self._lines():
            n += 1
            if rec is None:
                return VerifyResult(False, n, n, f"record {n} cannot be read")
            if rec.get("seq") != n:
                return VerifyResult(False, n, n,
                                    f"sequence jumps to {rec.get('seq')} at record {n}: "
                                    "a record was removed or inserted")
            if rec.get("prev_hash") != prev:
                return VerifyResult(False, n, n,
                                    f"record {n} does not follow record {n-1}")
            core = {k: v for k, v in rec.items()
                    if k not in ("seq", "prev_hash", "record_hash")}
            if record_hash(core, prev) != rec.get("record_hash"):
                return VerifyResult(False, n, n,
                                    f"record {n} has been altered since it was written")
            prev = rec["record_hash"]

        head_seq, head_hash = self._head()
        # A head behind the last record is a write stopped between the record
        # and the head (the next append catches up); a head past it, or naming
        # another record, means records were removed from the end.
        if n and (head_seq > n or (head_seq == n and head_hash != prev)):
            return VerifyResult(False, n, n,
                                "the log was truncated: the head refers to a record "
                                "that is no longer present")
        return VerifyResult(True, n, None, f"{n} records, chain intact")
