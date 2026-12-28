"""The device's decision log (spec §3.3): shield-mavlink's hash-chained offline
audit chain, one record per recorded decision, synced to Shield as runtime
events of kind "dlp".

A record never holds the prompt. It holds its SHA-256 and length, what was
decided and why, and, only when the tenant turns on privacy.capture_excerpt,
the first 200 characters with every rule match masked.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path
from typing import Iterator, Optional

from votal_device_agent._deps import OfflineAuditChain, VerifyResult

FIELDS = ("verdict", "action", "enforced", "mode", "trust", "bundle_version", "destination",
          "app", "source", "prompt_sha256", "prompt_len", "rule_ids", "category",
          "model_verdict", "p_category", "confidence", "exfil", "probabilities", "model_state",
          "chunks_judged", "justified", "justify_reason", "reason", "evaluated_ms", "kept")
SEVERITY = {"block": "high", "justify": "medium", "redact": "medium", "monitor": "low",
            "uncertain": "low", "allow": "info"}


class AuditLog:
    def __init__(self, audit_dir: str | Path, device_id: str = ""):
        self.chain = OfflineAuditChain(audit_dir)
        self.dir = Path(audit_dir)
        self.device_id = device_id
        # The console user at decision time, only with privacy.capture_user
        # (docs/specs/device-user-identity.md); set by the agent.
        self.user = lambda: None
        # The Windows session that made the request, on a multi-session host
        # (docs/specs/vdi-multi-session.md): {"os_user", "session_id"?} or None.
        self.owner = lambda: None

    def record(self, d) -> dict:
        core = {"at": round(time.time(), 3), "device_id": self.device_id,
                **{f: getattr(d, f) for f in FIELDS}}
        try:
            u = self.user()
        except Exception:
            u = None
        if u and u.get("key"):
            core["user_key"], core["user_name"] = u["key"], u.get("name", "")
        try:
            o = self.owner()
        except Exception:
            o = None
        if o:
            core.update(o)
        if d.excerpt:
            core["excerpt"] = d.excerpt
        if getattr(d, "policy_scope", None):
            # A per-user AI app block (docs/specs/identity-ai-access-exceptions.md
            # §4.2). Only when set, so other records keep their shape.
            core["policy_scope"] = d.policy_scope
        return self.chain.append(core)

    def records(self) -> Iterator[dict]:
        """Readable records; an unreadable line is skipped (verify reports it)."""
        return (r for r in self.chain._lines() if r is not None)

    def verify(self) -> VerifyResult:
        r = self.chain.verify()
        first = next(iter(self.records()), None)
        if r.intact and first and first.get("kind") == RESTART:
            return VerifyResult(True, r.records, None,
                                f"{r.detail}, restarted {_when(first.get('at'))} after "
                                f"{first.get('reason')}; the earlier log is kept as "
                                f"{first.get('archived')}")
        return r

    def segments(self) -> list[Path]:
        """Earlier logs set aside by heal_fork, oldest first."""
        return sorted(self.dir.glob("forked-*.jsonl"))

    def heal_fork(self) -> Optional[dict]:
        """Before 0.16.2 two decisions recorded at the same moment could both
        take the same seq, or (on Windows) tear each other's line, and the
        chain then fails verification forever. When (and only when) the first
        break is exactly one of those, set the log aside unchanged and start a
        new chain whose first record names it and holds its SHA-256. Anything
        else (an altered record, records removed) stays a failure. Returns the
        restart record, or None."""
        with self.chain.locked():
            r = self.chain.verify()
            if r.intact or not r.broken_at:
                return None
            recs = list(self.chain._lines())
            b = recs[r.broken_at - 1]
            a = recs[r.broken_at - 2] if r.broken_at >= 2 else None
            fork = (a is not None and b is not None and b.get("seq") == a.get("seq")
                    and b.get("prev_hash") == a.get("prev_hash"))
            if not (fork or b is None):
                return None
            last = next((x for x in reversed(recs) if x is not None), {})
            stamp = time.strftime("%Y%m%dT%H%M%S", time.gmtime())
            name = f"forked-{stamp}.jsonl"
            data = self.chain.records_path.read_bytes()
            os.replace(self.chain.records_path, self.dir / name)
            for src, suffix in ((self.chain.head_path, ".head.json"),
                                (self.dir / "uploaded.json", ".uploaded.json")):
                if src.exists():
                    os.replace(src, self.dir / (name[:-len(".jsonl")] + suffix))
            return self.chain._append_locked({
                "at": round(time.time(), 3), "device_id": self.device_id, "kind": RESTART,
                "reason": r.detail, "archived": name, "archived_records": len(recs),
                "archived_sha256": hashlib.sha256(data).hexdigest(),
                "archived_last_hash": last.get("record_hash", "")})


RESTART = "chain_restart"


def _when(at) -> str:
    try:
        return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(float(at)))
    except (TypeError, ValueError):
        return "earlier"


def segment_records(path: Path) -> Iterator[dict]:
    with open(path) as f:
        for line in f:
            if line.strip():
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if isinstance(rec, dict):
                    yield rec


def to_event(r: dict) -> dict:
    """One audit record as a runtime event (POST /v1/shield/runtime/events).
    Shield stamps device_id from the device's key whatever this says."""
    if r.get("kind") == RESTART:
        return {"source": "custom", "kind": "dlp", "decision": "audit", "severity": "high",
                "agent_id": r.get("device_id") or "",
                "agent_instance_id": r.get("device_id") or "", "at": r.get("at"),
                "detail": {k: r.get(k) for k in ("kind", "reason", "archived",
                                                 "archived_records", "archived_sha256",
                                                 "archived_last_hash", "seq", "record_hash",
                                                 "device_id") if r.get(k) not in (None, "")}}
    verdict = r.get("verdict", "allow")
    detail = {k: r.get(k) for k in ("verdict", "action", "enforced", "mode", "trust",
                                    "category", "model_verdict", "rule_ids", "destination",
                                    "app", "source", "prompt_sha256", "prompt_len",
                                    "probabilities", "model_state", "justified",
                                    "justify_reason", "bundle_version", "seq", "record_hash", "kept",
                                    "device_id", "user_key", "user_name",
                                    "os_user", "session_id", "policy_scope")
              if r.get(k) not in (None, "", [], {})}
    if r.get("user_key"):
        detail["user"] = r["user_key"]           # ClickHouse's user_id column
    if r.get("rule_ids"):
        detail["rule_id"] = r["rule_ids"][0]
    if r.get("excerpt"):
        detail["excerpt"] = r["excerpt"]
    return {"source": "custom", "kind": "dlp",
            "decision": "deny" if r.get("action") == "block" else
                        ("allow" if verdict == "allow" else "audit"),
            "severity": SEVERITY.get(verdict, "info"),
            "agent_id": r.get("device_id") or "", "agent_instance_id": r.get("device_id") or "",
            "at": r.get("at"), "detail": detail}
