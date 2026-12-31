"""Optional ClickHouse store for telemetry. docs/specs/clickhouse-telemetry.md

Redis is for fast lookups (keys, policies, budgets, rate limits) and is never
touched here. This module only carries telemetry, and only when
SHIELD_CLICKHOUSE_URL is set; otherwise every function is a cheap no-op.

    enqueue(table, row)   request thread: one dict, one put_nowait. No I/O, never raises.
    writer thread         batches rows, INSERTs over ClickHouse's HTTP interface,
                          retries, then spools the batch to disk. Replays the spool
                          oldest-first with the original deduplication token.
    query(...)            reader helper; tenant_id is mandatory and always bound.

Dependencies: stdlib and httpx only (asserted by tests).
"""

from __future__ import annotations

import atexit
import json
import logging
import os
import queue
import re
import socket
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlparse

import httpx

logger = logging.getLogger("votal.clickhouse_sink")

# Every column is (name, kind, ClickHouse type). Kinds: uuid (filled if missing),
# ts (DateTime64(3) UTC), str, json (dict/list stored as JSON text), int, float,
# arr (Array(String)), enum (lower-cased, unknown values stored as ''),
# ddl (filled by ClickHouse from the column's DEFAULT; the writer never sends it).
# deploy/clickhouse/schema.sql is generated from this (schema_sql(), tested).
SCHEMA_VERSION = "1.0"
LC = "LowCardinality(String)"

# The same context on every event row, so any event joins to its trace, agent,
# user and device. docs/specs/clickhouse-telemetry.md section 3.
ENVELOPE: tuple[tuple[str, str, str], ...] = (
    ("schema_version", "str", LC), ("event_id", "uuid", "UUID"), ("event_type", "str", LC),
    ("ts", "ts", "DateTime64(3, 'UTC')"), ("source", "str", LC), ("shield_version", "str", LC),
    ("shield_node", "str", LC), ("tenant_id", "str", LC), ("team", "str", LC),
    ("environment", "str", LC), ("agent_id", "str", "String"),
    ("agent_instance_id", "str", "String"), ("agent_version", "str", LC),
    ("session_id", "str", "String"), ("trace_id", "str", "String"), ("span_id", "str", "String"),
    ("parent_span_id", "str", "String"), ("user_id", "str", "String"),
    ("device_id", "str", "String"),
)

# Security decision columns (decisions table).
SECURITY: tuple[tuple[str, str, str], ...] = (
    ("policy_id", "str", "String"), ("policy_version", "int", "UInt32"), ("rule_id", "str", "String"),
    ("category", "str", LC), ("severity", "enum", LC), ("confidence", "float", "Float32"),
    ("decision", "enum", LC), ("enforcement_status", "enum", LC),
    ("action_attempted", "str", LC), ("action_outcome", "enum", LC),
    ("resource_type", "str", LC), ("data_classification", "str", LC),
    ("evidence_ref", "str", "String"),
)

ENUMS: dict[str, tuple[str, ...]] = {
    "severity": ("info", "low", "medium", "high", "critical"),
    "decision": ("allow", "deny", "redact", "warn", "audit"),
    "enforcement_status": ("enforced", "monitor", "disabled"),
    "action_outcome": ("allowed", "prevented", "modified", "flagged"),
}

EVENT_TYPES: dict[str, str] = {
    "decisions": "security.policy_decision",
    "request_audit": "guardrail.request",
    "spans": "trace.span",
    "llm_usage": "llm.call",
    "runtime_events": "runtime.event",
}

TABLES: dict[str, tuple[tuple[str, str, str], ...]] = {
    "decisions": ENVELOPE + SECURITY + (
        ("action", "str", LC), ("guardrail", "str", LC), ("tool_name", "str", "String"),
        ("user_role", "str", LC), ("reason", "str", "String"), ("source_ip", "str", "String"),
        ("metadata", "json", "String"),
    ),
    "request_audit": ENVELOPE + (
        ("endpoint", "str", LC), ("kind", "str", LC), ("action_taken", "str", LC),
        ("enforcement_status", "enum", LC), ("guardrails_triggered", "arr", f"Array({LC})"),
        ("latency_ms", "float", "Float64"), ("run_id", "str", "String"), ("user_role", "str", LC),
        ("input_chars", "int", "UInt32"), ("input_hmac", "str", "String"),
        ("input_text", "str", "String"), ("metadata", "json", "String"),
    ),
    "spans": ENVELOPE + (
        ("run_id", "str", "String"), ("name", "str", "String"), ("kind", "str", LC),
        ("duration_ms", "float", "Float64"), ("status", "str", LC), ("verdict", "str", LC),
        ("tool_name", "str", "String"), ("input_hash", "str", "String"),
        ("input_tokens", "int", "UInt32"), ("output_tokens", "int", "UInt32"),
        ("cost_usd", "float", "Float64"), ("attributes", "json", "String"),
    ),
    "llm_usage": ENVELOPE + (
        ("route", "str", LC), ("target", "str", LC), ("model", "str", LC),
        ("input_tokens", "int", "UInt32"), ("output_tokens", "int", "UInt32"),
        ("cost_usd", "float", "Float64"), ("latency_ms", "float", "Float64"),
        ("status", "str", LC), ("attempts", "int", "UInt16"),
    ),
    "runtime_events": ENVELOPE + (
        ("kind", "str", LC), ("decision", "enum", LC), ("enforcement_status", "enum", LC),
        ("fleet", "str", LC), ("detail", "json", "String"),
    ),
    "sink_heartbeat": (
        ("ts", "ts", "DateTime64(3, 'UTC')"), ("shield_node", "str", LC), ("pid", "int", "UInt32"),
        ("sent_rows_total", "int", "UInt64"), ("dropped_total", "int", "UInt64"),
        ("failed_rows_total", "int", "UInt64"), ("queue_depth", "int", "UInt32"),
        ("spool_bytes", "int", "UInt64"), ("spool_batches", "int", "UInt32"),
    ),
    # Agent detection request summaries (docs/specs/agd-separate-redis.md 10.3).
    # Not an event table, so no ENVELOPE. No IP column, ever; decoy keys and
    # breadcrumb codes are stored as flags, never their values. `inserted` is
    # ClickHouse's own insert time: it drives partition, sort, TTL and the worker's
    # cursor, so a batch replayed late from the spool is still seen.
    "agd_requests": (
        ("event_id", "uuid", "UUID"), ("tenant_id", "str", LC), ("site_key", "str", LC),
        ("recv", "ts", "DateTime64(3, 'UTC')"),
        ("inserted", "ddl", "DateTime64(3, 'UTC') DEFAULT now64(3)"),
        ("ts", "ts", "DateTime64(3, 'UTC')"), ("shs", "str", "String"),
        ("cid", "str", "String"), ("net", "str", "String"), ("m", "str", LC),
        ("p", "str", "String"), ("ph", "str", "String"), ("st", "int", "UInt16"),
        ("rb", "int", "UInt8"), ("rt", "str", LC), ("ua", "str", "String"),
        ("ch_ua", "str", "String"), ("ch_pf", "str", LC), ("ch_mo", "str", LC),
        ("al", "int", "UInt8"), ("sf", "int", "UInt8"), ("bs", "int", "UInt8"),
        ("ja4", "str", "String"), ("lab", "arr", f"Array({LC})"),
        ("dk_present", "int", "UInt8"), ("bc_present", "int", "UInt8"),
        ("proof", "str", LC), ("auth", "str", LC),
    ),
    # Agent detection log (docs/specs/agd-attribution-export.md 3.2): one row
    # when a tag session or raw client changes band, gains flagged evidence or
    # first names a declared agent. Append-only; the newest row per (kind, id) is
    # its current state. No IP column, ever: networks are salted per-tenant hashes.
    "agd_detections": (
        ("event_id", "uuid", "UUID"), ("tenant_id", "str", LC),
        ("inserted", "ddl", "DateTime64(3, 'UTC') DEFAULT now64(3)"),
        ("kind", "str", LC), ("id", "str", "String"), ("site_key", "str", LC),
        ("first_seen", "ts", "DateTime64(3, 'UTC')"), ("last_seen", "ts", "DateTime64(3, 'UTC')"),
        ("band", "str", LC), ("band_before", "str", LC), ("score", "float", "Float32"),
        ("reasons", "arr", "Array(String)"), ("findings", "str", "String"),
        ("declared_name", "str", "String"), ("declared_by", "str", LC), ("declared_verified", "int", "UInt8"),
        ("attr_name", "str", "String"), ("attr_category", "str", LC), ("attr_confidence", "str", LC),
        ("attr_evidence", "str", "String"),
        ("ua", "str", "String"), ("ch_ua", "str", "String"), ("ch_pf", "str", LC), ("ch_mo", "str", LC),
        ("browser", "str", "String"), ("ja4s", "arr", "Array(String)"), ("net_hashes", "arr", "Array(String)"),
        ("device_hash", "str", "String"), ("renderer_class", "str", LC), ("paths", "arr", "Array(String)"),
        ("requests", "int", "UInt32"), ("decoy_hits", "int", "UInt16"), ("trap_hits", "int", "UInt16"),
        ("links", "arr", "Array(String)"), ("fleet_id", "str", "String"), ("pack", "str", LC),
    ),
}
# Sort keys: one tenant's time range for events; one trace for spans.
ORDER_BY = {"spans": "(tenant_id, trace_id, ts)", "sink_heartbeat": "(shield_node, ts)",
            "agd_requests": "(tenant_id, toStartOfFiveMinutes(inserted), cid, shs, ts)",
            "agd_detections": "(tenant_id, toDate(inserted), kind, id, inserted)"}
# Per-table DDL overrides; a table not listed gets the default. None means no clause.
PARTITION_BY = {"sink_heartbeat": None, "agd_requests": "toDate(inserted)", "agd_detections": "toYYYYMM(inserted)"}
RETENTION_DAYS = {"sink_heartbeat": 7, "agd_detections": 90}    # agd_detections: see _agd_detections_days


def _agd_detections_days() -> int:
    """SHIELD_AGD_HISTORY_DAYS (default 90): the agd_detections TTL in schema_sql().
    Changing it later on a live table: ALTER TABLE ... MODIFY TTL (see the schema header)."""
    try:
        n = int((os.environ.get("SHIELD_AGD_HISTORY_DAYS") or "").strip() or 90)
    except ValueError:
        return 90
    return max(1, min(n, 3650))
RETENTION_S = {"agd_requests": 86_400}     # TTL in seconds instead of days
TTL_COLUMN = {"agd_requests": "inserted", "agd_detections": "inserted"}
SETTINGS = {"sink_heartbeat": None,
            "agd_requests": "ttl_only_drop_parts = 1, non_replicated_deduplication_window = 1000"}
_SHIELD_VERSION = (os.environ.get("SHIELD_VERSION") or "").strip()[:64]

_JSON_COLS_TRUNCATE = ("metadata", "attributes", "detail")
_MAX_ROW_BYTES = 64 * 1024
_DB_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_PARAM_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_BACKOFF_BASE_S = 0.5          # patched to 0 by tests
_BACKOFF_CAP_S = 8.0
_REPLAY_PER_TICK = 10
HEARTBEAT_S = 60.0             # one sink_heartbeat row per process per minute
FIRST_HEARTBEAT_S = 5.0        # the first one soon after start, so a new node shows up
_WAKE = object()               # queued by shutdown() so the writer wakes at once
_NODE = os.environ.get("HOSTNAME") or os.environ.get("POD_NAME") or socket.gethostname()


class TelemetryStoreUnavailable(Exception):
    """ClickHouse is configured but cannot answer (down, slow, auth, 5xx)."""


def _env_int(name: str, default: int) -> int:
    try:
        return max(0, int(os.environ.get(name, "") or default))
    except ValueError:
        return default


class _Config:
    def __init__(self) -> None:
        self.url = (os.environ.get("SHIELD_CLICKHOUSE_URL") or "").strip().rstrip("/")
        self.database = (os.environ.get("SHIELD_CLICKHOUSE_DATABASE") or "shield").strip()
        self.user = os.environ.get("SHIELD_CLICKHOUSE_USER") or ""
        pw_file = os.environ.get("SHIELD_CLICKHOUSE_PASSWORD_FILE") or ""
        self.password = os.environ.get("SHIELD_CLICKHOUSE_PASSWORD") or ""
        self.error = ""
        if pw_file:
            try:
                with open(pw_file) as f:
                    self.password = f.read().strip()
            except OSError as e:
                self.error = f"SHIELD_CLICKHOUSE_PASSWORD_FILE unreadable ({type(e).__name__})"
        self.ca_cert = os.environ.get("SHIELD_CLICKHOUSE_CA_CERT") or ""
        self.queue_max = _env_int("SHIELD_CLICKHOUSE_QUEUE_MAX", 50000) or 1
        self.batch_max = _env_int("SHIELD_CLICKHOUSE_BATCH_MAX", 5000) or 1
        self.flush_s = _env_int("SHIELD_CLICKHOUSE_FLUSH_MS", 1000) / 1000.0
        self.retry_max = _env_int("SHIELD_CLICKHOUSE_RETRY_MAX", 5) or 1
        self.query_timeout_s = float(_env_int("SHIELD_CLICKHOUSE_QUERY_TIMEOUT_S", 10) or 10)
        self.shutdown_s = float(_env_int("SHIELD_CLICKHOUSE_SHUTDOWN_FLUSH_S", 5))
        self.spool_dir = os.environ.get("SHIELD_CLICKHOUSE_SPOOL_DIR") or "/var/lib/shield/spool"
        self.spool_max_bytes = _env_int("SHIELD_CLICKHOUSE_SPOOL_MAX_MB", 1024) * 1024 * 1024
        backend = (os.environ.get("SHIELD_TELEMETRY_BACKEND") or "clickhouse").strip().lower()
        if backend not in ("clickhouse", "dual"):
            logger.error("SHIELD_TELEMETRY_BACKEND=%r is not 'clickhouse' or 'dual'; using 'dual' "
                         "(Redis keeps being written)", backend[:40])
            backend = "dual"
        self.backend = backend
        if self.url:
            p = urlparse(self.url)
            if p.scheme not in ("http", "https") or not p.hostname:
                self.error = "SHIELD_CLICKHOUSE_URL must be http(s)://host[:port]"
            elif not _DB_RE.match(self.database):
                self.error = "SHIELD_CLICKHOUSE_DATABASE is not a valid identifier"
            elif p.scheme == "http" and p.hostname not in ("localhost", "127.0.0.1", "::1"):
                logger.warning("ClickHouse over plain http to %s: use https unless this is a "
                               "private network", p.hostname)

    @property
    def enabled(self) -> bool:
        return bool(self.url) and not self.error

    def headers(self) -> dict:
        h = {}
        if self.user:
            h["X-ClickHouse-User"] = self.user
        if self.password:
            h["X-ClickHouse-Key"] = self.password
        return h

    def client(self, timeout: float) -> httpx.Client:
        verify = self.ca_cert or True
        return httpx.Client(timeout=timeout, verify=verify, headers=self.headers(),
                            transport=_transport)


_transport: Optional[httpx.BaseTransport] = None   # tests inject httpx.MockTransport
_cfg: Optional[_Config] = None
_cfg_pid = 0
_sink: Optional["_Sink"] = None
_lock = threading.Lock()


def _config() -> _Config:
    global _cfg, _cfg_pid
    if _cfg is None or _cfg_pid != os.getpid():
        cfg = _Config()
        if cfg.url and cfg.error:
            logger.error("ClickHouse telemetry disabled: %s", cfg.error)
        _cfg, _cfg_pid = cfg, os.getpid()
    return _cfg


def mode() -> str:
    """'off' (no ClickHouse, Redis as today), 'clickhouse', or 'dual'."""
    cfg = _config()
    return cfg.backend if cfg.enabled else "off"


def write_enabled() -> bool:
    return mode() != "off"


def read_enabled() -> bool:
    return mode() == "clickhouse"


# ---------------------------------------------------------------- rows

def _ts(v) -> str:
    if isinstance(v, datetime):
        d = v if v.tzinfo else v.replace(tzinfo=timezone.utc)
    elif isinstance(v, (int, float)) and not isinstance(v, bool):
        d = datetime.fromtimestamp(float(v), tz=timezone.utc)
    elif isinstance(v, str) and v:
        try:
            d = datetime.fromisoformat(v.replace("Z", "+00:00"))
            d = d if d.tzinfo else d.replace(tzinfo=timezone.utc)
        except ValueError:
            d = datetime.now(timezone.utc)
    else:
        d = datetime.now(timezone.utc)
    d = d.astimezone(timezone.utc)
    return d.strftime("%Y-%m-%d %H:%M:%S.") + f"{d.microsecond // 1000:03d}"


def _coerce(kind: str, v):
    if kind == "uuid":
        try:
            return str(uuid.UUID(str(v)))
        except (ValueError, TypeError, AttributeError):
            return str(uuid.uuid4())
    if kind == "ts":
        return _ts(v)
    if kind == "json":
        if v is None:
            return "{}"
        return v if isinstance(v, str) else json.dumps(v, default=str)
    if kind == "int":
        try:
            return max(0, int(v or 0))
        except (TypeError, ValueError):
            return 0
    if kind == "float":
        try:
            return float(v or 0.0)
        except (TypeError, ValueError):
            return 0.0
    if kind == "arr":
        if isinstance(v, (list, tuple)):
            return [str(x) for x in v]
        return [] if v in (None, "") else [str(v)]
    return "" if v is None else (v if isinstance(v, str) else str(v))


def _row_json(table: str, row, stats: "_Stats") -> Optional[str]:
    """One JSONEachRow line, or None when a deferred builder decided there is no row."""
    if callable(row):            # deferred builder: runs here, on the writer thread
        row = row()
    if row is None:
        return None
    out = {}
    for name, kind, _ in TABLES[table]:
        if kind == "ddl":        # ClickHouse fills it; never sent
            continue
        v = row.get(name)
        if not v:
            if name == "shield_node":
                v = _NODE
            elif name == "schema_version":
                v = SCHEMA_VERSION
            elif name == "event_type":
                v = EVENT_TYPES.get(table, "")
            elif name == "shield_version":
                v = _SHIELD_VERSION
        if kind == "enum":
            v = str(v or "").strip().lower()
            out[name] = v if v in ENUMS.get(name, ()) else ""
            continue
        out[name] = _coerce(kind, v)
    line = json.dumps(out, default=str, separators=(",", ":"))
    if len(line) > _MAX_ROW_BYTES:
        for col in _JSON_COLS_TRUNCATE:
            if col in out:
                out[col] = '{"truncated": true}'
        line = json.dumps(out, default=str, separators=(",", ":"))
        if len(line) > _MAX_ROW_BYTES:
            for name, kind, _ in TABLES[table]:
                if kind == "str" and len(out[name]) > 4096:
                    out[name] = out[name][:4096]
            line = json.dumps(out, default=str, separators=(",", ":"))
        stats.truncated_total += 1
    return line


# ---------------------------------------------------------------- spool

class _Spool:
    """Batches that could not be delivered. One file per batch:
    <time_ns>-<table>-<token>.jsonl, written to a temp name, fsync'd, renamed.
    A file being replayed is renamed to <name>.<pid>.sending, so two processes
    sharing the directory never send the same batch. Files ClickHouse rejected
    as malformed (HTTP 400) go to rejected/ for the operator."""

    _NAME = re.compile(r"^(\d+)-([a-z_]+)-([0-9a-f]{32})\.jsonl$")

    def __init__(self, path: str, max_bytes: int) -> None:
        self.max_bytes = max_bytes
        self.path = self._usable(path)
        self.rejected = os.path.join(self.path, "rejected") if self.path else ""
        if self.rejected:
            os.makedirs(self.rejected, mode=0o700, exist_ok=True)
            self._recover_orphans()

    @staticmethod
    def _usable(path: str) -> str:
        for p in (path, os.path.join(tempfile.gettempdir(), "shield-clickhouse-spool")):
            try:
                os.makedirs(p, mode=0o700, exist_ok=True)
                probe = os.path.join(p, f".probe-{os.getpid()}")
                with open(probe, "w"):
                    pass
                os.unlink(probe)
                if p != path:
                    logger.warning("ClickHouse spool directory %s is not writable; using %s "
                                   "(lost on restart: mount a volume)", path, p)
                return p
            except OSError:
                continue
        logger.error("No writable ClickHouse spool directory; undeliverable batches will be dropped")
        return ""

    def _recover_orphans(self) -> None:
        for name in os.listdir(self.path):
            if not name.endswith(".sending"):
                continue
            base, pid = name.rsplit(".", 2)[0], name.rsplit(".", 2)[1]
            try:
                alive = int(pid) == os.getpid() or _pid_alive(int(pid))
            except ValueError:
                alive = False
            if not alive:
                try:
                    os.rename(os.path.join(self.path, name), os.path.join(self.path, base))
                except OSError:
                    pass

    def usage(self) -> tuple[int, int]:
        """(bytes, batches) across the spool, rejected/ included in bytes."""
        if not self.path:
            return 0, 0
        size = batches = 0
        for d in (self.path, self.rejected):
            try:
                for e in os.scandir(d):
                    if e.is_file():
                        size += e.stat().st_size
                        if d == self.path and not e.name.startswith("."):
                            batches += 1
            except OSError:
                pass
        return size, batches

    def put(self, table: str, token: str, body: bytes, *, rejected: bool = False) -> bool:
        if not self.path:
            return False
        if self.usage()[0] + len(body) > self.max_bytes:
            return False
        name = f"{time.time_ns()}-{table}-{token}.jsonl"
        folder = self.rejected if rejected else self.path
        tmp = os.path.join(folder, f".{name}.tmp")
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(body)
                f.flush()
                os.fsync(f.fileno())
            os.rename(tmp, os.path.join(folder, name))
            return True
        except OSError as e:
            logger.warning("ClickHouse spool write failed: %s", type(e).__name__)
            try:
                os.unlink(tmp)
            except OSError:
                pass
            return False

    def oldest(self) -> list[str]:
        if not self.path:
            return []
        try:
            names = [n for n in os.listdir(self.path) if self._NAME.match(n)]
        except OSError:
            return []
        return sorted(names, key=lambda n: int(n.split("-", 1)[0]))

    def claim(self, name: str) -> Optional[tuple[str, str, str, bytes]]:
        src = os.path.join(self.path, name)
        dst = f"{src}.{os.getpid()}.sending"
        try:
            os.rename(src, dst)
            with open(dst, "rb") as f:
                body = f.read()
        except OSError:
            return None
        m = self._NAME.match(name)
        return dst, m.group(2), m.group(3), body

    def done(self, claimed: str) -> None:
        try:
            os.unlink(claimed)
        except OSError:
            pass

    def release(self, claimed: str) -> None:
        try:
            os.rename(claimed, claimed.rsplit(".", 2)[0])
        except OSError:
            pass

    def reject(self, claimed: str) -> None:
        try:
            os.rename(claimed, os.path.join(self.rejected, os.path.basename(claimed.rsplit(".", 2)[0])))
        except OSError:
            pass


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


# ---------------------------------------------------------------- writer

class _Stats:
    def __init__(self) -> None:
        self.sent_rows_total = 0
        self.dropped_total = 0
        self.failed_rows_total = 0
        self.spooled_rows_total = 0
        self.replayed_rows_total = 0
        self.truncated_total = 0
        self.rejected_total = 0


class _Sink:
    def __init__(self, cfg: _Config) -> None:
        self.cfg = cfg
        self.pid = os.getpid()
        self.q: queue.Queue = queue.Queue(maxsize=cfg.queue_max)
        self.stats = _Stats()
        self.spool = _Spool(cfg.spool_dir, cfg.spool_max_bytes)
        self.stop = threading.Event()
        self.last_error = ""
        self._last_logged = 0.0
        self.pending: dict[str, list[str]] = {}       # writer-owned, read at shutdown
        self.inflight: Optional[tuple[str, str, bytes, int]] = None
        self.plock = threading.Lock()
        self.thread = threading.Thread(target=self._run, name="clickhouse-sink", daemon=True)
        self.thread.start()

    # -- delivery
    def _insert(self, client: httpx.Client, table: str, token: str, body: bytes) -> int:
        """HTTP status, or 0 for a network error."""
        params = {"query": f"INSERT INTO {self.cfg.database}.{table} FORMAT JSONEachRow",
                  "insert_deduplication_token": token}
        try:
            r = client.post(f"{self.cfg.url}/", params=params, content=body)
        except httpx.HTTPError as e:
            self._note(f"{type(e).__name__}")
            return 0
        if r.status_code >= 300:
            self._note(f"HTTP {r.status_code}")
        return r.status_code

    def _note(self, err: str) -> None:
        self.last_error = err
        now = time.monotonic()
        if now - self._last_logged > 60:
            self._last_logged = now
            logger.warning("ClickHouse insert failed (%s); batches are spooled to disk", err)

    def _attempt(self, client: httpx.Client, table: str, token: str, body: bytes, n: int) -> None:
        for attempt in range(self.cfg.retry_max):
            code = self._insert(client, table, token, body)
            if 200 <= code < 300:
                self.stats.sent_rows_total += n
                return
            if code == 400:          # malformed: retrying cannot help
                break
            if attempt + 1 < self.cfg.retry_max and _BACKOFF_BASE_S:
                if self.stop.wait(min(_BACKOFF_CAP_S, _BACKOFF_BASE_S * (2 ** attempt))):
                    break
        if code == 400:
            # Kept for the operator in rejected/, never replayed.
            self.spool.put(table, token, body, rejected=True)
            self.stats.failed_rows_total += n
            self.stats.rejected_total += 1
            return
        self._spool(table, token, body, n)

    def _spool(self, table: str, token: str, body: bytes, n: int) -> None:
        if self.spool.put(table, token, body):
            self.stats.spooled_rows_total += n
        else:
            self.stats.dropped_total += n
            self.stats.failed_rows_total += n

    def _replay(self, client: httpx.Client) -> None:
        for name in self.spool.oldest()[:_REPLAY_PER_TICK]:
            c = self.spool.claim(name)
            if not c:
                continue
            path, table, token, body = c
            if table not in TABLES:
                self.spool.reject(path)
                continue
            code = self._insert(client, table, token, body)
            if 200 <= code < 300:
                n = body.count(b"\n")
                self.stats.sent_rows_total += n
                self.stats.replayed_rows_total += n
                self.spool.done(path)
            elif code == 400:
                self.spool.reject(path)
                self.stats.rejected_total += 1
            else:
                self.spool.release(path)
                return

    def _flush(self, client: httpx.Client) -> None:
        while True:
            with self.plock:
                if not self.pending:
                    return
                table, lines = self.pending.popitem()
                if not lines:
                    continue
                body = ("\n".join(lines) + "\n").encode()
                token = uuid.uuid4().hex
                # set before the lock is released, so shutdown always sees
                # these rows in exactly one of pending / inflight
                self.inflight = (table, token, body, len(lines))
            try:
                self._attempt(client, table, token, body, len(lines))
            finally:
                self.inflight = None

    def _heartbeat(self) -> None:
        """Queue this process's counters as a sink_heartbeat row. Per-process
        counters mean nothing behind many workers, so the status endpoint reads
        the latest row of every process from ClickHouse instead."""
        spool_bytes, spool_batches = self.spool.usage()
        row = {"ts": time.time(), "shield_node": _NODE, "pid": self.pid,
               "sent_rows_total": self.stats.sent_rows_total, "dropped_total": self.stats.dropped_total,
               "failed_rows_total": self.stats.failed_rows_total, "queue_depth": self.q.qsize(),
               "spool_bytes": spool_bytes, "spool_batches": spool_batches}
        line = _row_json("sink_heartbeat", row, self.stats)
        with self.plock:
            self.pending.setdefault("sink_heartbeat", []).append(line)

    def _run(self) -> None:
        count = 0
        deadline = time.monotonic() + self.cfg.flush_s
        next_heartbeat = time.monotonic() + FIRST_HEARTBEAT_S
        with self.cfg.client(timeout=10.0) as client:
            while True:
                stopping = self.stop.is_set()
                timeout = 0 if stopping else max(0.0, deadline - time.monotonic())
                try:
                    item = self.q.get(timeout=timeout) if timeout else self.q.get_nowait()
                    if item is _WAKE:
                        continue
                    table, row = item
                    line = _row_json(table, row, self.stats)
                    if line is not None:
                        with self.plock:
                            self.pending.setdefault(table, []).append(line)
                        count += 1
                except queue.Empty:
                    if stopping:
                        self._flush(client)
                        return
                except Exception as e:      # noqa: BLE001 - a bad row must not kill the writer
                    self.stats.dropped_total += 1
                    logger.warning("ClickHouse row skipped: %s", type(e).__name__)
                if count >= self.cfg.batch_max or time.monotonic() >= deadline:
                    if not self.stop.is_set() and time.monotonic() >= next_heartbeat:
                        self._heartbeat()
                        count += 1
                        next_heartbeat = time.monotonic() + HEARTBEAT_S
                    if count:
                        self._flush(client)
                    count = 0
                    if not self.stop.is_set():
                        self._replay(client)
                    deadline = time.monotonic() + self.cfg.flush_s

    def drain_to_spool(self) -> None:
        """At shutdown, if the writer did not finish: spool the batch it is
        sending (same token, so a late success is deduplicated), the rows it
        holds, and the queue."""
        with self.plock:
            inflight, held = self.inflight, self.pending
            self.pending = {}
        if inflight and inflight[1]:
            self._spool(inflight[0], inflight[1], inflight[2], inflight[3])
        pending: dict[str, list[str]] = {t: list(v) for t, v in held.items()}
        while True:
            try:
                item = self.q.get_nowait()
            except queue.Empty:
                break
            if item is _WAKE:
                continue
            table, row = item
            try:
                line = _row_json(table, row, self.stats)
                if line is not None:
                    pending.setdefault(table, []).append(line)
            except Exception:      # noqa: BLE001
                self.stats.dropped_total += 1
        for table, lines in pending.items():
            self._spool(table, uuid.uuid4().hex, ("\n".join(lines) + "\n").encode(), len(lines))


def _get_sink() -> Optional[_Sink]:
    global _sink
    s = _sink
    if s is not None and s.pid == os.getpid():
        return s
    cfg = _config()
    if not cfg.enabled:
        return None
    with _lock:
        if _sink is None or _sink.pid != os.getpid():
            _sink = _Sink(cfg)
            atexit.register(shutdown)
        return _sink


def enqueue(table: str, row) -> bool:
    """Queue one telemetry row (a dict, or a zero-argument callable returning one,
    which the writer thread calls). Never blocks, never raises. False when not
    queued (ClickHouse not configured, unknown table, or queue full: counted)."""
    try:
        if table not in TABLES:
            return False
        s = _get_sink()
        if s is None:
            return False
        try:
            s.q.put_nowait((table, row))
            return True
        except queue.Full:
            s.stats.dropped_total += 1
            return False
    except Exception:      # noqa: BLE001 - the guard path must never see this
        return False


def shutdown(timeout_s: Optional[float] = None) -> None:
    global _sink
    s = _sink
    if s is None or s.pid != os.getpid():
        return
    s.stop.set()
    try:
        s.q.put_nowait(_WAKE)
    except queue.Full:
        pass        # the writer is busy, so it is awake
    s.thread.join(s.cfg.shutdown_s if timeout_s is None else timeout_s)
    if s.thread.is_alive():
        s.drain_to_spool()
    _sink = None


def status() -> dict:
    cfg = _config()
    out = {"mode": mode(), "write_enabled": write_enabled(), "read_backend":
           "clickhouse" if read_enabled() else "redis", "shield_node": _NODE, "pid": os.getpid()}
    if cfg.url and cfg.error:
        out["error"] = cfg.error
    s = _sink if (_sink is not None and _sink.pid == os.getpid()) else None
    if s is not None:
        spool_bytes, spool_batches = s.spool.usage()
        out.update(vars(s.stats))
        out.update({"queue_depth": s.q.qsize(), "spool_dir": s.spool.path,
                    "spool_bytes": spool_bytes, "spool_batches": spool_batches,
                    "last_error": s.last_error})
    return out


# ---------------------------------------------------------------- schema

def schema_sql(database: str = "shield") -> str:
    """The DDL for every table, generated from TABLES. deploy/clickhouse/schema.sql
    is this output for database 'shield' (a test keeps them identical)."""
    if not _DB_RE.match(database):
        raise ValueError("bad database name")
    parts = [_SCHEMA_HEADER, f"CREATE DATABASE IF NOT EXISTS {database};\n"]
    for table, cols in TABLES.items():
        width = max(len(c) for c, _, _ in cols)
        body = ",\n".join(f"    {c.ljust(width)}  {t}" for c, _, t in cols)
        lines = [f"CREATE TABLE IF NOT EXISTS {database}.{table}", "(", body, ")",
                 "ENGINE = MergeTree"]
        partition = PARTITION_BY.get(table, "toYYYYMM(ts)")
        if partition:
            lines.append(f"PARTITION BY {partition}")
        lines.append(f"ORDER BY {ORDER_BY.get(table, '(tenant_id, ts)')}")
        ttl_col = TTL_COLUMN.get(table, "ts")
        if table in RETENTION_S:
            lines.append(f"TTL toDateTime({ttl_col}) + INTERVAL {RETENTION_S[table]} SECOND")
        else:
            keep = _agd_detections_days() if table == "agd_detections" else RETENTION_DAYS.get(table, 90)
            lines.append(f"TTL toDateTime({ttl_col}) + INTERVAL {keep} DAY")
        settings = SETTINGS.get(table, "non_replicated_deduplication_window = 1000")
        if settings:
            lines.append(f"SETTINGS {settings}")
        parts.append("\n".join(lines) + ";\n")
    return "\n".join(parts)


_SCHEMA_HEADER = """-- Votal Shield telemetry tables for ClickHouse (optional).
-- docs/specs/clickhouse-telemetry.md
-- GENERATED by: python -m storage.clickhouse_sink --schema > deploy/clickhouse/schema.sql
-- Do not edit by hand; change TABLES in storage/clickhouse_sink.py.
--
-- Run once by the operator:
--   clickhouse-client --multiquery < deploy/clickhouse/schema.sql
--
-- Only telemetry lives here. Keys, policies and every other lookup stay in Redis.
-- Shield's ClickHouse user needs INSERT and SELECT on shield.* and nothing else:
--   CREATE USER shield IDENTIFIED BY '<password>';
--   GRANT INSERT, SELECT ON shield.* TO shield;
--
-- Another database name: python -m storage.clickhouse_sink --schema --database <name>
-- and set SHIELD_CLICKHOUSE_DATABASE. Retention is 90 days; change it with
-- ALTER TABLE shield.<table> MODIFY TTL toDateTime(ts) + INTERVAL <n> DAY.
-- agd_requests (agent detection request summaries) keeps 24 hours. If you raise
-- SHIELD_AGD_SUMMARY_RETAIN_S past that, also run
-- ALTER TABLE shield.agd_requests MODIFY TTL toDateTime(inserted) + INTERVAL <n> SECOND.
-- agd_detections (agent detection history) keeps SHIELD_AGD_HISTORY_DAYS, 90 by
-- default. To change it on an existing table, run
-- ALTER TABLE shield.agd_detections MODIFY TTL toDateTime(inserted) + INTERVAL <n> DAY.
"""


# ---------------------------------------------------------------- reads

def query(sql: str, params: Optional[dict] = None, *, tenant_id: str,
          timeout_s: Optional[float] = None) -> list[dict]:
    """Run one SELECT. `tenant_id` is required and bound as {tenant_id:String},
    which the SQL must reference. Every value is an HTTP query parameter, never
    SQL text. Raises TelemetryStoreUnavailable when ClickHouse cannot answer."""
    if not isinstance(tenant_id, str) or not tenant_id:
        raise ValueError("query() needs a tenant_id")
    if "{tenant_id:String}" not in sql:
        raise ValueError("query SQL must filter on {tenant_id:String}")
    qp = {"param_tenant_id": tenant_id}
    for k, v in (params or {}).items():
        if k == "tenant_id" or not _PARAM_RE.match(k):
            raise ValueError(f"bad query parameter name {k!r}")
        if isinstance(v, bool) or not isinstance(v, (str, int, float)):
            raise TypeError(f"query parameter {k!r} must be str, int or float")
        qp[f"param_{k}"] = str(v)
    return _select(sql, qp, timeout_s)


_FLEET_SQL = (
    "SELECT shield_node, pid, toString(max(ts)) AS last_heartbeat, "
    "argMax(sent_rows_total, ts) AS sent_rows_total, argMax(dropped_total, ts) AS dropped_total, "
    "argMax(failed_rows_total, ts) AS failed_rows_total, argMax(queue_depth, ts) AS queue_depth, "
    "argMax(spool_bytes, ts) AS spool_bytes, argMax(spool_batches, ts) AS spool_batches "
    "FROM sink_heartbeat WHERE ts >= now64(3) - toIntervalMinute(15) "
    "GROUP BY shield_node, pid ORDER BY shield_node, pid")


def fleet_status(timeout_s: float = 5.0) -> list[dict]:
    """Latest heartbeat of every writer process seen in the last 15 minutes.
    Fixed SQL with no input, so no tenant binding is needed; admin-only caller."""
    rows = _select(_FLEET_SQL, {}, timeout_s)
    ints = ("pid", "sent_rows_total", "dropped_total", "failed_rows_total", "queue_depth",
            "spool_bytes", "spool_batches")
    return [{**r, **{k: int(r.get(k) or 0) for k in ints}} for r in rows]


def _select(sql: str, qp: dict, timeout_s: Optional[float]) -> list[dict]:
    cfg = _config()
    if not cfg.enabled:
        raise TelemetryStoreUnavailable("ClickHouse is not configured")
    qp = {"database": cfg.database, "default_format": "JSONEachRow", **qp}
    t = cfg.query_timeout_s if timeout_s is None else timeout_s
    try:
        with cfg.client(timeout=t) as c:
            r = c.post(f"{cfg.url}/", params=qp, content=sql.encode())
    except httpx.HTTPError as e:
        raise TelemetryStoreUnavailable(type(e).__name__) from None
    if r.status_code in (401, 403, 516):
        raise TelemetryStoreUnavailable(f"HTTP {r.status_code}")
    if r.status_code >= 500:
        raise TelemetryStoreUnavailable(f"HTTP {r.status_code}: {_ch_error(r.text)}")
    if r.status_code >= 300:
        raise RuntimeError(f"ClickHouse rejected the query: HTTP {r.status_code}: {_ch_error(r.text)}")
    return [json.loads(line) for line in r.text.splitlines() if line.strip()]


def _ch_error(text: str) -> str:
    """ClickHouse's own error line ("Code: 47. DB::Exception: ..."), short and
    single-line, so an operator sees why a query failed. Never contains secrets:
    credentials travel in headers, not in the query text ClickHouse echoes."""
    line = (text or "").strip().splitlines()[0] if (text or "").strip() else ""
    return line[:240]


def reset_for_tests(transport: Optional[httpx.BaseTransport] = None) -> None:
    """Stop the writer, forget cached config, and set the HTTP transport."""
    global _cfg, _sink, _transport
    s = _sink
    if s is not None:
        s.stop.set()
        try:
            s.q.put_nowait(_WAKE)
        except queue.Full:
            pass
        s.thread.join(2)
    _sink, _cfg, _transport = None, None, transport


if __name__ == "__main__":
    import sys
    if "--schema" in sys.argv:
        db = sys.argv[sys.argv.index("--database") + 1] if "--database" in sys.argv else "shield"
        sys.stdout.write(schema_sql(db))
    else:
        sys.stderr.write("usage: python -m storage.clickhouse_sink --schema [--database NAME]\n")
        sys.exit(2)
