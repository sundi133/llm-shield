"""Laptops running the DLP agent: enrollment, device keys, heartbeat, revoke.

Spec: docs/specs/device-dlp-agent.md §5.2, §6.

  device_enroll:{tenant_id}:{token_sha256}       {fleet, uses, expires_at, created_by, created_at}
  device_enroll_used:{tenant_id}:{token_sha256}  counter, INCR'd per enrollment (atomic)
  devices:{tenant_id}                            HASH device_id -> identity + key_hash
  device_seen:{tenant_id}                        HASH device_id -> last heartbeat
  device_serial:{tenant_id} and device_index_*   the serial index (core/dlp/device_index.py)
  device_users:{tenant_id}                       HASH "{device_id}|{user_key}" -> {name, upn?,
                                                 first, last}: the users each laptop
                                                 reported (docs/specs/device-user-identity.md)
  device_assign:{tenant_id}                      HASH serial_hash -> {fleet, at_ms, by}: the
                                                 portal's fleet for a laptop, kept across
                                                 reinstall (docs/specs/device-fleet-reassign.md)
  device_lock:{tenant_id}:{device_id}            one writer of a device record at a time

An enrollment token looks like `vde.<tenant_id>.<secret>`: the agent has
nothing else to go on at install, so the token names its tenant. Only the
secret's SHA-256 is stored. Each device gets its own key (`vdk_...`, scope
`device`); Shield keeps only its hash, in the key store and in the device
record, which is what revoke removes.

A device key may reach the endpoints in DEVICE_PATHS and DEVICE_PATH_PATTERNS
and nothing else. The
check is a prefix test on the presented key, run inside ShieldMiddleware, so
it adds no Redis read and no middleware layer to any other request, including
the guard path. Each of those endpoints also checks the device record, so a
revoke takes effect at once on every worker, not after the tenant cache expires,
with one stated exception: the Claude Code hook route, called on every tool
call, caches a successful lookup for CALLER_CACHE_S (caller_device_cached;
docs/specs/claude-code-fleet-rollout.md section 5). And `/guardrails/input`,
which a device calls when its tenant uses Shield's model
(docs/specs/device-remote-model.md): it resolves the key's tenant like any
guard call, so a revoked key stops there when the key store says so, with no
device-record read added to the guard path. `/guardrails/file` is the same,
for uploads the laptop screens (docs/specs/device-agent-file-screening.md),
with a per-device-key minute cap on that route only.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import secrets
import threading
import time
from typing import Optional

from storage.tenant_store import DEVICE_KEY_PREFIX, SCOPE_DEVICE

ENROLL_TOKEN_PREFIX = "vde."
DEVICE_PATHS = frozenset({
    ("GET", "/v1/edge/dlp-bundle"),
    # Its users' AI apps and exception settings, signed
    # (docs/specs/identity-ai-access-exceptions.md §4.1).
    ("GET", "/v1/edge/ai-access/people"),
    ("POST", "/v1/devices/heartbeat"),
    ("POST", "/v1/devices/ca"),
    ("POST", "/v1/shield/runtime/events"),
    ("POST", "/v1/shield/hooks/claude-code"),
    # The device agent asks these for Codex and GitHub Copilot the same way
    # (docs/specs/rmm-kit-codex-hooks.md, docs/specs/copilot-agent-hooks.md).
    ("POST", "/v1/shield/hooks/codex"),
    ("POST", "/v1/shield/hooks/copilot"),
    # And for OpenCode, from Shield's plugin (docs/specs/opencode-agent-hooks.md).
    ("POST", "/v1/shield/hooks/opencode"),
    # Shield's model for prompts the laptop rules did not settle
    # (docs/specs/device-remote-model.md, task 1).
    ("POST", "/guardrails/input"),
    # Files and images uploaded to an AI app (docs/specs/device-agent-file-
    # screening.md, task 1). Nothing else on the guard path.
    ("POST", "/guardrails/file"),
    # Asking for an exception to a block Shield decided
    # (docs/specs/prompt-exception-always.md, tasks 3 and 5).
    ("POST", "/v1/shield/exceptions"),
    ("POST", "/v1/shield/exceptions/file"),
    # Asking for an AI service that is not approved, for its own fleet
    # (docs/specs/ai-access-allowlist.md, task 6).
    ("POST", "/v1/shield/exceptions/site"),
    # Asking to keep values it masked, and fetching the kept ones
    # (docs/specs/redaction-exception-requests.md, task 1).
    ("POST", "/v1/shield/exceptions/redaction"),
    ("GET", "/v1/shield/exceptions/redaction-allows"),
    # Its own fleet, signed, after a move in the portal
    # (docs/specs/device-fleet-reassign.md §4.3).
    ("GET", "/v1/devices/fleet-assignment"),
})
#: Paths with an id in them: method -> the whole path, matched exactly.
DEVICE_PATH_PATTERNS = (
    ("GET", re.compile(r"^/v1/shield/exceptions/pex_[0-9a-f]{20}$")),     # its own request
)
STATES = ("ok", "no_bundle", "stale_bundle", "model_unavailable", "model_unsupported",
          "model_mismatch", "degraded")
OS_NAMES = ("macos", "windows", "linux")


def linux_on() -> bool:
    """Linux desktops and VDI images (docs/specs/linux-vdi-agent.md).
    SHIELD_DEVICE_LINUX=off refuses their enrolment and hides Linux kits."""
    return os.environ.get("SHIELD_DEVICE_LINUX", "on").strip().lower() not in (
        "0", "off", "false", "no")
MAX_USES = 10000
MAX_TOKEN_DAYS = 90
# A rollout kit's token sits in MDM for the life of the rollout (new hires
# join months later), so it may live longer and serve more laptops. It is
# still revocable, and every kit mints its own (docs/specs/device-rollout-kit.md §3).
KIT_MAX_USES = 100_000
KIT_MAX_DAYS = 365
KIT_MDMS = ("jamf", "kandji", "intune", "rmm", "linux")    # = rollout_kit.MDMS (a test checks)
_KIT_ID = re.compile(r"^kit_[0-9a-f]{16}$")
MAX_COUNTERS = 20

_mem_hash: dict[str, dict[str, str]] = {}
_mem_sets: dict[str, set] = {}
_mem_counter: dict[str, int] = {}
_counter_lock = threading.Lock()
_ID = re.compile(r"^dev_[0-9a-f]{16}$")
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


class DeviceError(ValueError):
    def __init__(self, message: str, status: int = 400, alert: Optional[dict] = None):
        super().__init__(message)
        self.status = status
        # Set when the refusal is itself worth an alert (see enroll): the route
        # records it as a high-severity event for the tenant.
        self.alert = alert


def enabled() -> bool:
    return os.environ.get("SHIELD_DEVICE_AGENT", "on").strip().lower() not in (
        "0", "off", "false", "no")


#: How recently a device must have been heard from for its serial to be
#: "live" (spec: docs/specs/device-rollout-kit.md §5, point 1).
LIVE_WINDOW_S = 24 * 3600


#: The first agent that follows a fleet move (docs/specs/device-fleet-reassign.md).
#: Older agents verify every bundle against the fleet they were installed with,
#: so moving one would only cut it off its policy.
FLEET_ASSIGN_MIN = "0.10.0"
#: How long a signed fleet assignment is valid. The agent fetches it right
#: after the heartbeat that names the new fleet.
ASSIGNMENT_VALID_S = 600
LOCK_S = 5


def version_tuple(v) -> Optional[tuple]:
    """(major, minor, patch) of an agent version, or None when it is not one."""
    m = re.match(r"^(\d{1,4})\.(\d{1,4})\.(\d{1,4})", str(v or ""))
    return tuple(int(x) for x in m.groups()) if m else None


def can_follow_moves(agent_version) -> bool:
    have = version_tuple(agent_version)
    return have is not None and have >= version_tuple(FLEET_ASSIGN_MIN)


def vdi_enroll_on() -> bool:
    """Pool enrolment for non-persistent VDI (docs/specs/vdi-multi-session.md
    §3). SHIELD_DEVICE_VDI_ENROLL=off treats a pool member like a laptop."""
    return os.environ.get("SHIELD_DEVICE_VDI_ENROLL", "on").strip().lower() not in (
        "0", "off", "false", "no")


def _vdi(body: dict) -> Optional[dict]:
    """The enrolment's optional `vdi` object: {"pool", "persistent"}."""
    v = body.get("vdi")
    if v is None:
        return None
    from core.dlp.device_policy import valid_fleet
    if not isinstance(v, dict) or not isinstance(v.get("pool"), str) or not valid_fleet(v["pool"]):
        raise DeviceError("vdi.pool: lowercase letters, digits, . _ - (1-64 characters)")
    persistent = v.get("persistent", False)
    if not isinstance(persistent, bool):
        raise DeviceError("vdi.persistent: true or false")
    return {"pool": v["pool"], "persistent": persistent}


def _pool_key(tenant_id: str, pool: str) -> str:
    return f"device_pool:{tenant_id}:{pool}"


def _pools_key(tenant_id: str) -> str:
    return f"device_pools:{tenant_id}"


def pool_members(tenant_id: str, pool: str) -> set[str]:
    """Device ids in a pool, from its set (kept on every enrolment and revoke,
    whatever SHIELD_DEVICE_INDEX says)."""
    r = _redis()
    if r is None:
        return set(_mem_sets.get(_pool_key(tenant_id, pool), set()))
    return {_decode(m) for m in (r.smembers(_pool_key(tenant_id, pool)) or [])}


def pool_names(tenant_id: str) -> list[str]:
    r = _redis()
    if r is None:
        return sorted(_mem_sets.get(_pools_key(tenant_id), set()))
    return sorted(_decode(m) for m in (r.smembers(_pools_key(tenant_id)) or []))


def _pool_add(tenant_id: str, pool: str, device_id: str) -> None:
    r = _redis()
    if r is None:
        _mem_sets.setdefault(_pool_key(tenant_id, pool), set()).add(device_id)
        _mem_sets.setdefault(_pools_key(tenant_id), set()).add(pool)
        return
    r.sadd(_pool_key(tenant_id, pool), device_id)
    r.sadd(_pools_key(tenant_id), pool)


def _pool_remove(tenant_id: str, pool: str, device_id: str) -> None:
    r = _redis()
    if r is None:
        _mem_sets.get(_pool_key(tenant_id, pool), set()).discard(device_id)
        return
    r.srem(_pool_key(tenant_id, pool), device_id)


def _pool_match(tenant_id: str, pool: str, hostname: str) -> Optional[tuple[str, dict]]:
    """The pool member with this hostname (the same seat after a reset)."""
    want = hostname.strip().lower()
    ids = sorted(pool_members(tenant_id, pool))
    records = dict(zip(ids, _hmget(_devices_key(tenant_id), ids))) if ids else {}
    if not records:
        # No set (an older plane enrolled it): one full read, pools only.
        records = {did: d for did, d in _hgetall(_devices_key(tenant_id)).items()
                   if d.get("pool") == pool}
    for did, d in records.items():
        if d and d.get("pool") == pool and str(d.get("hostname", "")).strip().lower() == want:
            return did, d
    return None


def reenroll_live_mode() -> str:
    """reject (default) or replace: the escape hatch restoring the old rule."""
    v = os.environ.get("SHIELD_DEVICE_REENROLL_LIVE", "reject").strip().lower()
    return "replace" if v == "replace" else "reject"


def stale_after_s() -> int:
    try:
        return max(60, int(os.environ.get("SHIELD_DEVICE_STALE_S", "3600")))
    except ValueError:
        return 3600


def _sha(v: str) -> str:
    return hashlib.sha256(v.encode()).hexdigest()


# ── storage primitives (Redis, or memory in dev and tests) ───────────


def _redis():
    from storage import tenant_store
    return tenant_store._get_redis()


def _decode(v) -> str:
    return v.decode("utf-8", "replace") if isinstance(v, (bytes, bytearray)) else str(v)


def scan_keys(r, pattern: str) -> list[str]:
    """Every key matching `pattern`. Uses SCAN, not scan_iter: the Upstash REST
    client (production) has no scan_iter, and calling it was a 500."""
    keys, cursor = [], 0
    while True:
        cursor, batch = r.scan(cursor, match=pattern, count=200)
        keys.extend(_decode(k) for k in batch)
        if int(cursor) == 0:
            return keys


def _hgetall(key: str) -> dict[str, dict]:
    r = _redis()
    raw = dict(_mem_hash.get(key, {})) if r is None else (r.hgetall(key) or {})
    out = {}
    for k, v in raw.items():
        try:
            out[_decode(k)] = json.loads(_decode(v))
        except (ValueError, TypeError):
            continue
    return out


def _mem_field(key: str, field: str) -> Optional[str]:
    return _mem_hash.get(key, {}).get(field)


def _hget(key: str, field: str) -> Optional[dict]:
    r = _redis()
    v = _mem_hash.get(key, {}).get(field) if r is None else r.hget(key, field)
    if v is None:
        return None
    try:
        return json.loads(_decode(v))
    except (ValueError, TypeError):
        return None


def _hset(key: str, field: str, value: dict) -> None:
    data = json.dumps(value, separators=(",", ":"))
    r = _redis()
    if r is None:
        _mem_hash.setdefault(key, {})[field] = data
    else:
        r.hset(key, field, data)


def _hdel(key: str, field: str) -> bool:
    r = _redis()
    if r is None:
        return _mem_hash.get(key, {}).pop(field, None) is not None
    return bool(r.hdel(key, field))


def _incr(key: str, ttl: int) -> int:
    r = _redis()
    if r is None:
        with _counter_lock:
            _mem_counter[key] = _mem_counter.get(key, 0) + 1
            return _mem_counter[key]
    n = int(r.incr(key))
    if n == 1 and ttl > 0:
        try:
            r.expire(key, ttl)
        except Exception:
            pass
    return n


def _counter(key: str) -> int:
    r = _redis()
    if r is None:
        return _mem_counter.get(key, 0)
    v = r.get(key)
    return int(_decode(v)) if v is not None else 0


def reset_memory() -> None:
    from core.dlp import device_index
    _mem_hash.clear()
    _mem_counter.clear()
    _mem_sets.clear()
    device_index.reset_memory()


# ── enrollment tokens ────────────────────────────────────────────────


def _token_key(tenant_id: str, token_sha: str) -> str:
    return f"device_enroll:{tenant_id}:{token_sha}"


def _used_key(tenant_id: str, token_sha: str) -> str:
    return f"device_enroll_used:{tenant_id}:{token_sha}"


def create_enrollment_token(tenant_id: str, fleet: str, *, uses: int = 50,
                            expires_in_days: int = 7, created_by: str = "",
                            kind: str = "standard", kit_id: str = "",
                            mdm: str = "") -> tuple[str, dict]:
    """(token, record). The token is returned once and never stored.

    kind "kit" is for a rollout kit (kit_id and mdm required) and has its own
    limits; "standard" is the portal's hand-made token."""
    from core.dlp.device_policy import valid_fleet
    from storage.tenant_store import kv_set
    if not valid_fleet(fleet):
        raise DeviceError("fleet: lowercase letters, digits, . _ - (1-64 characters)")
    if kind not in ("standard", "kit"):
        raise DeviceError("kind: standard or kit")
    if kind == "kit" and (not _KIT_ID.match(kit_id or "") or mdm not in KIT_MDMS):
        raise DeviceError(f"a kit token needs kit_id (kit_<16 hex>) and mdm "
                          f"({', '.join(KIT_MDMS)})")
    max_uses, max_days = (KIT_MAX_USES, KIT_MAX_DAYS) if kind == "kit" else (MAX_USES,
                                                                            MAX_TOKEN_DAYS)
    if isinstance(uses, bool) or not isinstance(uses, int) or not 1 <= uses <= max_uses:
        raise DeviceError(f"uses: an integer from 1 to {max_uses}")
    if (isinstance(expires_in_days, bool) or not isinstance(expires_in_days, int)
            or not 1 <= expires_in_days <= max_days):
        raise DeviceError(f"expires_in_days: an integer from 1 to {max_days}")
    secret = secrets.token_urlsafe(32)
    token = f"{ENROLL_TOKEN_PREFIX}{tenant_id}.{secret}"
    now = int(time.time())
    record = {"fleet": fleet, "uses": uses, "expires_at": now + expires_in_days * 86400,
              "created_by": created_by[:200], "created_at": now, "token_id": _sha(secret)[:16],
              "kind": kind}
    if kind == "kit":
        record.update(kit_id=kit_id, mdm=mdm)
    kv_set(_token_key(tenant_id, _sha(secret)), record, ttl=expires_in_days * 86400)
    return token, record


def list_enrollment_tokens(tenant_id: str) -> list[dict]:
    """Outstanding tokens (never the token itself), with uses left."""
    from storage.tenant_store import _fallback_store, kv_get
    prefix = f"device_enroll:{tenant_id}:"
    r = _redis()
    if r is None:
        keys = [k for k in list(_fallback_store) if k.startswith(prefix)]
    else:
        keys = scan_keys(r, prefix + "*")
    now, out = int(time.time()), []
    for k in keys:
        rec = kv_get(k)
        if not isinstance(rec, dict) or rec.get("expires_at", 0) <= now:
            continue
        used = _counter(_used_key(tenant_id, k[len(prefix):]))
        out.append({**rec, "uses_left": max(0, rec["uses"] - used)})
    return sorted(out, key=lambda t: t.get("created_at", 0), reverse=True)


def revoke_enrollment_token(tenant_id: str, token_id: str) -> bool:
    from storage.tenant_store import _fallback_store
    prefix = f"device_enroll:{tenant_id}:"
    if not re.match(r"^[0-9a-f]{16}$", token_id or ""):
        return False
    r = _redis()
    keys = ([k for k in list(_fallback_store) if k.startswith(prefix + token_id)] if r is None
            else scan_keys(r, f"{prefix}{token_id}*"))
    for k in keys:
        if r is None:
            _fallback_store.pop(k, None)
        else:
            r.delete(k)
    return bool(keys)


def _check_token(token: str, *, spent_ok: bool = False) -> tuple[str, dict, str]:
    """(tenant_id, token record, token_sha) for a live token, WITHOUT taking a
    use. Raises DeviceError(401) for any token that cannot enroll, with one
    message for all of them: which part was wrong is not the caller's business.
    spent_ok: a token with no uses left still passes (a reset VDI seat, which
    spends no use; enroll takes one for anything else, and that refuses)."""
    from storage.tenant_store import kv_get
    bad = DeviceError("invalid or expired enrollment token", status=401)
    if not isinstance(token, str) or not token.startswith(ENROLL_TOKEN_PREFIX):
        raise bad
    tenant_id, _, secret = token[len(ENROLL_TOKEN_PREFIX):].rpartition(".")
    if not tenant_id or len(secret) < 32:
        raise bad
    token_sha = _sha(secret)
    rec = kv_get(_token_key(tenant_id, token_sha))
    if not isinstance(rec, dict) or rec.get("expires_at", 0) <= time.time():
        raise bad
    if not spent_ok and _counter(_used_key(tenant_id, token_sha)) >= int(rec.get("uses", 0)):
        raise DeviceError("enrollment token has no uses left", status=401)
    return tenant_id, rec, token_sha


def _take_use(tenant_id: str, rec: dict, token_sha: str) -> None:
    """Take one use atomically (two enrollments racing for the last use: one wins)."""
    used = _incr(_used_key(tenant_id, token_sha), ttl=int(rec["expires_at"] - time.time()) + 60)
    if used > int(rec.get("uses", 0)):
        raise DeviceError("enrollment token has no uses left", status=401)


def _consume(token: str) -> tuple[str, dict, str]:
    tenant_id, rec, token_sha = _check_token(token)
    _take_use(tenant_id, rec, token_sha)
    return tenant_id, rec, token_sha


# ── the company inventory (opt-in) ───────────────────────────────────
# docs/specs/device-rollout-kit.md §3, §5 point 2. An admin uploads the MDM's
# serial number export; once it is non-empty, only those laptops can enroll.
# Serials are hashed on upload and never stored in the clear.
#
#   device_inventory:{tenant_id}        SET of serial_hash
#   device_inventory_meta:{tenant_id}   {count, uploaded_at, uploaded_by}

INVENTORY_MAX = 200_000
_SERIAL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._/-]{0,63}$")


def serial_hash(serial: str) -> str:
    """Trimmed and uppercased, then SHA-256: the agent's rule too
    (votal_device_agent.agent.serial_hash), so exports and firmware agree."""
    return _sha((serial or "").strip().upper())


def _inv_key(tenant_id: str) -> str:
    return f"device_inventory:{tenant_id}"


def _inv_meta_key(tenant_id: str) -> str:
    return f"device_inventory_meta:{tenant_id}"


def parse_serials(raw: bytes, content_type: str = "") -> tuple[list[str], int]:
    """(serials, skipped) from a CSV export (Jamf, Kandji, Intune: the column
    whose header contains "serial"), a one-column list, or JSON (a list, or
    {"serials": [...]})."""
    import csv
    import io
    text = raw.decode("utf-8-sig", errors="replace")
    if "json" in (content_type or "") or text.lstrip()[:1] in ("[", "{"):
        try:
            data = json.loads(text)
        except ValueError:
            raise DeviceError("not valid JSON")
        items = data.get("serials") if isinstance(data, dict) else data
        if not isinstance(items, list):
            raise DeviceError('JSON: a list of serials, or {"serials": [...]}')
    else:
        rows = [r for r in csv.reader(io.StringIO(text)) if any(c.strip() for c in r)]
        header = [h.strip().lower() for h in (rows[0] if rows else [])]
        col = next((i for i, h in enumerate(header) if "serial" in h), None)
        if col is not None:
            items = [r[col] for r in rows[1:] if len(r) > col]
        elif all(len(r) == 1 for r in rows):
            items = [r[0] for r in rows]
        else:
            raise DeviceError("CSV: no column whose header contains \"serial\"")
    serials, skipped, seen = [], 0, set()
    for item in items:
        s = str(item).strip()
        if not s:
            continue
        if not _SERIAL.match(s):
            skipped += 1
            continue
        if s.upper() not in seen:
            seen.add(s.upper())
            serials.append(s)
    return serials, skipped


def set_inventory(tenant_id: str, serials: list[str], actor: str = "") -> dict:
    """Replace the inventory (atomically with Redis: build, then rename)."""
    from storage.tenant_store import kv_set
    if len(serials) > INVENTORY_MAX:
        raise DeviceError(f"at most {INVENTORY_MAX} serials", status=413)
    hashes = {serial_hash(s) for s in serials}
    key, r = _inv_key(tenant_id), _redis()
    if r is None:
        _mem_sets[key] = set(hashes)
    elif hashes:
        tmp = f"{key}:upload:{secrets.token_hex(6)}"
        items = list(hashes)
        for i in range(0, len(items), 1000):
            r.sadd(tmp, *items[i:i + 1000])
        r.rename(tmp, key)
    else:
        r.delete(key)
    meta = {"count": len(hashes), "uploaded_at": int(time.time()), "uploaded_by": actor[:200]}
    kv_set(_inv_meta_key(tenant_id), meta)
    return meta


def clear_inventory(tenant_id: str) -> bool:
    from storage.tenant_store import _fallback_store
    key, r = _inv_key(tenant_id), _redis()
    had = inventory_status(tenant_id)["count"] > 0
    if r is None:
        _mem_sets.pop(key, None)
        _fallback_store.pop(_inv_meta_key(tenant_id), None)
    else:
        r.delete(key)
        r.delete(_inv_meta_key(tenant_id))
    return had


def inventory_status(tenant_id: str) -> dict:
    """{count, uploaded_at, uploaded_by, enforced}: never the serials."""
    from storage.tenant_store import kv_get
    key, r = _inv_key(tenant_id), _redis()
    count = len(_mem_sets.get(key, ())) if r is None else int(r.scard(key) or 0)
    meta = kv_get(_inv_meta_key(tenant_id)) or {}
    return {"count": count, "uploaded_at": meta.get("uploaded_at"),
            "uploaded_by": meta.get("uploaded_by", ""), "enforced": count > 0}


def inventory_allows(tenant_id: str, serial_hash_: str) -> Optional[bool]:
    """None when there is no inventory (anyone with a token may enroll)."""
    key, r = _inv_key(tenant_id), _redis()
    if r is None:
        members = _mem_sets.get(key)
        if not members:
            return None
        return bool(serial_hash_) and serial_hash_ in members
    if not int(r.scard(key) or 0):
        return None
    return bool(serial_hash_) and bool(r.sismember(key, serial_hash_))


# ── devices ──────────────────────────────────────────────────────────


def _devices_key(tenant_id: str) -> str:
    return f"devices:{tenant_id}"


def _seen_key(tenant_id: str) -> str:
    return f"device_seen:{tenant_id}"


def _text(body: dict, field: str, n: int, required: bool = True) -> str:
    v = body.get(field)
    if v in (None, "") and not required:
        return ""
    if not isinstance(v, str) or not v.strip() or len(v) > n:
        raise DeviceError(f"{field}: text of 1 to {n} characters")
    return v.strip()


def _serial_match(tenant_id: str, fleet: str, serial_hash: str) -> Optional[tuple[str, dict, int]]:
    """The enrolled device with this serial in this fleet, and when it was last
    heard from: (device_id, record, last_seen), or None.

    Uses the serial index (core/dlp/device_index.py) when it can be trusted, so
    an enrollment costs the same at ten laptops as at ten thousand. Otherwise,
    and when the index names a device that is gone, it reads the whole fleet
    as it did before the index existed."""
    from core.dlp import device_index
    if device_index.ready(tenant_id):
        did = device_index.lookup(tenant_id, fleet, serial_hash)
        if did is None:
            return None
        d = _hget(_devices_key(tenant_id), did)
        if d and d.get("serial_hash") == serial_hash and d.get("fleet") == fleet:
            s = _hget(_seen_key(tenant_id), did) or {}
            return did, d, int(s.get("at") or d.get("enrolled_at") or 0)
        # A stale entry (its device was revoked by a plane without the index):
        # fall through to the full read, and this enrollment's write fixes it.
    seen = _hgetall(_seen_key(tenant_id))
    for did, d in _hgetall(_devices_key(tenant_id)).items():
        if d.get("serial_hash") == serial_hash and d.get("fleet") == fleet:
            return did, d, int((seen.get(did) or {}).get("at") or d.get("enrolled_at") or 0)
    return None


def enroll(token: str, body: dict) -> dict:
    """Register a laptop and mint its key. Returns what the agent stores:
    {device_id, api_key, fleet, tenant_id, pinned_public_key, kid}."""
    from core.embodied import bundle as edge_bundle
    from storage.tenant_store import add_api_key, remove_api_key_by_hash
    if not isinstance(body, dict):
        raise DeviceError("body: an object")
    info = {"hostname": _text(body, "hostname", 255),
            "os": _text(body, "os", 20).lower(),
            "os_version": _text(body, "os_version", 64),
            "agent_version": _text(body, "agent_version", 40),
            "serial_hash": _text(body, "serial_hash", 128, required=False)}
    if info["os"] not in OS_NAMES:
        raise DeviceError(f"os: one of {', '.join(OS_NAMES)}")
    if info["os"] == "linux" and not linux_on():
        raise DeviceError("Linux devices are turned off on this Shield (SHIELD_DEVICE_LINUX=off)",
                          status=403)
    if info["serial_hash"] and not re.match(r"^[0-9a-f]{64}$", info["serial_hash"]):
        raise DeviceError("serial_hash: SHA-256 hex of the hardware serial (never the serial)")
    vdi = _vdi(body)
    # A non-persistent pool member is keyed on pool + hostname, not its serial:
    # clones share serials, and a reset VM is the same seat enrolling again.
    pooled = bool(vdi and not vdi["persistent"] and vdi_enroll_on())
    # Checked before a use is taken: without a signing key the device could
    # never verify a bundle, so enrolling it would only burn the token.
    public_key = edge_bundle.public_key_hex()
    if public_key is None:
        raise DeviceError("bundle signing is not configured on this Shield "
                          "(SHIELD_RUNTIME_BUNDLE_PRIVATE_KEY)", status=503)

    tenant_id, rec, token_sha = _check_token(token, spent_ok=pooled)
    fleet = rec["fleet"]
    # The install says which tenant and fleet it was configured for (agents
    # 0.3.0+; older agents send neither). A token for another fleet is refused
    # here, before a use is taken or a device created: otherwise the agent
    # refuses the key it was given, and the device left behind blocks every
    # retry from that laptop (its serial is taken) until someone revokes it.
    for field, have in (("expected_tenant_id", tenant_id), ("expected_fleet", fleet)):
        want = body.get(field)
        if want is not None and want != have:
            what = "tenant" if field == "expected_tenant_id" else "fleet"
            raise DeviceError(
                f"this enrollment token is for {what} {have!r}, but this install is configured "
                f"for {what} {str(want)[:64]!r}; use a token for {str(want)[:64]!r} or fix the "
                f"install's {what}. No token use was taken.", status=409)
    # A laptop moved in the portal keeps its fleet when reinstalled with its
    # original kit (docs/specs/device-fleet-reassign.md §4.4). Decided before a
    # use is taken: an agent that cannot follow the move is refused here
    # instead of being left with a device record it can never use.
    token_fleet = fleet
    assigned = assignment_for(tenant_id, info["serial_hash"])
    if assigned and assigned["fleet"] != fleet:
        if not can_follow_moves(info["agent_version"]):
            raise DeviceError(
                f"this laptop was moved to fleet {assigned['fleet']!r} in the portal; install "
                f"agent {FLEET_ASSIGN_MIN} or later, or use a {assigned['fleet']!r} rollout kit. "
                "No token use was taken.", status=409)
        fleet = assigned["fleet"]
    if inventory_allows(tenant_id, info["serial_hash"]) is False:
        raise DeviceError(
            "this laptop is not in the company inventory; ask IT to add its serial number",
            status=403,
            alert={"tenant_id": tenant_id, "why": "not_in_inventory", "fleet": fleet,
                   "hostname_claimed": info["hostname"],
                   "token_id": rec.get("token_id", token_sha[:16])})
    # A reinstall on the same machine replaces its old identity instead of
    # leaving a ghost that reads as a silent, possibly tampered, device. But a
    # serial is not a secret (it is printed in About This Mac) and the token can
    # be read on any enrolled laptop, so claiming the serial of a device that is
    # still reporting would knock that colleague's laptop off the fleet and take
    # its place. A device heard from in the last 24 h is therefore never
    # replaced: the enrollment is refused and raised as an alert.
    device_id, replaced = None, None
    if pooled:
        pm = _pool_match(tenant_id, vdi["pool"], info["hostname"])
        if pm:
            device_id, replaced = pm
    elif info["serial_hash"]:
        match = _serial_match(tenant_id, fleet, info["serial_hash"])
        if match:
            did, d, last = match
            if time.time() - last < LIVE_WINDOW_S and reenroll_live_mode() == "reject":
                mins = max(0, int((time.time() - last) // 60))
                state = (f"still reporting (last heard from {mins} min ago)"
                         if _hget(_seen_key(tenant_id), did)
                         else f"still enrolled ({mins} min ago) but has never reported, "
                              "often an install that did not finish")
                raise DeviceError(
                    f"a device with this serial in fleet {fleet!r} is {state}; to reinstall "
                    "it, revoke it in the portal first (Endpoint DLP > Devices)", status=409,
                    alert={"tenant_id": tenant_id, "why": "live_serial",
                           "device_id": did, "fleet": fleet,
                           "hostname_claimed": info["hostname"],
                           "token_id": rec.get("token_id", token_sha[:16])})
            device_id, replaced = did, d
    if not (pooled and replaced):
        # A reset VDI seat enrolling again is the same device: it spent its
        # use the first time (docs/specs/vdi-multi-session.md §3).
        _take_use(tenant_id, rec, token_sha)   # checks passed: only now spend a use
    if replaced:
        remove_api_key_by_hash(replaced.get("key_hash", ""))
    device_id = device_id or "dev_" + secrets.token_hex(8)
    api_key = DEVICE_KEY_PREFIX + secrets.token_urlsafe(32)
    add_api_key(tenant_id, api_key, scope=SCOPE_DEVICE, label=f"device {info['hostname']}"[:128],
                device_id=device_id)
    now = int(time.time())
    record = {**info, "fleet": fleet, "enrolled_at": now, "key_hash": _sha(api_key),
              "enrollment_token_id": rec.get("token_id", token_sha[:16]),
              "reenrolled": int((replaced or {}).get("reenrolled", -1)) + 1,
              "enrolled_fleet": token_fleet}
    if vdi and vdi_enroll_on():
        record.update(pool=vdi["pool"], persistent=vdi["persistent"])
        if pooled:
            # Clones share a serial: never index it, or a laptop-style claim
            # (or the next clone) would find this seat by serial.
            record["serial_hash"] = ""
            record["pool_serial_hash"] = info["serial_hash"]
    if fleet != token_fleet:
        record.update(fleet_assigned_at=int(assigned["at_ms"]), fleet_assigned_by=assigned["by"],
                      previous_fleet=token_fleet)
    _hset(_devices_key(tenant_id), device_id, record)
    if record.get("pool"):
        _pool_add(tenant_id, record["pool"], device_id)
    if replaced and replaced.get("pool") and replaced.get("pool") != record.get("pool"):
        _pool_remove(tenant_id, replaced["pool"], device_id)
    from core.dlp import device_index
    device_index.note_enrolled(tenant_id, device_id, record, replaced)
    out = {"device_id": device_id, "api_key": api_key, "fleet": fleet, "tenant_id": tenant_id,
           "pinned_public_key": public_key, "kid": edge_bundle.kid(),
           "note": "Verify pinned_public_key equals the key your MDM installed; if they "
                   "differ, refuse it."}
    if fleet != token_fleet:
        out["assignment"] = signed_assignment(tenant_id, device_id, record)
    return out


# ── moving a device to another fleet (docs/specs/device-fleet-reassign.md) ──


def _assign_key(tenant_id: str) -> str:
    return f"device_assign:{tenant_id}"


def assignment_for(tenant_id: str, serial_hash: str) -> Optional[dict]:
    """The portal's fleet for this laptop's serial, or None."""
    if not serial_hash:
        return None
    a = _hget(_assign_key(tenant_id), serial_hash)
    if not isinstance(a, dict) or not isinstance(a.get("fleet"), str):
        return None
    return {"fleet": a["fleet"], "at_ms": int(a.get("at_ms") or 0), "by": str(a.get("by") or "")}


def _lock_key(tenant_id: str, device_id: str) -> str:
    return f"device_lock:{tenant_id}:{device_id}"


def _lock(tenant_id: str, device_id: str, wait_s: float = 0.0) -> Optional[str]:
    """A token when this caller now holds the device's write lock, else None."""
    from core.dlp import device_index
    token = secrets.token_hex(8)
    deadline = time.monotonic() + wait_s
    while True:
        if device_index._set(_lock_key(tenant_id, device_id), token, LOCK_S, nx=True):
            return token
        if time.monotonic() >= deadline:
            return None
        time.sleep(0.05)


def _unlock(tenant_id: str, device_id: str, token: str) -> None:
    from core.dlp import device_index
    key = _lock_key(tenant_id, device_id)
    if device_index._get(key) == token:      # never release a lock that expired into another's
        device_index._delete(key)


def _last_agent_version(tenant_id: str, device_id: str, record: dict) -> str:
    seen = _hget(_seen_key(tenant_id), device_id) or {}
    return str(seen.get("agent_version") or record.get("agent_version") or "")


def move(tenant_id: str, device_id: str, fleet: str, actor: str) -> dict:
    """Put a device in another fleet. Returns {record, previous_fleet, changed}.
    Raises DeviceError: 404 no device, 400 bad fleet, 409 agent_too_old or
    busy, 503 no signing key."""
    from core.dlp.device_policy import valid_fleet
    from core.embodied import bundle as edge_bundle
    if not _ID.match(device_id or ""):
        raise DeviceError("device not found", status=404)
    if not isinstance(fleet, str) or not valid_fleet(fleet):
        raise DeviceError("fleet: lowercase letters, digits, . _ - (1-64 characters)")
    record = _hget(_devices_key(tenant_id), device_id)
    if not record:
        raise DeviceError("device not found", status=404)
    old = record.get("fleet", "")
    if old == fleet:
        return {"record": record, "previous_fleet": record.get("previous_fleet", ""),
                "changed": False}
    if edge_bundle.public_key_hex() is None:
        raise DeviceError("bundle signing is not configured on this Shield "
                          "(SHIELD_RUNTIME_BUNDLE_PRIVATE_KEY): the laptop could verify nothing",
                          status=503)
    have = _last_agent_version(tenant_id, device_id, record)
    if not can_follow_moves(have):
        raise DeviceError(f"agent_too_old: this laptop runs agent {have or 'unknown'}; moving "
                          f"it needs agent {FLEET_ASSIGN_MIN} or later. Update it first.",
                          status=409)
    token = _lock(tenant_id, device_id)
    if token is None:
        raise DeviceError("busy: this device is being changed; try again", status=409)
    try:
        record = _hget(_devices_key(tenant_id), device_id)       # fresh, under the lock
        if not record:
            raise DeviceError("device not found", status=404)
        before = dict(record)
        old = record.get("fleet", "")
        if old == fleet:
            return {"record": record, "previous_fleet": record.get("previous_fleet", ""),
                    "changed": False}
        at_ms = int(time.time() * 1000)
        record.update(fleet=fleet, previous_fleet=old, fleet_assigned_at=at_ms,
                      fleet_assigned_by=actor[:200])
        record.setdefault("enrolled_fleet", old)          # records from before this field
        _hset(_devices_key(tenant_id), device_id, record)
        if record.get("serial_hash"):
            _hset(_assign_key(tenant_id), record["serial_hash"],
                  {"fleet": fleet, "at_ms": at_ms, "by": actor[:200]})
    finally:
        _unlock(tenant_id, device_id, token)
    from core.dlp import device_index
    device_index.note_moved(tenant_id, device_id, before, record)
    return {"record": record, "previous_fleet": old, "changed": True}


def signed_assignment(tenant_id: str, device_id: str, record: dict) -> Optional[dict]:
    """The device's fleet, signed with the bundle key the laptop pinned
    (docs/specs/device-fleet-reassign.md §4.3), or None without a signing key.
    Its version is the time of the move, so fetching it again is the same
    assignment and an older move can never be replayed over a newer one."""
    from core.embodied import bundle as edge_bundle
    fleet = record.get("fleet", "")
    version = int(record.get("fleet_assigned_at") or (int(record.get("enrolled_at", 0)) * 1000))
    policy = {"kind": "fleet_assignment", "device_id": device_id, "fleet": fleet,
              "from_fleet": record.get("previous_fleet", "")}
    return edge_bundle.sign_bundle(policy, tenant_id=tenant_id, fleet_id=fleet,
                                   bundle_version=version, valid_s=ASSIGNMENT_VALID_S)


def is_device_key(api_key: Optional[str]) -> bool:
    return bool(api_key) and api_key.startswith(DEVICE_KEY_PREFIX)


def path_allowed(method: str, path: str) -> bool:
    method, path = method.upper(), path.rstrip("/") or "/"
    return (method, path) in DEVICE_PATHS or any(
        m == method and rx.match(path) for m, rx in DEVICE_PATH_PATTERNS)


def caller_device(request) -> Optional[tuple[str, str, dict]]:
    """(tenant_id, device_id, device record) when the caller presents a live
    device key; None when it presents some other key. Raises DeviceError(401)
    for a device key that is revoked or unknown."""
    from core.auth import _extract_api_key
    from storage.tenant_store import key_metadata_by_hash, key_scope_by_hash
    api_key = _extract_api_key(request)
    if not is_device_key(api_key):
        return None
    key_hash = _sha(api_key)
    meta = key_metadata_by_hash(key_hash) or {}
    tenant_id, device_id = meta.get("tenant_id"), meta.get("device_id")
    gone = DeviceError("device key revoked or unknown; enroll again", status=401)
    if not tenant_id or not device_id or key_scope_by_hash(key_hash) != SCOPE_DEVICE:
        raise gone
    record = _hget(_devices_key(tenant_id), device_id)
    if not record or record.get("key_hash") != key_hash:
        raise gone
    return tenant_id, device_id, record


#: How long the Claude Code hook route trusts a successful device lookup. A
#: revoked key keeps getting hook answers for at most this long; every other
#: device endpoint checks the record on each call.
CALLER_CACHE_S = 30.0
_caller_lock = threading.Lock()
_caller_cache: dict[str, tuple[float, tuple]] = {}
_CALLER_CACHE_MAX = 20_000


def caller_device_cached(request, now: Optional[float] = None):
    """caller_device, with a successful lookup kept for CALLER_CACHE_S. A key
    that is not a device key, or a refused one, is never cached."""
    from core.auth import _extract_api_key
    api_key = _extract_api_key(request)
    if not is_device_key(api_key):
        return None
    now = time.monotonic() if now is None else now
    key_hash = _sha(api_key)
    with _caller_lock:
        hit = _caller_cache.get(key_hash)
    if hit and hit[0] > now:
        return hit[1]
    device = caller_device(request)
    with _caller_lock:
        if len(_caller_cache) >= _CALLER_CACHE_MAX:
            _caller_cache.clear()
        _caller_cache[key_hash] = (now + CALLER_CACHE_S, device)
    return device


def reset_caller_cache() -> None:
    with _caller_lock:
        _caller_cache.clear()


AGENT_HOOK_STATES = ("active", "off", "conflict", "error")
OS_EVENT_STATES = ("active", "off", "missing", "no_permission", "error")
OS_EVENT_COLLECTORS = ("osquery", "sysmon", "osquery+sysmon", "none")


#: The capture self-check's report (docs/specs/device-agent-vpn-validation.md).
#: `idle` (docs/specs/device-agent-053-windows.md, fix 2): the proxy setting is
#: the agent's, but no AI traffic reached the agent within the idle window.
CAPTURE_STATES = ("ok", "idle", "overridden", "missing", "unknown")
CAPTURE_KINDS = ("pac", "manual_proxy", "none")
#: What GET /v1/tenant/me/devices?capture= filters on: a state, or a device
#: whose agent does not report one.
CAPTURE_FILTERS = CAPTURE_STATES + ("not_reported",)


_HOSTNAME = re.compile(r"(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
                       r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")


def _capture_state(v) -> dict:
    """The heartbeat's `capture` object: a known state and kind, `effective`
    truncated, an optional `last_intercept_at`, nothing else accepted."""
    if not isinstance(v, dict) or v.get("state") not in CAPTURE_STATES:
        raise DeviceError(f"capture.state: one of {', '.join(CAPTURE_STATES)}")
    extra = set(v) - {"state", "kind", "effective", "since", "last_intercept_at",
                      "uncovered_hosts"}
    if extra:
        raise DeviceError(f"capture: unknown field(s) {', '.join(sorted(extra))}")
    kind = v.get("kind", "none")
    if kind not in CAPTURE_KINDS:
        raise DeviceError(f"capture.kind: one of {', '.join(CAPTURE_KINDS)}")
    eff = v.get("effective", "")
    if not isinstance(eff, str):
        raise DeviceError("capture.effective: text")
    since = v.get("since", 0)
    if isinstance(since, bool) or not isinstance(since, int) or since < 0:
        raise DeviceError("capture.since: a non-negative integer")
    out = {"state": v["state"], "kind": kind, "effective": eff[:200], "since": since}
    # When the agent's proxy last inspected an AI site (agent 0.5.3+). Optional;
    # a bad value is dropped, never a reason to refuse the heartbeat.
    seen = v.get("last_intercept_at")
    if isinstance(seen, int) and not isinstance(seen, bool) and seen > 0:
        out["last_intercept_at"] = seen
    # AI hosts the laptop's CA does not cover, so they are not inspected
    # (agent 0.5.7+, docs/specs/device-agent-google-ai-mode.md task 1).
    # Optional; anything that is not a short hostname is dropped.
    hosts = v.get("uncovered_hosts")
    if isinstance(hosts, list):
        clean = sorted({h.lower() for h in hosts
                        if isinstance(h, str) and _HOSTNAME.fullmatch(h.lower())})[:50]
        if clean:
            out["uncovered_hosts"] = clean
    return out


def capture_filter_value(row: dict) -> str:
    return (row.get("capture") or {}).get("state") or "not_reported"


POSTURE_CHECKS = ("disk_encryption", "firewall", "os_protection", "app_control", "antivirus")
POSTURE_STATUSES = ("pass", "fail", "unknown")
POSTURE_MAX_AGE_S = 30 * 86400


def _posture_state(v, now: int) -> Optional[dict]:
    """The heartbeat's `posture` (docs/specs/discovery-running-mcp-graph-posture.md,
    task 3): known check ids with a known status, the rest dropped. Never a
    reason to refuse the heartbeat; None when nothing usable was sent."""
    if not isinstance(v, dict) or not isinstance(v.get("checks"), list):
        return None
    checks = {}
    for c in v["checks"][:20]:
        if isinstance(c, dict) and c.get("id") in POSTURE_CHECKS and c.get("status") in POSTURE_STATUSES:
            checks.setdefault(c["id"], c["status"])
    if not checks:
        return None
    ago = v.get("collected_at_s_ago")
    if isinstance(ago, bool) or not isinstance(ago, int) or not 0 <= ago <= POSTURE_MAX_AGE_S:
        ago = 0
    return {"at": now - ago, "checks": [{"id": k, "status": checks[k]} for k in POSTURE_CHECKS if k in checks]}


EXTENSION_BROWSERS = ("chrome", "edge", "firefox")


#: The Windows agent's per-browser forcelist decision (0.16.3+,
#: docs/specs/windows-extension-forcelist-managed.md): fixed values only.
FORCELIST_VALUES = ("forced", "skipped:unmanaged", "skipped:never")


def _extension_state(v, now: int) -> Optional[dict]:
    """The heartbeat's `extension` (docs/specs/browser-exception-agent-identity.md):
    the browsers whose native host is registered, so the extension can reach
    the agent, and when an extension last did. Never a reason to refuse the
    heartbeat; None when nothing usable was sent."""
    if not isinstance(v, dict) or not isinstance(v.get("hosts"), list):
        return None
    hosts = [b for b in EXTENSION_BROWSERS if b in v["hosts"]]
    out: dict = {"hosts": hosts, "last_hello_at": None}
    ago = v.get("last_hello_s_ago")
    if isinstance(ago, int) and not isinstance(ago, bool) and 0 <= ago <= 10 * 365 * 86400:
        out["last_hello_at"] = now - ago
    fl = v.get("forcelist")
    if isinstance(fl, dict):
        kept = {b: fl[b] for b in ("chrome", "edge") if fl.get(b) in FORCELIST_VALUES}
        if kept:
            out["forcelist"] = kept
    return out


def _os_events_state(v) -> dict:
    """The device agent's report on its OS event collectors
    (docs/specs/agent-os-events.md section 3)."""
    if not isinstance(v, dict) or v.get("state") not in OS_EVENT_STATES:
        raise DeviceError(f"os_events.state: one of {', '.join(OS_EVENT_STATES)}")
    if v.get("collector", "none") not in OS_EVENT_COLLECTORS:
        raise DeviceError(f"os_events.collector: one of {', '.join(OS_EVENT_COLLECTORS)}")
    out = {"state": v["state"], "collector": v.get("collector", "none")}
    for k in ("sent", "dropped"):
        n = v.get(k, 0)
        if isinstance(n, bool) or not isinstance(n, int) or n < 0:
            raise DeviceError(f"os_events.{k}: a non-negative integer")
        out[k] = n
    for k, n in (("version", 32), ("reason", 200)):
        if v.get(k) is not None:
            if not isinstance(v[k], str) or len(v[k]) > n:
                raise DeviceError(f"os_events.{k}: text of at most {n} characters")
            out[k] = v[k]
    missing = v.get("missing_event_ids")
    if missing is not None:
        if not isinstance(missing, list) or len(missing) > 20 or \
                not all(isinstance(i, int) and not isinstance(i, bool) for i in missing):
            raise DeviceError("os_events.missing_event_ids: a list of event ids")
        out["missing_event_ids"] = missing
    return out


def _agent_hooks_state(v) -> dict:
    """The device agent's report on each coding agent's hook
    (docs/specs/claude-code-fleet-rollout.md section 3):
    {coding_agent: {state, settings_hash?, hook_version?, reason?}}."""
    from core.dlp.agent_hooks import CODING_AGENTS
    if not isinstance(v, dict) or len(v) > len(CODING_AGENTS) * 4:
        raise DeviceError("agent_hooks: an object of coding agent -> state")
    return {k: _hook_state(k, s) for k, s in v.items()
            if isinstance(k, str) and k in CODING_AGENTS}


def _hook_state(name: str, v) -> dict:
    if not isinstance(v, dict) or v.get("state") not in AGENT_HOOK_STATES:
        raise DeviceError(f"agent_hooks.{name}.state: one of {', '.join(AGENT_HOOK_STATES)}")
    out = {"state": v["state"]}
    h = v.get("settings_hash")
    if h is not None:
        if not isinstance(h, str) or not _DIGEST.match(h):
            raise DeviceError(f"agent_hooks.{name}.settings_hash: sha256:<64 hex>")
        out["settings_hash"] = h
    for k, n in (("hook_version", 16), ("reason", 200)):
        if v.get(k) is not None:
            if not isinstance(v[k], str) or len(v[k]) > n:
                raise DeviceError(f"agent_hooks.{name}.{k}: text of at most {n} characters")
            out[k] = v[k]
    return out


def heartbeat(tenant_id: str, device_id: str, body: dict, record: Optional[dict] = None) -> dict:
    """Record what the agent reports. Unknown fields are ignored (a newer agent
    may send more); the known ones are validated. `record` is the device record
    the caller already holds (caller_device), so the index can name the device
    without another read."""
    from core.dlp import device_index
    if not isinstance(body, dict):
        raise DeviceError("body: an object")
    bv = body.get("bundle_version")
    if bv is not None and (isinstance(bv, bool) or not isinstance(bv, int) or bv < 0):
        raise DeviceError("bundle_version: a non-negative integer")
    digest = body.get("model_digest") or ""
    if digest and not _DIGEST.match(str(digest)):
        raise DeviceError("model_digest: sha256:<64 hex>")
    mode = body.get("mode") or ""
    if mode and mode not in ("monitor", "enforce"):
        raise DeviceError("mode: monitor or enforce")
    state = body.get("state") or "ok"
    if state not in STATES:
        raise DeviceError(f"state: one of {', '.join(STATES)}")
    counters = body.get("counters") or {}
    if (not isinstance(counters, dict) or len(counters) > MAX_COUNTERS
            or not all(isinstance(k, str) and len(k) <= 40 and isinstance(v, int)
                       and not isinstance(v, bool) and v >= 0 for k, v in counters.items())):
        raise DeviceError(f"counters: at most {MAX_COUNTERS} names mapped to non-negative integers")
    seen = {"at": int(time.time()), "bundle_version": bv, "model_digest": digest, "mode": mode,
            "state": state, "counters": counters}
    ah = body.get("agent_hooks")
    if ah is not None:
        seen["agent_hooks"] = _agent_hooks_state(ah)
    oe = body.get("os_events")
    if oe is not None:
        seen["os_events"] = _os_events_state(oe)
    cap = body.get("capture")
    if cap is not None:
        seen["capture"] = _capture_state(cap)
    posture = _posture_state(body.get("posture"), seen["at"])
    if posture:
        seen["posture"] = posture
    ext = _extension_state(body.get("extension"), seen["at"])
    if ext is not None:
        seen["extension"] = ext
    # Agent health (docs/specs/device-block-and-stop-alerts.md): durations from
    # the agent, turned into server-clock times here, so no clock agreement is
    # needed. Bad values are dropped, never a reason to refuse the heartbeat.
    for field, out_key in (("agent_uptime_s", "agent_started_at"), ("system_uptime_s", "booted_at")):
        v = body.get(field)
        if isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 10 * 365 * 86400:
            seen[out_key] = seen["at"] - v
    sl = body.get("slept_s")
    if isinstance(sl, int) and not isinstance(sl, bool) and sl >= 0:
        seen["slept_s"] = sl
    lc = body.get("lifecycle")
    if isinstance(lc, dict) and lc.get("event") == "stop":
        seen["last_stop"] = {"at": seen["at"], "reason": str(lc.get("reason") or "")[:20]}
    av = body.get("agent_version")
    if isinstance(av, str) and 0 < len(av) <= 40:
        seen["agent_version"] = av
    # The fleet the agent enforces now (docs/specs/device-fleet-reassign.md):
    # differs from the record's while a move is on its way. Bad values dropped.
    fl = body.get("fleet")
    if isinstance(fl, str) and re.match(r"^[a-z0-9][a-z0-9._-]{0,63}$", fl):
        seen["fleet"] = fl
    ds = body.get("detectors_schema")
    # The built-in detector schema the agent runs (docs/specs/builtin-financial-
    # patterns-decoded-pii.md). Optional: older agents omit it; a bad value is
    # dropped, never a reason to refuse the heartbeat.
    if isinstance(ds, int) and not isinstance(ds, bool) and 0 <= ds <= 1000:
        seen["detectors_schema"] = ds
    # The previous heartbeat: the state the index moves the device from, and
    # what the health check compares this one with.
    prev = _hget(_seen_key(tenant_id), device_id)
    policy: dict = {}
    try:
        from core.dlp import device_store
        policy = device_store.get_policy(tenant_id) or {}
    except Exception:
        pass
    alerts: list = []
    try:
        from core.dlp import device_alerts
        alerts = device_alerts.classify_heartbeat(device_id, record or {}, prev, seen,
                                                  policy.get("alerts") or {})
    except Exception:
        logging.getLogger("votal.devices").warning("device health check skipped", exc_info=True)
    users_changed = _note_users(tenant_id, device_id, body.get("users"), prev, seen,
                                capture_user_on(policy))
    if (record or {}).get("fleet"):
        # Identity policy layers read users and fleet from this one record.
        seen["fleet"] = record["fleet"]
    _hset(_seen_key(tenant_id), device_id, seen)
    device_index.note_heartbeat(tenant_id, device_id, record, device_state(prev), state, seen["at"])
    if users_changed is not None:
        device_index.note_users(tenant_id, device_id, *users_changed)
    if alerts:
        seen = {**seen, "_alerts": alerts}       # for the route to deliver; not stored
    return seen


# ── who is signed in (docs/specs/device-user-identity.md) ────────────────

#: The user keys a laptop may report (held equal to the agent's identity.USER_KEY).
USER_KEY = re.compile(r"^(sid:S-1-[0-9]{1,2}(-[0-9]{1,10}){1,15}|local:[A-Za-z0-9._-]{1,64})$")
_UPN = re.compile(r"^[^@\s\\/]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,63}$")
USER_NAME_MAX = 128
USERS_RECENT_MAX = 10
USERS_RECENT_S = 30 * 86400
USERS_WRITE_EVERY_S = 3600
SESSION_TYPES = ("remote", "local")
SESSION_STATES = ("active", "disconnected")


def capture_user_on(policy: Optional[dict]) -> bool:
    return bool(((policy or {}).get("privacy") or {}).get("capture_user"))


def _users_key(tenant_id: str) -> str:
    return f"device_users:{tenant_id}"


def _user_field(device_id: str, key: str) -> str:
    return f"{device_id}|{key}"


def clean_user_name(v) -> str:
    """Printable, at most USER_NAME_MAX characters ("" for anything else)."""
    if not isinstance(v, str):
        return ""
    return "".join(c for c in v if c.isprintable()).strip()[:USER_NAME_MAX]


def _one_user(v) -> Optional[dict]:
    if not isinstance(v, dict) or not isinstance(v.get("key"), str) \
            or not USER_KEY.match(v["key"]):
        return None
    name = clean_user_name(v.get("name"))
    if not name:
        return None
    out = {"key": v["key"], "name": name}
    upn = v.get("upn")
    if isinstance(upn, str) and _UPN.match(upn):
        out["upn"] = upn.lower()
    return out


def _users_state(v) -> Optional[dict]:
    """{console, sessions} from a heartbeat's `users`, or None when absent or
    not an object. A bad entry is dropped, never a reason to refuse."""
    if not isinstance(v, dict):
        return None
    console = _one_user(v.get("console")) if v.get("console") is not None else None
    sessions = []
    for s in v.get("sessions") if isinstance(v.get("sessions"), list) else []:
        u = _one_user(s)
        if u and s.get("type") in SESSION_TYPES and s.get("state") in SESSION_STATES:
            sessions.append({**u, "type": s["type"], "state": s["state"]})
        if len(sessions) >= USERS_RECENT_MAX:
            break
    return {"console": console, "sessions": sessions}


def _public_user(u: dict) -> dict:
    return {k: u[k] for k in ("key", "name", "upn", "first", "last") if k in u}


def _note_users(tenant_id: str, device_id: str, raw, prev: Optional[dict], seen: dict,
                on: bool) -> Optional[tuple[list, list]]:
    """Fill `seen` with the console user, sessions and recent users, and keep
    device_users in step. Returns (recent before, recent after) when the set
    of recent users changed (the search index follows), else None.

    With capture_user off, or from an agent that sends no users, the recent
    users are carried forward (aging out after 30 days) and nothing new is
    recorded."""
    now = seen["at"]
    before = list((prev or {}).get("recent_users") or [])
    users = _users_state(raw) if on else None
    recent = {u["key"]: dict(u) for u in before if isinstance(u, dict) and u.get("key")}
    console = users["console"] if users else None
    if users is not None:
        seen["console_user"] = None
        seen["sessions"] = users["sessions"]
    if console:
        since = (raw.get("console") or {}).get("since")
        seen["console_user"] = {**console, **({"since": since} if isinstance(since, int)
                                              and not isinstance(since, bool) and since > 0 else {})}
        cur = recent.get(console["key"])
        changed = cur is None or cur.get("name") != console["name"] \
            or cur.get("upn") != console.get("upn")
        entry = {**(cur or {"first": now}), **console, "last": now}
        if "upn" not in console:
            entry.pop("upn", None)
        if changed or now - int((cur or {}).get("w", 0)) >= USERS_WRITE_EVERY_S:
            entry["w"] = now
            _hset(_users_key(tenant_id), _user_field(device_id, console["key"]),
                  {k: entry[k] for k in ("name", "upn", "first", "last") if k in entry})
        recent[console["key"]] = entry
    kept = sorted((u for u in recent.values() if now - int(u.get("last", 0)) <= USERS_RECENT_S),
                  key=lambda u: -int(u.get("last", 0)))[:USERS_RECENT_MAX]
    for key in set(recent) - {u["key"] for u in kept}:
        _hdel(_users_key(tenant_id), _user_field(device_id, key))
    if kept:
        seen["recent_users"] = kept
    terms = lambda us: sorted((u["key"], u["name"], u.get("upn", "")) for u in us)  # noqa: E731
    return (before, kept) if terms(before) != terms(kept) else None


def users_for(tenant_id: str, pairs: list[tuple[str, str]]) -> dict[tuple[str, str], dict]:
    """(device_id, user_key) -> {name, upn?, first, last} for the pairs a
    laptop reported. One HMGET (per 500 pairs), for a page of telemetry."""
    wanted = sorted({p for p in pairs if p[0] and p[1]})
    out: dict = {}
    for start in range(0, len(wanted), 500):
        part = wanted[start:start + 500]
        for pair, v in zip(part, _hmget(_users_key(tenant_id), [_user_field(*p) for p in part])):
            if v:
                out[pair] = v
    return out


def note_ca(tenant_id: str, device_id: str, not_after: int) -> None:
    # Under the device lock, on a fresh read: a fleet move between this read
    # and write would otherwise be undone silently. Written without the lock
    # after a short wait: the CA date is worth less than a stuck renewal.
    token = _lock(tenant_id, device_id, wait_s=1.0)
    try:
        rec = _hget(_devices_key(tenant_id), device_id)
        if rec:
            rec["ca_not_after"], rec["ca_issued_at"] = int(not_after), int(time.time())
            _hset(_devices_key(tenant_id), device_id, rec)
    finally:
        if token:
            _unlock(tenant_id, device_id, token)


def device_state(seen: Optional[dict]) -> str:
    """The state a device is listed under: what its last heartbeat reported, or
    never_seen before the first one."""
    s = seen or {}
    return s.get("state", "never_seen" if not s.get("at") else "ok")


def last_heard(record: dict, seen: Optional[dict]) -> int:
    """When the device was last heard from: its last heartbeat, or its
    enrollment until the first one. What `stale` is computed from."""
    return int((seen or {}).get("at") or record.get("enrolled_at", 0) or 0)


def _row(did: str, d: dict, s: Optional[dict], now: int, limit: int,
         expected_digest: str = "") -> dict:
    """One device as the fleet view shows it."""
    s = s or {}
    last = s.get("at")
    row = {"device_id": did, **{k: v for k, v in d.items() if k != "key_hash"},
           "last_seen": last, "stale": now - (last or d.get("enrolled_at", 0)) > limit,
           "bundle_version": s.get("bundle_version"), "model_digest": s.get("model_digest", ""),
           "mode": s.get("mode", ""), "state": device_state(s),
           "counters": s.get("counters", {})}
    if s.get("agent_version"):
        row["agent_version"] = s["agent_version"]
    if "detectors_schema" in s:
        row["detectors_schema"] = s["detectors_schema"]
    if s.get("agent_hooks"):
        row["agent_hooks"] = s["agent_hooks"]
    if s.get("os_events"):
        row["os_events"] = s["os_events"]
    if s.get("posture"):
        row["posture"] = s["posture"]
    if s.get("extension"):
        # No browser registered: the extension cannot reach this agent, so an
        # exception approved in the browser does not cover the agent's check.
        row["extension"] = {**s["extension"], "unreachable": not s["extension"].get("hosts")}
    if s.get("capture"):
        row["capture"] = s["capture"]
    if s.get("health"):
        row["health"] = s["health"]
    # The signed-in user (docs/specs/device-user-identity.md). Only for laptops
    # that reported one, so every other row is exactly as before.
    if "console_user" in s or s.get("recent_users"):
        row["user"] = s.get("console_user")
        row["recent_users"] = [_public_user(u) for u in s.get("recent_users") or []]
        row["sessions"] = s.get("sessions") or []
    if s.get("fleet"):
        row["reported_fleet"] = s["fleet"]
    # A moved laptop: "moving" until it reports the new fleet. A device never
    # moved lists exactly as before.
    if d.get("fleet_assigned_at"):
        row["fleet_state"] = "moving" if s.get("fleet") != d.get("fleet") else "applied"
    row["model_ok"] = (None if not (expected_digest and row["model_digest"])
                       else row["model_digest"] == expected_digest)
    return row


def _hmget(key: str, fields: list[str]) -> list[Optional[dict]]:
    """Several fields of one hash in one command, in order; None where absent."""
    if not fields:
        return []
    r = _redis()
    raw = ([_mem_hash.get(key, {}).get(f) for f in fields] if r is None
           else (r.hmget(key, *fields) or []))
    out: list[Optional[dict]] = []
    for v in raw:
        try:
            out.append(None if v is None else json.loads(_decode(v)))
        except (ValueError, TypeError):
            out.append(None)
    return out


def rows_for(tenant_id: str, device_ids: list[str], expected_digest: str = "") -> dict[str, dict]:
    """Fleet-view rows for just these devices (two HMGETs, not the fleet).
    A device that no longer exists is left out."""
    now, limit = int(time.time()), stale_after_s()
    records = _hmget(_devices_key(tenant_id), device_ids)
    seen = _hmget(_seen_key(tenant_id), device_ids)
    return {did: _row(did, d, s, now, limit, expected_digest)
            for did, d, s in zip(device_ids, records, seen) if d}


def records_for(tenant_id: str, device_ids: list[str]) -> dict[str, dict]:
    """device_id -> device record (without its key hash) for the enrolled
    devices among these ids. One HMGET per 500 ids, not a read of the fleet."""
    ids, out = sorted({i for i in device_ids if i}), {}
    for start in range(0, len(ids), 500):
        part = ids[start:start + 500]
        for did, d in zip(part, _hmget(_devices_key(tenant_id), part)):
            if d:
                out[did] = {k: v for k, v in d.items() if k != "key_hash"}
    return out


def list_devices(tenant_id: str, expected_digest: str = "") -> dict:
    """The fleet view: every enrolled device with its last heartbeat, and a
    summary. `stale` is computed from `at`, so a device that stops reporting
    (uninstalled, blocked, powered off) shows up without anyone polling it.

    Reads the whole fleet. The portal pages through it instead
    (device_index.page, GET /v1/tenant/me/devices?limit=...)."""
    devices = _hgetall(_devices_key(tenant_id))
    seen = _hgetall(_seen_key(tenant_id))
    now, limit = int(time.time()), stale_after_s()
    rows = [_row(did, d, seen.get(did), now, limit, expected_digest)
            for did, d in sorted(devices.items(), key=lambda kv: kv[1].get("hostname", ""))]
    summary = {"devices": len(rows), "stale": sum(r["stale"] for r in rows),
               "by_state": {}, "by_fleet": {}, "stale_after_s": limit}
    for r in rows:
        summary["by_state"][r["state"]] = summary["by_state"].get(r["state"], 0) + 1
        summary["by_fleet"][r["fleet"]] = summary["by_fleet"].get(r["fleet"], 0) + 1
    return {"summary": summary, "devices": rows}


def pools_summary(tenant_id: str, expected_digest: str = "") -> list[dict]:
    """One line per VDI pool for the Devices page: members and live members
    (heard from within the stale window)."""
    out = []
    for pool in pool_names(tenant_id):
        ids = sorted(pool_members(tenant_id, pool))
        if not ids:
            continue
        rows = rows_for(tenant_id, ids, expected_digest)
        live = sum(1 for r in rows.values() if not r.get("stale"))
        persistent = any(r.get("persistent") for r in rows.values())
        out.append({"pool": pool, "devices": len(rows), "live": live, "persistent": persistent})
    return out


def revoke(tenant_id: str, device_id: str) -> Optional[dict]:
    """Remove the device and its key. Returns the removed record, or None."""
    from storage.tenant_store import remove_api_key_by_hash
    if not _ID.match(device_id or ""):
        return None
    record = _hget(_devices_key(tenant_id), device_id)
    if not record:
        return None
    remove_api_key_by_hash(record.get("key_hash", ""))
    seen = _hget(_seen_key(tenant_id), device_id) or {}
    _hdel(_devices_key(tenant_id), device_id)
    _hdel(_seen_key(tenant_id), device_id)
    recent = seen.get("recent_users") or []
    for u in recent:
        _hdel(_users_key(tenant_id), _user_field(device_id, u.get("key", "")))
    if record.get("pool"):
        _pool_remove(tenant_id, record["pool"], device_id)
    from core.dlp import device_index
    device_index.note_revoked(tenant_id, record, device_id)
    if recent:
        device_index.note_users(tenant_id, device_id, recent, [])
    return {k: v for k, v in record.items() if k != "key_hash"}


from core import identity_guard as _identity_guard  # noqa: E402
_identity_guard.register_memory_reader("device_seen", _mem_field)
