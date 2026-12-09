"""Conversation memory for /guardrails/input (docs/specs/conversation-memory.md, task 1).

A prompt split across turns ("first half of the number" / "second half") passes
each turn on its own. With memory on, the input route also checks the turns
this chat has already sent, joined with the new one, using fast checks only.

    tenant config block "conversation_memory"   (absent = off)
      enabled          false
      max_turns        8          turns kept per chat (2 to 20)
      ttl_s            1800       kept this long after the last prompt (60 to 86400)
      joined_checks    fast guardrails run on the joined turns
      custom_policies  true       custom (LLM) policies also see the earlier
                                  turns, through their existing multi_turn path

Redis, one list per chat, newest last:

    shield:convmem:{tenant_id}:{sha256(device | destination | conversation_key)[:32]}
    entries {"t": "<turn, first 4000 chars>", "h": "<sha256 of the turn>", "ts": <unix>}

The device id is part of the key, so one laptop cannot read or fill another
laptop's memory even with the same conversation key. Only sent turns (pass or
warn) are stored; a blocked turn never reached the AI.

Guard-path budget: tenants without memory on and requests without a
conversation key or device id do no Redis work. Otherwise one LRANGE before
the checks (capped at READ_TIMEOUT_S, failing open: the prompt is judged
alone) and the append after the response, in the background.

Kill switch: SHIELD_CONVERSATION_MEMORY=off skips every read and write.
Stored turns are never returned by any API and never written to Telemetry.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import threading
import time
from typing import Any, Optional

logger = logging.getLogger("votal.conversation_memory")

CONFIG_KEY = "conversation_memory"
KILL_ENV = "SHIELD_CONVERSATION_MEMORY"
JOINED_CHECKS = ("sensitive_identifiers", "regex_pattern", "source_code_protection",
                 "keyword_blocklist")
TURN_CHARS = 4000
KEY_MAX = 200
READ_TIMEOUT_S = 0.05
JOINED_PREFIX = "Together with your earlier messages in this chat: "

stats = {"reads": 0, "appends": 0, "unavailable": 0, "joined_hits": 0}

_mem: dict[str, tuple[float, list[str]]] = {}     # no Redis: key -> (expires, entries)
_lock = threading.Lock()


def kill_switch_on() -> bool:
    return os.environ.get(KILL_ENV, "").strip().lower() in ("off", "0", "false", "no")


def _clamp(v, lo, hi, default) -> int:
    try:
        n = int(v)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, n))


def normalize_settings(block: Any) -> dict:
    b = block if isinstance(block, dict) else {}
    checks = b.get("joined_checks")
    if isinstance(checks, list):
        checks = [c for c in dict.fromkeys(str(x) for x in checks) if c in JOINED_CHECKS]
    else:
        checks = list(JOINED_CHECKS)
    return {
        "enabled": b.get("enabled") is True,
        "max_turns": _clamp(b.get("max_turns"), 2, 20, 8),
        "ttl_s": _clamp(b.get("ttl_s"), 60, 86400, 1800),
        "joined_checks": checks,
        "custom_policies": b.get("custom_policies") is not False,
    }


def validate_settings(body: Any) -> tuple[dict, list[str]]:
    """Strict check for the portal: (normalized, errors)."""
    if not isinstance(body, dict):
        return normalize_settings({}), ["settings must be a JSON object"]
    errors: list[str] = []
    known = {"enabled", "max_turns", "ttl_s", "joined_checks", "custom_policies"}
    errors += [f"unknown field {k!r}" for k in body if k not in known]
    for k in ("enabled", "custom_policies"):
        if k in body and not isinstance(body[k], bool):
            errors.append(f"{k} must be true or false")
    for k, lo, hi in (("max_turns", 2, 20), ("ttl_s", 60, 86400)):
        v = body.get(k)
        if k in body and (isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi):
            errors.append(f"{k} must be a whole number from {lo} to {hi}")
    if "joined_checks" in body:
        jc = body["joined_checks"]
        if not isinstance(jc, list):
            errors.append("joined_checks must be a list")
        else:
            errors += [f"unknown check {c!r}" for c in jc if c not in JOINED_CHECKS]
    return normalize_settings(body), errors


def tenant_settings(tenant_config: Optional[dict]) -> Optional[dict]:
    if kill_switch_on() or not isinstance(tenant_config, dict):
        return None
    s = normalize_settings(tenant_config.get(CONFIG_KEY))
    return s if s["enabled"] else None


def chat_key(tenant_id: str, device_id: str, destination: str, conversation_key: str) -> Optional[str]:
    """The Redis key for one chat, or None when the request cannot be tied to
    a device and a chat (then there is no memory for it)."""
    conv = str(conversation_key or "").strip()[:KEY_MAX]
    dev = str(device_id or "").strip()
    if not (tenant_id and dev and conv):
        return None
    h = hashlib.sha256(f"{dev}|{(destination or '').lower()}|{conv}".encode()).hexdigest()[:32]
    return f"shield:convmem:{tenant_id}:{h}"


def _redis():
    from storage.tenant_store import _get_redis
    return _get_redis()


# ── read ─────────────────────────────────────────────────────────────────────

def _read_sync(key: str, max_turns: int) -> list[str]:
    r = _redis()
    if r is None:
        with _lock:
            exp, entries = _mem.get(key, (0.0, []))
            if exp < time.time():
                _mem.pop(key, None)
                return []
            return list(entries[-max_turns:])
    return list(r.lrange(key, -max_turns, -1) or [])


def _texts(raw: list) -> list[str]:
    out = []
    for v in raw:
        try:
            e = json.loads(v.decode() if isinstance(v, bytes) else v)
            if isinstance(e, dict) and isinstance(e.get("t"), str):
                out.append(e["t"])
        except (ValueError, TypeError, AttributeError):
            continue
    return out


async def earlier_turns(key: str, settings: dict) -> Optional[list[str]]:
    """The chat's stored turns, oldest first; None when memory could not be
    read in time (the prompt is then judged alone)."""
    stats["reads"] += 1
    try:
        raw = await asyncio.wait_for(asyncio.to_thread(_read_sync, key, settings["max_turns"]),
                                     timeout=READ_TIMEOUT_S)
    except Exception as e:
        stats["unavailable"] += 1
        logger.debug("conversation memory unavailable: %s", e)
        return None
    return _texts(raw)


# ── the joined check ────────────────────────────────────────────────────────

def _check_configs(tenant_config: dict, names: list[str]) -> dict:
    """The tenant's own configuration for each joined check that it has on.
    A check the tenant has not configured is not run on the joined turns."""
    out = {}
    ig = tenant_config.get("input_guardrails") or {}
    for n in names:
        cfg = ig.get(n)
        if isinstance(cfg, dict) and cfg.get("enabled", True):
            out[n] = {"enabled": True, "action": cfg.get("action", "block"),
                      "settings": dict(cfg.get("settings") or {})}
    return out


_ACTION_RANK = {"pass": 0, "log": 1, "warn": 2, "redact": 3, "block": 4}


def _hit(r) -> bool:
    return r is not None and (not r.passed or _ACTION_RANK.get(r.action, 0) >= 2)


async def joined_results(message: str, earlier: list[str], tenant_config: dict,
                         settings: dict) -> list[dict]:
    """Guardrail results the joined turns produce that the earlier turns alone
    do not, i.e. findings that need this prompt to complete them."""
    if not earlier:
        return []
    configs = _check_configs(tenant_config, settings["joined_checks"])
    if not configs:
        return []
    from guardrails.base import _request_configs
    from guardrails.registry import get_guardrail
    guards = [g for g in (get_guardrail(n) for n in configs) if g is not None]
    if not guards:
        return []
    # Joined with a space, so a phrase or a spaced number split across turns
    # reads as one. Identifier detectors still need their checksums, and a
    # finding the earlier turns already had on their own is not reported.
    before = " ".join(t.strip() for t in earlier)
    joined = before + " " + message.strip()

    async def run(g, text):
        try:
            return await g.check(text, {"joined": True})
        except Exception as e:
            logger.warning("conversation memory: %s failed: %s", g.name, e)
            return None

    token = _request_configs.set(configs)
    try:
        res = await asyncio.gather(*(run(g, joined) for g in guards),
                                   *(run(g, before) for g in guards))
    finally:
        _request_configs.reset(token)
    n = len(guards)
    out = []
    for g, with_new, without in zip(guards, res[:n], res[n:]):
        if not _hit(with_new) or _hit(without):
            continue
        what = (with_new.message or g.name).strip()
        out.append({"guardrail": g.name, "passed": False,
                    "action": with_new.action if with_new.action in _ACTION_RANK else "block",
                    "message": JOINED_PREFIX + what,
                    "details": {"joined_turns": len(earlier) + 1}})
    if out:
        stats["joined_hits"] += 1
    return out


def merge(result: dict, joined: list[dict]) -> dict:
    """Add joined findings to a /guardrails/input result and recompute its
    action and safe flag the way the pipeline does."""
    if not joined:
        return result
    results = list(result.get("guardrail_results") or []) + joined
    worst = result.get("action", "pass")
    for j in joined:
        if _ACTION_RANK.get(j["action"], 0) > _ACTION_RANK.get(worst, 0):
            worst = j["action"]
    return {**result, "guardrail_results": results, "action": worst,
            "safe": worst != "block", "conversation_memory": {"joined": True}}


def history_for_custom_policies(earlier: list[str]) -> list[dict]:
    return [{"role": "user", "content": t} for t in earlier]


# ── append, after the response ──────────────────────────────────────────────

def _append_sync(key: str, message: str, settings: dict, previous_key: Optional[str]) -> None:
    turn = message[:TURN_CHARS]
    h = hashlib.sha256(turn.encode()).hexdigest()
    entry = json.dumps({"t": turn, "h": h, "ts": int(time.time())}, separators=(",", ":"))
    keep, ttl = settings["max_turns"], settings["ttl_s"]
    r = _redis()
    if r is None:
        with _lock:
            now = time.time()
            exp, entries = _mem.get(key, (0.0, []))
            entries = entries if exp >= now else []
            if previous_key and not entries:
                pexp, prev = _mem.pop(previous_key, (0.0, []))
                entries = list(prev) if pexp >= now else []
            if entries and _same(entries[-1], h):
                _mem[key] = (now + ttl, entries)
                return
            entries = (entries + [entry])[-keep:]
            _mem[key] = (now + ttl, entries)
        return
    if previous_key:
        if not (r.lrange(key, -1, -1) or []):
            prev = r.lrange(previous_key, 0, -1) or []
            for v in prev[-keep:]:
                r.rpush(key, v)
        r.delete(previous_key)
    newest = r.lrange(key, -1, -1) or []
    if newest and _same(newest[0], h):
        r.expire(key, ttl)
        return
    r.rpush(key, entry)
    r.ltrim(key, -keep, -1)
    r.expire(key, ttl)


def _same(raw, h: str) -> bool:
    try:
        return json.loads(raw.decode() if isinstance(raw, bytes) else raw).get("h") == h
    except (ValueError, TypeError, AttributeError):
        return False


def append_bg(key: str, message: str, settings: dict, previous_key: Optional[str] = None) -> None:
    """Store a sent turn in the background. Never raises; never delays the response."""
    def run():
        try:
            _append_sync(key, message, settings, previous_key)
            stats["appends"] += 1
        except Exception as e:
            logger.warning("conversation memory not stored: %s", e)
    try:
        loop = asyncio.get_running_loop()
        loop.run_in_executor(None, run)
    except RuntimeError:
        run()


def reset_for_tests() -> None:
    with _lock:
        _mem.clear()
    for k in stats:
        stats[k] = 0
