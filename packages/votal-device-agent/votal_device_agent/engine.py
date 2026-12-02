"""The decision engine: rules first, then Tev1, then the tenant's policy (spec §3.2).

    engine = Engine(trust, model, audit=audit_log)
    d = engine.check(text, destination="chatgpt.com", app="Google Chrome", last_user=turn)
    d.action   # allow | redact (send d.text instead) | block | justify

Two answers per prompt, kept apart on purpose:
  verdict   what the policy says about it (allow, redact, block, justify,
            uncertain, monitor)
  action    what the agent does. In `monitor` mode, or for a category that is
            monitor-only, the action is allow and the verdict is recorded.

Rules see everything and run inline. The model judges the rule-redacted text,
the last user turn first, then the rest in chunks. On hardware whose measured
p95 misses the latency gate, the model runs after the prompt is sent: its
verdict is recorded, the action comes from rules alone (spec §2.6).

No prompt text is kept or recorded: only its SHA-256 and length, and a masked
excerpt when the tenant turns on privacy.capture_excerpt.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field, replace
from typing import Optional

from votal_device_agent._deps import compile_bundle, evaluate, observe, redact
from votal_device_agent.model import (SHIELD_MAX_CHARS, DecisionModel, ModelUnavailable,
                                      ShieldModel, model_verdict)
from votal_device_agent.trust import Trust

RANK = {"allow": 0, "uncertain": 0, "monitor": 0, "redact": 1, "justify": 2, "block": 3}
LABELS = {"credentials": "a password, key or token", "personal_data": "personal data",
          "customer_data": "customer data", "source_code": "private source code",
          "financial": "non-public financial information", "health": "health information",
          "exfil_intent": "moving company data outside the company"}
MAX_CHUNKS = 4           # spec §9
CHUNK_CHARS = 3000       # with the questions, inside Tev1's ~2,000-token context
EXCERPT_CHARS = 200
RULES_BUDGET_S = 0.25


@dataclass
class Decision:
    action: str
    verdict: str
    enforced: bool
    destination: str
    app: str
    source: str
    prompt_sha256: str
    prompt_len: int
    mode: str
    trust: str
    bundle_version: Optional[int] = None
    text: Optional[str] = None            # what to send, only when action == "redact"
    rule_ids: list = field(default_factory=list)
    category: Optional[str] = None
    model_verdict: Optional[str] = None
    p_category: Optional[float] = None
    confidence: Optional[float] = None
    exfil: Optional[float] = None
    probabilities: dict = field(default_factory=dict)
    model_state: str = "not_run"          # not_run | ok | after_send | no_model | model_*
    chunks_judged: int = 0
    justified: bool = False
    justify_reason: str = ""
    reason: str = ""
    notice: str = ""
    evaluated_ms: float = 0.0
    excerpt: Optional[str] = None         # masked; recorded only with capture_excerpt
    justify_token: Optional[str] = None   # one-time, for the reason page (action justify)

    def public(self) -> dict:
        """For the loopback API: never the prompt, only the redacted text to send."""
        out = asdict(self)
        out.pop("excerpt")
        if self.action != "justify":
            out.pop("justify_token")
        if self.action != "redact":
            out.pop("text")
        return out


def _host(h: str) -> str:
    h = (h or "").strip().lower()
    if h.startswith("["):
        return h[1:].split("]", 1)[0]
    return h.split(":", 1)[0] if h.count(":") == 1 else h


def _norm_sha(text: str) -> str:
    """The same turn typed in a browser and seen in the request body can differ
    in whitespace; justify grants and the model cache match on this."""
    return hashlib.sha256(" ".join((text or "").split()).encode()).hexdigest()


def _segments(text: str, size: int) -> list[str]:
    return [text[i:i + size] for i in range(0, len(text), size)] if text else []


class Engine:
    def __init__(self, trust: Trust, model: Optional[DecisionModel] = None, *, audit=None,
                 justify_ttl_s: float = 60.0, pending_ttl_s: float = 300.0,
                 clock=time.time, after_send_executor: Optional[ThreadPoolExecutor] = None,
                 shield: Optional[ShieldModel] = None):
        self.model, self.audit, self.clock = model, audit, clock
        # Shield's model, used instead of `model` when the policy says
        # model.source: shield (docs/specs/device-remote-model.md).
        self.shield = shield
        # One line per Shield decision for the agent's log (host, app, state,
        # length; never text), at most SHIELD_LOG_PER_HOUR an hour. Set by the
        # agent; None in tests that do not care.
        self.log = None
        self._log_window: list = [0.0, 0]
        self.justify_ttl_s, self.pending_ttl_s = justify_ttl_s, pending_ttl_s
        self._lock = threading.Lock()
        # A prompt waiting for a reason: (sha, host) -> (expires, token, also),
        # where `also` is the key of its last user turn. The token is what the
        # reason page carries.
        self._pending: dict[tuple, tuple] = {}
        self._tokens: dict[str, tuple] = {}
        # A granted reason, reachable from the full prompt's key or its last
        # turn's: the extension justifies the composer text, the proxy then sees
        # the same turn inside the request body. Single use through either key.
        self._grants: dict[tuple, int] = {}
        self._grant_data: dict[int, tuple] = {}    # id -> (expires, reason, keys)
        self._grant_seq = 0
        self._model_cache: dict[str, tuple] = {}   # key -> (expires, answer)
        self.model_cache_ttl_s = 60.0
        self._executor = after_send_executor
        self.counters: dict[str, int] = {}
        self.set_trust(trust)

    # ── policy ─────────────────────────────────────────────────────────

    def set_trust(self, trust: Trust) -> None:
        p = trust.policy
        compiled = compile_bundle({"rules": p.get("rules") or [],
                                   "blocklists": p.get("blocklists") or [],
                                   "detectors": p.get("detectors")}, keep_redact=True)
        with self._lock:
            self.trust, self.policy, self.rules = trust, p, compiled
            self.ai_hosts = tuple(h.lower() for h in p.get("ai_hosts") or ())
            # AI services blocked from the AI inventory (docs/specs/ai-discovery.md,
            # task 5): routed to the proxy by the PAC file and refused there.
            self.blocked_hosts = tuple(h.lower() for h in
                                       (p.get("discovery") or {}).get("blocked_hosts") or ())

    def is_ai_host(self, host: str) -> bool:
        h = _host(host)
        return bool(h) and any(h == e or h.endswith("." + e) for e in self.ai_hosts)

    def is_blocked_host(self, host: str) -> bool:
        h = _host(host)
        return bool(h) and any(h == e or h.endswith("." + e) for e in self.blocked_hosts)

    def pinned_action(self, host: str) -> str:
        """allow_and_log or block, for an app that refuses the device CA (spec §3.1)."""
        pin = self.policy.get("pinned_host_action") or {}
        return (pin.get("hosts") or {}).get(_host(host), pin.get("default", "allow_and_log"))

    def _count(self, name: str) -> None:
        with self._lock:
            self.counters[name] = self.counters.get(name, 0) + 1

    # ── justify ────────────────────────────────────────────────────────

    def justify(self, prompt_sha256: str, destination: str, reason: str) -> bool:
        """Allow this exact prompt to this destination once, within justify_ttl_s.
        Only for a prompt the engine asked to justify: a reason cannot be given
        in advance for a prompt nobody has seen."""
        return self._grant((prompt_sha256, _host(destination)), reason)

    def justify_token(self, token: str, reason: str) -> bool:
        """The same, from the reason page, which carries the one-time token."""
        with self._lock:
            key = self._tokens.get(token or "")
        return key is not None and self._grant(key, reason)

    def pending_for_token(self, token: str) -> Optional[str]:
        """The destination a live token is waiting on (for the reason page)."""
        self._expire()
        with self._lock:
            key = self._tokens.get(token or "")
        return key[1] if key else None

    def _grant(self, key: tuple, reason: str) -> bool:
        reason = (reason or "").strip()
        if len(reason) < 3:
            return False
        self._expire()
        now = self.clock()
        with self._lock:
            pending = self._pending.pop(key, None)
            if pending is None:
                return False
            _exp, token, also = pending
            self._tokens.pop(token, None)
            keys = tuple(k for k in (key, also) if k)
            self._grant_seq += 1
            self._grant_data[self._grant_seq] = (now + self.justify_ttl_s, reason[:500], keys)
            for k in keys:
                self._grants[k] = self._grant_seq
        return True

    def _expire(self) -> None:
        now = self.clock()
        with self._lock:
            for gid in [g for g, (exp, _r, _k) in self._grant_data.items() if exp <= now]:
                for k in self._grant_data.pop(gid)[2]:
                    self._grants.pop(k, None)
            for k in [k for k, (exp, _t, _a) in self._pending.items() if exp <= now]:
                self._tokens.pop(self._pending.pop(k)[1], None)

    def _take_grant(self, *keys: tuple) -> Optional[str]:
        self._expire()
        with self._lock:
            for key in keys:
                gid = self._grants.get(key)
                if gid is not None:
                    _exp, reason, all_keys = self._grant_data.pop(gid)
                    for k in all_keys:
                        self._grants.pop(k, None)
                    return reason
        return None

    def note(self, destination: str, verdict: str, reason: str, source: str = "proxy") -> None:
        """Record something that is not a prompt decision, e.g. an app that
        refused the device certificate (spec §3.1, pinned apps)."""
        p = self.policy
        d = Decision(action="block" if verdict == "block" else "allow", verdict=verdict,
                     enforced=p.get("mode") == "enforce", destination=_host(destination), app="",
                     source=source, prompt_sha256="", prompt_len=0, mode=p.get("mode", "monitor"),
                     trust=self.trust.status, bundle_version=self.trust.bundle_version,
                     reason=reason, model_state="not_run")
        self._count("pinned_" + verdict)
        self._record(d)

    # ── deciding ───────────────────────────────────────────────────────

    def check(self, text: str, destination: str, app: str = "", source: str = "proxy",
              last_user: Optional[str] = None) -> Decision:
        t0 = time.perf_counter()
        text = text or ""
        host = _host(destination)
        p = self.policy
        mode = p.get("mode", "monitor")
        enforce = mode == "enforce"
        d = Decision(action="allow", verdict="allow", enforced=enforce, destination=host, app=app,
                     source=source, prompt_sha256=hashlib.sha256(text.encode()).hexdigest(),
                     prompt_len=len(text), mode=mode, trust=self.trust.status,
                     bundle_version=self.trust.bundle_version)
        if not self.is_ai_host(host):
            d.reason = "not an AI host: passed through untouched"
            return self._done(d, t0, record=False)
        self._count("checked")

        # 1. rules
        try:
            hit = evaluate(self.rules, text, timeout_s=RULES_BUDGET_S)
            redacted, red_hits = redact(self.rules, text, timeout_s=RULES_BUDGET_S)
        except TimeoutError:
            self._count("rule_timeout")
            hit, redacted, red_hits = None, text, []
            d.reason = "rule scan ran out of time"
            if p.get("fail_mode") == "block":
                d.verdict, d.reason = "block", "rule scan ran out of time and fail_mode is block"
                return self._finish(d, t0)
        d.excerpt = self._excerpt(text) if (p.get("privacy") or {}).get("capture_excerpt") else None

        # The key of the turn the user typed: the last user turn when the caller
        # knows it, else the whole text from the extension (which sends only
        # the composer). A grant made under either key covers the other path.
        turn_key = ((_norm_sha(last_user), host) if last_user else
                    (_norm_sha(text), host) if source != "proxy" else None)
        d._turn_key = turn_key
        grant = self._take_grant(*[k for k in ((d.prompt_sha256, host), turn_key) if k])
        if grant is not None and hit is None:
            d.justified, d.justify_reason = True, grant
            d.rule_ids = [h.rule_id for h in red_hits]
            d.verdict = "redact" if red_hits else "allow"
            d.text = redacted if red_hits else None
            d.reason = "sent after the user gave a reason"
            self._count("justified")
            return self._finish(d, t0)

        if hit is not None:
            d.verdict, d.rule_ids = "block", [hit.rule_id]
            kind = {"blocklist": "blocked term", "detector": "built-in detector"}.get(hit.kind, "rule")
            d.reason = f"matched {kind} {hit.rule_id}"
            return self._finish(d, t0)
        if red_hits:
            d.verdict, d.text = "redact", redacted
            d.rule_ids = [h.rule_id for h in red_hits]
            d.reason = "redacted " + ", ".join(d.rule_ids)
        # Built-in detectors set to monitor (docs/specs/builtin-financial-patterns-
        # decoded-pii.md): recorded with verdict monitor, the action stays allow.
        seen = observe(self.rules, text, timeout_s=RULES_BUDGET_S)
        if seen:
            d.rule_ids += [h.rule_id for h in seen if h.rule_id not in d.rule_ids]
            if d.verdict == "allow":
                d.verdict = "monitor"
                d.reason = "built-in detector (monitor only): " + ", ".join(h.rule_id for h in seen)

        # 2. the model, on the rule-redacted text: Shield's, or the laptop's own
        if self.uses_shield():
            return self._shield_check(d, t0, text, last_user, source, red_hits)
        if not self._model_configured():
            d.model_state = "no_model"
            return self._finish(d, t0)
        # The last user turn first (spec §9), then the rest, as it will be sent.
        turn = last_user or ""
        if turn and red_hits:
            try:
                turn = redact(self.rules, turn, timeout_s=RULES_BUDGET_S)[0]
            except TimeoutError:
                pass
        segments = _segments(turn, CHUNK_CHARS)
        for seg in _segments(redacted, CHUNK_CHARS):
            if seg not in segments:
                segments.append(seg)
        segments = segments[:MAX_CHUNKS]
        if not self.model.gate.inline():
            d.model_state = "after_send"
            self._count("after_send")
            self._finish(d, t0, record=False)
            self._after_send(d, segments)
            return d
        self._apply_model(d, segments)
        return self._finish(d, t0)

    # ── Shield's model (docs/specs/device-remote-model.md, task 3) ──────

    def uses_shield(self) -> bool:
        return (self.shield is not None and self.trust.status != "fallback"
                and (self.policy.get("model") or {}).get("source") == "shield")

    def _shield_capture(self) -> str:
        return "excerpt" if (self.policy.get("privacy") or {}).get("capture_excerpt") else "hash"

    def _shield_check(self, d: Decision, t0: float, text: str, last_user: Optional[str],
                      source: str, red_hits) -> Decision:
        """Ask the tenant's /guardrails/input about the user's turn only: the last
        user turn the proxy found, or the extension's composer text. A body with
        no identifiable turn (an app's background request) is not sent; the
        rules already ran on it. What is sent is redacted by the rules first."""
        p = self.policy
        turn = last_user if last_user else (text if source != "proxy" else "")
        if not (turn or "").strip():
            d.model_state = "shield_no_turn"
            self._count("shield_no_turn")
            self._shield_log(d, "no typed message found in this request: not sent")
            return self._finish(d, t0)
        if red_hits:
            try:
                turn = redact(self.rules, turn, timeout_s=RULES_BUDGET_S)[0]
            except TimeoutError:
                d.model_state = "shield_not_sent"        # never send unredacted text
                return self._finish(d, t0)
        truncated = len(turn) > SHIELD_MAX_CHARS
        turn = turn[:SHIELD_MAX_CHARS]
        try:
            ans = self.shield.judge(turn, destination=d.destination, capture=self._shield_capture(),
                                    timeout_s=p.get("model_timeout_ms", 5000) / 1000.0)
        except ModelUnavailable as e:
            d.model_state = e.state
            self._count(e.state)
            self._shield_log(d, str(e)[:80])
            if e.state == "shield_timeout":
                self._shield_after_send(d, turn)          # records what Shield would have done
            if p.get("fail_mode") == "block" and RANK[d.verdict] < RANK["block"]:
                d.verdict = "block"
                d.reason = f"Shield could not answer ({e.state}) and fail_mode is block"
            return self._finish(d, t0)
        self._apply_shield(d, ans, truncated)
        self._count("shield_" + ans["action"])
        self._shield_log(d, f"{ans.get('ms')} ms" + (" (cached)" if ans.get("cached") else ""))
        return self._finish(d, t0)

    SHIELD_LOG_PER_HOUR = 120

    def _shield_log(self, d: Decision, detail: str) -> None:
        if self.log is None:
            return
        now = self.clock()
        with self._lock:
            if now - self._log_window[0] >= 3600:
                self._log_window = [now, 0]
            if self._log_window[1] >= self.SHIELD_LOG_PER_HOUR:
                return
            self._log_window[1] += 1
        try:
            self.log(f"shield: {d.destination} app={(d.app or '-')[:24]!r} {d.model_state} "
                     f"{d.model_verdict or '-'} len={d.prompt_len} {detail}")
        except Exception:
            pass

    def _apply_shield(self, d: Decision, ans: dict, truncated: bool = False) -> None:
        d.model_state = "shield_ok" if not truncated else "shield_ok_truncated"
        d.model_verdict = ans["action"]
        names = ", ".join(n for n in ans.get("guardrails", []) if n) or "a guardrail"
        if ans["action"] == "block":
            d.verdict, d.text = "block", None
            d.rule_ids = d.rule_ids + [n for n in ans.get("guardrails", []) if n and n not in d.rule_ids]
            d.reason = f"Shield blocked it ({names})" + (f": {ans['reason']}" if ans.get("reason") else "")
            d._shield_reason = ans.get("reason") or names
        elif ans["action"] == "warn" and d.verdict == "allow":
            d.verdict = "monitor"
            d.reason = f"Shield warned ({names})"

    def _shield_after_send(self, d: Decision, turn: str) -> None:
        """Shield was slower than the wait: the prompt went (or fail_mode blocked
        it). Ask again without the wait and record what Shield would have done."""
        late = replace(d)

        def run():
            try:
                ans = self.shield.judge(turn, destination=late.destination,
                                        capture=self._shield_capture(), timeout_s=30.0)
            except ModelUnavailable as e:
                late.model_state = e.state
                return
            late.model_verdict = ans["action"]
            late.model_state = "shield_after_send"
            if ans["action"] in ("block", "warn"):
                late.verdict = "monitor"            # the prompt has gone: recorded, not enforced
                late.reason = (f"Shield would have {'blocked' if ans['action'] == 'block' else 'warned'}"
                               f" ({', '.join(ans.get('guardrails', [])) or 'a guardrail'}); it answered"
                               f" after the wait")
                late.action = d.action
                self._record(late)
        if self._executor is None:
            self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="dlp-after-send")
        self._executor.submit(run)

    def _model_configured(self) -> bool:
        p = self.policy
        return (self.model is not None and self.trust.status != "fallback"
                and bool((p.get("model") or {}).get("name")) and bool(p.get("questions")))

    def _judge(self, d: Decision, segments: list[str]) -> Optional[dict]:
        """The strongest answer over the chunks, or None if the model failed
        (d.model_state says why)."""
        p = self.policy
        if self.model.state in ("model_unsupported", "model_mismatch"):
            d.model_state = self.model.state
            return None
        t = p["thresholds"]
        best, best_key = None, (-1, -1.0)
        qkey = hashlib.sha256(json.dumps([p["model"], p["questions"]], sort_keys=True)
                              .encode()).hexdigest()
        for seg in segments:
            ckey = hashlib.sha256(f"{qkey}|{d.destination}|{_norm_sha(seg)}".encode()).hexdigest()
            ans = self._cached(ckey)
            if ans is None:
                try:
                    ans = self.model.decide(p["model"]["name"],
                                            {"prompt": seg, "destination": d.destination,
                                             "app": d.app},
                                            p["questions"], p.get("model_timeout_ms", 1500) / 1000.0)
                except ModelUnavailable as e:
                    d.model_state = e.state
                    return None
                self._cache(ckey, ans)
            d.chunks_judged += 1
            mv = model_verdict(ans, t)
            key = (RANK.get(mv, 0), ans["p_category"])
            if key > best_key:
                best, best_key = {**ans, "verdict": mv}, key
            if mv == "block":
                break
        d.model_state = "ok"
        return best

    def _cached(self, key: str) -> Optional[dict]:
        """A recent answer for the same text: the extension and the proxy often
        see the same turn within a second, and one model call is enough."""
        with self._lock:
            hit = self._model_cache.get(key)
        if hit and hit[0] > self.clock():
            self._count("model_cached")
            return hit[1]
        return None

    def _cache(self, key: str, ans: dict) -> None:
        with self._lock:
            if len(self._model_cache) >= 512:
                now = self.clock()
                self._model_cache = {k: v for k, v in self._model_cache.items() if v[0] > now}
                if len(self._model_cache) >= 512:
                    self._model_cache.clear()
            self._model_cache[key] = (self.clock() + self.model_cache_ttl_s, ans)

    def _apply_model(self, d: Decision, segments: list[str]) -> None:
        p = self.policy
        ans = self._judge(d, segments)
        if ans is None:
            self._count("model_unavailable")
            if p.get("fail_mode") == "block" and RANK[d.verdict] < RANK["block"]:
                d.verdict = "block"
                d.reason = f"the local model is unavailable ({d.model_state}) and fail_mode is block"
            return
        t = p["thresholds"]
        # A label is only meaningful when the model flagged something: on a benign
        # prompt the "most likely category" is noise at a few percent.
        d.model_verdict = ans["verdict"]
        d.category = ans["category"] if ans["verdict"] != "allow" else None
        d.p_category, d.confidence, d.exfil = ans["p_category"], ans["confidence"], ans["exfil"]
        d.probabilities = {k: round(v, 4) for k, v in ans["probabilities"].items()}
        mv = ans["verdict"]
        if mv in ("block", "justify"):
            by_category = (ans["confidence"] >= t["min_confidence"]
                           and ans["category"] not in (None, "none")
                           and ans["p_category"] >= t["justify_p"])
            driver = ans["category"] if by_category else "exfil_intent"
            d.category = driver
            if (p.get("enforcement") or {}).get(driver, "monitor") == "monitor":
                mv = "monitor"             # recorded, never acted on
        if RANK.get(mv, 0) > RANK[d.verdict] or (d.verdict == "allow" and mv in ("monitor",
                                                                                   "uncertain")):
            if mv in ("block", "justify"):
                d.text = None
            d.verdict = mv
            d.reason = {"block": f"the local model found {LABELS.get(d.category, d.category)}",
                        "justify": f"the local model found {LABELS.get(d.category, d.category)}",
                        "monitor": f"the local model found {LABELS.get(d.category, d.category)} "
                                   f"(monitor only for this category)",
                        "uncertain": "the local model was not confident"}.get(mv, d.reason)

    def _after_send(self, d: Decision, segments: list[str]) -> None:
        late = replace(d)          # the caller already holds d; judge a copy

        def run():
            self._apply_model(late, segments)
            if late.model_state == "ok":
                late.model_state = "after_send"
            if late.verdict in ("monitor", "uncertain", "block", "justify"):
                # The prompt has gone: what the model would have done is
                # recorded, never enforced.
                late.model_verdict = late.model_verdict or late.verdict
            late.action = d.action
            if self._should_record(late):
                self._record(late)
        if self._executor is None:
            self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="dlp-after-send")
        self._executor.submit(run)

    def drain(self, timeout: float = 10.0) -> None:
        """Wait for after-send judgements (tests, shutdown)."""
        if self._executor is not None:
            self._executor.submit(lambda: None).result(timeout=timeout)

    # ── finishing ──────────────────────────────────────────────────────

    def _finish(self, d: Decision, t0: float, record: bool = True) -> Decision:
        if d.enforced:
            d.action = {"block": "block", "justify": "justify", "redact": "redact"}.get(d.verdict,
                                                                                     "allow")
        else:
            d.action = "allow"
        if d.action != "redact":
            d.text = None
        if d.action == "justify":
            token = secrets.token_urlsafe(24)
            key = (d.prompt_sha256, d.destination)
            also = getattr(d, "_turn_key", None)
            with self._lock:
                old = self._pending.pop(key, None)
                if old:
                    self._tokens.pop(old[1], None)
                self._pending[key] = (self.clock() + self.pending_ttl_s, token, also)
                self._tokens[token] = key
            d.justify_token = token
        d.notice = self._notice(d)
        self._count({"allow": "allowed", "redact": "redacted", "block": "blocked",
                     "justify": "justify_asked"}[d.action])
        if d.verdict in ("monitor", "uncertain"):
            self._count(d.verdict)
        return self._done(d, t0, record=record)

    def _done(self, d: Decision, t0: float, record: bool) -> Decision:
        d.evaluated_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        if record and self._should_record(d):
            self._record(d)
        return d

    def _should_record(self, d: Decision) -> bool:
        # Every non-allow decision, every allow in monitor mode (spec §3.3), and
        # every decision the model could not make.
        return (d.verdict != "allow" or not d.enforced or d.justified
                or d.model_state.startswith("model_")
                # Every message Shield judged (one per typed message), and every
                # failure; not the background requests with no typed message
                # (counted and logged instead: there can be many).
                or (d.model_state.startswith("shield_") and d.model_state != "shield_no_turn"))

    def _record(self, d: Decision) -> None:
        if self.audit is not None:
            try:
                self.audit.record(d)
            except Exception:
                self._count("audit_error")
        hook = getattr(self, "on_record", None)
        if hook is not None:
            try:
                hook(d)
            except Exception:
                pass

    def _notice(self, d: Decision) -> str:
        shield_reason = getattr(d, "_shield_reason", None)
        if d.action == "block" and shield_reason:
            return "Blocked by your company's AI data policy: " + str(shield_reason)[:200]
        if d.action == "block":
            return ("Blocked by your company's AI data policy: "
                    + (f"this matches rule {d.rule_ids[0]}." if d.rule_ids and not d.category
                       else f"this looks like {LABELS.get(d.category, 'sensitive data')}."))
        if d.action == "justify":
            return (f"This looks like {LABELS.get(d.category, 'sensitive data')}. To send it "
                    f"anyway, give a reason in the Votal menu, then send it again within a minute.")
        if d.action == "redact":
            return "Sensitive values were replaced before sending: " + ", ".join(d.rule_ids) + "."
        return ""

    def _excerpt(self, text: str) -> Optional[str]:
        """The first 200 characters with EVERY rule and blocked term masked, not
        only the redact rules: a blocked secret must not reach Shield in an
        excerpt of the prompt that was blocked for containing it."""
        out = text
        try:
            deadline = time.monotonic() + RULES_BUDGET_S
            for rule in self.rules.rules:
                out = rule.pattern.sub("[REDACTED]", out,
                                       timeout=max(0.001, deadline - time.monotonic()))
        except TimeoutError:
            return None
        low = out.lower()
        for word in self.rules.blocklists:
            i = low.find(word)
            while i >= 0:
                out = out[:i] + "[REDACTED]" + out[i + len(word):]
                low = out.lower()
                i = low.find(word, i + len("[REDACTED]"))
        return out[:EXCERPT_CHARS]
