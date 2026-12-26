"""Agent detection notifications, task 1 (docs/specs/agent-detection-notifications.md):
the notifier core decides, queues, digests and delivers; nothing calls it yet.

Off by default. A session is told once a day unless the news gets stronger.
Many detections become one digest per channel per window. Messages never
carry an address, a cookie, a signature or a user agent. One failing channel
never stops the others; a failure is retried on the next cycle, three times.
"""

import asyncio
import json

import pytest

from core import email_resend
from core.agent_detection import indicators as ind, notify as nt
from storage import tenant_store as ts

T = "acme"
A, B, C = "a" * 24, "b" * 24, "c" * 24
SLACK = "https://hooks.slack.com/services/T000/B000/abcdefghijklmnopQ2k7"
SECRETS = ("203.0.113.7", "2001:db8::1", "Mozilla/5.0", "HeadlessChrome", "_shs=", "net_hash_value",
           "sig_secret_value")


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setattr(ts, "_get_redis", lambda: None)
    monkeypatch.delenv(nt.KILL_ENV, raising=False)
    monkeypatch.delenv("SHIELD_PORTAL_BASE_URL", raising=False)
    monkeypatch.setenv("SHIELD_PUBLIC_URL", "https://portal.example")
    ind._reset_memory_for_tests()
    nt._reset_memory_for_tests()
    yield monkeypatch
    ind._reset_memory_for_tests()
    nt._reset_memory_for_tests()


@pytest.fixture
def sent(env):
    """Fake senders: record each delivery; fail a channel by putting it in `fail`."""
    rec = {"calls": [], "fail": {}}

    def fake(name):
        async def send(tenant, st, d):
            rec["calls"].append((name, d))
            err = rec["fail"].get(name)
            if err:
                raise err
        return send
    env.setattr(nt, "SENDERS", {n: fake(n) for n in nt.CHANNELS})
    return rec


def sess(shs, band="clear_agent", score=0.85, signals=None, declared=None, **extra):
    v = {"band": band, "score": score, "signals": signals or {},
         "findings": [{"text": "No real key was pressed"}, {"text": "Headless renderer"},
                      {"text": "Read robots.txt, then a decoy path"}, {"text": "fourth reason"}]}
    if declared:
        v["declared"] = declared
    s = {"shs": shs, "verdict": v, "first": 100.0, "last": 200.0,
         "pages": ["/login?token=SECRET123#frag", "https://shop.example/register", "/a", "/b"],
         "nets": ["net_hash_value"], "clients": ["c1"],
         "client_strings": {"c1": "Mozilla/5.0 HeadlessChrome|x"},
         "decoys": [{"path": "/_internal/v1/deploy", "ua": "Mozilla/5.0", "net": "net_hash_value"}],
         "ip": "203.0.113.7", "cookie": "_shs=abc", "sig": "sig_secret_value"}
    s.update(extra)
    return s


def on(**over):
    body = {"enabled": True, "channels": {"slack": {"url": SLACK}, "email": {"to": ["sec@acme.example"]}}}
    body.update(over)
    return nt.save(T, body, who="admin")


# ── settings ─────────────────────────────────────────────────────────


def test_off_by_default_queues_and_sends_nothing(sent):
    st = nt.load(T)
    assert st["enabled"] is False
    assert st["triggers"] == {"proven": True, "clear_agent": True, "fleet": True, "grey": False}
    assert nt.consider(T, st, sess(A), None, now=1000) is None
    assert nt.consider_fleet(T, st, {"id": "f1", "size": 3}, now=1000) is False
    assert nt.queue_len(T, 1000) == 0
    assert nt.flush(T, now=1000) == {"sent": {}, "count": 0}
    assert sent["calls"] == []


def test_slack_url_validated_masked_kept_and_removed(env):
    for bad in ("http://hooks.slack.com/services/T/B/x1234567", "https://evil.example/services/x12345678",
                "https://hooks.slack.com.evil.example/services/x12345678", "https://hooks.slack.com/api/x12345678", 5):
        with pytest.raises(ValueError):
            nt.save(T, {"channels": {"slack": {"url": bad}}})
    on()
    pub = nt.public(nt.load(T))
    assert "url" not in pub["channels"]["slack"] and SLACK not in json.dumps(pub)
    assert pub["channels"]["slack"] == {"enabled": True, "set": True, "hint": "...Q2k7"}
    nt.save(T, {"channels": {"slack": {"enabled": False}}})            # partial: url kept
    assert nt.load(T)["channels"]["slack"]["url"] == SLACK
    nt.save(T, {"channels": {"slack": {"url": ""}}})
    assert nt.public(nt.load(T))["channels"]["slack"]["set"] is False


def test_email_list_validated_deduped_lowercased_capped(env):
    nt.save(T, {"channels": {"email": {"to": [" Sec@Acme.example", "sec@acme.example", "soc@acme.example"]}}})
    assert nt.load(T)["channels"]["email"]["to"] == ["sec@acme.example", "soc@acme.example"]
    for bad in (["not-an-address"], ["a@b"], ["x@y.example, z@w.example"], "sec@acme.example",
                [f"u{i}@acme.example" for i in range(11)]):
        with pytest.raises(ValueError):
            nt.save(T, {"channels": {"email": {"to": bad}}})


def test_other_fields_validated(env):
    for bad in ({"digest_s": 59}, {"digest_s": 3601}, {"digest_s": True}, {"enabled": "yes"},
                {"triggers": {"everything": True}}, {"surprise": 1}, {"channels": {"pager": True}}, []):
        with pytest.raises(ValueError):
            nt.save(T, bad)
    st = nt.save(T, {"digest_s": 60, "triggers": {"grey": True}}, who="ops")
    assert st["digest_s"] == 60 and st["triggers"]["grey"] and st["updated_by"] == "ops"


# ── what to tell ─────────────────────────────────────────────────────


def test_triggers_and_declared_filter(env):
    st = on()
    assert nt.trigger_for(st, sess(A), "human_like") == "clear_agent"
    assert nt.trigger_for(st, sess(A), "clear_agent") is None                # no change of band
    assert nt.trigger_for(st, sess(A, band="grey"), None) is None             # grey off by default
    assert nt.trigger_for(nt.save(T, {"triggers": {"grey": True}}), sess(A, band="grey"), None) == "grey"
    proven = sess(A, signals={"A12": 1.0})
    assert nt.trigger_for(st, proven, "clear_agent") == "proven"              # proof beats the band
    st = nt.save(T, {"triggers": {"clear_agent": False}})
    assert nt.trigger_for(st, sess(A), None) is None
    # Know Your Agent task 2: only a verified agent is skipped by default; a
    # claim alone (a user agent token, an unverified signature) is notified.
    bot = sess(B, declared={"by": "signature", "name": "ChatGPT agent (OpenAI)", "verified": True})
    assert nt.trigger_for(st, {**bot, "verdict": {**bot["verdict"], "signals": {"A12": 1.0}}}, None) is None
    claimed = sess(B, declared={"by": "ua", "name": "GPTBot"})
    assert nt.trigger_for(st, {**claimed, "verdict": {**claimed["verdict"], "signals": {"A12": 1.0}}}, None) == "proven"
    st = nt.save(T, {"include_declared": True})
    assert nt.trigger_for(st, {**bot, "verdict": {**bot["verdict"], "signals": {"A12": 1.0}}}, None) == "proven"


def test_once_per_session_unless_news_gets_stronger(env):
    st = on()
    assert nt.consider(T, st, sess(A), None, now=1000) == "clear_agent"
    assert nt.consider(T, st, sess(A), None, now=1010) is None                # same news
    assert nt.consider(T, st, sess(A, signals={"A5": 1.0}), "clear_agent", now=1020) == "proven"
    assert nt.consider(T, st, sess(A, signals={"A5": 1.0}), "clear_agent", now=1030) is None
    assert nt.queue_len(T, 1030) == 2
    assert nt.consider(T, st, sess(A, signals={"A5": 1.0}), None, now=1030 + nt.SEEN_TTL_S) == "proven"


def test_fleet_once(env):
    st = on()
    f = {"id": "fl_1234567890ab", "size": 3, "pages": {"/login": 3}, "first_seen": 1, "last_seen": 2}
    assert nt.consider_fleet(T, st, f, now=1000) is True
    assert nt.consider_fleet(T, st, f, now=1001) is False
    assert nt.consider_fleet(T, nt.save(T, {"triggers": {"fleet": False}}), {"id": "fl_other", "size": 2}, now=1) is False


def test_item_is_an_allowlist(env):
    it = nt.session_item(sess(A), "clear_agent")
    assert set(it) == {"kind", "id", "short", "trigger", "label", "score", "why", "pages", "first", "last",
                       "declared"}
    assert it["pages"] == ["/login", "/register", "/a"]                      # no query, fragment, host
    assert it["why"] == ["No real key was pressed", "Headless renderer", "Read robots.txt, then a decoy path"]
    assert it["short"] == A[:10] and it["label"] == "Likely AI agent"
    decoy_only = nt.session_item(sess(B, pages=[]), "proven")
    assert decoy_only["pages"] == ["/_internal/v1/deploy"]
    long_ = nt.session_item(sess(C, pages=["/" + "x" * 500], verdict={"band": "clear_agent",
                                          "findings": [{"text": "y" * 900}]}), "clear_agent")
    assert len(long_["pages"][0]) == nt.PAGE_CHARS and len(long_["why"][0]) == nt.WHY_CHARS


# ── digest and delivery ──────────────────────────────────────────────


def test_digest_first_now_rest_wait_for_window(sent):
    st = on()
    nt.consider(T, st, sess(A), None, now=1000)
    r = nt.flush(T, now=1000)
    assert r == {"sent": {"webhook": True, "slack": True, "email": True}, "count": 1}
    nt.consider(T, st, sess(B), None, now=1010)
    nt.consider(T, st, sess(C, signals={"A12": 1.0}), None, now=1020)
    assert nt.flush(T, now=1100)["sent"] == {}                               # inside the 300 s window
    r = nt.flush(T, now=1300)
    assert r["count"] == 2
    d = sent["calls"][-1][1]
    assert [i["id"] for i in d["items"]] == [C, B]                           # proof first
    assert d["proven"] == 1 and d["count"] == 2 and d["shown"] == 2
    assert nt.queue_len(T, 1300) == 0


def test_burst_is_one_digest_ten_shown_count_exact_past_cap(sent):
    st = on()
    for i in range(250):
        nt.consider(T, st, sess(f"{i:024x}"), None, now=1000)
    assert nt.queue_len(T, 1000) == nt.QUEUE_CAP
    nt.flush(T, now=1000)
    assert len(sent["calls"]) == 3                                           # one per channel
    d = sent["calls"][0][1]
    assert d["count"] == 250 and d["shown"] == 10 and len(d["items"]) == 10
    assert "and 240 more in the last 5 minutes" in json.dumps(nt.slack_body(d))


def test_upgrade_in_one_window_is_one_entry_at_its_strongest(sent):
    st = on()
    nt.consider(T, st, sess(A), None, now=1000)
    nt.consider(T, st, sess(A, signals={"A12": 1.0}), "clear_agent", now=1001)
    nt.flush(T, now=1002)
    d = sent["calls"][0][1]
    assert d["count"] == 1 and d["items"][0]["trigger"] == "proven"


def test_messages_never_carry_address_cookie_signature_or_ua(sent):
    st = on()
    ind.save_settings(T, {"events_include_ip": True})
    nt.consider(T, st, sess(A, signals={"A12": 1.0}), None, now=1000)
    nt.consider_fleet(T, st, {"id": "fl_1", "size": 2, "networks": 2, "clients": [{"value": "Mozilla/5.0"}],
                              "members": [A], "pages": {"/x?ip=203.0.113.7": 1}}, now=1000)
    nt.flush(T, now=1000)
    d = sent["calls"][0][1]
    bodies = [json.dumps(nt.webhook_payload(d)), json.dumps(nt.slack_body(d)), *nt.email_parts(d)]
    for body in bodies:
        for s in SECRETS:
            assert s not in body, (s, body[:200])


def test_slack_and_email_escape_visitor_paths(env):
    st = on()
    nt.consider(T, st, sess(A, pages=["/<!channel>", "/<script>x</script>", "/<https://evil.example|go>"]),
                None, now=1)
    d = nt.digest(*nt._take_queue(T, 1), 300)
    slack = json.dumps(nt.slack_body(d))
    assert "<!channel>" not in slack and "&lt;!channel&gt;" in slack
    assert "evil.example" not in slack                                       # a host inside a path is cut
    _, _, body = nt.email_parts(d)
    assert "<script>" not in body and "&lt;script&gt;" in body


def test_formats(env):
    st = on()
    nt.consider(T, st, sess(A, signals={"A12": 1.0}), None, now=1)
    nt.consider(T, st, sess(B), None, now=1)
    nt.consider_fleet(T, st, {"id": "fl_1234567890ab", "size": 3}, now=1)
    d = nt.digest(*nt._take_queue(T, 1), 300)
    assert nt.headline(d) == "2 AI agents detected and 1 new fleet found, 1 caught by proof"
    subject, text, body = nt.email_parts(d)
    assert subject == "AI agent detected: 2 sessions, 1 new fleet (1 caught by proof)"
    assert "https://portal.example/tenant#page/agent-detection" in text and "Arial" in body
    sl = nt.slack_body(d)
    assert sl["text"] == nt.headline(d) and sl["blocks"][-1]["elements"][0]["url"].endswith("#page/agent-detection")
    for s in (subject, text, body, json.dumps(sl)):
        assert "—" not in s                                            # no em dashes in customer text
    assert nt.webhook_payload(d)["count"] == 3


def test_no_portal_link_without_a_base_url(env):
    env.delenv("SHIELD_PUBLIC_URL")
    assert nt.portal_url() == ""
    d = nt.sample_digest()
    assert not any(b["type"] == "actions" for b in nt.slack_body(d)["blocks"])
    env.setenv("SHIELD_PORTAL_BASE_URL", "https://admin.example/")
    assert nt.portal_url() == "https://admin.example/tenant#page/agent-detection"


def test_failing_channel_never_stops_others_retried_three_times(sent):
    st = on()
    sent["fail"]["slack"] = nt.NotifyError("Slack answered HTTP 410")
    nt.consider(T, st, sess(A), None, now=1000)
    assert nt.flush(T, now=1000)["sent"] == {"webhook": True, "slack": False, "email": True}
    assert nt.status(T)["slack"]["error"] == "Slack answered HTTP 410"
    assert nt.flush(T, now=1030)["sent"] == {"slack": False}                 # retry, nothing new
    assert nt.flush(T, now=1060)["sent"] == {"slack": False}                 # third attempt
    assert nt.flush(T, now=1090)["sent"] == {}                               # dropped
    assert nt.status(T)["slack"]["attempts"] == 3
    sent["fail"].clear()
    nt.consider(T, st, sess(B), None, now=1400)
    nt.flush(T, now=1400)
    assert nt.status(T)["slack"]["error"] == "" and nt.status(T)["slack"]["ok_at"] == 1400


def test_not_configured_is_not_retried(sent):
    st = on()
    sent["fail"]["email"] = nt.NotConfigured("Email isn't set up on this server")
    nt.consider(T, st, sess(A), None, now=1000)
    nt.flush(T, now=1000)
    assert nt.flush(T, now=1030)["sent"] == {}
    assert nt.status(T)["email"]["error"] == "Email isn't set up on this server"


def test_a_slow_or_crashing_channel_is_contained(sent, env):
    st = on()
    env.setattr(nt, "CHANNEL_TIMEOUT_S", 0.05)

    async def slow(tenant, st, d):
        await asyncio.sleep(1)

    async def crash(tenant, st, d):
        raise RuntimeError("boom")
    env.setitem(nt.SENDERS, "slack", slow)
    env.setitem(nt.SENDERS, "email", crash)
    nt.consider(T, st, sess(A), None, now=1000)
    assert nt.flush(T, now=1000)["sent"] == {"webhook": True, "slack": False, "email": False}
    assert nt.status(T)["slack"]["error"] == "slack timed out"
    assert nt.status(T)["email"]["error"] == "email failed (RuntimeError)"


def test_channel_switched_off_is_skipped(sent):
    st = on(channels={"webhook": False, "slack": {"url": SLACK, "enabled": False}, "email": {"to": ["s@acme.example"]}})
    nt.consider(T, st, sess(A), None, now=1000)
    assert nt.flush(T, now=1000)["sent"] == {"email": True}


def test_turning_off_clears_the_queue(sent):
    st = on()
    nt.consider(T, st, sess(A), None, now=1000)
    nt.save(T, {"enabled": False})
    assert nt.queue_len(T, 1000) == 0
    nt.save(T, {"enabled": True})
    assert nt.flush(T, now=1000)["sent"] == {}


def test_kill_switch_stops_delivery(sent, env):
    st = on()
    nt.consider(T, st, sess(A), None, now=1000)
    env.setenv(nt.KILL_ENV, "off")
    assert nt.flush(T, now=1000) == {"sent": {}, "count": 0}
    assert sent["calls"] == [] and nt.queue_len(T, 1000) == 1               # still waits, then expires


def test_fires_in_watch_mode_and_while_paused(sent):
    ind.save_settings(T, {"modes": {"shs": "monitor", "client": "monitor", "ip": "off"}})
    ind.set_json(T, "enforcement", {**ind.settings(T), "paused": True})
    st = on()
    nt.consider(T, st, sess(A), None, now=1000)
    assert nt.flush(T, now=1000)["sent"]["slack"] is True


# ── real senders, faked at the edge ──────────────────────────────────


def test_email_sender_uses_alerts_from_and_reports_not_set_up(env):
    st = on()
    env.delenv("RESEND_API_KEY", raising=False)
    assert nt.email_ready() is False
    assert nt.send_test(T, "email", st) == {"ok": False, "error": "Email isn't set up on this server"}
    env.setenv("RESEND_API_KEY", "re_test")
    env.setenv("SHIELD_SIGNUP_FROM", "signup@votal.example")
    env.setenv("SHIELD_ALERTS_FROM", "alerts@votal.example")
    got = []

    async def fake_send(to, subject, text, html, sender=""):
        got.append((to, subject, sender))
    env.setattr(email_resend, "send", fake_send)
    assert nt.send_test(T, "email", st) == {"ok": True, "error": ""}
    assert got == [("sec@acme.example", "Test: AI agent detected: 1 session (1 caught by proof)",
                    "alerts@votal.example")]


def test_slack_sender_posts_text_and_blocks_without_redirects(env):
    st = on()
    seen = {}

    class Resp:
        status_code = 200

    class Client:
        def __init__(self, **kw):
            seen["kw"] = kw

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, url, json=None):
            seen["url"], seen["json"] = url, json
            return Resp()
    import httpx
    env.setattr(httpx, "AsyncClient", Client)
    env.setattr("core.url_safety.validate_outbound_url", lambda url, **kw: url)
    assert nt.send_test(T, "slack", st) == {"ok": True, "error": ""}
    assert seen["url"] == SLACK and seen["kw"]["follow_redirects"] is False
    assert seen["json"]["text"].startswith("Test: ") and seen["json"]["blocks"]
    Resp.status_code = 404
    assert nt.send_test(T, "slack", st) == {"ok": False, "error": "Slack answered HTTP 404"}


def test_send_test_rejects_unknown_or_unset_channel_and_rate_limits(env):
    st = nt.save(T, {"enabled": True})
    assert nt.send_test(T, "pager", st)["ok"] is False
    assert nt.send_test(T, "slack", st) == {"ok": False, "error": "slack isn't set up or is turned off"}
    assert [nt.test_allowed(T, now=60.0) for _ in range(6)] == [True] * 5 + [False]
    assert nt.test_allowed(T, now=120.0) is True


class _FakeRedis:
    """Just the calls the notifier makes, to check the Redis path."""

    def __init__(self):
        self.kv, self.ttls = {}, {}

    def get(self, k):
        v = self.kv.get(k)
        return v.encode() if isinstance(v, str) else v

    def set(self, k, v, ex=None):
        self.kv[k] = v
        if ex:
            self.ttls[k] = ex

    def rpush(self, k, v):
        self.kv.setdefault(k, []).append(v.encode())

    def ltrim(self, k, a, b):
        lst = self.kv.get(k, [])
        self.kv[k] = lst[a:] if b == -1 else lst[a:b + 1]

    def llen(self, k):
        return len(self.kv.get(k, []))

    def lrange(self, k, a, b):
        return list(self.kv.get(k, []))

    def incr(self, k):
        self.kv[k] = int(self.kv.get(k) or 0) + 1
        return self.kv[k]

    def expire(self, k, s):
        self.ttls[k] = s

    def ttl(self, k):
        return self.ttls.get(k, -1)

    def delete(self, *ks):
        for k in ks:
            self.kv.pop(k, None)

    def pipeline(self):
        r, calls = self, []

        class P:
            def __getattr__(self, name):
                return lambda *a, **kw: calls.append((name, a, kw))

            def execute(self):
                return [getattr(r, n)(*a, **kw) for n, a, kw in calls]
        return P()


def test_redis_shape_roundtrip(env):
    """The same queue, cap, count and marks over a Redis client."""
    r = _FakeRedis()
    env.setattr(ts, "_get_redis", lambda: r)
    st = on()
    assert nt.consider(T, st, sess(A), None, now=1000) == "clear_agent"
    assert nt.consider(T, st, sess(A), None, now=1001) is None
    assert r.ttl(f"agd:{T}:ntf:{A}") == nt.SEEN_TTL_S and r.ttl(f"agd:{T}:notify_queue") == nt.QUEUE_TTL_S
    for i in range(nt.QUEUE_CAP + 5):
        nt.consider(T, st, sess(f"{i:024x}"), None, now=1002)
    assert nt.queue_len(T, 1002) == nt.QUEUE_CAP
    items, count = nt._take_queue(T, 1003)
    assert count == nt.QUEUE_CAP + 6 and len(items) == nt.QUEUE_CAP and nt.queue_len(T, 1003) == 0


class _UpstashLikePipeline:
    """The upstash_redis shape: exec() runs the queued commands; execute(command)
    only queues one, so calling it with no argument raises TypeError."""

    def __init__(self, r):
        self.r, self.calls = r, []

    def __getattr__(self, name):
        return lambda *a, **kw: self.calls.append((name, a, kw))

    def execute(self, command):
        raise AssertionError("not a way to run the pipeline")

    def exec(self):
        return [getattr(self.r, n)(*a, **kw) for n, a, kw in self.calls]


def test_upstash_pipeline_is_run_with_exec(env, sent):
    """Live on 2026-12-18 the worker logged `notify step failed: TypeError`
    every cycle: the queue was taken with pipe.execute(), which upstash only
    uses to queue a command. The digest must go out over the upstash client."""
    r = _FakeRedis()
    r.pipeline = lambda: _UpstashLikePipeline(r)
    env.setattr(ts, "_get_redis", lambda: r)
    st = on()
    nt.consider(T, st, sess(A, signals={"A12": 1.0}), None, now=1000)
    out = nt.flush(T, now=1000)
    assert out["count"] == 1 and out["sent"] == {"webhook": True, "slack": True, "email": True}
    assert nt.queue_len(T, 1000) == 0


def test_a_test_send_updates_the_channel_status(sent):
    st = on()
    assert nt.status(T) == {}
    assert nt.send_test(T, "email", st)["ok"] is True
    assert nt.status(T)["email"]["ok_at"] > 0 and nt.status(T)["email"]["error"] == ""
    sent["fail"]["slack"] = nt.NotifyError("Slack answered HTTP 404")
    assert nt.send_test(T, "slack", st) == {"ok": False, "error": "Slack answered HTTP 404"}
    assert nt.status(T)["slack"]["error"] == "Slack answered HTTP 404"
    assert nt._state(T)["pending"] == {}                                    # a test is never retried
