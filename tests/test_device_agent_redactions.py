"""Device agent 0.14.0: ask to keep values the agent masked.

docs/specs/redaction-exception-requests.md, task 2. Unit tests for the keep
hook in icap.rules.redact and for votal_device_agent.redactions, then the
agent against the real Shield app: a masked email is asked for on the
loopback page, approved in review, and kept on the next send while another
address is still masked.
"""
import copy
import time
from unittest.mock import patch

import pytest

from icap.rules import compile_bundle, redact
from tests.test_device_agent import LAPTOP, SK, engine_for, make_policy, pub  # noqa: F401
from tests.test_device_agent import shield, shield_app  # noqa: F401  (fixtures)
from tests.test_device_agent_exceptions import _page
from votal_device_agent import notify
from votal_device_agent import redactions as vred

EMAIL = {"id": "email-mask", "regex": r"[\w.+-]+@[\w-]+\.[\w.]+", "action": "redact",
         "severity": "medium", "replacement": "<email redacted by Shield>"}
DEST = "claude.ai"
PROMPT = "email the briefing to ana@votal.ai and raj@votal.ai"


def _bundle(*rules, detectors=None):
    return compile_bundle({"rules": list(rules), "blocklists": [],
                           **({"detectors": detectors} if detectors else {})}, keep_redact=True)


# ── icap.rules.redact: keep and found ────────────────────────────────

def test_redact_without_keep_is_unchanged():
    b = _bundle(EMAIL)
    assert redact(b, PROMPT) == redact(b, PROMPT, keep=None, found=None)
    out, hits = redact(b, PROMPT)
    assert out.count("<email redacted by Shield>") == 2 and [h.rule_id for h in hits] == ["email-mask"]


def test_keep_leaves_one_match_and_found_lists_the_masked():
    found = []
    out, hits = redact(_bundle(EMAIL), PROMPT, keep=lambda r, v: v == "ana@votal.ai", found=found)
    assert "ana@votal.ai" in out and "raj@votal.ai" not in out
    assert [h.rule_id for h in hits] == ["email-mask"] and found == [("email-mask", "raj@votal.ai")]


def test_a_rule_whose_every_match_is_kept_is_not_a_hit():
    out, hits = redact(_bundle(EMAIL), PROMPT, keep=lambda r, v: True)
    assert out == PROMPT and hits == []


def test_replacement_backrefs_still_expand_with_keep():
    rule = {**EMAIL, "regex": r"([\w.+-]+)@([\w-]+\.[\w.]+)", "replacement": r"***@\2"}
    out, _h = redact(_bundle(rule), "to ana@votal.ai", keep=lambda r, v: False)
    assert out == "to ***@votal.ai"


def test_detector_matches_can_be_kept():
    iban = "DE89370400440532013000"
    b = _bundle(detectors={"schema": 1, "decode": True, "ignore_test_values": False,
                           "items": [{"id": "iban", "action": "redact", "severity": "high"}]})
    assert b.detector_ids("redact") == ("iban",)
    found = []
    out, hits = redact(b, f"pay {iban}", keep=lambda r, v: r == "builtin:iban", found=found)
    assert iban in out and hits == [] and found == []
    out, hits = redact(b, f"pay {iban}", found=found)
    assert iban not in out and found and found[0][0] == "builtin:iban"


# ── votal_device_agent.redactions ────────────────────────────────────

class FakeShield:
    """http() answers like Shield's redaction routes; `calls` records them."""

    url = "https://shield.test/guardrails/input"

    def __init__(self):
        self.calls, self.allows, self.salt, self.version = [], [], "ab" * 32, 1
        self.mode = "ok"
        self.status = {}

    def key(self):
        return "vdk_" + "t" * 43

    def device_id(self):
        return "dev_1"

    def clear_caches(self):
        pass

    def http(self, method, url, headers, body, timeout):
        import json
        self.calls.append((method, url.split("shield.test", 1)[1]))
        if self.mode == "down":
            raise OSError("down")
        if url.endswith("/redaction-allows"):
            if self.mode == "off":
                return 404, b"{}"
            if headers.get("If-None-Match") == f'"{self.version}"':
                return 304, b""
            return 200, json.dumps({"version": self.version, "salt": self.salt,
                                    "refresh_s": 900, "allows": self.allows}).encode()
        if url.endswith("/redaction") and method == "POST":
            self.body = json.loads(body)
            return 201, json.dumps({"request_id": "pex_" + "1" * 20, "status": "pending"}).encode()
        if "/v1/shield/exceptions/pex_" in url:
            return 200, json.dumps(self.status).encode()
        return 404, b"{}"


def _red(policy=None, clock=None):
    shield = FakeShield()
    pol = {"redaction_requests": {"enabled": True, "notify": True, "non_appealable_rules": []}}
    if policy is not None:
        pol = policy
    r = vred.Redactions(shield, policy=lambda: pol, clock=clock or time.time,
                        base_url="https://shield.test")
    return r, shield


def _hash(salt, rule, value):
    return vred.value_hash(salt, rule, value)


def test_off_means_no_keeper_no_note_no_fetch():
    r, shield = _red(policy={})
    assert r.keeper(DEST) is None
    assert r.note(DEST, "x", [("email-mask", "a@b.io")]) == (None, False)
    assert r.poll_once() == 0 and shield.calls == []


def test_value_allow_keeps_only_that_value_at_that_app():
    r, shield = _red()
    shield.allows = [{"id": "rxa_1", "scope": "value", "rule_ids": ["email-mask"],
                      "destination": DEST, "hashes": [_hash(shield.salt, "email-mask", "ana@votal.ai")],
                      "expires_at": None}]
    assert r.refresh(force=True)
    keep = r.keeper(DEST)
    assert keep("email-mask", " ana@votal.ai ") and not keep("email-mask", "raj@votal.ai")
    assert not keep("phone-mask", "ana@votal.ai")
    assert r.keeper("chatgpt.com") is None


def test_rule_allow_keeps_every_match_of_that_rule():
    r, shield = _red()
    shield.allows = [{"id": "rxa_2", "scope": "rule", "rule_ids": ["email-mask"],
                      "destination": DEST, "hashes": [], "expires_at": None}]
    r.refresh(force=True)
    keep = r.keeper(DEST)
    assert keep("email-mask", "anyone@x.io") and not keep("card", "4111")


def test_an_expired_allow_is_not_used_without_a_fetch():
    now = [1000.0]
    r, shield = _red(clock=lambda: now[0])
    shield.allows = [{"id": "rxa_3", "scope": "rule", "rule_ids": ["email-mask"],
                      "destination": DEST, "hashes": [], "expires_at": 2000}]
    r.refresh(force=True)
    assert r.keeper(DEST) is not None
    now[0] = 2001.0
    assert r.keeper(DEST) is None


def test_a_failed_fetch_keeps_the_last_list_and_never_fetched_keeps_nothing():
    r, shield = _red()
    shield.mode = "down"
    assert not r.refresh(force=True) and r.keeper(DEST) is None       # fails closed: masks
    shield.mode = "ok"
    shield.allows = [{"id": "rxa_4", "scope": "rule", "rule_ids": ["email-mask"],
                      "destination": DEST, "hashes": [], "expires_at": None}]
    r.refresh(force=True)
    shield.mode = "down"
    r.refresh(force=True)
    assert r.keeper(DEST)("email-mask", "a@b.io")


def test_etag_304_and_turned_off_on_shield():
    r, shield = _red()
    shield.allows = [{"id": "rxa_5", "scope": "rule", "rule_ids": ["email-mask"],
                      "destination": DEST, "hashes": [], "expires_at": None}]
    assert r.refresh(force=True)
    assert not r.refresh(force=True)                                   # 304
    shield.mode = "off"
    assert r.refresh(force=True) and r.keeper(DEST) is None


def test_fetch_waits_for_its_period():
    now = [1000.0]
    r, shield = _red(clock=lambda: now[0])
    r.refresh()
    n = len(shield.calls)
    r.refresh()
    assert len(shield.calls) == n
    now[0] += 901
    r.refresh()
    assert len(shield.calls) == n + 1


def test_note_dedupes_caps_and_skips_non_appealable_rules():
    pol = {"redaction_requests": {"enabled": True, "notify": True,
                                  "non_appealable_rules": ["card"]}}
    r, _s = _red(policy=pol)
    found = [("email-mask", "a@x.io"), ("email-mask", "a@x.io"), ("card", "4111")] + \
            [("email-mask", f"p{i}@x.io") for i in range(30)]
    token, notify_now = r.note(DEST, "masked " * 1000, found)
    kept = r.get(token)
    assert len(kept.values) == vred.VALUES_MAX and ("card", "4111") not in kept.values
    assert kept.values[0] == ("email-mask", "a@x.io") and len(kept.masked) == vred.MASKED_MAX
    assert notify_now is True
    # The same values again: the same entry, and no second notification.
    again, notify_again = r.note(DEST, "masked", found)
    assert again == token and notify_again is False
    assert r.note(DEST, "x", [("card", "4111")]) == (None, False)


def test_notifications_are_throttled_per_rule_and_app():
    now = [1000.0]
    r, _s = _red(clock=lambda: now[0])
    assert r.note(DEST, "x", [("email-mask", "a@x.io")])[1] is True
    assert r.note(DEST, "x", [("email-mask", "b@x.io")])[1] is False
    assert r.note("chatgpt.com", "x", [("email-mask", "b@x.io")])[1] is True
    now[0] += vred.NOTIFY_EVERY_S
    assert r.note(DEST, "x", [("email-mask", "c@x.io")])[1] is True
    pol = {"redaction_requests": {"enabled": True, "notify": False}}
    r2, _s = _red(policy=pol)
    token, n = r2.note(DEST, "x", [("email-mask", "a@x.io")])
    assert token and n is False


def test_submit_sends_only_the_ticked_values():
    r, shield = _red()
    token, _n = r.note(DEST, "to <email redacted by Shield>",
                       [("email-mask", "ana@votal.ai"), ("email-mask", "raj@votal.ai")])
    assert r.submit(token, [], "team list")[0] is False
    assert r.submit(token, [1], "x")[0] is False
    ok, why = r.submit(token, [1, 1, 7], "team list for the routine")
    assert ok, why
    assert shield.body["values"] == [{"rule_id": "email-mask", "value": "raj@votal.ai"}]
    assert shield.body["destination"] == DEST and shield.body["masked_prompt"].startswith("to <email")
    assert r.get(token).status == "pending"


def test_an_approved_once_keeps_the_values_for_one_send_then_a_minute():
    now = [1000.0]
    r, shield = _red(clock=lambda: now[0])
    token, _n = r.note(DEST, "x", [("email-mask", "ana@votal.ai")])
    r.submit(token, [0], "team list")
    shield.status = {"status": "approved", "kind": "redaction", "scope": "once",
                     "rule_ids": ["email-mask"],
                     "hashes": [_hash(shield.salt, "email-mask", "ana@votal.ai")]}
    assert r.poll_once() == 1
    keep = r.keeper(DEST)
    assert keep("email-mask", "ana@votal.ai")          # the first use starts the minute
    now[0] += 30
    assert r.keeper(DEST)("email-mask", "ana@votal.ai")   # the other path, same send
    now[0] += vred.RELEASED_TTL_S
    assert r.keeper(DEST) is None


# ── the engine ───────────────────────────────────────────────────────

def _engine(red=None, policy_extra=None):
    from tests.test_device_agent import FakeShieldModel
    pol = make_policy()
    pol["rules"] = pol["rules"] + [copy.deepcopy(EMAIL)]
    pol.update(policy_extra or {})
    e = engine_for(pol, FakeShieldModel())
    e.exception_base = "http://127.0.0.1:47823"
    if red is not None:
        e.redactions = red
    return e


def test_engine_off_is_as_before():
    plain = _engine()
    r, _s = _red(policy={})
    off = _engine(red=r)
    a, b = plain.check(PROMPT, DEST, source="extension"), off.check(PROMPT, DEST, source="extension")
    assert (a.action, a.text, a.notice) == (b.action, b.text, b.notice)
    assert b.redaction_token is None and "redaction_token" not in b.public()


def test_engine_offers_a_link_and_keeps_approved_values():
    r, shield = _red()
    e = _engine(red=r, policy_extra={"redaction_requests": {"enabled": True, "notify": True}})
    r.policy = lambda: e.policy
    d = e.check(PROMPT, DEST, source="extension")
    assert d.action == "redact" and d.redaction_token
    assert f"ask at http://127.0.0.1:47823/redacted/{d.redaction_token}" in d.notice
    assert d.public()["redaction_token"] == d.redaction_token
    shield.allows = [{"id": "rxa_6", "scope": "value", "rule_ids": ["email-mask"],
                      "destination": DEST, "hashes": [_hash(shield.salt, "email-mask", "ana@votal.ai")],
                      "expires_at": None}]
    r.refresh(force=True)
    d = e.check(PROMPT, DEST, source="extension")
    assert d.action == "redact" and "ana@votal.ai" in d.text and "raj@votal.ai" not in d.text
    assert d.kept == ["email-mask"]
    d = e.check("send to ana@votal.ai", DEST, source="extension")
    assert d.action == "allow" and d.kept == ["email-mask"]


def test_the_proxy_rewrite_keeps_the_same_values():
    from votal_device_agent.capture import rewrite_body
    r, shield = _red()
    e = _engine(red=r, policy_extra={"redaction_requests": {"enabled": True}})
    r.policy = lambda: e.policy
    shield.allows = [{"id": "rxa_7", "scope": "value", "rule_ids": ["email-mask"],
                      "destination": DEST, "hashes": [_hash(shield.salt, "email-mask", "ana@votal.ai")],
                      "expires_at": None}]
    r.refresh(force=True)
    body = b'{"prompt": "email ana@votal.ai and raj@votal.ai"}'
    out = rewrite_body(e, body, "", "", "application/json", host=DEST).decode()
    assert "ana@votal.ai" in out and "raj@votal.ai" not in out
    other = rewrite_body(e, body, "", "", "application/json", host="chatgpt.com").decode()
    assert "ana@votal.ai" not in other


def test_notification_for_a_desktop_app_redaction():
    r, _s = _red()
    e = _engine(red=r, policy_extra={"redaction_requests": {"enabled": True, "notify": True}})
    r.policy = lambda: e.policy
    d = e.check(PROMPT, DEST, source="proxy", last_user=PROMPT)
    assert d.action == "redact" and notify.wants("blocks", d)
    title, body = notify.text(d)
    assert title == "Votal: values masked in your message to Claude"
    assert body.endswith("To keep some of them, open 127.0.0.1:47823/redacted")
    again = e.check(PROMPT + " again", DEST, source="proxy", last_user=PROMPT + " again")
    assert not notify.wants("blocks", again)                    # throttled
    ext = e.check("to zed@x.io", DEST, source="extension")
    assert not notify.wants("all", ext)                         # the banner says it
    assert not notify.wants("off", d)


def test_the_audit_record_says_what_was_kept_not_the_values(tmp_path):
    from votal_device_agent.audit import AuditLog, to_event
    r, shield = _red()
    e = _engine(red=r, policy_extra={"redaction_requests": {"enabled": True}})
    e.audit = AuditLog(tmp_path / "audit", device_id="dev_1")
    r.policy = lambda: e.policy
    shield.allows = [{"id": "rxa_8", "scope": "rule", "rule_ids": ["email-mask"],
                      "destination": DEST, "hashes": [], "expires_at": None}]
    r.refresh(force=True)
    e.check(PROMPT, DEST, source="extension")
    rec = list(e.audit.records())[-1]
    ev = to_event(rec)
    assert ev["detail"]["kept"] == ["email-mask"] and "ana@votal.ai" not in str(ev)


# ── end to end: the agent against Shield ─────────────────────────────

@pytest.fixture
def world(tmp_path, shield):
    from votal_device_agent import sync as vsync
    from votal_device_agent.agent import Agent
    from votal_device_agent.local_api import LocalApi
    from core import redaction_exceptions as rx
    rx._mem_h.clear()
    rx._mem_kv.clear()
    bundle = {"rules": [copy.deepcopy(EMAIL)], "blocklists": [], "version": "e2e"}
    with patch("api.routes_edge._build_bundle", lambda tenant_id: bundle):
        shield.put("/v1/tenant/me/dlp-policy", json={"fleet_modes": {"sales": "enforce"}})
        assert shield.put("/v1/tenant/me/exceptions/settings",
                          json={"redactions": {"enabled": True}}).status_code == 200
        token = shield.post("/v1/tenant/me/devices/enrollment-tokens",
                            json={"fleet": "sales"}).json()["enrollment_token"]
        cfg = vsync.AgentConfig(shield_url="https://shield.test", tenant_id=shield.tenant_id,
                                fleet="sales", pinned_public_key=pub(SK),
                                state_dir=str(tmp_path / "agent"))

        def shield_http(method, url, headers, body, timeout):
            if url.endswith("/guardrails/input"):
                import json
                return 200, json.dumps({"safe": True, "action": "pass",
                                        "guardrail_results": []}).encode()
            status, _h, raw = shield.http(method, url, headers, body)
            return status, raw

        agent = Agent(cfg, http=shield.http, shield_http=shield_http)
        agent.enroll_if_needed(token, LAPTOP)
        agent.sync_once()
        api = LocalApi(agent, secret="s" * 43, port=0)
        port = api.start()
        agent.engine.exception_base = f"http://127.0.0.1:{port}"
        agent.port = port
        yield agent
        api.stop()


def test_end_to_end_ask_approve_keep(world, shield):
    agent = world
    d = agent.engine.check(PROMPT, DEST, source="extension")
    assert d.action == "redact" and d.redaction_token
    status, page, _h = _page(agent.port, "GET", f"/redacted/{d.redaction_token}")
    assert status == 200 and "ana@votal.ai" in page and "raj@votal.ai" in page
    status, listing, _h = _page(agent.port, "GET", "/redacted")
    assert status == 200 and d.redaction_token in listing
    # A page from another origin cannot submit.
    assert _page(agent.port, "POST", f"/redacted/{d.redaction_token}",
                 {"v": "0", "reason": "team"}, {"Origin": "https://evil.example"})[0] == 403
    status, page, _h = _page(agent.port, "POST", f"/redacted/{d.redaction_token}",
                             {"v": "0", "reason": "my team's address for the briefing"},
                             {"Origin": f"http://127.0.0.1:{agent.port}"})
    assert status == 200 and "Sent for review" in page

    [req] = shield.get("/v1/tenant/me/exceptions", params={"kind": "redaction"}).json()["requests"]
    detail = shield.get(f"/v1/tenant/me/exceptions/{req['request_id']}").json()
    assert [v["value"] for v in detail["redaction"]["values"]] == ["ana@votal.ai"]
    assert detail["user_id"].startswith("device:")
    r = shield.post(f"/v1/tenant/me/exceptions/{req['request_id']}/approve",
                    json={"reason": "team address", "always": {"scope": "value"}})
    assert r.status_code == 200, r.text

    agent.redactions.poll_once()
    d = agent.engine.check(PROMPT + " and zed@other.io", DEST, source="extension")
    assert d.action == "redact" and "ana@votal.ai" in d.text
    assert "raj@votal.ai" not in d.text and "zed@other.io" not in d.text
    assert d.kept == ["email-mask"]
    # Another AI app is not covered.
    other = agent.engine.check(PROMPT, "chatgpt.com", source="extension")
    assert "ana@votal.ai" not in (other.text or "")
