"""Exception requests by identity, task 4: who may ask, what the record keeps,
the rule index and the approver email
(docs/specs/identity-ai-access-exceptions.md §3.3, §4.3)."""
from __future__ import annotations

import asyncio
import json

import pytest

from api import routes_device_dlp as rdd
from core import exception_approvers as xa
from core import prompt_exceptions as pe
from tests.test_device_agent import shield, shield_app  # noqa: F401  (fixtures)
from tests.test_device_agent_exceptions import scripted  # noqa: F401  (fixture)
from tests.test_device_user_identity import _beat, _enroll
from tests.test_identity_guard_path import CFO, JDOE, KB, OPS, PS, _clean, kw, org  # noqa: F401

SETTINGS = "/v1/tenant/me/exceptions/settings"
ASK = "https://s/v1/shield/exceptions"
PROMPT = "please summarise these CREDS for me"


@pytest.fixture(autouse=True)
def _memo():
    rdd._people_memo.clear()
    yield


def _rules(shield, *, finance=None, cfo=None):
    for rid, words, action, exc in (("finance", ["perplexity"], "block", finance),
                                    ("cfo", ["board"], "warn", cfo)):
        body = {"assigned_only": True, "match": {}, "input_guardrails": {KB: kw(words, action)}}
        if exc is not None:
            body["exceptions"] = exc
        r = shield.put(f"{PS}/rules/{rid}", json=body)
        assert r.status_code == 200, r.text


@pytest.fixture
def lap(org, scripted):
    dev = _enroll(org)
    assert _beat(org, dev, {"console": JDOE, "sessions": [{**CFO, "type": "remote", "state": "active"}]}) == 204
    return dev


def _ask(shield, dev, user=None, prompt=PROMPT):
    h = {"X-API-Key": dev["api_key"], "Content-Type": "application/json",
         "X-Shield-Destination": "chatgpt.com"}
    if user:
        h["X-Shield-User"] = user["key"]
    status, _h, raw = shield.http("POST", ASK, h, json.dumps(
        {"prompt": prompt, "destination": "chatgpt.com", "reason": "a customer asked"}).encode())
    return status, json.loads(raw or b"{}")


def _tenant_on(shield, on=True):
    assert shield.put(SETTINGS, json={"enabled": on}).status_code == 200


def test_a_person_with_requests_off_is_refused(org, lap):
    _rules(org, finance={"requests": "off"})
    _tenant_on(org)
    status, body = _ask(org, lap, JDOE)
    assert status == 404 and body["detail"]["error"] == "exceptions_disabled"
    assert "your account" in body["detail"]["message"]


def test_a_person_with_requests_on_may_ask_while_the_tenant_is_off(org, lap):
    _rules(org, finance={"requests": "off"}, cfo={"requests": "on"})
    status, body = _ask(org, lap, CFO)
    assert status == 201, body
    rec = pe.get(org.tenant_id, body["request_id"])
    assert rec["user_key"] == CFO["key"]
    assert set(rec["rules"]) == {"fleet", "finance", "cfo"}
    assert rec["chain_tag"].endswith("user:cfo") and "@" not in json.dumps(
        {k: rec[k] for k in ("user_key", "rules", "chain_tag")})
    # ...and somebody without a setting keeps the tenant's switch (off).
    status, body = _ask(org, lap, None)
    assert status == 404 and "this tenant" in body["detail"]["message"]


def test_a_user_the_laptop_never_reported_is_nobody(org, lap):
    _rules(org, finance={"requests": "off"})
    _tenant_on(org)
    status, body = _ask(org, lap, OPS)            # not this laptop's user: ignored
    assert status == 201, body
    rec = pe.get(org.tenant_id, body["request_id"])
    assert "user_key" not in rec and rec["rules"] == ["fleet"]


def test_non_appealable_adds_to_the_tenants(org, lap):
    _rules(org, cfo={"requests": "on", "non_appealable": ["custom_policy_input"]})
    _tenant_on(org)
    status, body = _ask(org, lap, CFO)
    assert status == 403 and body["detail"]["error"] == "not_appealable"


def test_the_rule_index_follows_the_request(org, lap):
    _rules(org, cfo={"requests": "on"})
    _tenant_on(org)
    _status, body = _ask(org, lap, CFO)
    rid = body["request_id"]
    key = pe.rule_key(org.tenant_id, "cfo")
    assert rid in pe._zrange(key, float("-inf"), float("inf"), 10, False)
    r = org.post(f"/v1/tenant/me/exceptions/{rid}/deny", json={"reason": "no"})
    assert r.status_code == 200, r.text
    assert rid not in pe._zrange(key, float("-inf"), float("inf"), 10, False)


def test_the_approvers_are_told_in_the_background(org, lap, monkeypatch):
    told = []

    async def notify(tenant_id, rules):
        told.append((tenant_id, list(rules)))
        return 0
    monkeypatch.setattr(xa, "notify_approvers", notify)
    _rules(org, cfo={"requests": "on"})
    _tenant_on(org)
    assert _ask(org, lap, CFO)[0] == 201
    assert told and told[0][0] == org.tenant_id and "cfo" in told[0][1]


def test_identity_off_is_todays_behaviour(org, lap, monkeypatch):
    _rules(org, finance={"requests": "off"})
    _tenant_on(org)
    monkeypatch.setenv("SHIELD_IDENTITY_APP_ACCESS", "off")
    status, body = _ask(org, lap, JDOE)
    assert status == 201
    assert "rules" not in pe.get(org.tenant_id, body["request_id"])


# ── the approver email ───────────────────────────────────────────────


def test_one_email_per_rule_per_15_minutes_and_no_content(org, monkeypatch):
    from core import email_resend
    from storage import signup_store
    signup_store.add_member(org.tenant_id, "lead@example.com", "viewer")
    _rules(org, cfo={"requests": "on", "approvers": ["lead@example.com"]})
    monkeypatch.setenv("RESEND_API_KEY", "re_test_placeholder")
    monkeypatch.setenv("SHIELD_ALERTS_FROM", "alerts@example.com")
    sent = []

    async def send(to, subject, text, html, sender=""):
        sent.append((to, subject, text, html, sender))
    monkeypatch.setattr(email_resend, "send", send)
    assert asyncio.run(xa.notify_approvers(org.tenant_id, ["fleet", "cfo"])) == 1
    assert asyncio.run(xa.notify_approvers(org.tenant_id, ["cfo"])) == 0      # throttled
    to, subject, text, html, sender = sent[0]
    assert to == "lead@example.com" and sender == "alerts@example.com" and "cfo" in subject
    for word in ("CREDS", "customer", "jdoe", "S-1-5"):
        assert word not in text + html


def test_no_email_when_off_or_not_configured(org, monkeypatch):
    from storage import signup_store
    signup_store.add_member(org.tenant_id, "lead@example.com", "viewer")
    _rules(org, cfo={"requests": "on", "approvers": ["lead@example.com"]})
    monkeypatch.delenv("RESEND_API_KEY", raising=False)
    assert asyncio.run(xa.notify_approvers(org.tenant_id, ["cfo"])) == 0
    monkeypatch.setenv("RESEND_API_KEY", "re_test_placeholder")
    monkeypatch.setenv("SHIELD_ALERTS_FROM", "alerts@example.com")
    monkeypatch.setenv("SHIELD_EXCEPTION_APPROVER_EMAIL", "off")
    assert asyncio.run(xa.notify_approvers(org.tenant_id, ["cfo"])) == 0


def test_person_settings_marks_an_explicit_setting(org, lap):
    _rules(org, cfo={"requests": "on"})
    base = pe.get_settings(org.tenant_id)
    got, ident = xa.person_settings(org.tenant_id, lap["device_id"], CFO["key"], base)
    assert got["enabled"] is True and ident["requests_set"] is True
    got, ident = xa.person_settings(org.tenant_id, lap["device_id"], JDOE["key"], base)
    assert got["enabled"] is base["enabled"] and ident["requests_set"] is False
    assert xa.person_settings(org.tenant_id, "", JDOE["key"], base) == (base, None)


def test_two_people_on_one_laptop_get_their_own_requests(org, lap):
    _rules(org, cfo={"requests": "on"})
    _tenant_on(org)
    s1, first = _ask(org, lap, JDOE)
    s2, second = _ask(org, lap, CFO)
    assert (s1, s2) == (201, 201) and first["request_id"] != second["request_id"]
    s3, again = _ask(org, lap, CFO)                 # the same person asking again: the same request
    assert s3 == 200 and again["request_id"] == second["request_id"]
