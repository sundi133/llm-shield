"""Agent 0.20.0: AI apps and exception requests per signed-in user
(docs/specs/identity-ai-access-exceptions.md §4.2, task 3)."""
from __future__ import annotations

import json

import pytest

from api import routes_device_dlp as rdd
from tests.test_device_agent import LAPTOP, SK, pub, shield, shield_app  # noqa: F401  (fixtures)
from tests.test_identity_guard_path import CFO, JDOE, _clean, org  # noqa: F401  (fixtures)
from tests.test_identity_people_set import _sections
from votal_device_agent import identity as idn
from votal_device_agent.engine import Engine
from votal_device_agent.people import People
from votal_device_agent.trust import Trust

DEEPSEEK = "chat.deepseek.com"


class Who:
    def __init__(self, who):
        self.who = who

    def console(self):
        return dict(self.who) if self.who else None

    def sessions(self):
        return []


@pytest.fixture(autouse=True)
def _memo():
    rdd._people_memo.clear()
    yield
    rdd._people_memo.clear()


def _agent(tmp_path, shield, who):
    from votal_device_agent import sync as vsync
    from votal_device_agent.agent import Agent
    pol = shield.get("/v1/tenant/me/dlp-policy").json()["policy"]
    pol["fleet_modes"] = {"sales": "enforce"}
    pol["privacy"] = {**pol.get("privacy", {}), "capture_user": True}
    assert shield.put("/v1/tenant/me/dlp-policy", json=pol).status_code == 200
    token = shield.post("/v1/tenant/me/devices/enrollment-tokens",
                        json={"fleet": "sales"}).json()["enrollment_token"]
    cfg = vsync.AgentConfig(shield_url="https://shield.test", tenant_id=shield.tenant_id,
                            fleet="sales", pinned_public_key=pub(SK),
                            state_dir=str(tmp_path / "agent"))

    def shield_http(method, url, headers, body, timeout):
        status, _h, raw = shield.http(method, url, headers, body)
        return status, raw
    agent = Agent(cfg, http=shield.http, shield_http=shield_http,
                  identity=idn.IdentityReader(Who(who)))
    agent.enroll_if_needed(token, LAPTOP)
    agent.sync_once()                  # the bundle, with capture_user
    agent.refresh_identity()
    agent.sync_once()                  # the heartbeat names the user, then the people set
    return agent


@pytest.fixture
def lap(tmp_path, org):
    _sections(org)
    return _agent(tmp_path, org, JDOE)


# ── end to end ───────────────────────────────────────────────────────


def test_finance_is_refused_deepseek_and_offered_no_exceptions(lap):
    e = lap.engine
    assert lap.people.entry(JDOE["key"]) is not None
    assert e.block_reason(DEEPSEEK) == "blocked"
    assert "for your account" in e.blocked_notice(DEEPSEEK)
    assert e.scope_of()["rule"] == "identity"
    assert lap.exceptions.enabled() is False
    answer = {"decision": "block", "reason": "Blocked by Votal Shield: secrets"}
    lap.engine.exception_base = "http://127.0.0.1:47823"
    assert lap._offer_hook_exception(answer, "claude-code", "a prompt") == answer
    blocked, _approved, _denied = lap.pac_hosts()
    assert any(h.endswith("deepseek.com") for h in blocked)


def test_a_user_switch_fetches_after_the_heartbeat_and_the_cfo_may_use_it(lap):
    lap.identity.impl.who = CFO
    lap._user_beat_at = -1e9
    lap.refresh_identity()
    assert lap.people.entry(CFO["key"]) is not None
    assert lap.engine.block_reason(DEEPSEEK) is None
    assert lap.exceptions.enabled() is True
    answer = {"decision": "block", "reason": "Blocked by Votal Shield: secrets"}
    lap.engine.exception_base = "http://127.0.0.1:47823"
    assert "Ask for an exception" in lap._offer_hook_exception(answer, "claude-code", "p")["reason"]


def test_nobody_signed_in_is_the_fleet(lap):
    lap.identity.clear()
    assert lap.current_user_key() is None
    assert lap.engine.block_reason(DEEPSEEK) is None


def test_the_fleet_set_when_shield_says_204(lap, monkeypatch):
    monkeypatch.setenv("SHIELD_IDENTITY_APP_ACCESS", "off")
    assert lap.refresh_people() == "off"
    assert lap.people.users() == {} and lap.engine.block_reason(DEEPSEEK) is None
    assert not (lap.people.path).exists()


def test_offline_keeps_the_last_good_copy(lap):
    def down(*a, **k):
        raise OSError("offline")
    lap.http = down
    assert lap.refresh_people().startswith("refused")
    assert lap.engine.block_reason(DEEPSEEK) == "blocked"


def test_a_tampered_file_is_refused_and_a_restart_gets_the_fleet(lap):
    signed = json.loads(lap.people.path.read_text())
    signed["policy"]["users"][JDOE["key"]]["ai_access"]["blocked"] = []
    lap.people.path.write_text(json.dumps(signed))
    lap.people.load(lap.creds.device_id)
    assert lap.engine.block_reason(DEEPSEEK) == "blocked"          # the last good copy in memory
    fresh = People(lap.store)
    fresh.load(lap.creds.device_id)
    assert fresh.users() == {} and "refused" in fresh.last


def test_another_devices_set_is_refused(lap):
    signed = json.loads(lap.people.path.read_text())
    from votal_device_agent._deps import BundleError
    with pytest.raises(BundleError):
        lap.people.check(signed, "dev_someone_else")


def test_an_expired_set_is_the_fleet(lap, monkeypatch):
    exp = json.loads(lap.people.path.read_text())["header"]["expires_at"]
    monkeypatch.setattr(lap.store, "now", lambda: exp + 1)
    assert lap.engine.block_reason(DEEPSEEK) is None


def test_the_block_is_recorded_with_its_policy_scope(lap):
    from votal_device_agent.audit import to_event
    lap.engine.note(DEEPSEEK, "block", "x", policy_scope=lap.engine.scope_of())
    rec = list(lap.audit.records())[-1]
    assert rec["policy_scope"]["rule"] == "identity"
    assert to_event(rec)["detail"]["policy_scope"] == rec["policy_scope"]
    lap.engine.note("other.example", "monitor", "pinned")
    assert "policy_scope" not in list(lap.audit.records())[-1]


# ── units ────────────────────────────────────────────────────────────


class FakePeople:
    def __init__(self, users):
        self._u = users

    def entry(self, k):
        return self._u.get(k)

    def users(self):
        return dict(self._u)

    def union(self):
        return People.union(self)


def _engine(policy=None, users=None, who=None):
    p = {"mode": "enforce", "ai_hosts": ["chatgpt.com", "deepseek.com"], "rules": [],
         **(policy or {})}
    e = Engine(Trust("verified", p))
    if users is not None:
        e.people = FakePeople(users)
        e.user_key_fn = lambda: who[0]
    return e


ALLOW = {"ai_access": {"mode": "allowlist", "approved": ["chatgpt.com"], "approved_names": ["ChatGPT"],
                       "denied": ["deepseek.com"], "request_access": True}}


def test_no_people_set_is_todays_behaviour():
    e = _engine(ALLOW)
    assert e.block_reason("deepseek.com") == "not_approved" and e.block_reason("chatgpt.com") is None
    assert "at your company" in e.not_approved_notice("deepseek.com")
    assert e.scope_of() is None


def test_a_users_entry_replaces_the_fleet_and_the_inventory_floor_stays():
    who = ["sid:a"]
    users = {"sid:a": {"ai_access": {"mode": "open", "blocked": ["perplexity.ai"]},
                       "exception_requests": True, "scope": "group:eng"},
             "sid:b": {"ai_access": {"mode": "allowlist", "approved": ["chatgpt.com"],
                                     "approved_names": ["ChatGPT"], "denied": ["deepseek.com"],
                                     "request_access": False}, "scope": "group:fin"}}
    e = _engine({**ALLOW, "discovery": {"blocked_hosts": ["grok.com"]}}, users, who)
    assert e.block_reason("deepseek.com") is None                  # open for sid:a
    assert e.block_reason("perplexity.ai") == "blocked"
    assert e.block_reason("grok.com") == "blocked"                 # inventory block: everyone
    who[0] = "sid:b"
    assert e.block_reason("deepseek.com") == "not_approved"
    assert "for your account" in e.not_approved_notice("deepseek.com")
    e.access_base = "http://127.0.0.1:1"
    assert e.access_link("deepseek.com") == ""                     # request_access false for sid:b
    who[0] = "sid:nobody"
    assert e.block_reason("deepseek.com") == "not_approved"        # the fleet
    assert e.block_reason("perplexity.ai") is None


def test_extension_policy_follows_the_user():
    from votal_device_agent.local_api import ai_access_policy
    who = ["sid:b"]
    users = {"sid:b": {"ai_access": {"mode": "allowlist", "approved": ["claude.ai"],
                                     "approved_names": ["Claude"], "denied": ["chatgpt.com"],
                                     "blocked": ["deepseek.com"]}, "scope": "user:x"}}
    e = _engine(ALLOW, users, who)
    got = ai_access_policy(e)["ai_access"]
    assert got["approved"] == ["claude.ai"] and "chatgpt.com" in got["denied"]
    assert "deepseek.com" in got["blocked"]
    who[0] = ""
    assert ai_access_policy(e)["ai_access"]["approved"] == ["chatgpt.com"]
    assert ai_access_policy(_engine())["ai_access"] == {"mode": "open"}


def test_pac_union_routes_everyones_blocks_and_only_common_approvals_direct():
    from votal_device_agent.agent import Agent

    class A:
        pass
    a = A()
    a.engine = _engine(ALLOW)
    a.people = FakePeople({
        "sid:a": {"ai_access": {"mode": "allowlist", "approved": ["chatgpt.com", "auth.openai.com"],
                                "denied": ["claude.ai"], "blocked": ["perplexity.ai"]}},
        "sid:b": {"ai_access": {"mode": "open", "blocked": ["grok.com"]}}})
    blocked, approved, denied = Agent.pac_hosts(a)
    assert set(blocked) == {"perplexity.ai", "grok.com"}
    assert set(denied) == {"deepseek.com", "claude.ai"}
    assert approved == ("chatgpt.com",)                             # approved for fleet AND sid:a
    a.people = FakePeople({})
    assert Agent.pac_hosts(a) == ((), ("chatgpt.com",), ("deepseek.com",))


def test_exception_offers_and_requests_name_the_blocked_user():
    from votal_device_agent.exceptions import Exceptions
    sent = []

    class S:
        url = "https://shield.test/guardrails/input"

        def key(self):
            return "vdk_test"

        def device_id(self):
            return "dev_1"

        def http(self, method, url, headers, body, timeout):
            sent.append(headers)
            return 201, b'{"request_id": "pex_00000000000000000000", "status": "pending"}'
    who = ["sid:a"]
    x = Exceptions(S(), policy=lambda: {"exception_requests": False})
    assert x.enabled() is False                                     # no people set: the fleet
    x.people = FakePeople({"sid:a": {"exception_requests": True}, "sid:b": {"exception_requests": False}})
    x.user_key_fn = lambda: who[0]
    assert x.enabled() is True
    token = x.note_block("prompt", "claude-code", "secrets", text="a prompt")
    who[0] = "sid:b"
    assert x.enabled() is False and x.note_block("prompt", "claude-code", "s", text="a prompt") is None
    ok, _msg = x.submit(token, "I need this")                       # sent after the switch
    assert ok and sent[-1]["X-Shield-User"] == "sid:a"


def test_redaction_offers_follow_the_user_and_keeping_is_unchanged():
    from votal_device_agent.redactions import Redactions

    class S:
        url = "https://shield.test/guardrails/input"
    r = Redactions(S(), policy=lambda: {"redaction_requests": {"enabled": True}})
    r.people = FakePeople({"sid:a": {"exception_requests": False}})
    r.user_key_fn = lambda: "sid:a"
    assert r.note("chatgpt.com", "x [EMAIL]", [("email", "a@example.com")]) == (None, False)
    assert r.enabled() is True                                      # keeping still on
    r.user_key_fn = lambda: "sid:other"
    token, _notify = r.note("chatgpt.com", "x [EMAIL]", [("email", "a@example.com")])
    assert token
