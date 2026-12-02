"""Task 3 of docs/specs/device-remote-model.md: the agent asks the tenant's
/guardrails/input (with its device key) instead of a model on the laptop."""
from __future__ import annotations

import json
import time

import pytest

from tests.test_device_agent import ROOT, audit, make_policy  # noqa: F401  (sys.path, fixture)
from votal_device_agent import model as vmodel
from votal_device_agent.engine import Engine
from votal_device_agent.trust import Trust

DEVICE_KEY = "vdk_" + "k" * 43
MARGIN = "our margin on this handbag is 62% and the supplier cost is 400 AED"
RULES = [{"id": "email-mask", "regex": r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
          "action": "redact", "severity": "medium"},
         {"id": "block-topsecret", "regex": r"TOPSECRET", "action": "block", "severity": "high"}]


class FakeShield:
    """Answers like /guardrails/input; records every call."""

    def __init__(self, action="block", status=200, raise_=None, reason="discloses pricing"):
        self.action, self.status, self.raise_, self.reason = action, status, raise_, reason
        self.calls = []

    def __call__(self, method, url, headers, body, timeout):
        self.calls.append({"url": url, "headers": headers, "body": json.loads(body),
                           "timeout": timeout})
        if self.raise_:
            raise self.raise_
        failed = self.action != "pass"
        return self.status, json.dumps({
            "safe": self.action != "block", "action": self.action,
            "guardrail_results": [
                {"guardrail": "custom_policy_input", "passed": not failed, "action": self.action,
                 "message": self.reason if failed else ""},
                {"guardrail": "toxicity", "passed": True, "action": "pass", "message": ""}]}).encode()


def shield_engine(fake, *, mode="enforce", fail_mode="allow", excerpt=False, audit=None,
                  key=DEVICE_KEY, clock=time.time):
    policy = make_policy(mode=mode, fail_mode=fail_mode, model_timeout_ms=5000,
                         privacy={"capture_excerpt": excerpt, "server_screen": False})
    policy.update(rules=RULES, blocklists=[])
    policy["model"] = {**policy["model"], "source": "shield"}
    sm = vmodel.ShieldModel("https://shield.example", key=lambda: key,
                            device_id=lambda: "dev_1", http=fake, clock=clock)
    return Engine(Trust("verified", policy, "", {"bundle_version": 100}), None, audit=audit,
                  shield=sm)


# ── what is sent, and how ────────────────────────────────────────────


def test_a_shield_block_blocks_the_prompt_in_enforce():
    fake = FakeShield("block")
    d = shield_engine(fake).check(MARGIN, "chatgpt.com", source="extension")
    assert d.action == "block" and d.verdict == "block"
    assert d.model_state == "shield_ok" and d.model_verdict == "block"
    assert "custom_policy_input" in d.rule_ids
    assert "discloses pricing" in d.notice
    call = fake.calls[0]
    assert call["url"] == "https://shield.example/guardrails/input"
    assert call["headers"]["X-API-Key"] == DEVICE_KEY
    assert call["headers"]["X-Shield-Source"] == "device-agent"
    assert call["headers"]["X-Shield-Destination"] == "chatgpt.com"
    assert call["headers"]["X-Shield-Capture"] == "hash"
    assert call["headers"]["X-Device-Id"] == "dev_1"
    assert call["body"]["message"] == MARGIN
    assert call["timeout"] == 5.0


def test_monitor_fleets_record_and_send(audit):
    d = shield_engine(FakeShield("block"), mode="monitor", audit=audit).check(
        MARGIN, "chatgpt.com", source="extension")
    assert d.action == "allow" and d.verdict == "block"
    assert any(r.get("verdict") == "block" for r in audit.records())


def test_warn_is_recorded_and_pass_is_allowed():
    d = shield_engine(FakeShield("warn")).check(MARGIN, "chatgpt.com", source="extension")
    assert d.action == "allow" and d.verdict == "monitor"
    d = shield_engine(FakeShield("pass")).check("what is a tuple", "chatgpt.com",
                                                source="extension")
    assert d.action == "allow" and d.verdict == "allow" and d.model_state == "shield_ok"


def test_only_the_users_turn_is_sent_from_the_proxy():
    fake = FakeShield("block")
    body = json.dumps({"messages": [{"role": "system", "content": "x" * 5000},
                                    {"role": "user", "content": MARGIN}]})
    d = shield_engine(fake).check(body, "chatgpt.com", source="proxy", last_user=MARGIN)
    assert d.action == "block"
    assert fake.calls[0]["body"]["message"] == MARGIN


def test_a_background_body_with_no_user_turn_is_not_sent():
    fake = FakeShield("block")
    d = shield_engine(fake).check("{" + '"telemetry": 1,' * 500 + "}", "chatgpt.com",
                                  source="proxy")
    assert fake.calls == [] and d.model_state == "shield_no_turn" and d.action == "allow"


def test_a_rule_block_never_reaches_shield():
    fake = FakeShield("pass")
    d = shield_engine(fake).check("TOPSECRET plan", "chatgpt.com", source="extension")
    assert d.action == "block" and fake.calls == []


def test_redacted_values_never_leave_the_laptop():
    fake = FakeShield("pass")
    d = shield_engine(fake).check("mail jane@corp.example the margin", "chatgpt.com",
                                  source="extension")
    sent = fake.calls[0]["body"]["message"]
    assert "jane@corp.example" not in sent and d.action == "redact"


def test_long_turns_send_the_first_8000_characters():
    fake = FakeShield("pass")
    d = shield_engine(fake).check("a" * 20000, "chatgpt.com", source="extension")
    assert len(fake.calls[0]["body"]["message"]) == vmodel.SHIELD_MAX_CHARS
    assert d.model_state == "shield_ok_truncated"


def test_excerpts_follow_the_tenants_privacy_setting():
    fake = FakeShield("pass")
    shield_engine(fake, excerpt=True).check(MARGIN, "chatgpt.com", source="extension")
    assert fake.calls[0]["headers"]["X-Shield-Capture"] == "excerpt"


def test_the_same_turn_is_asked_once():
    fake = FakeShield("block")
    eng = shield_engine(fake)
    eng.check(MARGIN, "chatgpt.com", source="extension")
    eng.check(MARGIN, "chatgpt.com", source="proxy", last_user=MARGIN)
    assert len(fake.calls) == 1


# ── when Shield does not answer ──────────────────────────────────────


@pytest.mark.parametrize("fake,state", [
    (FakeShield(raise_=TimeoutError("slow")), "shield_timeout"),
    (FakeShield(raise_=OSError("no route")), "shield_unreachable"),
    (FakeShield(status=503), "shield_unreachable"),
    (FakeShield(status=429), "shield_unreachable"),
    (FakeShield(status=403), "shield_refused"),
])
def test_fail_mode_decides_when_shield_cannot_answer(fake, state, audit):
    d = shield_engine(fake, audit=audit).check(MARGIN, "chatgpt.com", source="extension")
    assert d.action == "allow" and d.model_state == state
    assert any(r.get("model_state") == state for r in audit.records())
    d = shield_engine(fake, fail_mode="block").check(MARGIN + " 2", "chatgpt.com",
                                                     source="extension")
    if state != "shield_refused":
        assert d.action == "block" and state in d.reason


def test_a_refusal_is_not_retried_for_ten_minutes():
    now = [1000.0]
    fake = FakeShield(status=403)
    eng = shield_engine(fake, clock=lambda: now[0])
    eng.check(MARGIN, "chatgpt.com", source="extension")
    eng.check("another prompt", "chatgpt.com", source="extension")
    assert len(fake.calls) == 1
    now[0] += vmodel.SHIELD_REFUSED_BACKOFF_S + 1
    eng.check("a third prompt", "chatgpt.com", source="extension")
    assert len(fake.calls) == 2


def test_sixty_calls_a_minute_then_skipped():
    now = [1000.0]
    fake = FakeShield("pass")
    eng = shield_engine(fake, clock=lambda: now[0])
    for i in range(vmodel.SHIELD_PER_MINUTE + 5):
        d = eng.check(f"prompt number {i}", "chatgpt.com", source="extension")
    assert len(fake.calls) == vmodel.SHIELD_PER_MINUTE
    assert d.model_state == "shield_skipped_rate"
    now[0] += 61
    eng.check("after a minute", "chatgpt.com", source="extension")
    assert len(fake.calls) == vmodel.SHIELD_PER_MINUTE + 1


def test_not_enrolled_means_rules_only():
    fake = FakeShield("block")
    d = shield_engine(fake, key=None).check(MARGIN, "chatgpt.com", source="extension")
    assert fake.calls == [] and d.model_state == "shield_not_enrolled" and d.action == "allow"


def test_a_late_answer_is_recorded_as_would_have(audit):
    class SlowThenFast(FakeShield):
        def __call__(self, method, url, headers, body, timeout):
            if not self.calls:
                self.calls.append(None)
                raise TimeoutError("slow")
            return super().__call__(method, url, headers, body, timeout)
    eng = shield_engine(SlowThenFast("block"), audit=audit)
    d = eng.check(MARGIN, "chatgpt.com", source="extension")
    assert d.action == "allow" and d.model_state == "shield_timeout"
    eng.drain()
    late = [r for r in audit.records() if r.get("model_state") == "shield_after_send"]
    assert late and late[-1]["verdict"] == "monitor" and late[-1]["model_verdict"] == "block"
    assert "would have blocked" in late[-1]["reason"]


# ── local stays local ────────────────────────────────────────────────


def test_without_source_shield_nothing_is_sent():
    fake = FakeShield("block")
    policy = make_policy(mode="enforce")
    policy.update(rules=RULES, blocklists=[])
    sm = vmodel.ShieldModel("https://shield.example", key=lambda: DEVICE_KEY, http=fake)
    eng = Engine(Trust("verified", policy, "", {"bundle_version": 100}), None, shield=sm)
    assert not eng.uses_shield()
    eng.check(MARGIN, "chatgpt.com", source="extension")
    assert fake.calls == []


def test_fallback_trust_never_asks_shield():
    fake = FakeShield("block")
    policy = make_policy(mode="enforce")
    policy.update(rules=RULES, blocklists=[])
    policy["model"] = {**policy["model"], "source": "shield"}
    sm = vmodel.ShieldModel("https://shield.example", key=lambda: DEVICE_KEY, http=fake)
    eng = Engine(Trust("fallback", policy, "", {"bundle_version": 100}), None, shield=sm)
    assert not eng.uses_shield()


# ── the agent: state, heartbeat, status, and no Ollama ───────────────

import threading  # noqa: E402

from tests.test_device_agent import SK, pub, signed  # noqa: E402
from votal_device_agent import installed  # noqa: E402
from votal_device_agent import sync as vsync  # noqa: E402
from votal_device_agent.agent import Agent  # noqa: E402


def _offline(*a, **k):
    raise OSError("offline")


def shield_agent(tmp_path, fake, source="shield"):
    cfg = vsync.AgentConfig(shield_url="https://shield.example", tenant_id="acme", fleet="sales",
                            pinned_public_key=pub(SK), state_dir=str(tmp_path / "a"))
    agent = Agent(cfg, http=_offline, model_http=_offline, shield_http=fake)
    policy = make_policy(model_timeout_ms=5000)
    if source == "shield":
        policy["model"] = {**policy["model"], "source": "shield"}
    agent.store.accept(signed(policy))
    agent.reload()
    agent.creds = vsync.Credentials("dev_0123456789abcdef", DEVICE_KEY, "acme", "sales")
    return agent


def test_agent_with_shield_reports_ok_without_a_local_model(tmp_path):
    fake = FakeShield("block")
    agent = shield_agent(tmp_path, fake)
    assert agent.engine.uses_shield()
    assert agent.check_model() == "shield" and agent.warm_up() is None
    assert agent.state() == "ok"                      # not model_unavailable
    d = agent.engine.check(MARGIN, "chatgpt.com", source="extension")
    assert d.action == "block"
    assert fake.calls[0]["headers"]["X-API-Key"] == DEVICE_KEY
    assert fake.calls[0]["headers"]["X-Device-Id"] == "dev_0123456789abcdef"
    hb = agent.heartbeat_payload()
    assert hb["state"] == "ok" and hb["shield_model"]["state"] == "ok"
    st = agent.status()
    assert st["model"]["source"] == "shield" and st["model"]["wait_ms"] == 5000


def test_agent_with_a_local_policy_does_not_ask_shield(tmp_path):
    fake = FakeShield("block")
    agent = shield_agent(tmp_path, fake, source="local")
    assert not agent.engine.uses_shield()
    assert "shield_model" not in agent.heartbeat_payload()
    assert agent.status()["model"]["source"] == "local"


class FakeSupervisor:
    started = 0

    def __init__(self, *a, **k):
        pass

    def start(self):
        FakeSupervisor.started += 1

    def wait_ready(self):
        pass

    def ensure_model(self, name, digest, **kw):
        return "present"

    def stop(self):
        pass


def test_ollama_never_starts_with_shield_and_starts_after_a_switch_to_local(tmp_path, monkeypatch):
    FakeSupervisor.started = 0
    binary = tmp_path / "ollama"
    binary.write_text("")
    from dataclasses import replace as dc_replace
    paths = dc_replace(installed.os_paths("macos"), log_dir=tmp_path / "logs",
                       ollama_models=tmp_path / "models")
    agent = shield_agent(tmp_path, FakeShield("pass"))
    holder, lock = {"supervisor": None}, threading.Lock()
    assert installed.ensure_local_model(agent, str(binary), paths, holder, lock,
                                        FakeSupervisor) is False
    assert FakeSupervisor.started == 0 and holder["supervisor"] is None
    # The tenant switches back to the laptop's model: the next bundle starts it.
    agent.store.accept(signed(make_policy(), version=101))
    agent.reload()
    assert installed.ensure_local_model(agent, str(binary), paths, holder, lock,
                                        FakeSupervisor) is True
    assert FakeSupervisor.started == 1
    installed.ensure_local_model(agent, str(binary), paths, holder, lock, FakeSupervisor)
    assert FakeSupervisor.started == 1                # started once
