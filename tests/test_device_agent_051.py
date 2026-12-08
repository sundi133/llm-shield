"""Agent 0.5.1: found testing Shield's model with the ChatGPT desktop app on a Mac.

1. One dropped TLS handshake (browsers open spare connections and close them)
   was read as a pinned app, and chatgpt.com was passed through uninspected for
   an hour while the same app was being inspected: the margin message that
   Shield blocks was never seen. Only a certificate alert is a refusal now;
   drops count when they keep coming with no successful interception between.
2. Shield decisions on allowed messages, and requests skipped because no typed
   message was found, left no trace. Every judged message is recorded now; the
   skips are counted and logged (agent.log, no text).
"""
from __future__ import annotations

import pytest

from tests.test_device_agent import ROOT  # noqa: F401  (sets sys.path)
from tests.test_device_agent_shield_model import MARGIN, FakeShield, audit, shield_engine  # noqa: F401


# ── 1. what counts as a pinned app ───────────────────────────────────

def _proxy():
    """The proxy module needs mitmproxy; only these tests skip without it."""
    pytest.importorskip("mitmproxy")
    from votal_device_agent import proxy
    return proxy


class _Conn:
    def __init__(self, sni, error=""):
        self.sni, self.error = sni, error


class _Data:
    def __init__(self, sni, error=""):
        self.conn = _Conn(sni, error)


class _Engine:
    def __init__(self, action="allow_and_log"):
        self.notes, self.counters, self.action = [], {}, action
        self.policy = {}

    def is_ai_host(self, host):
        return host.endswith("chatgpt.com")

    def pinned_action(self, host):
        return self.action

    def note(self, host, verdict, reason):
        self.notes.append((host, verdict, reason))

    def _count(self, name):
        self.counters[name] = self.counters.get(name, 0) + 1


REFUSED = ("The client does not trust the proxy's certificate for chatgpt.com "
           "(OpenSSL Error([('SSL routines', '', 'tlsv1 alert unknown ca')]))")
DROPPED = ("The client disconnected during the handshake. If this happens consistently for "
           "chatgpt.com, this may indicate that the client does not trust the proxy's certificate.")


def addon(action="allow_and_log"):
    now = [1000.0]
    a = _proxy().DeviceProxyAddon(_Engine(action), clock=lambda: now[0])
    return a, now


def test_a_certificate_alert_is_a_refusal():
    a, _ = addon()
    a.tls_failed_client(_Data("chatgpt.com", REFUSED))
    assert a._tunnel("chatgpt.com")
    assert a.engine.notes and "pinned" in a.engine.notes[0][2]


def test_one_dropped_handshake_is_not_a_pinned_app():
    a, _ = addon()
    a.tls_failed_client(_Data("chatgpt.com", DROPPED))
    a.tls_failed_client(_Data("chatgpt.com", "connection closed early"))
    assert not a._tunnel("chatgpt.com") and a.engine.notes == []
    assert a.engine.counters["tls_dropped"] == 2


def test_drops_between_successful_interceptions_never_pass_the_host_through():
    a, now = addon()
    for _ in range(_proxy().DROPS_FOR_PIN * 3):
        a.tls_established_client(_Data("chatgpt.com"))
        a.tls_failed_client(_Data("chatgpt.com", DROPPED))
        now[0] += 5
    assert not a._tunnel("chatgpt.com") and a.engine.notes == []


def test_drops_that_keep_coming_with_nothing_intercepted_count_as_pinned():
    a, now = addon()
    for _ in range(_proxy().DROPS_FOR_PIN - 1):
        a.tls_failed_client(_Data("chatgpt.com", DROPPED))
        now[0] += 10
    assert not a._tunnel("chatgpt.com")
    a.tls_failed_client(_Data("chatgpt.com", DROPPED))
    assert a._tunnel("chatgpt.com")


def test_old_drops_age_out():
    a, now = addon()
    for _ in range(_proxy().DROPS_FOR_PIN - 1):
        a.tls_failed_client(_Data("chatgpt.com", DROPPED))
    now[0] += _proxy().DROP_WINDOW_S + 1
    a.tls_failed_client(_Data("chatgpt.com", DROPPED))
    assert not a._tunnel("chatgpt.com")


def test_block_policy_records_a_refusal_and_keeps_intercepting():
    a, _ = addon("block")
    a.tls_failed_client(_Data("chatgpt.com", REFUSED))
    assert not a._tunnel("chatgpt.com") and a.engine.notes[0][1] == "block"


def test_non_ai_hosts_are_ignored():
    a, _ = addon()
    a.tls_failed_client(_Data("example.com", REFUSED))
    assert a.engine.notes == [] and not a._tunnel("example.com")


# ── 2. every Shield decision leaves a trace ──────────────────────────


def test_an_allowed_message_shield_judged_is_recorded(audit):
    eng = shield_engine(FakeShield("pass"), audit=audit)
    d = eng.check("write a haiku about rain", "chatgpt.com", source="extension")
    assert d.action == "allow"
    rec = [r for r in audit.records() if r.get("model_state") == "shield_ok"]
    assert rec and rec[-1]["model_verdict"] == "pass"
    assert "haiku" not in str(rec)                     # hash and length, no text


def test_a_request_with_no_typed_message_is_counted_and_logged_not_recorded(audit):
    eng = shield_engine(FakeShield("block"), audit=audit)
    lines = []
    eng.log = lines.append
    eng.check('{"telemetry": true}', "chatgpt.com", source="proxy")
    assert eng.counters["shield_no_turn"] == 1
    assert not [r for r in audit.records() if r.get("model_state") == "shield_no_turn"]
    assert lines and "shield_no_turn" in lines[0] and "telemetry" not in lines[0]


def test_shield_answers_are_logged_without_text():
    eng = shield_engine(FakeShield("block"))
    lines = []
    eng.log = lines.append
    eng.check(MARGIN, "chatgpt.com", source="extension")
    assert eng.counters["shield_block"] == 1
    assert "shield_ok block" in lines[0] and "62%" not in lines[0] and "AED" not in lines[0]


def _decision(state="shield_ok", verdict="pass"):
    from votal_device_agent.engine import Decision
    return Decision(action="allow", verdict="allow", enforced=True, destination="chatgpt.com",
                    app="", source="proxy", prompt_sha256="0" * 64, prompt_len=10,
                    mode="enforce", trust="verified", model_state=state, model_verdict=verdict)


def _logged_engine(now=None):
    eng = shield_engine(FakeShield("pass"))
    lines = []
    eng.log = lines.append
    if now is not None:
        eng.clock = lambda: now[0]
    return eng, lines


def test_the_caps_are_per_laptop_and_10x_the_old_one():
    eng, _ = _logged_engine()
    assert (eng.SHIELD_LOG_PER_HOUR, eng.NO_TURN_LOG_PER_HOUR) == (1200, 120)


def test_requests_with_no_typed_message_have_their_own_cap():
    eng, lines = _logged_engine()
    for i in range(eng.NO_TURN_LOG_PER_HOUR + 30):
        eng.check(f'{{"n": {i}}}', "chatgpt.com", source="proxy")
    assert len(lines) == eng.NO_TURN_LOG_PER_HOUR
    assert all("shield_no_turn" in ln for ln in lines)


def test_background_requests_cannot_crowd_out_decisions():
    # The bug seen on a Mac: 118 of 120 lines in the hour were Claude Code's
    # background requests, so the upload blocks that followed were not written.
    eng, lines = _logged_engine()
    for i in range(eng.NO_TURN_LOG_PER_HOUR * 3):
        eng.check(f'{{"n": {i}}}', "chatgpt.com", source="proxy")
    before = len(lines)
    eng.check("write a haiku about rain", "chatgpt.com", source="extension")
    assert len(lines) == before + 1 and "shield_ok pass" in lines[-1]


def test_decisions_are_capped_at_the_hourly_budget():
    eng, lines = _logged_engine()
    for _ in range(eng.SHIELD_LOG_PER_HOUR + 50):
        eng._shield_log(_decision(), "1 ms")
    assert len(lines) == eng.SHIELD_LOG_PER_HOUR


def test_a_block_is_always_written():
    eng, lines = _logged_engine()
    for _ in range(eng.SHIELD_LOG_PER_HOUR):
        eng._shield_log(_decision(), "1 ms")
    for _ in range(eng.NO_TURN_LOG_PER_HOUR):
        eng._shield_log(_decision("shield_no_turn", None), "not sent")
    n = len(lines)
    eng._shield_log(_decision(verdict="block"), "image image/webp 1400 ms")
    eng.shield = shield_engine(FakeShield("block")).shield
    eng.check(MARGIN, "chatgpt.com", source="extension")
    assert len(lines) == n + 2 and all("shield_ok block" in ln for ln in lines[-2:])


def test_each_budget_refills_after_an_hour():
    now = [1000.0]
    eng, lines = _logged_engine(now)
    for _ in range(eng.SHIELD_LOG_PER_HOUR + 5):
        eng._shield_log(_decision(), "1 ms")
    for _ in range(eng.NO_TURN_LOG_PER_HOUR + 5):
        eng._shield_log(_decision("shield_no_turn", None), "not sent")
    full = len(lines)
    assert full == eng.SHIELD_LOG_PER_HOUR + eng.NO_TURN_LOG_PER_HOUR
    now[0] += 3600
    eng._shield_log(_decision(), "1 ms")
    eng._shield_log(_decision("shield_no_turn", None), "not sent")
    assert len(lines) == full + 2
