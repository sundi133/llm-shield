"""Approved AI services only, on the device agent (docs/specs/ai-access-allowlist.md,
task 2): approved-before-denied matching, explicit blocks winning, the PAC
routing denied hosts to the proxy with no DIRECT fallback, the block message
naming the approved service, Google AI Mode, and /v1/local/policy."""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess

import pytest

from tests.test_device_agent import ROOT  # noqa: F401  (sets sys.path)
from votal_device_agent.engine import Engine
from votal_device_agent.local_api import ai_access_policy
from votal_device_agent.pac import render
from votal_device_agent.trust import DEFAULT_AI_HOSTS, Trust

APPROVED = ["auth.openai.com", "chat.openai.com", "chatgpt.com", "oaiusercontent.com"]
DENIED = ["claude.ai", "gemini.google.com", "openai.com", "perplexity.ai", "deepseek.com"]


def _engine(ai_access=None, blocked=(), **extra):
    policy = {"mode": "enforce", "ai_hosts": list(DEFAULT_AI_HOSTS), "rules": [], "blocklists": [],
              "thresholds": {}, "enforcement": {}, "fail_mode": "allow",
              "discovery": {"enabled": False, "blocked_hosts": list(blocked)}, **extra}
    if ai_access is not None:
        policy["ai_access"] = ai_access
    return Engine(Trust("verified", policy, "", {"bundle_version": 1}))


ALLOW = {"mode": "allowlist", "approved": APPROVED, "approved_names": ["ChatGPT"],
         "denied": DENIED, "request_access": True}


# ── matching ─────────────────────────────────────────────────────────


def test_without_the_section_nothing_changes():
    e = _engine()
    assert e.ai_access_mode == "open" and e.denied_hosts == () and e.approved_hosts == ()
    assert not e.is_blocked_host("claude.ai") and not e.ai_mode_not_approved()


def test_open_mode_ignores_any_lists_it_carries():
    e = _engine({"mode": "open", "approved": APPROVED, "denied": DENIED})
    assert not e.is_blocked_host("claude.ai")


@pytest.mark.parametrize("host, why", [
    ("claude.ai", "not_approved"), ("www.claude.ai", "not_approved"),
    ("gemini.google.com", "not_approved"), ("perplexity.ai:443", "not_approved"),
    ("platform.openai.com", "not_approved"),          # under denied openai.com
    ("chatgpt.com", None), ("ws.chatgpt.com", None), ("chat.openai.com", None),
    ("auth.openai.com", None),                        # approved, under denied openai.com
    ("files.oaiusercontent.com", None),
    ("notclaude.ai", None), ("www.google.com", None), ("example.org", None), ("", None),
])
def test_approved_beats_a_denied_parent(host, why):
    assert _engine(ALLOW).block_reason(host) == why


def test_an_explicit_block_beats_an_approval():
    e = _engine(ALLOW, blocked=["chatgpt.com"])
    assert e.block_reason("chatgpt.com") == "blocked"
    assert e.block_reason("auth.openai.com") is None


def test_the_notice_names_the_approved_services():
    assert _engine(ALLOW).not_approved_notice("claude.ai") == (
        "claude.ai is not an approved AI service at your company. Use ChatGPT instead.")
    two = _engine({**ALLOW, "approved_names": ["ChatGPT", "Copilot"]})
    assert two.not_approved_notice("claude.ai").endswith("Use ChatGPT or Copilot instead.")
    none = _engine({**ALLOW, "approved_names": []})
    assert none.not_approved_notice("claude.ai").endswith("at your company.")


def test_ai_mode_is_refused_unless_gemini_is_approved():
    assert _engine(ALLOW).ai_mode_not_approved()
    assert not _engine({**ALLOW, "approved": APPROVED + ["gemini.google.com"]}).ai_mode_not_approved()


def test_a_fallback_trust_denies_nothing():
    """No trusted bundle: the agent has no lists to enforce."""
    policy = {"mode": "monitor", "ai_hosts": list(DEFAULT_AI_HOSTS), "rules": [], "blocklists": [],
              "thresholds": {}, "enforcement": {}, "fail_mode": "allow"}
    e = Engine(Trust("fallback", policy, "", {}))
    assert not e.is_blocked_host("claude.ai")


# ── the PAC ──────────────────────────────────────────────────────────


def _route(pac: str, hosts: list[str]) -> list[str]:
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    js = pac + """
function shExpMatch(s, p) { return new RegExp("^" + p.replace(/\\./g, "\\\\.").replace(/\\*/g, ".*") + "$").test(s); }
console.log(JSON.stringify(""" + json.dumps(hosts) + """.map(h => FindProxyForURL("", h))));"""
    r = subprocess.run([node, "-e", js], capture_output=True, text=True, timeout=10)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def _pac(e: Engine, *, fail_open=True):
    return render(e.ai_hosts, 47824, fail_open=fail_open, blocked=e.blocked_hosts,
                  approved=e.approved_hosts, denied=e.denied_hosts,
                  blocked_fail_open=e.blocked_fail_open)


P = "PROXY 127.0.0.1:47824"


@pytest.mark.parametrize("fail_open", [True, False])
def test_denied_hosts_never_fall_back_to_direct(fail_open):
    e = _engine(ALLOW, blocked=["grok.com"])
    got = _route(_pac(e, fail_open=fail_open),
                 ["claude.ai", "grok.com", "platform.openai.com", "chatgpt.com", "auth.openai.com",
                  "oaiusercontent.com", "example.org"])
    fb = "; DIRECT" if fail_open else ""
    assert got == [P, P, P,                       # denied and blocked: no fallback
                   P + fb, P + fb,                # approved AI hosts keep fail_mode
                   "DIRECT",                      # approved, not an AI host
                   "DIRECT"]


def test_the_escape_hatch_restores_the_fallback():
    e = _engine(ALLOW, blocked=["grok.com"], blocked_fail_open=True)
    assert e.blocked_fail_open is True
    assert _route(_pac(e), ["claude.ai", "grok.com"]) == [P + "; DIRECT"] * 2


def test_an_open_policy_renders_the_pac_as_before():
    e = _engine()
    assert _pac(e) == render(e.ai_hosts, 47824, fail_open=True)
    assert "Approved" not in _pac(e) and "Not an approved" not in _pac(e)


def test_the_agent_builds_its_pac_from_the_engine():
    from votal_device_agent.agent import Agent
    e = _engine(ALLOW)
    fake = type("A", (), {"engine": e, "proxy_port": 47824,
                          "covered_ai_hosts": lambda self: tuple(e.ai_hosts)})()
    assert Agent.pac(fake) == _pac(e)


# ── the proxy and AI Mode ────────────────────────────────────────────


def test_the_proxy_refuses_a_non_approved_host_naming_the_approved_one():
    pytest.importorskip("mitmproxy")
    from mitmproxy.test import tflow
    from votal_device_agent.proxy import DeviceProxyAddon
    addon = DeviceProxyAddon(_engine(ALLOW))
    f = tflow.tflow()
    f.request.method, f.request.host, f.request.port = "CONNECT", "gemini.google.com", 443
    addon.http_connect(f)
    assert f.response.status_code == 403
    assert b"not an approved AI service" in f.response.content and b"Use ChatGPT" in f.response.content
    for host in ("chatgpt.com", "auth.openai.com"):
        ok = tflow.tflow()
        ok.request.method, ok.request.host, ok.request.port = "CONNECT", host, 443
        addon.http_connect(ok)
        assert ok.response is None, host


def test_the_proxy_keeps_the_inventory_message_for_an_explicit_block():
    pytest.importorskip("mitmproxy")
    from mitmproxy.test import tflow
    from votal_device_agent.proxy import DeviceProxyAddon
    addon = DeviceProxyAddon(_engine(ALLOW, blocked=["chatgpt.com"]))
    f = tflow.tflow()
    f.request.method, f.request.host, f.request.port = "CONNECT", "chatgpt.com", 443
    addon.http_connect(f)
    assert b"blocked by your company's AI policy" in f.response.content


def test_a_non_approved_plain_http_request_is_refused_before_screening():
    pytest.importorskip("mitmproxy")
    from mitmproxy.test import tflow
    from votal_device_agent.proxy import DeviceProxyAddon
    e = _engine(ALLOW)
    called = []
    e.check = lambda *a, **k: called.append(1)           # must never be asked
    addon = DeviceProxyAddon(e)
    f = tflow.tflow()
    f.request.host, f.request.method = "claude.ai", "POST"
    asyncio.run(addon.request(f))
    assert f.response.status_code == 403 and called == []


def test_ai_mode_prompts_are_refused_without_asking_shield():
    from votal_device_agent.capture import screen_url
    e = _engine(ALLOW, google_ai_mode=True)
    called = []
    e.check = lambda *a, **k: called.append(1)
    out = screen_url(e, method="GET", host="www.google.com", path="/search?q=hello&udm=50")
    assert out.kind == "block" and out.status == 403 and called == []
    assert b"Google AI Mode is not an approved AI service" in out.body
    plain = screen_url(e, method="GET", host="www.google.com", path="/search?q=hello")
    assert plain.kind == "pass"                                   # a normal search


# ── /v1/local/policy ─────────────────────────────────────────────────


def test_the_extension_reads_the_trusted_lists():
    assert ai_access_policy(_engine()) == {"ai_access": {"mode": "open"}}
    got = ai_access_policy(_engine(ALLOW, blocked=["grok.com"]))["ai_access"]
    assert got == {"mode": "allowlist", "approved": APPROVED, "approved_names": ["ChatGPT"],
                   "denied": DENIED, "blocked": ["grok.com"], "request_access": True}


def test_the_loopback_api_serves_the_policy_by_get_and_post():
    src = open(__import__("votal_device_agent.local_api", fromlist=["x"]).__file__).read()
    assert 'if self.path == "/v1/local/policy":' in src
    assert src.count("ai_access_policy(api.agent.engine)") == 2          # GET and POST
