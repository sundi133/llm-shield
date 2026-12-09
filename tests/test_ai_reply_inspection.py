"""AI reply inspection, server (docs/specs/ai-reply-inspection.md, task 1).

Test data avoids card numbers and email addresses on purpose: keywords,
regexes, code markers and IP addresses exercise every path.
"""
from __future__ import annotations

import asyncio
import uuid
from unittest.mock import AsyncMock, patch

import pytest

from core import ai_reply

KEYWORDS = {"keyword_blocklist": {"enabled": True, "action": "block",
                                  "settings": {"keywords": ["project falcon"], "case_insensitive": True}}}
REGEX = {"regex_pattern": {"enabled": True, "action": "block", "settings": {"patterns": [
    {"pattern": r"INT-\d{6}", "description": "internal ticket", "action": "block"}]}}}
MARKERS = {"source_code_protection": {"enabled": True, "action": "block",
                                      "settings": {"markers": ["ACME-CONFIDENTIAL"],
                                                   "unsanctioned_only": False}}}
PII = {"pii_leakage": {"enabled": True, "action": "block",
                       "settings": {"pii_types": ["ip_address"], "use_presidio": False}}}
REPLY = ("Sure. Project Falcon ships in May; see INT-204511. The box is at 10.20.30.40 "
         "and the header says ACME-CONFIDENTIAL.")


# ── settings ────────────────────────────────────────────────────────────────

def test_absent_block_is_off_and_defaults_are_mask():
    assert ai_reply.tenant_settings({"name": "t"}) is None
    s = ai_reply.normalize_settings({"enabled": True})
    assert s["action"] == "mask" and s["checks"] == list(ai_reply.CHECKS)
    assert s["max_chars"] == 32000 and s["custom_policies"] is False


def test_bad_values_fall_back_safely():
    s = ai_reply.normalize_settings({"enabled": "yes", "action": "explode",
                                     "checks": ["keyword_blocklist", "nope", "keyword_blocklist"],
                                     "max_chars": "lots"})
    assert s["enabled"] is False and s["action"] == "mask"
    assert s["checks"] == ["keyword_blocklist"] and s["max_chars"] == 32000
    assert ai_reply.normalize_settings({"max_chars": 5})["max_chars"] == 1000
    assert ai_reply.normalize_settings(None)["enabled"] is False


def test_kill_switch(monkeypatch):
    monkeypatch.setenv(ai_reply.KILL_ENV, "off")
    assert ai_reply.tenant_settings({ai_reply.CONFIG_KEY: {"enabled": True}}) is None


# ── inspect() directly ──────────────────────────────────────────────────────

def _cfg(action="mask", checks=None, **guardrails):
    out = {"input_guardrails": {}, "output_guardrails": {}}
    for k, v in guardrails.items():
        out[k] = v
    out[ai_reply.CONFIG_KEY] = {"enabled": True, "action": action,
                                **({"checks": checks} if checks is not None else {})}
    return out


def _inspect(cfg, text=REPLY, **ctx):
    return asyncio.run(ai_reply.inspect(text, cfg, ai_reply.tenant_settings(cfg),
                                  {"destination": "chatgpt.com", **ctx}))


@pytest.mark.parametrize("action,expected,guard_action", [
    ("flag", "flag", "warn"), ("mask", "mask", "redact"), ("hide", "hide", "block")])
def test_each_action_maps(action, expected, guard_action):
    cfg = _cfg(action, input_guardrails={**KEYWORDS})
    out = _inspect(cfg)
    assert out["inspection"] == "on" and out["reply_action"] == expected
    assert out["action"] == guard_action and out["safe"] is (expected != "hide")


def test_matches_are_offsets_into_the_text_and_never_values():
    cfg = _cfg(input_guardrails={**KEYWORDS, **REGEX, **MARKERS}, output_guardrails={**PII})
    out = _inspect(cfg)
    assert out["reply_action"] == "mask"
    found = {(m["guardrail"], REPLY[m["start"]:m["end"]]) for m in out["matches"]}
    assert found == {("keyword_blocklist", "Project Falcon"), ("regex_pattern", "INT-204511"),
                     ("pii_leakage", "10.20.30.40"), ("source_code_protection", "ACME-CONFIDENTIAL")}
    flat = repr(out)
    for value in ("Falcon", "204511", "10.20.30.40", "ACME-CONFIDENTIAL"):
        assert value not in flat, f"{value} leaked into the response"


def test_settings_are_reused_from_the_tenant_guardrails():
    """No keywords configured means nothing to find: the reply passes."""
    cfg = _cfg(checks=["keyword_blocklist"])
    out = _inspect(cfg)
    assert out["reply_action"] == "pass" and out["matches"] == []
    cfg = _cfg(checks=["keyword_blocklist"], input_guardrails={**KEYWORDS})
    assert (_inspect(cfg))["reply_action"] == "mask"


def test_output_guardrail_settings_win_over_input():
    other = {"keyword_blocklist": {"settings": {"keywords": ["nothing here"]}}}
    cfg = _cfg(checks=["keyword_blocklist"], input_guardrails={**KEYWORDS}, output_guardrails=other)
    assert (_inspect(cfg))["reply_action"] == "pass"


def test_a_hit_that_cannot_be_located_turns_mask_into_hide():
    class Opaque:
        passed, action, details = False, "warn", {}

    async def fake_run(text, tenant_config, settings, ctx):
        return [("custom_policy_output", Opaque())]
    with patch.object(ai_reply, "run_checks", fake_run):
        out = _inspect(_cfg("mask"))
    assert out["reply_action"] == "hide" and "could be located" in out["reason"]
    with patch.object(ai_reply, "run_checks", fake_run):
        assert (_inspect(_cfg("flag")))["reply_action"] == "flag"


def test_a_failing_check_does_not_hide_the_others(monkeypatch):
    from guardrails.registry import get_guardrail
    g = get_guardrail("regex_pattern")
    monkeypatch.setattr(type(g), "check", AsyncMock(side_effect=RuntimeError("boom")))
    cfg = _cfg(input_guardrails={**KEYWORDS, **REGEX})
    out = _inspect(cfg)
    assert {m["guardrail"] for m in out["matches"]} == {"keyword_blocklist"}


def test_long_replies_are_cut_and_marked():
    cfg = _cfg(input_guardrails={**KEYWORDS})
    cfg[ai_reply.CONFIG_KEY]["max_chars"] = 1000
    text = "x " * 600 + "project falcon"
    out = _inspect(cfg, text)
    assert out["truncated"] is True and out["reply_action"] == "pass"
    assert (_inspect(cfg, "project falcon", truncated=True))["truncated"] is True


def test_custom_policies_run_only_when_asked():
    seen = []
    from guardrails.registry import get_guardrail
    cp = get_guardrail("custom_policy_output")
    if cp is None:
        pytest.skip("custom policy guardrail not registered")

    async def check(self, content, context=None):
        seen.append(content)
        from core.models import GuardrailResult
        return GuardrailResult(passed=True, action="pass", guardrail_name=self.name, message="")
    cfg = _cfg(checks=[], output_guardrails={"custom_policy_output": {"enabled": True, "settings": {}}})
    with patch.object(type(cp), "check", check):
        _inspect(cfg)
        assert seen == []
        cfg[ai_reply.CONFIG_KEY]["custom_policies"] = True
        _inspect(cfg)
        assert seen == [REPLY]


def test_telemetry_row_has_types_not_text():
    body = {"reply_action": "mask", "truncated": False, "inference_time_ms": 3,
            "reason": "The AI reply contains keyword",
            "matches": [{"type": "keyword", "guardrail": "keyword_blocklist", "start": 6, "end": 20}],
            "guardrail_results": [{"guardrail": "keyword_blocklist", "passed": False,
                                   "action": "redact", "matches": 1}]}
    row = ai_reply.telemetry_row(body, {"destination": "https://chatgpt.com/c/1", "session_id": "c1"},
                                 tenant_id="t", agent_id="", device_id="d", run_id="r")
    assert row["input_text"] == "ai_reply:chatgpt.com" and row["action_taken"] == "redact"
    md = row["metadata"]
    assert md["stage"] == "ai_reply" and md["destination"] == "chatgpt.com"
    assert md["session_id"] == "c1" and md["match_types"] == ["keyword"] and md["match_count"] == 1
    assert "Falcon" not in repr(row)


# ── through the route ───────────────────────────────────────────────────────

@pytest.fixture(scope="module")
def app():
    """create_app loads the real config into config.schema.config; put back
    what was there, or later modules that expect the defaults see it."""
    import config.schema as cs
    saved = cs.config
    with patch("storage.tenant_store._get_redis", return_value=None):
        from core.app import create_app
        yield create_app()
    cs.config = saved


def _client(app, **extra):
    from starlette.testclient import TestClient
    from storage.tenant_store import create_tenant
    t = "ar" + uuid.uuid4().hex[:10]
    key = "sk-ar-" + uuid.uuid4().hex
    create_tenant(t, {"name": t, "input_guardrails": {**KEYWORDS}, **extra}, api_keys=[key])
    return TestClient(app, headers={"X-API-Key": key})


REPLY_BODY = {"output": REPLY, "context": {"source": "ai_reply", "destination": "chatgpt.com",
                                           "session_id": "conv-1"}}


def test_route_answers_off_until_the_tenant_turns_it_on(app):
    c = _client(app)
    r = c.post("/guardrails/output", json=REPLY_BODY).json()
    assert r == {"safe": True, "action": "pass", "inspection": "off", "guardrail_results": []}


def test_route_masks_and_logs_a_row_without_the_text(app):
    c = _client(app, **{ai_reply.CONFIG_KEY: {"enabled": True}})
    with patch("api.routes_classify_output.audit_logger.log", AsyncMock()) as log:
        r = c.post("/guardrails/output", json=REPLY_BODY).json()
    assert r["inspection"] == "on" and r["reply_action"] == "mask"
    assert [REPLY[m["start"]:m["end"]] for m in r["matches"]] == ["Project Falcon"]
    row = log.await_args.args[0]
    assert row["metadata"]["stage"] == "ai_reply" and row["metadata"]["session_id"] == "conv-1"
    assert "Falcon" not in repr(row)


def test_route_kill_switch(app, monkeypatch):
    c = _client(app, **{ai_reply.CONFIG_KEY: {"enabled": True}})
    monkeypatch.setenv(ai_reply.KILL_ENV, "off")
    assert c.post("/guardrails/output", json=REPLY_BODY).json()["inspection"] == "off"


def test_callers_without_source_are_unchanged(app):
    """The old answer shape: no inspection keys."""
    c = _client(app, **{ai_reply.CONFIG_KEY: {"enabled": True}})
    r = c.post("/guardrails/output", json={"output": REPLY}).json()
    assert "inspection" not in r and "reply_action" not in r and "action" in r


# ── settings API and portal (task 2) ────────────────────────────────────────

import pathlib  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402

SETTINGS = "/v1/tenant/me/ai-reply-inspection"


def test_settings_start_off_with_mask_and_list_the_checks(app):
    r = _client(app).get(SETTINGS).json()
    assert r["settings"]["enabled"] is False and r["settings"]["action"] == "mask"
    assert [c["name"] for c in r["checks"]] == list(ai_reply.CHECKS)
    assert r["server_off"] is False


def test_save_turns_it_on_for_the_reply_check(app):
    c = _client(app)
    with patch("api.routes_ai_reply_settings.log_admin_action") as audit:
        r = c.put(SETTINGS, json={"enabled": True, "action": "hide", "checks": ["keyword_blocklist"]})
    assert r.status_code == 200, r.text
    assert r.json()["settings"]["action"] == "hide"
    assert audit.call_args.kwargs["action"] == "tenant_set_ai_reply_inspection"
    out = c.post("/guardrails/output", json=REPLY_BODY).json()
    assert out["reply_action"] == "hide" and out["safe"] is False


def test_a_partial_save_keeps_the_other_fields(app):
    c = _client(app)
    c.put(SETTINGS, json={"enabled": True, "action": "flag"})
    r = c.put(SETTINGS, json={"hold_while_streaming": True}).json()["settings"]
    assert r["enabled"] is True and r["action"] == "flag" and r["hold_while_streaming"] is True


@pytest.mark.parametrize("bad", [{"action": "delete"}, {"checks": ["nope"]}, {"checks": "pii"},
                                 {"enabled": "yes"}, {"max_chars": 10}, {"surprise": 1}])
def test_bad_values_are_refused_not_corrected(app, bad):
    r = _client(app).put(SETTINGS, json=bad)
    assert r.status_code == 422 and r.json()["detail"]["errors"]


def test_a_viewer_cannot_change_it(app, monkeypatch):
    c = _client(app)
    viewer = {"sub": "v1", "email": "viewer", "is_admin": False, "issuer": "votal-password"}
    monkeypatch.setattr("core.auth.portal_principal", lambda request: viewer)
    assert c.put(SETTINGS, json={"enabled": True}).status_code == 403


def test_settings_say_when_the_server_switch_is_off(app, monkeypatch):
    monkeypatch.setenv(ai_reply.KILL_ENV, "off")
    assert _client(app).get(SETTINGS).json()["server_off"] is True


HTML = (pathlib.Path(__file__).resolve().parents[1] / "static" / "tenant.html").read_text()


def _fn(name: str) -> str:
    m = re.search(rf"^(?:async )?function {name}\(", HTML, re.M)
    assert m, name
    nxt = re.search(r"^(?:async )?function \w+\(|^const |^let |^//", HTML[m.end():], re.M)
    return HTML[m.start():m.end() + (nxt.start() if nxt else len(HTML))]


def test_portal_card_loads_with_the_guardrails_page_and_saves_every_field():
    assert 'id="ar-card"' in HTML and "loadPolicies(); arLoad(); cmLoad(); cpcLoad(); dlLoad(); }" in HTML
    save = _fn("arSave")
    for field in ("enabled", "action", "checks", "custom_policies", "hold_while_streaming"):
        assert f"{field}:" in save
    assert "'/ai-reply-inspection', { method: 'PUT'" in save
    assert 'data-config-write class="primary small" onclick="arSave()"' in HTML


@pytest.mark.skipif(not shutil.which("node"), reason="needs node")
def test_portal_escapes_check_labels():
    out = subprocess.run(["node", "-e", _fn("arEsc") + '\nconsole.log(arEsc("<b x=\\"1\\">"))'],
                         capture_output=True, text=True, check=True).stdout
    assert "<b" not in out and "&lt;b" in out
