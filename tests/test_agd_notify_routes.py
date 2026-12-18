"""Agent detection notifications, task 3 (docs/specs/agent-detection-notifications.md):
the admin routes and the portal section, through the real admin app.

The Slack URL is never returned or audited. Each tenant sees only its own
settings. Writes and test sends pass the configuration write gate. Test sends
are rate limited. SHIELD_AGD_NOTIFY=off answers 404.
"""

import json
import pathlib

import pytest
from starlette.testclient import TestClient

from core.agent_detection import indicators as ind, notify as nt
from storage import tenant_store as ts
from tests.test_agent_detection_portal import ACME, ACME_ADMIN, GLOBEX_ADMIN, _k, env  # noqa: F401 - fixture

REPO = pathlib.Path(__file__).resolve().parent.parent
ACME_RUNTIME = "sk-acme-runtime-key-bbbbbbbbbb"
SLACK = "https://hooks.slack.com/services/T000/B000/abcdefghijklmnopQ2k7"
URL = "/v1/agent-detection/notifications"
SOC = "soc" + chr(64) + "acme.example"   # built so no tool rewrites it


@pytest.fixture
def admin(env):  # noqa: F811
    env.delenv(nt.KILL_ENV, raising=False)
    env.delenv("RESEND_API_KEY", raising=False)
    nt._reset_memory_for_tests()
    ts.add_api_key(ACME, ACME_RUNTIME, scope=ts.SCOPE_RUNTIME)
    import admin_app
    yield TestClient(admin_app.app, base_url="https://testserver")
    nt._reset_memory_for_tests()


@pytest.fixture
def audits(env):  # noqa: F811
    got = []
    import storage.admin_audit as aa
    env.setattr(aa, "log_admin_action", lambda **kw: got.append(kw))
    return got


@pytest.fixture
def sent(env):  # noqa: F811
    calls = []

    def fake(name):
        async def send(tenant, st, d):
            calls.append((name, tenant, d["test"]))
        return send
    env.setattr(nt, "SENDERS", {n: fake(n) for n in nt.CHANNELS})
    return calls


def test_defaults_are_off(admin):
    r = admin.get(URL, headers=_k(ACME_ADMIN))
    assert r.status_code == 200
    b = r.json()
    assert b["settings"]["enabled"] is False and b["settings"]["channels"]["slack"]["set"] is False
    assert b["settings"]["triggers"] == {"proven": True, "clear_agent": True, "fleet": True, "grey": False}
    assert b["email_ready"] is False and b["event"] == "agent_detection.detected" and b["queued"] == 0


def test_save_never_returns_or_audits_the_slack_url(admin, audits):
    r = admin.put(URL, headers=_k(ACME_ADMIN), json={
        "enabled": True, "digest_s": 900, "channels": {"slack": {"url": SLACK}, "email": {"to": [SOC]}}})
    assert r.status_code == 200, r.text
    assert SLACK not in r.text and r.json()["settings"]["channels"]["slack"] == {"enabled": True, "set": True, "hint": "...Q2k7"}
    assert SLACK not in admin.get(URL, headers=_k(ACME_ADMIN)).text
    assert nt.load(ACME)["channels"]["slack"]["url"] == SLACK
    a = [x for x in audits if x["action"] == "agent_detection.notifications.update"][-1]
    assert a["metadata"]["fields"] == ["channels.email.to", "channels.slack.url", "digest_s", "enabled"]
    assert SLACK not in json.dumps(a) and SOC not in json.dumps(a)


def test_bad_input_is_a_plain_400(admin):
    for body, words in (({"channels": {"slack": {"url": "https://evil.example/x"}}}, "hooks.slack.com"),
                        ({"digest_s": 5}, "digest_s"), ({"surprise": True}, "unknown field"),
                        ({"channels": {"email": {"to": ["nope"]}}}, "isn't valid")):
        r = admin.put(URL, headers=_k(ACME_ADMIN), json=body)
        assert r.status_code == 400 and words in r.json()["detail"], (body, r.text)
    r = admin.put(URL, headers={**_k(ACME_ADMIN), "Content-Type": "application/json"}, content=b"not json")
    assert r.status_code == 400


def test_each_tenant_sees_only_its_own(admin):
    admin.put(URL, headers=_k(ACME_ADMIN), json={"enabled": True})
    assert admin.get(URL, headers=_k(GLOBEX_ADMIN)).json()["settings"]["enabled"] is False


def test_a_runtime_key_reads_but_cannot_change_or_test(admin, sent):
    assert admin.get(URL, headers=_k(ACME_RUNTIME)).status_code == 200
    assert admin.put(URL, headers=_k(ACME_RUNTIME), json={"enabled": True}).status_code == 403
    assert admin.post(URL + "/test", headers=_k(ACME_RUNTIME), json={"channel": "webhook"}).status_code == 403
    assert sent == [] and nt.load(ACME)["enabled"] is False


def test_send_test_and_rate_limit(admin, sent, audits):
    assert admin.post(URL + "/test", headers=_k(ACME_ADMIN), json={"channel": "pager"}).status_code == 400
    r = admin.post(URL + "/test", headers=_k(ACME_ADMIN), json={"channel": "slack"})
    assert r.json() == {"ok": False, "error": "slack isn't set up or is turned off"}
    admin.put(URL, headers=_k(ACME_ADMIN), json={"channels": {"slack": {"url": SLACK}}})
    r = admin.post(URL + "/test", headers=_k(ACME_ADMIN), json={"channel": "slack"})
    assert r.json() == {"ok": True, "error": ""} and sent == [("slack", ACME, True)]
    codes = [admin.post(URL + "/test", headers=_k(ACME_ADMIN), json={"channel": "webhook"}).status_code
             for _ in range(5)]
    assert codes[-1] == 429 and codes.count(200) == 3                     # 5 per minute, 2 used above
    assert any(a["action"] == "agent_detection.notifications.test" for a in audits)


def test_status_shows_on_the_page(admin, sent):
    admin.put(URL, headers=_k(ACME_ADMIN), json={"enabled": True, "channels": {"slack": {"url": SLACK}}})
    sent_fail = nt.NotifyError("Slack answered HTTP 410")

    async def broken(tenant, st, d):
        raise sent_fail
    nt.SENDERS["slack"] = broken
    nt.send_test(ACME, "slack")
    st = nt._state(ACME)
    nt._record(st, "slack", sent_fail, 1000.0, 1)
    nt._save_state(ACME, st)
    assert admin.get(URL, headers=_k(ACME_ADMIN)).json()["status"]["slack"]["error"] == "Slack answered HTTP 410"


def test_kill_switch_and_feature_off_answer_404(admin, env):  # noqa: F811
    env.setenv(nt.KILL_ENV, "off")
    assert admin.get(URL, headers=_k(ACME_ADMIN)).status_code == 404
    env.delenv(nt.KILL_ENV)
    env.setenv("SHIELD_AGENT_DETECTION", "off")
    assert admin.get(URL, headers=_k(ACME_ADMIN)).status_code == 404


def test_the_portal_section_is_wired_and_escapes():
    js = (REPO / "static/agent-detection-ui.js").read_text()
    assert 'data-ad-sec="notifications"' in js and "notifications: loadNotifications" in js
    assert "/v1/agent-detection/notifications/test" in js and "nt-save" in js
    for raw in ("${c.error}", "${n.event}", "${(em.to || []).join(', ')}"):
        assert raw not in js                                               # every value goes through esc()
    assert "—" not in js[js.index("Notifications (docs"):js.index("Decoys (rev 9)")]


def test_admin_image_has_the_modules():
    df = (REPO / "Dockerfile.admin").read_text()
    for line in ("COPY core/agent_detection/ core/agent_detection/", "COPY core/email_resend.py core/",
                 "COPY core/webhook_dispatcher.py core/", "COPY storage/webhook_store.py storage/"):
        assert line in df
