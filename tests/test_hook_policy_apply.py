"""Policy from purpose for coding agents, task 4: apply and the portal card.
Spec: docs/specs/coding-agent-policy-from-purpose.md sections 4.1 and 5.
"""
import json
import os
import re

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from core.policy_learning import hook_draft as hd
from core.policy_learning import hook_observe as ho
from core.runtime_policy import store as rt_store
from core.runtime_policy.model import ProfileError, profile_hash
from tests.test_hook_policy_draft import NAME, PROFILE, T, _clean, bash, by, seen  # noqa: F401

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
URL = f"/v1/tenant/me/runtime-profiles/{NAME}/learn/draft"


def _profile():
    return rt_store.get_profile(T, NAME)


def _accepted(d):
    return [i for i in d["items"] if i["status"] == "accepted"]


def test_apply_lines_writes_each_kind_and_validates():
    rt_store.save_profile(T, NAME, {**PROFILE, "process": {**PROFILE["process"],
                                                          "allow_binaries": ["/usr/bin/git"]}})
    p = _profile()
    items = [
        {"id": "1", "op": "add", "target": "network.allow", "status": "accepted",
         "value": {"host": "sast.votal.ai", "port": 443, "methods": ["GET"], "paths": ["/login"]}},
        {"id": "2", "op": "add", "target": "network.allow", "status": "accepted",
         "value": {"host": "pypi.org", "port": 443, "methods": ["HEAD"], "paths": ["/simple/**"]}},
        {"id": "3", "op": "remove", "target": "network.allow", "status": "accepted",
         "value": p["network"]["allow"][2]},
        {"id": "4", "op": "add", "target": "filesystem.read_write", "status": "accepted",
         "value": "~/.config/tool"},
        {"id": "5", "op": "add", "target": "process.allow_binaries", "status": "accepted",
         "value": "/usr/bin/terraform"},
        {"id": "6", "op": "remove", "target": "process.allow_binaries", "status": "accepted",
         "value": "/usr/bin/git"},
        {"id": "7", "op": "ask", "target": "process.ask_commands", "status": "accepted",
         "value": "npm publish*"},
        {"id": "8", "op": "ask", "target": "process.ask_commands", "status": "pending",
         "value": "docker push*"},
        {"id": "9", "op": "ask", "target": "process.ask_commands", "status": "rejected",
         "value": "kubectl apply*"},
    ]
    out, used = hd.apply_lines(p, items)
    assert [i["id"] for i in used] == ["1", "2", "3", "4", "5", "6", "7"]
    hosts = {a["host"]: a for a in out["network"]["allow"]}
    assert set(hosts) == {"pypi.org", "*.github.com", "sast.votal.ai"}
    assert hosts["pypi.org"]["methods"] == ["GET", "HEAD"]
    assert hosts["pypi.org"]["paths"] == ["/**", "/simple/**"]
    assert out["filesystem"]["read_write"] == ["@project", "/tmp", "~/.config/tool"]
    assert out["process"]["allow_binaries"] == ["/usr/bin/terraform"]
    assert out["process"]["ask_commands"] == ["git push*", "npm publish*"]
    assert _profile() == p                                     # nothing written here


def test_apply_lines_refuses_an_invalid_result():
    bad = [{"id": "1", "op": "add", "target": "network.allow", "status": "accepted",
            "value": {"host": "not a host!", "port": 443, "methods": ["GET"], "paths": ["/**"]}}]
    with pytest.raises(ProfileError):
        hd.apply_lines(_profile(), bad)


@pytest.fixture
def client(monkeypatch):
    import api.routes_runtime_profile_draft as r
    app = FastAPI()

    @app.middleware("http")
    async def _tenant(request: Request, call_next):
        request.state.tenant_id = T
        return await call_next(request)
    app.include_router(r.router)
    return TestClient(app)


def _draft_with_answer(client):
    bash("curl https://sast.votal.ai/login", "deny", n=2)
    bash("npm publish")
    ho.flush()
    d = client.post(URL, json={"use_model": False}).json()
    q = d["questions"][0]["id"]
    return client.put(f"{URL}/answers", json={"answers": {q: "allow"}}).json()


def test_apply_writes_the_profile_with_history_and_marks_the_lines(client):
    from core.runtime_policy import store
    d = _draft_with_answer(client)
    before = profile_hash(_profile())
    r = client.post(f"{URL}/apply")
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["hash"] != before and out["hash"] == profile_hash(_profile())
    assert [a["target"] for a in out["applied"]] == ["network.allow"]       # the ask was not accepted
    assert any(a["host"] == "sast.votal.ai" for a in _profile()["network"]["allow"])
    hist = store.history(T, NAME)
    assert hist[0]["reason"] == f"suggested changes:{d['id']}"
    d2 = client.get(URL).json()
    assert by(d2, target="network.allow")[0]["status"] == "applied"
    assert d2["applied"]["lines"] == 1 and d2["base_hash"] == out["hash"]
    assert not d2.get("stale")
    assert client.post(f"{URL}/apply").json()["detail"] == "no accepted lines to apply"


def test_apply_refuses_when_the_profile_changed(client):
    _draft_with_answer(client)
    rt_store.save_profile(T, NAME, {**PROFILE, "description": "edited by hand"})
    r = client.post(f"{URL}/apply")
    assert r.status_code == 409 and "rebuild" in r.json()["detail"]
    assert all(a["host"] != "sast.votal.ai" for a in _profile()["network"]["allow"])
    assert client.get(URL).json()["stale"] is True


def test_apply_without_a_draft_or_profile(client):
    assert client.post(f"{URL}/apply").status_code == 404
    assert client.post("/v1/tenant/me/runtime-profiles/nope/learn/draft/apply").status_code == 404


def test_apply_resolves_the_advisor_suggestion_for_the_same_host(client, monkeypatch):
    from core.runtime_policy import advisor
    decided = []
    monkeypatch.setattr(advisor, "list_advice", lambda t, n, p=None, status="pending": {"advice": [
        {"id": "adv_1", "status": "pending", "kind": "network_allow", "host": "sast.votal.ai",
         "port": 443},
        {"id": "adv_2", "status": "pending", "kind": "network_allow", "host": "other.example",
         "port": 443}]})
    monkeypatch.setattr(advisor, "decide", lambda t, n, aid, **kw: decided.append((aid, kw)))
    _draft_with_answer(client)
    out = client.post(f"{URL}/apply").json()
    assert out["advisor_resolved"] == ["adv_1"]
    assert decided[0][0] == "adv_1" and decided[0][1]["status"] == "approved"
    assert decided[0][1]["reason"] == "covered by suggested changes"


def test_apply_needs_the_registry_write_gate(client, monkeypatch):
    from fastapi import HTTPException
    import api.routes_runtime_profile_draft as r

    def refuse(request, tenant_id, action):
        raise HTTPException(status_code=403, detail=f"admin key needed to {action}")
    monkeypatch.setattr(r, "require_registry_write", refuse)
    _draft_with_answer(client)
    resp = client.post(f"{URL}/apply")
    assert resp.status_code == 403 and "apply suggested runtime profile changes" in resp.text


# ── the portal card ──────────────────────────────────────────────────


def _html():
    with open(os.path.join(ROOT, "static", "tenant.html"), encoding="utf-8") as f:
        return f.read()


def test_the_portal_card_calls_every_route():
    html = _html()
    assert 'id="rp-learn"' in html and 'id="rp-learn-enabled"' in html
    assert "/v1/tenant/me/policy-learning/hooks" in html and "'/learn/draft'" in html
    for rest in ("'/answers'", "'/items/'", "'/simulate'", "'/apply'", "'/accept-low-risk'"):
        assert f"rpLearnPath({rest}" in html, rest
    assert "startsWith('suggested changes:') ? 'applied suggested changes'" in html   # History
    assert "rpLearnOpen('${xfEsc(r.profile)}')" in html                              # laptop rows
    assert "rpLearn()" in html.split("async function rpOpen", 1)[1].split("}", 3)[0] + \
        html.split("async function rpOpen", 1)[1][:1200]


def test_the_portal_escapes_what_laptops_report():
    """Shapes and model text reach the page: every one goes through xfEsc."""
    js = _html().split("// ── Suggested changes (policy learning)", 1)[1].split("// ── end suggested changes", 1)[0]
    for field in ("q.text", "n.text", "q.warning", "q.purpose.reason", "c.shape",
                  "it.evidence.reason"):
        assert f"xfEsc({field}" in js, field
    assert not re.search(r"\$\{(q|n|c|it)\.[a-z_.]+\}", js), "unescaped interpolation"
