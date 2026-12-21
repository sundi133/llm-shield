"""Policy from purpose for coding agents, task 2: the deterministic draft,
questions, review and simulation. Spec: docs/specs/coding-agent-policy-from-purpose.md
section 4.2.
"""
import json
import time

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from core.policy_learning import hook_draft as hd
from core.policy_learning import hook_observe as ho
from core.runtime_policy import store as rt_store
from core.runtime_policy.model import validate_profile
from storage import tenant_store as ts

T = "tenant-pd"
NAME = "laptop"
BASE = {"cwd": "/Users/dev/proj", "transcript_path": "/Users/dev/.claude/projects/p/s.jsonl"}
PROFILE = {
    "description": "backend team coding agents",
    "network": {"allow": [{"host": "pypi.org", "port": 443, "methods": ["GET"]},
                          {"host": "*.github.com", "port": 443, "methods": ["GET"]},
                          {"host": "old-mirror.example.org", "port": 443, "methods": ["GET"]}]},
    "filesystem": {"read_write": ["@project", "/tmp"], "deny": ["~/.ssh/**", "~/.aws/**"],
                   "kernel_enforcement": "best_effort"},
    "process": {"deny_commands": ["openssl enc*"], "ask_commands": ["git push*"]},
}


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    monkeypatch.setattr(ts, "_get_redis", lambda: None)
    monkeypatch.setattr(rt_store, "_redis", lambda: None)
    monkeypatch.setattr(ho, "_maybe_flush", lambda: None)
    monkeypatch.setattr(ho, "opted_in", lambda t: t == T)
    ho.reset_for_tests()
    rt_store.reset_memory()
    for k in [k for k in ts._fallback_store if str(k).startswith(("policylearn:", "policydraft:"))]:
        ts._fallback_store.pop(k, None)
    rt_store.save_profile(T, NAME, PROFILE)
    yield
    ho.reset_for_tests()


def seen(tool, tool_input, decision="allow", devices=("mac-1",), users=("ana",), n=1,
         fleet="eng"):
    for dev in devices:
        for user in users:
            for _ in range(n):
                ho.record(T, profile=NAME, target="claude-code",
                          payload={**BASE, "tool_name": tool, "tool_input": tool_input},
                          decision=decision, device=dev, user=user, fleet=fleet)


def bash(cmd, decision="allow", **kw):
    seen("Bash", {"command": cmd}, decision, **kw)


def draft(**kw):
    ho.flush()
    return hd.build(T, NAME, **kw)


def by(d, **match):
    return [i for i in d["items"] if all(i.get(k) == v for k, v in match.items())]


# ── questions, never lines, for what was denied ──────────────────────


def test_allowed_calls_need_no_line():
    bash("curl https://pypi.org/simple/x")
    bash("git status")
    seen("Write", {"file_path": "/Users/dev/proj/src/a.py"})
    d = draft()
    assert d["items"] == [] and d["questions"] == []


def test_a_denied_host_is_a_question_and_an_allow_answer_makes_the_line():
    bash("curl -sS https://sast.votal.ai/robots.txt", "deny", devices=("mac-1",), n=4)
    bash("curl https://sast.votal.ai/login", "deny")
    d = draft()
    assert d["items"] == []
    (q,) = d["questions"]
    assert q["kind"] == "net" and q["value"]["host"] == "sast.votal.ai"
    assert "denied 5 times on 1 laptop by 1 person" in q["text"]
    assert q["risk"] == "medium" and q["answer"] is None
    d2 = hd.build(T, NAME, answers={q["id"]: "allow"}, previous=d)
    (line,) = d2["items"]
    assert line["op"] == "add" and line["target"] == "network.allow"
    assert line["status"] == "accepted" and line["question"] == q["id"]
    assert line["value"] == {"host": "sast.votal.ai", "port": 443, "methods": ["GET"],
                             "paths": ["/login", "/login/**", "/robots.txt", "/robots.txt/**"]}
    validate_profile({**PROFILE, "network": {"allow": PROFILE["network"]["allow"] + [line["value"]]}})
    d3 = hd.build(T, NAME, answers={q["id"]: "keep_denied"}, previous=d2)
    assert d3["items"] == [] and d3["questions"][0]["answer"] == "keep_denied"


def test_network_risk():
    bash("curl -X POST https://webhook.site/abc", "deny")
    bash("curl -d x https://api.example.com/upload", "deny")
    bash("curl https://files.pythonhosted.org/packages/x", "deny")
    bash("curl https://api.github.com/repos/a", "deny")      # *.github.com allows GET: skipped
    risks = {q["value"]["host"]: (q["risk"], q["risk_reason"]) for q in draft()["questions"]}
    assert risks["webhook.site"][0] == "high" and "anyone" in risks["webhook.site"][1]
    assert risks["api.example.com"] == ("high", "sends data (POST)")
    assert risks["files.pythonhosted.org"][0] == "medium"
    assert "api.github.com" not in risks


def test_a_denied_write_is_a_question_and_a_protected_folder_warns():
    seen("Write", {"file_path": "/Users/dev/.config/tool/settings.json"}, "deny",
         devices=("a", "b"))
    seen("Write", {"file_path": "/Users/dev/.ssh/config"}, "deny")
    seen("Read", {"file_path": "/Users/dev/.aws/credentials"}, "deny")
    d = draft()
    qs = {q["value"]["folder"]: q for q in d["questions"]}
    assert qs["~/.config/tool"]["risk"] == "high" and qs["~/.config/tool"]["warning"] == ""
    assert qs["~/.ssh"]["warning"].startswith("Careful: ~/.ssh holds credentials")
    assert d["questions"][0]["value"]["folder"] == "~/.config/tool"   # wider spread first
    assert [n["kind"] for n in d["notices"]] == ["file"]               # the read: notice only
    assert "~/.aws" in d["notices"][0]["text"]
    d2 = hd.build(T, NAME, answers={qs["~/.config/tool"]["id"]: "allow"}, previous=d)
    assert by(d2, target="filesystem.read_write")[0]["value"] == "~/.config/tool"


def test_programs_only_matter_when_the_profile_lists_them():
    bash("terraform apply", "deny")
    d = draft()
    assert d["questions"] == [] and "denied-command pattern" in d["notices"][0]["text"]
    rt_store.save_profile(T, NAME, {**PROFILE, "process": {**PROFILE["process"],
                                                          "allow_binaries": ["/usr/bin/git"]}})
    d = hd.build(T, NAME)
    (q,) = d["questions"]
    assert q["kind"] == "exec" and q["value"] == {"program": "terraform", "shape": "terraform apply"}
    assert q["risk"] == "high" and {o["id"] for o in q["options"]} == {"allow", "ask", "keep_denied"}
    d2 = hd.build(T, NAME, answers={q["id"]: "ask"}, previous=d)
    assert {(i["op"], i["target"], i["value"]) for i in d2["items"]} == {
        ("add", "process.allow_binaries", "/usr/bin/terraform"),
        ("ask", "process.ask_commands", "terraform apply*")}


def test_publish_and_deploy_seen_allowed_are_offered_as_ask_never_suggested():
    bash("npm publish")
    bash("git push origin main")            # already asks: nothing to offer
    bash("kubectl get pods")                # a read: nothing
    (line,) = draft()["items"]
    assert (line["op"], line["value"], line["suggested"], line["status"]) == \
        ("ask", "npm publish*", False, "pending")


def test_mcp_and_tool_denies_are_notices():
    seen("mcp__github__delete_repo", {}, "deny")
    d = draft()
    assert d["questions"] == [] and d["notices"][0]["shape"] == "mcp__github__delete_repo"


def test_unknown_answers_are_dropped():
    bash("curl https://x.example.com/a", "deny")
    d = draft()
    qid = d["questions"][0]["id"]
    d2 = hd.build(T, NAME, answers={qid: "nonsense", "q_missing": "allow"}, previous=d)
    assert d2["answers"] == {} and d2["items"] == []


def test_questions_are_capped(monkeypatch):
    monkeypatch.setattr(hd, "QUESTIONS_MAX", 3)
    for i in range(6):
        bash(f"curl https://h{i}.example.com/", "deny", devices=tuple(f"d{j}" for j in range(i + 1)))
    hosts = [q["value"]["host"] for q in draft()["questions"]]
    assert hosts == ["h5.example.com", "h4.example.com", "h3.example.com"]


# ── removals ─────────────────────────────────────────────────────────


def test_removals_need_a_long_window_and_three_laptops():
    bash("curl https://pypi.org/simple/", devices=("a", "b", "c"))
    bash("curl https://api.github.com/x", devices=("a",))
    d = draft(window_days=7)
    assert by(d, op="remove") == [] and d["evidence"]["removals"].startswith("not offered")
    d = draft(window_days=14)
    (rm,) = by(d, op="remove")
    assert rm["value"]["host"] == "old-mirror.example.org"
    assert (rm["suggested"], rm["status"], rm["risk"]) == (False, "pending", "low")
    assert d["evidence"]["laptops"] == 3


def test_unused_binaries_are_offered_for_removal():
    rt_store.save_profile(T, NAME, {**PROFILE, "process": {
        **PROFILE["process"], "allow_binaries": ["/usr/bin/git", "/usr/local/bin/terraform"]}})
    bash("git status", devices=("a", "b", "c"))
    d = draft(window_days=14)
    assert [i["value"] for i in by(d, target="process.allow_binaries")] == ["/usr/local/bin/terraform"]


# ── review, staleness, simulation ────────────────────────────────────


def test_decisions_carry_over_and_low_risk_accept_skips_removals():
    bash("npm publish")
    bash("curl https://pypi.org/x", devices=("a", "b", "c"))
    d = draft(window_days=14)
    ask = by(d, op="ask")[0]
    hd.decide(d, ask["id"], "accepted")
    assert hd.accept_low_risk(d) == 0                          # removal is not suggested
    d2 = hd.build(T, NAME, window_days=14, previous=d)
    assert by(d2, op="ask")[0]["status"] == "accepted"
    with pytest.raises(hd.NotFound):
        hd.decide(d2, "it_missing", "accepted")
    with pytest.raises(ValueError):
        hd.decide(d2, ask["id"], "maybe")


def test_a_changed_profile_makes_lines_stale():
    bash("npm publish")
    d = draft()
    rt_store.save_profile(T, NAME, {**PROFILE, "description": "edited by hand"})
    assert hd.mark_stale_if_changed(d, rt_store.get_profile(T, NAME))
    assert d["items"][0]["status"] == "stale" and d["stale"]
    with pytest.raises(hd.Stale):
        hd.decide(d, d["items"][0]["id"], "accepted")


def test_simulation_changes_only_what_accepted_lines_touch():
    bash("curl https://sast.votal.ai/register", "deny", n=3)
    bash("npm publish", n=2)
    bash("ls", n=10)
    bash("curl https://old.example.com/", "deny")
    d = draft()
    q = next(q for q in d["questions"] if q["value"]["host"] == "sast.votal.ai")
    d = hd.build(T, NAME, answers={q["id"]: "allow"}, previous=d)
    hd.decide(d, by(d, op="ask")[0]["id"], "accepted")
    sim = hd.simulate(d, ho.read(T, NAME))
    changed = {(c["shape"], c["before"], c["after"]) for c in sim["changed"]}
    assert changed == {("sast.votal.ai:443 GET /register", "denied", "allowed"),
                       ("npm publish", "allowed", "asked")}
    assert sim["calls_after"]["denied"] == sim["calls_before"]["denied"] - 3
    assert sim["accepted_lines"] == 2


def test_no_evidence_gives_an_empty_draft():
    d = draft()
    assert d["items"] == [] and d["questions"] == [] and d["evidence"]["shapes"] == 0
    assert d["purpose"] == "backend team coding agents" and d["base_hash"].startswith("sha256:")


def test_an_unknown_profile_is_not_found():
    with pytest.raises(hd.NotFound):
        hd.build(T, "nope")


# ── routes ───────────────────────────────────────────────────────────


@pytest.fixture
def client(monkeypatch):
    import api.routes_runtime_profile_draft as r
    app = FastAPI()

    @app.middleware("http")
    async def _tenant(request: Request, call_next):
        request.state.tenant_id = T
        return await call_next(request)
    app.include_router(r.router)
    app.include_router(r.settings_router)
    return TestClient(app)


URL = f"/v1/tenant/me/runtime-profiles/{NAME}/learn"


def test_routes_end_to_end(client):
    bash("curl https://sast.votal.ai/login", "deny", n=2)
    bash("npm publish")
    ho.flush()
    obs = client.get(f"{URL}/observations").json()
    assert obs["enabled"] and {s["shape"] for s in obs["shapes"]} >= {"npm publish"}
    assert client.get(f"{URL}/draft").status_code == 404
    d = client.post(f"{URL}/draft", json={"window_days": 14, "use_model": False}).json()
    qid = d["questions"][0]["id"]
    assert client.put(f"{URL}/draft/answers", json={"answers": {qid: "bogus"}}).status_code == 422
    d = client.put(f"{URL}/draft/answers", json={"answers": {qid: "allow"}}).json()
    assert by(d, target="network.allow")[0]["status"] == "accepted"
    ask = by(d, op="ask")[0]["id"]
    assert client.put(f"{URL}/draft/items/{ask}", json={"status": "accepted"}).json()["status"] == "accepted"
    assert client.put(f"{URL}/draft/items/it_nope", json={"status": "accepted"}).status_code == 404
    assert client.post(f"{URL}/draft/accept-low-risk").json() == {"accepted": 0}
    sim = client.post(f"{URL}/draft/simulate").json()
    assert len(sim["changed"]) == 2
    assert client.get(f"{URL}/draft").json()["answers"] == {qid: "allow"}
    rt_store.save_profile(T, NAME, {**PROFILE, "description": "changed"})
    assert client.put(f"{URL}/draft/items/{ask}", json={"status": "rejected"}).status_code == 409
    assert client.post("/v1/tenant/me/runtime-profiles/nope/learn/draft").status_code == 404
    assert client.get("/v1/tenant/me/runtime-profiles/Bad!/learn/draft").status_code == 400


def test_the_setting_route(client, monkeypatch):
    calls = []
    monkeypatch.setattr(ho, "set_enabled", lambda t, on, actor="": calls.append((t, on)) or
                        {"enabled": on, "deleted_profiles": 0})
    assert client.get("/v1/tenant/me/policy-learning/hooks").json()["enabled"] is True
    assert client.put("/v1/tenant/me/policy-learning/hooks", json={"enabled": False}).json() == \
        {"enabled": False, "deleted_profiles": 0}
    assert calls == [(T, False)]
    assert client.put("/v1/tenant/me/policy-learning/hooks", json={}).status_code == 422


def test_routes_are_admin_plane_only():
    src = open("core/app.py").read()
    assert "routes_runtime_profile_draft" not in src
    assert "routes_runtime_profile_draft" in open("admin_app.py").read()
    assert "COPY api/routes_runtime_profile_draft.py api/" in open("Dockerfile.admin").read()


def test_a_draft_survives_turning_collection_off_marked(monkeypatch):
    bash("npm publish")
    hd.save(T, NAME, draft())
    monkeypatch.setattr(ho, "opted_in", lambda t: False)
    assert hd.load(T, NAME)["evidence_deleted"] is True
