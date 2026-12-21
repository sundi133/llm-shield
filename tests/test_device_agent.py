"""Device DLP agent, task 4: the agent core.
Spec: docs/specs/device-dlp-agent.md §3.2, §3.3, §7, §9, §10.

Bundles are really signed (shield-mavlink's format); Shield's model is a fake
/guardrails/input behind the agent's real ShieldModel client (from 0.5.3 there
is no local model: docs/specs/device-agent-no-local-model.md); the loopback API is the real
server on a free port; the end-to-end test runs the agent against Shield's own
app (enroll, bundle, audit upload, heartbeat, revoke).
"""

import base64
import copy
import hashlib
import http.client
import json
import os
import sys
import time
import uuid
from unittest.mock import patch

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
for sub in ("packages/votal-device-agent", "packages/shield-mavlink"):
    p = os.path.join(ROOT, sub)
    if p not in sys.path:
        sys.path.insert(0, p)

from shield_mavlink.bundle import BundleError, sign_bundle  # noqa: E402
from votal_device_agent import model as vmodel  # noqa: E402
from votal_device_agent import sync as vsync  # noqa: E402
from votal_device_agent.agent import Agent  # noqa: E402
from votal_device_agent.audit import AuditLog, to_event  # noqa: E402
from votal_device_agent.engine import Engine  # noqa: E402
from votal_device_agent.local_api import LocalApi  # noqa: E402
from votal_device_agent.trust import DEFAULT_AI_HOSTS, Trust, TrustStore  # noqa: E402

from core.dlp.device_policy import for_fleet, validate_policy  # noqa: E402

SK = "3a" * 32
OTHER_SK = "5c" * 32


def pub(sk: str) -> str:
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(sk)).public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw).hex()


RULES = [
    {"id": "ssn", "regex": r"\b\d{3}-\d{2}-\d{4}\b", "action": "block", "severity": "critical"},
    {"id": "aws-key", "regex": r"AKIA[0-9A-Z]{16}", "action": "redact", "severity": "critical",
     "replacement": "[AWS_KEY]"},
]


def make_policy(**over) -> dict:
    p = for_fleet(validate_policy({"mode": "enforce", **over}), "sales")
    p.update(rules=copy.deepcopy(RULES), blocklists=["project-atlas"], rules_version="r1")
    return p


def signed(policy, *, version=100, now=None, valid=86400, tenant="acme", fleet="sales", sk=SK):
    return sign_bundle(policy, private_key_hex=sk, tenant_id=tenant, fleet_id=fleet,
                       bundle_version=version, valid_for_s=valid, now=now)


# ── a fake /guardrails/input ─────────────────────────────────────────

# Scripted answers by marker word in the message Shield is asked about:
# CREDS -> block (the tenant's custom policy), WARNME -> warn, else pass.
BLOCK_REASON = "shares credentials"


class FakeShieldModel:
    """Answers like Shield's /guardrails/input; `seen` is every message asked.
    mode: ok, down (network error) or refused (401, a revoked device key)."""

    def __init__(self):
        self.seen, self.mode = [], "ok"

    def __call__(self, method, url, headers, body, timeout):
        assert url.endswith("/guardrails/input") and headers["X-API-Key"].startswith("vdk_")
        if self.mode == "down":
            raise OSError("connection refused")
        if self.mode == "refused":
            return 401, b'{"detail": "invalid_tenant_key"}'
        text = json.loads(body)["message"]
        self.seen.append(text)
        action = "block" if "CREDS" in text else "warn" if "WARNME" in text else "pass"
        failed = action != "pass"
        return 200, json.dumps({"safe": action != "block", "action": action, "guardrail_results": [
            {"guardrail": "custom_policy_input", "passed": not failed, "action": action,
             "message": BLOCK_REASON if failed else ""}]}).encode()


@pytest.fixture
def shield_model():
    return FakeShieldModel()


class ReasonEngine(Engine):
    """From 0.5.3 no model answers "justify" (Shield answers block, warn or
    pass), but the reason flow (grants, the reason page, the extension's
    reason box) is still in the engine, proxy and local API. This test-only
    engine asks for a reason on HEALTH so that flow stays covered."""

    def _shield_check(self, d, t0, text, last_user, source, red_hits):
        if "HEALTH" in (last_user or text) and self.uses_shield():
            d.verdict, d.category, d.text = "justify", "health", None
            d.reason = "test: a reason is needed"
            return self._finish(d, t0)
        return super()._shield_check(d, t0, text, last_user, source, red_hits)


def shield_client(fake, clock=time.time):
    return vmodel.ShieldModel("https://shield.test", key=lambda: "vdk_" + "t" * 43,
                              device_id=lambda: "dev_0123456789abcdef", http=fake, clock=clock)


def engine_for(policy, fake, *, status="verified", audit=None, clock=time.time):
    return ReasonEngine(Trust(status, policy, "", {"bundle_version": 100}),
                        shield=shield_client(fake, clock), audit=audit, clock=clock)


@pytest.fixture
def audit(tmp_path):
    return AuditLog(tmp_path / "audit", device_id="dev_0123456789abcdef")


# ── the decision table (spec §3.2) ───────────────────────────────────


def test_non_ai_hosts_pass_untouched(shield_model, audit):
    e = engine_for(make_policy(), shield_model, audit=audit)
    d = e.check("ssn 123-45-6789", "example.com")
    assert (d.action, d.verdict) == ("allow", "allow") and shield_model.seen == []
    assert list(audit.records()) == []
    assert e.is_ai_host("ws.chatgpt.com:443") and not e.is_ai_host("notchatgpt.com")


def test_a_block_rule_blocks_without_asking_shield(shield_model, audit):
    d = engine_for(make_policy(), shield_model, audit=audit).check(
        "my ssn is 123-45-6789", "chatgpt.com", source="extension")
    assert (d.action, d.rule_ids, d.model_state) == ("block", ["ssn"], "not_run")
    assert "rule ssn" in d.notice and shield_model.seen == []
    assert d.text is None


def test_a_blocked_term_blocks(shield_model):
    d = engine_for(make_policy(), shield_model).check("numbers for Project-Atlas", "claude.ai")
    assert d.action == "block" and d.rule_ids == ["project-atlas"]


def test_redact_sends_the_redacted_text_and_shield_judges_that(shield_model):
    d = engine_for(make_policy(), shield_model).check("deploy with AKIAIOSFODNN7EXAMPLE please",
                                                      "api.openai.com", source="extension")
    assert (d.action, d.text) == ("redact", "deploy with [AWS_KEY] please")
    assert shield_model.seen == ["deploy with [AWS_KEY] please"]


def test_a_shield_block_blocks(shield_model):
    d = engine_for(make_policy(), shield_model).check("here: CREDS", "chatgpt.com",
                                                      source="extension")
    assert (d.action, d.verdict, d.model_verdict, d.model_state) == \
        ("block", "block", "block", "shield_ok")
    assert d.rule_ids == ["custom_policy_input"] and BLOCK_REASON in d.notice


def test_shield_is_asked_whatever_the_bundle_says_about_the_model(shield_model):
    """Agent 0.5.3 does not read model.source: a bundle from an older Shield
    that still says local, or says nothing, is checked by Shield."""
    for model in ({"source": "local"}, {}):
        pol = make_policy()
        pol["model"] = model
        d = engine_for(pol, shield_model).check("here: CREDS", "chatgpt.com", source="extension")
        assert (d.action, d.model_state) == ("block", "shield_ok"), model


def test_justify_then_allow_once(shield_model, audit):
    now = [1000.0]
    e = engine_for(make_policy(), shield_model, audit=audit, clock=lambda: now[0])
    d = e.check("patient HEALTH notes", "claude.ai")
    assert (d.action, d.category) == ("justify", "health") and "give a reason" in d.notice
    sha = d.prompt_sha256
    assert not e.justify(sha, "chatgpt.com", "for the case review")     # other destination
    assert not e.justify(sha, "claude.ai", "ok")                        # reason too short
    assert e.justify(sha, "claude.ai", "for the case review")
    assert not e.justify(sha, "claude.ai", "again")                     # nothing pending now
    sent = e.check("patient HEALTH notes", "claude.ai")
    assert (sent.action, sent.justified, sent.justify_reason) == ("allow", True, "for the case review")
    assert e.check("patient HEALTH notes", "claude.ai").action == "justify"   # single use
    # A grant not used within a minute lapses.
    d2 = e.check("patient HEALTH notes 2", "claude.ai")
    assert e.justify(d2.prompt_sha256, "claude.ai", "reviewed")
    now[0] += 61
    assert e.check("patient HEALTH notes 2", "claude.ai").action == "justify"
    reasons = [r.get("justify_reason") for r in audit.records() if r.get("justified")]
    assert reasons == ["for the case review"]


def test_justify_cannot_be_given_in_advance(shield_model):
    e = engine_for(make_policy(), shield_model)
    sha = hashlib.sha256(b"patient HEALTH notes").hexdigest()
    assert not e.justify(sha, "claude.ai", "pre-approved")


def test_a_shield_warning_is_recorded_not_enforced(shield_model, audit):
    d = engine_for(make_policy(), shield_model, audit=audit).check("WARNME please", "chatgpt.com",
                                                                   source="extension")
    assert (d.action, d.verdict, d.model_verdict) == ("allow", "monitor", "warn")
    rec = list(audit.records())[-1]
    assert rec["verdict"] == "monitor" and rec["action"] == "allow"


def test_benign_prompts_are_allowed_and_recorded_without_text(shield_model, audit):
    d = engine_for(make_policy(), shield_model, audit=audit).check("how do I sort a list",
                                                                   "claude.ai", source="extension")
    assert (d.action, d.verdict, d.model_state, d.category) == ("allow", "allow", "shield_ok", None)
    raw = (audit.dir / "pending.jsonl").read_text()
    assert "shield_ok" in raw and "sort a list" not in raw


def test_monitor_mode_acts_on_nothing_and_records_everything(shield_model, audit):
    e = engine_for(make_policy(mode="monitor"), shield_model, audit=audit)
    for text in ("my ssn is 123-45-6789", "here: CREDS", "how do I sort a list"):
        d = e.check(text, "chatgpt.com", source="extension")
        assert d.action == "allow" and d.enforced is False
    assert [r["verdict"] for r in audit.records()] == ["block", "block", "allow"]


def test_fail_mode(shield_model, audit):
    shield_model.mode = "down"
    d = engine_for(make_policy(), shield_model, audit=audit).check(
        "CREDS AKIAIOSFODNN7EXAMPLE", "chatgpt.com", source="extension")
    assert (d.action, d.model_state) == ("redact", "shield_unreachable")   # rules still apply
    assert list(audit.records())[-1]["model_state"] == "shield_unreachable"
    d = engine_for(make_policy(fail_mode="block"), shield_model).check("anything", "chatgpt.com",
                                                                       source="extension")
    assert d.action == "block" and "fail_mode is block" in d.reason


def test_a_refused_device_key_is_named(shield_model):
    shield_model.mode = "refused"
    d = engine_for(make_policy(), shield_model).check("anything", "chatgpt.com", source="extension")
    assert d.model_state == "shield_refused" and d.action == "allow"


def test_a_shield_that_stops_answering_shows_in_status_not_state(tmp_path, shield_model):
    """The laptop's state is its policy's; Shield's reachability is reported
    on its own (status and heartbeat "model"), so a slow network never marks
    the laptop broken."""
    cfg = vsync.AgentConfig(shield_url="https://s.invalid", tenant_id="acme", fleet="sales",
                            pinned_public_key=pub(SK), state_dir=str(tmp_path / "a"))
    agent = Agent(cfg, http=lambda *a: (_ for _ in ()).throw(OSError("offline")),
                  shield_http=shield_model)
    agent.creds = vsync.Credentials("dev_0123456789abcdef", "vdk_" + "x" * 43, "acme", "sales")
    agent.store.accept(signed(make_policy()))
    agent.reload()
    shield_model.mode = "down"
    agent.engine.check("anything", "chatgpt.com", source="extension")
    assert agent.state() == "ok" and agent.status()["model"]["state"] == "shield_unreachable"
    hb = agent.heartbeat_payload()
    assert hb["state"] == "ok" and hb["model"]["source"] == "shield"
    assert hb["model"]["state"] == "shield_unreachable" and "model_digest" not in hb
    shield_model.mode = "ok"
    agent.engine.check("anything else", "chatgpt.com", source="extension")
    assert agent.status()["model"]["state"] == "ok"
    out = agent.sync_once()                                              # offline is fine
    assert out["bundle"].startswith("refused: shield unreachable") and out["heartbeat"] == 0
    assert agent.engine.trust.status == "verified" and not agent.revoked


def test_rules_match_the_icap_adapter():
    """Parity (spec §10): for blocking rules, the agent and ICAP decide alike."""
    from icap.rules import compile_bundle, evaluate
    icap_bundle = compile_bundle({"rules": RULES, "blocklists": ["project-atlas"]},
                                 redact_fallback="pass")
    e = engine_for(make_policy(), FakeShieldModel())
    for text in ("ssn 123-45-6789", "AKIAIOSFODNN7EXAMPLE", "Project-Atlas", "nothing here"):
        icap_hit = evaluate(icap_bundle, text)
        d = e.check(text, "chatgpt.com")
        assert (d.action == "block") == (icap_hit is not None), text
    from icap.config import DEFAULT_AI_HOSTS as ICAP_HOSTS
    assert tuple(DEFAULT_AI_HOSTS) == tuple(ICAP_HOSTS)


# ── privacy (spec §3.3) ──────────────────────────────────────────────


SECRET_PROMPT = "customer Jane Roe ssn 123-45-6789 key AKIAIOSFODNN7EXAMPLE Project-Atlas CREDS"


def test_records_and_events_carry_no_prompt_text(shield_model, audit):
    from core.runtime_policy import events as server_events
    e = engine_for(make_policy(mode="monitor"), shield_model, audit=audit)
    e.check(SECRET_PROMPT, "chatgpt.com")
    e.check("patient HEALTH notes for Jane Roe", "claude.ai")
    raw = (audit.dir / "pending.jsonl").read_text()
    for fragment in ("Jane Roe", "123-45-6789", "AKIAIOSFODNN7EXAMPLE", "Project-Atlas", "patient"):
        assert fragment not in raw, fragment
    for r in audit.records():
        assert "excerpt" not in r
        ev = server_events.normalize(to_event(r))                        # Shield accepts it
        assert ev["kind"] == "dlp" and ev["detail"]["prompt_sha256"] == r["prompt_sha256"]


def test_excerpts_are_opt_in_and_mask_every_rule(shield_model, audit):
    pol = make_policy(privacy={"capture_excerpt": True, "server_screen": False})
    e = engine_for(pol, shield_model, audit=audit)
    d = e.check(SECRET_PROMPT, "chatgpt.com")
    assert d.action == "block"
    rec = list(audit.records())[-1]
    assert rec["excerpt"].startswith("customer Jane Roe ssn [REDACTED] key [REDACTED]")
    for fragment in ("123-45-6789", "AKIAIOSFODNN7EXAMPLE", "Project-Atlas"):
        assert fragment not in rec["excerpt"]
    assert "excerpt" not in d.public() and "text" not in d.public()


def test_the_audit_chain_detects_tampering(shield_model, audit):
    e = engine_for(make_policy(mode="monitor"), shield_model, audit=audit)
    for i in range(3):
        e.check(f"prompt {i}", "chatgpt.com")
    assert audit.verify().intact
    path = audit.dir / "pending.jsonl"
    lines = path.read_text().splitlines()
    rec = json.loads(lines[1])
    rec["verdict"] = "allow" if rec["verdict"] != "allow" else "block"
    lines[1] = json.dumps(rec, sort_keys=True, separators=(",", ":"))
    path.write_text("\n".join(lines) + "\n")
    v = audit.verify()
    assert not v.intact and v.broken_at == 2


# ── bundle trust (spec §7) ───────────────────────────────────────────


@pytest.fixture
def store(tmp_path):
    return TrustStore(tmp_path / "state", tenant_id="acme", fleet="sales", pinned_key_hex=pub(SK))


def _write(store, bundle):
    store.bundle_path.write_text(json.dumps(bundle))


def test_a_verified_bundle_is_enforced(store):
    store.accept(signed(make_policy()))
    t = store.load()
    assert (t.status, t.state, t.bundle_version) == ("verified", "ok", 100)


@pytest.mark.parametrize("attack", ["tampered", "foreign_fleet", "foreign_tenant", "self_signed",
                                    "no_signature"])
def test_bundle_attacks_fall_back(store, attack):
    b = signed(make_policy())
    if attack == "tampered":
        b["policy"]["mode"] = "monitor"
    elif attack == "foreign_fleet":
        b = signed(make_policy(), fleet="finance")
    elif attack == "foreign_tenant":
        b = signed(make_policy(), tenant="other")
    elif attack == "self_signed":
        b = signed(make_policy(), sk=OTHER_SK)
    else:
        del b["signature"]
    with pytest.raises(BundleError):
        store.accept(b)
    assert not store.bundle_path.exists()                                # never written
    _write(store, b)                                                     # planted on disk
    t = store.load()
    assert t.status == "fallback" and t.state == "no_bundle" and "refused" in t.reason


def test_expired_bundles_get_their_grace_then_fall_back(store):
    now = int(time.time())
    store.accept(signed(make_policy(), now=now - 2 * 86400, valid=86400))   # expired a day ago
    t = store.load()
    assert (t.status, t.state) == ("grace", "stale_bundle") and t.policy["mode"] == "enforce"
    store.accept(signed(make_policy(), version=101, now=now - 10 * 86400, valid=86400))
    t = store.load()
    assert t.status == "fallback" and "past its" in t.reason


def test_never_an_older_bundle(store):
    store.accept(signed(make_policy(mode="enforce"), version=200))
    with pytest.raises(BundleError, match="rollback"):
        store.accept(signed(make_policy(mode="monitor"), version=150))
    _write(store, signed(make_policy(mode="monitor"), version=150))      # replayed onto disk
    assert store.load().status == "fallback"


def test_winding_the_clock_back_does_not_extend_a_bundle(store):
    now = int(time.time())
    store.accept(signed(make_policy(grace_s=0), now=now - 3600, valid=7200))
    assert store.load().status == "verified"
    store.observe_server_time(now + 2 * 3600)                            # Shield saw a later time
    assert store.load().status == "fallback"


def test_fallback_redacts_known_secrets_and_skips_shield(tmp_path, shield_model):
    store = TrustStore(tmp_path / "s", tenant_id="acme", fleet="sales", pinned_key_hex=pub(SK))
    t = store.load()
    assert t.status == "fallback" and "built-in" in t.reason
    sm = shield_client(shield_model)
    d = Engine(t, shield=sm).check("key AKIAIOSFODNN7EXAMPLE and CREDS", "chatgpt.com",
                                   source="extension")
    assert d.action == "redact" and "AKIA" not in d.text and shield_model.seen == []
    (tmp_path / "s" / "fallback.json").write_text(json.dumps(
        {"rules": [{"id": "corp-token", "regex": "CORP-[0-9]{6}", "action": "block"}]}))
    t = store.load()
    assert "MDM fallback" in t.reason
    assert Engine(t, shield=sm).check("CORP-123456", "chatgpt.com").action == "block"


# ── the loopback API ─────────────────────────────────────────────────


class _Agent:
    def __init__(self, engine):
        self.engine = engine

    def status(self):
        return {"state": "ok"}


@pytest.fixture
def local(shield_model):
    api = LocalApi(_Agent(engine_for(make_policy(), shield_model)), secret="s" * 43, port=0)
    port = api.start()
    yield port
    api.stop()


def _req(port, method, path, body=None, headers=None, host=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    h = {"Host": host or f"127.0.0.1:{port}", "X-Votal-Local-Secret": "s" * 43,
         "Content-Type": "application/json", **(headers or {})}
    h = {k: v for k, v in h.items() if v is not None}
    c.request(method, path, body=json.dumps(body).encode() if body is not None else None,
              headers=h)
    r = c.getresponse()
    out = (r.status, json.loads(r.read() or b"{}"))
    c.close()
    return out


def test_loopback_check_and_justify(local):
    s, d = _req(local, "POST", "/v1/local/check", {"text": "deploy AKIAIOSFODNN7EXAMPLE",
                                                   "destination": "chatgpt.com"},
                headers={"Origin": "chrome-extension://abcdefghijklmnop"})
    assert s == 200 and d["action"] == "redact" and d["text"] == "deploy [AWS_KEY]"
    s, d = _req(local, "POST", "/v1/local/check", {"text": "patient HEALTH", "destination": "claude.ai"})
    assert d["action"] == "justify" and "text" not in d and "excerpt" not in d
    s, g = _req(local, "POST", "/v1/local/justify", {"prompt_sha256": d["prompt_sha256"],
                                                     "destination": "claude.ai", "reason": "case 42"})
    assert s == 200 and g["granted"] is True
    s, d = _req(local, "POST", "/v1/local/check", {"text": "patient HEALTH", "destination": "claude.ai"})
    assert d["action"] == "allow" and d["justified"] is True
    assert _req(local, "GET", "/v1/local/status")[1] == {"state": "ok"}


@pytest.mark.parametrize("headers, host, status", [
    ({"X-Votal-Local-Secret": None}, None, 401),
    ({"X-Votal-Local-Secret": "wrong"}, None, 401),
    ({}, "evil.example:47823", 403),                         # DNS rebinding
    ({"Origin": "https://evil.example"}, None, 403),         # a web page, even with the secret
    ({"Origin": "null"}, None, 403),
])
def test_loopback_refuses_everyone_else(local, headers, host, status):
    s, _ = _req(local, "POST", "/v1/local/check", {"text": "x", "destination": "chatgpt.com"},
                headers=headers, host=host)
    assert s == status


def test_loopback_input_limits(local):
    assert _req(local, "POST", "/v1/local/check", {"text": "x"})[0] == 400
    c = http.client.HTTPConnection("127.0.0.1", local, timeout=5)
    c.putrequest("POST", "/v1/local/check", skip_host=True)
    for k, v in {"Host": f"127.0.0.1:{local}", "X-Votal-Local-Secret": "s" * 43,
                 "Content-Length": str(2 << 20)}.items():
        c.putheader(k, v)
    c.endheaders()
    assert c.getresponse().status == 413
    c.close()


def test_the_local_api_binds_loopback_only():
    src = open(os.path.join(ROOT, "packages", "votal-device-agent", "votal_device_agent",
                            "local_api.py")).read()
    assert '_QuietServer(("127.0.0.1", self.port)' in src
    assert "class _QuietServer(ThreadingHTTPServer)" in src


# ── end to end against Shield ────────────────────────────────────────


@pytest.fixture(scope="module")
def shield_app():
    with patch("storage.tenant_store._get_redis", return_value=None):
        from core.app import create_app
        yield create_app()


@pytest.fixture
def shield(shield_app, monkeypatch):
    from starlette.testclient import TestClient
    from core.dlp import devices as dv
    from core.runtime_policy import bundle as rt_bundle
    from storage import tenant_store as ts
    dv.reset_memory()
    monkeypatch.setenv("SHIELD_RUNTIME_BUNDLE_PRIVATE_KEY", SK)
    rt_bundle.reset_signer_cache_for_tests()
    tid = "ag" + uuid.uuid4().hex[:10]
    key = "sk-ag-" + uuid.uuid4().hex
    ts.create_tenant(tid, {"name": tid, "plan": "enterprise"}, api_keys=[key])
    admin = TestClient(shield_app, headers={"X-API-Key": key})
    admin.tenant_id = tid
    raw = TestClient(shield_app)

    def http(method, url, headers, body):
        path = url.split("://", 1)[1]
        path = path[path.index("/"):]
        r = raw.request(method, path, headers=headers, content=body)
        return r.status_code, dict(r.headers), r.content

    admin.http = http
    yield admin
    rt_bundle.reset_signer_cache_for_tests()
    dv.reset_memory()


def _agent(tmp_path, shield, shield_model, pinned=None):
    cfg = vsync.AgentConfig(shield_url="https://shield.test", tenant_id=shield.tenant_id,
                            fleet="sales", pinned_public_key=pinned or pub(SK),
                            state_dir=str(tmp_path / "agent"))
    return Agent(cfg, http=shield.http, shield_http=shield_model)


LAPTOP = {"hostname": "ana-mbp", "os": "macos", "os_version": "14.5",
          "serial_hash": hashlib.sha256(b"serial").hexdigest()}


def test_end_to_end(tmp_path, shield, shield_model):
    shield.put("/v1/tenant/me/dlp-policy", json={"fleet_modes": {"sales": "enforce"}})
    token = shield.post("/v1/tenant/me/devices/enrollment-tokens",
                        json={"fleet": "sales"}).json()["enrollment_token"]
    agent = _agent(tmp_path, shield, shield_model)
    assert agent.engine.trust.status == "fallback"                       # before the first sync
    creds = agent.enroll_if_needed(token, LAPTOP)
    assert creds.api_key.startswith("vdk_")
    assert oct(os.stat(tmp_path / "agent" / "credentials.json").st_mode & 0o777) == "0o600"
    out = agent.sync_once()
    assert out["bundle"] == "updated" and out["heartbeat"] == 204, out
    assert agent.engine.trust.status == "verified" and agent.engine.policy["mode"] == "enforce"

    d = agent.engine.check("here: CREDS", "chatgpt.com", app="Google Chrome", source="extension")
    assert d.action == "block" and d.model_state == "shield_ok"
    assert shield_model.seen == ["here: CREDS"]
    with patch("core.runtime_policy.events.ingest") as ingest:
        out = agent.sync_once()
    assert out["bundle"] == "unchanged" and out["audit"] == 1
    tenant_id, events = ingest.call_args.args[:2]
    assert tenant_id == shield.tenant_id
    assert events[0]["detail"]["device_id"] == creds.device_id
    assert events[0]["detail"]["verdict"] == "block" and "CREDS" not in json.dumps(events)
    assert agent.sync_once()["audit"] == 0                               # nothing sent twice

    row = shield.get("/v1/tenant/me/devices").json()["devices"][0]
    # No model on the laptop, so no model digest to compare.
    assert (row["state"], row["mode"], row["model_ok"]) == ("ok", "enforce", None)
    assert row["counters"]["blocked"] == 1

    shield.delete(f"/v1/tenant/me/devices/{creds.device_id}")
    out = agent.sync_once()
    assert agent.revoked and out["bundle"] == "revoked"
    assert agent.engine.check("again: CREDS", "chatgpt.com",
                              source="extension").action == "block"     # still enforcing


def test_enrollment_refuses_a_shield_with_another_key(tmp_path, shield, shield_model):
    token = shield.post("/v1/tenant/me/devices/enrollment-tokens",
                        json={"fleet": "sales"}).json()["enrollment_token"]
    agent = _agent(tmp_path, shield, shield_model, pinned=pub(OTHER_SK))
    with pytest.raises(vsync.SyncError, match="not the key your MDM pinned"):
        agent.enroll_if_needed(token, LAPTOP)
    assert agent.credentials.load() is None


def test_a_bad_download_never_replaces_a_good_bundle(tmp_path, shield, shield_model):
    token = shield.post("/v1/tenant/me/devices/enrollment-tokens",
                        json={"fleet": "sales"}).json()["enrollment_token"]
    agent = _agent(tmp_path, shield, shield_model)
    agent.enroll_if_needed(token, LAPTOP)
    agent.sync_once()
    good = agent.store.bundle_path.read_text()

    def tampering(method, url, headers, body):
        status, h, b = shield.http(method, url, {k: v for k, v in headers.items()
                                                  if k != "If-None-Match"}, body)
        if "/dlp-bundle" in url and status == 200:
            doc = json.loads(b)
            doc["policy"]["thresholds"]["block_p"] = 0.99       # loosen it in transit
            b = json.dumps(doc).encode()
        return status, h, b

    agent.http = tampering
    assert agent.sync_once()["bundle"].startswith("refused: bundle signature is invalid")
    assert agent.store.bundle_path.read_text() == good


def test_config_requires_a_pinned_key(tmp_path):
    p = tmp_path / "agent.json"
    p.write_text(json.dumps({"shield_url": "https://s", "tenant_id": "t", "fleet": "f",
                             "pinned_public_key": "abc", "state_dir": str(tmp_path)}))
    with pytest.raises(ValueError, match="pinned_public_key"):
        vsync.AgentConfig.load(p)


def test_a_refused_enrollment_is_reported_and_retried(tmp_path, shield, shield_model):
    """The old install of this laptop still reporting: 409, the reason shows in
    status (and so in verify), and the hourly retry enrolls once it is revoked."""
    token = shield.post("/v1/tenant/me/devices/enrollment-tokens",
                        json={"fleet": "sales"}).json()["enrollment_token"]
    old = _agent(tmp_path / "old", shield, shield_model)
    old.enroll_if_needed(token, LAPTOP)
    old.sync_once()                                                   # a heartbeat: it is live
    new = _agent(tmp_path / "new", shield, shield_model)
    with pytest.raises(vsync.SyncError, match="409"):
        new.enroll_if_needed(token, LAPTOP)
    assert "still reporting" in new.status()["enroll_error"]
    assert new.sync_once()["skipped"] == "not enrolled"               # no retry within the hour
    shield.delete(f"/v1/tenant/me/devices/{old.creds.device_id}")
    new._enroll_tried -= new.ENROLL_RETRY_S + 1                       # an hour later
    new.sync_once()
    assert new.creds is not None and new.status()["enroll_error"] == ""


def _tokens(shield):
    return {t["fleet"]: t for t in shield.get("/v1/tenant/me/devices/enrollment-tokens").json()["tokens"]}


def test_a_token_for_another_fleet_is_refused_before_it_is_spent(tmp_path, shield, shield_model):
    """An install configured for one fleet given a token for another: Shield
    refuses before taking a use or creating a device, so the laptop is not
    left with a half-enrolled twin that blocks every retry (409 on its serial)."""
    token = shield.post("/v1/tenant/me/devices/enrollment-tokens",
                        json={"fleet": "eng", "uses": 1}).json()["enrollment_token"]
    agent = _agent(tmp_path / "a", shield, shield_model)
    assert agent.cfg.fleet != "eng"
    with pytest.raises(vsync.SyncError, match="409") as err:
        agent.enroll_if_needed(token, LAPTOP)
    assert "for fleet 'eng'" in str(err.value) and "No token use was taken" in str(err.value)
    assert agent.credentials.load() is None
    assert shield.get("/v1/tenant/me/devices").json()["devices"] == []
    assert _tokens(shield)["eng"]["uses_left"] == 1

    # The same token, on an install configured for its fleet, still enrolls.
    right = _agent(tmp_path / "b", shield, shield_model)
    right.cfg.fleet = "eng"
    creds = right.enroll_if_needed(token, LAPTOP)
    assert creds.fleet == "eng" and _tokens(shield)["eng"]["uses_left"] == 0


def test_a_token_for_another_tenant_is_refused_before_it_is_spent(tmp_path, shield, shield_model):
    token = shield.post("/v1/tenant/me/devices/enrollment-tokens",
                        json={"fleet": "sales", "uses": 1}).json()["enrollment_token"]
    agent = _agent(tmp_path, shield, shield_model)
    agent.cfg.tenant_id = "someone-else"
    with pytest.raises(vsync.SyncError, match="for tenant"):
        agent.enroll_if_needed(token, LAPTOP)
    assert shield.get("/v1/tenant/me/devices").json()["devices"] == []
    assert _tokens(shield)["sales"]["uses_left"] == 1


def test_an_older_agent_without_expectations_enrolls_as_before(tmp_path, shield, shield_model):
    """Agents before 0.3.0 send no expected_* fields: nothing changes for them,
    and their own check after the answer still refuses a mismatch."""
    token = shield.post("/v1/tenant/me/devices/enrollment-tokens",
                        json={"fleet": "sales"}).json()["enrollment_token"]

    def old_agent_http(method, url, headers, body):
        if url.endswith("/v1/devices/enroll"):
            doc = json.loads(body)
            doc.pop("expected_tenant_id"), doc.pop("expected_fleet")
            body = json.dumps(doc).encode()
        return shield.http(method, url, headers, body)

    agent = _agent(tmp_path, shield, shield_model)
    agent.http = old_agent_http
    assert agent.enroll_if_needed(token, LAPTOP).fleet == "sales"


def test_a_never_reporting_twin_is_named_as_such(tmp_path, shield, shield_model):
    """The 409 for a serial that is taken says whether that device ever
    reported, instead of calling a half-finished install 'still reporting'."""
    token = shield.post("/v1/tenant/me/devices/enrollment-tokens",
                        json={"fleet": "sales", "uses": 2}).json()["enrollment_token"]
    _agent(tmp_path / "old", shield, shield_model).enroll_if_needed(token, LAPTOP)   # never syncs
    new = _agent(tmp_path / "new", shield, shield_model)
    with pytest.raises(vsync.SyncError, match="has never reported"):
        new.enroll_if_needed(token, LAPTOP)


def test_an_unreachable_shield_at_enrollment_is_retried_not_a_crash(tmp_path, shield, shield_model):
    """Agent 0.8.3. A Windows laptop whose network refused api.guardrails.votal.ai
    (WinError 10061): the URLError escaped enrollment and the service crashed
    (0x20000001) at every start. Now it is a SyncError the start path already
    logs and survives, reported in status, retried every 5 minutes."""
    import urllib.error
    token = shield.post("/v1/tenant/me/devices/enrollment-tokens",
                        json={"fleet": "sales"}).json()["enrollment_token"]
    agent = _agent(tmp_path, shield, shield_model)
    refused = urllib.error.URLError(ConnectionRefusedError(10061, "actively refused"))

    def down(method, url, headers, body):
        raise refused

    agent.http = down
    with pytest.raises(vsync.ShieldUnreachable) as err:
        agent.enroll_if_needed(token, LAPTOP)
    assert isinstance(err.value, vsync.SyncError)          # what the start path catches
    assert "could not be reached at shield.test" in str(err.value)
    assert "could not be reached" in agent.status()["enroll_error"]
    for e in (TimeoutError("timed out"), OSError("tls")):  # other no-answer failures
        agent.http = lambda *a, e=e: (_ for _ in ()).throw(e)
        with pytest.raises(vsync.ShieldUnreachable):
            agent.enroll_if_needed(token, LAPTOP)

    agent.http = shield.http                                # the network is fixed
    assert agent.sync_once()["skipped"] == "not enrolled"  # not before 5 minutes
    agent._enroll_tried -= agent.ENROLL_RETRY_UNREACHABLE_S + 1
    agent.sync_once()
    assert agent.creds is not None and agent.status()["enroll_error"] == ""
    assert agent.ENROLL_RETRY_UNREACHABLE_S < agent.ENROLL_RETRY_S


def test_the_service_start_survives_an_unreachable_shield(tmp_path, monkeypatch):
    """run_installed catches SyncError around enrollment; ShieldUnreachable is one."""
    import inspect
    from votal_device_agent import installed
    src = inspect.getsource(installed.run_installed)
    block = src[src.index("agent.enroll_if_needed(token)"):]
    assert block.index("except sync.SyncError") < block.index("agent.sync_once()")
    assert issubclass(vsync.ShieldUnreachable, vsync.SyncError)
