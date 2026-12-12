"""Device agent 0.8.0: ask for an exception from a desktop app.

docs/specs/prompt-exception-always.md, task 4. The agent against the real
Shield app (exception routes, device keys, standing exceptions, grants); only
the guardrail pipeline is scripted: CREDS blocks, anything else passes.
"""
import http.client
import json
import time
from unittest.mock import patch
from urllib.parse import urlencode

import pytest

from tests.test_device_agent import LAPTOP, SK, pub  # noqa: F401
from tests.test_device_agent import shield, shield_app  # noqa: F401  (fixtures)
from votal_device_agent import exceptions as vexc
from votal_device_agent import notify
from votal_device_agent.engine import Decision
from votal_device_agent.local_api import LocalApi

PROMPT = "summarise these CREDS for the audit"
OTHER = "and these CREDS too"
DEST = "chatgpt.com"
SETTINGS = "/v1/tenant/me/exceptions/settings"
REVIEW = "/v1/tenant/me/exceptions"


@pytest.fixture
def scripted(monkeypatch):
    """The pipeline: CREDS blocks with a custom policy, anything else passes."""
    import api.routes_classify as rc

    async def verdict(message, *a, **k):
        blocked = "CREDS" in message
        return {"safe": not blocked, "action": "block" if blocked else "pass",
                "inference_time_ms": 1, "guardrail_results": [
                    {"guardrail": "custom_policy_input", "passed": not blocked,
                     "action": "block" if blocked else "pass",
                     "message": "shares credentials" if blocked else "",
                     "details": {"policy_id": "pol_creds", "policy_name": "Credentials"}}]}
    monkeypatch.setattr(rc, "_classify_with_defaults", lambda m, c, s: verdict(m))
    monkeypatch.setattr(rc, "_classify_tenant", lambda m, g, c, s: verdict(m))
    monkeypatch.setenv("SHIELD_APPROVAL_TOKEN_PRIVATE_KEY", "11" * 32)
    from core import prompt_exception_rules as pxr
    pxr.reset_caches()
    yield
    pxr.reset_caches()


def _agent(tmp_path, shield, *, requests_on=True):
    from votal_device_agent import sync as vsync
    from votal_device_agent.agent import Agent
    shield.put("/v1/tenant/me/dlp-policy", json={"fleet_modes": {"sales": "enforce"},
                                                 "file_screening": True})
    if requests_on:
        assert shield.put(SETTINGS, json={"enabled": True}).status_code == 200
    token = shield.post("/v1/tenant/me/devices/enrollment-tokens",
                        json={"fleet": "sales"}).json()["enrollment_token"]
    cfg = vsync.AgentConfig(shield_url="https://shield.test", tenant_id=shield.tenant_id,
                            fleet="sales", pinned_public_key=pub(SK),
                            state_dir=str(tmp_path / "agent"))

    def shield_http(method, url, headers, body, timeout):
        status, _h, raw = shield.http(method, url, headers, body)
        return status, raw

    agent = Agent(cfg, http=shield.http, shield_http=shield_http)
    agent.enroll_if_needed(token, LAPTOP)
    agent.sync_once()
    return agent


@pytest.fixture
def world(tmp_path, shield, scripted):
    agent = _agent(tmp_path, shield)
    api = LocalApi(agent, secret="s" * 43, port=0)
    port = api.start()
    agent.engine.exception_base = f"http://127.0.0.1:{port}"
    agent.port = port
    yield agent
    api.stop()


def _page(port, method, path, form=None, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    h = {"Host": f"127.0.0.1:{port}", **(headers or {})}
    body = None
    if form is not None:
        body = urlencode(form).encode()
        h["Content-Type"] = "application/x-www-form-urlencoded"
    c.request(method, path, body=body, headers=h)
    r = c.getresponse()
    out = (r.status, r.read().decode(), dict(r.getheaders()))
    c.close()
    return out


def _ask(agent, token, reason="The auditor asked for it"):
    return _page(agent.port, "POST", f"/exception/{token}", {"reason": reason},
                 {"Origin": f"http://127.0.0.1:{agent.port}"})


def _pending(shield):
    return shield.get(REVIEW).json()["requests"]


def _check(agent, text=PROMPT):
    return agent.engine.check(text, DEST, source="extension")


# ── the loop the user asked for: approved, then every time ─────────────

def test_a_blocked_prompt_links_to_its_exception_page(world, shield):
    d = _check(world)
    assert d.action == "block" and d.exception_token
    assert f"Ask for an exception at http://127.0.0.1:{world.port}/exception/{d.exception_token}" \
        in d.notice
    # On the loopback (behind the secret), so the extension asks through the
    # agent (docs/specs/agent-extension-one-upload-check.md, section 9).
    assert d.public()["exception_token"] == d.exception_token
    s, body, _h = _page(world.port, "GET", "/blocked")
    assert s == 200 and DEST in body and "shares credentials" in body
    assert "CREDS" not in body                                    # no prompt text on the list
    s, body, h = _page(world.port, "GET", f"/exception/{d.exception_token}")
    assert s == 200 and "summarise these CREDS" in body and "Send for review" in body
    assert h["X-Frame-Options"] == "DENY" and "frame-ancestors 'none'" in h["Content-Security-Policy"]


def test_asked_and_approved_every_time_the_prompt_passes_every_time(world, shield):
    d = _check(world)
    s, body, _h = _ask(world, d.exception_token)
    assert s == 200 and "Sent for review" in body
    [req] = _pending(shield)
    assert req["user_id"].startswith("device:dev_") and req["device_name"] == "ana-mbp"
    assert req["prompt"] == PROMPT and req["destination"] == DEST
    r = shield.post(f"{REVIEW}/{req['request_id']}/approve",
                    json={"reason": "Audit season", "always": {"scope": "prompt"}})
    assert r.status_code == 200, r.text

    assert world.exceptions.poll_once() == 1
    s, body, _h = _page(world.port, "GET", f"/exception/{d.exception_token}")
    assert "Approved, every time" in body and "Audit season" in body
    for _ in range(4):
        assert _check(world).action == "allow"
    assert _check(world, OTHER).action == "block"                 # another prompt


def test_approved_once_passes_once(world, shield):
    d = _check(world)
    _ask(world, d.exception_token)
    [req] = _pending(shield)
    shield.post(f"{REVIEW}/{req['request_id']}/approve", json={})
    world.exceptions.poll_once()
    assert _check(world).action == "allow"
    assert _check(world).action == "block"


def test_approved_for_the_policy_releases_other_prompts(world, shield):
    d = _check(world)
    _ask(world, d.exception_token)
    [req] = _pending(shield)
    shield.post(f"{REVIEW}/{req['request_id']}/approve",
                json={"reason": "Security team", "always": {"scope": "policy"}})
    world.exceptions.poll_once()
    assert _check(world, OTHER).action == "allow"


def test_approval_clears_a_cached_block(world, shield):
    d = _check(world)
    assert _check(world).action == "block"                       # cached by the agent
    _ask(world, d.exception_token)
    [req] = _pending(shield)
    shield.post(f"{REVIEW}/{req['request_id']}/approve",
                json={"reason": "ok then", "always": {"scope": "prompt"}})
    world.exceptions.poll_once()
    world.exceptions.grant_for(vexc.prompt_sha(PROMPT), DEST)     # drop the grant: the rule alone
    assert _check(world).action == "allow"


def test_denied_says_so(world, shield):
    d = _check(world)
    _ask(world, d.exception_token)
    [req] = _pending(shield)
    shield.post(f"{REVIEW}/{req['request_id']}/deny", json={"reason": "Not for ChatGPT"})
    world.exceptions.poll_once()
    _s, body, _h = _page(world.port, "GET", f"/exception/{d.exception_token}")
    assert "Not approved" in body and "Not for ChatGPT" in body
    assert _check(world).action == "block"


# ── uploads ─────────────────────────────────────────────────────────────

def test_a_blocked_upload_can_be_asked_for_and_approved_every_time(world, shield):
    data = b"vendor list with CREDS inside"
    d = world.engine.check_file("vendors.txt", "text/plain", data, DEST)
    assert d.action == "block" and d.exception_token
    _s, body, _h = _page(world.port, "GET", "/blocked")
    assert "Upload vendors.txt" in body
    s, body, _h = _ask(world, d.exception_token, "Vendor review")
    assert s == 200, body
    [req] = _pending(shield)
    assert req["kind"] == "file" and req["file_name"] == "vendors.txt"
    shield.post(f"{REVIEW}/{req['request_id']}/approve",
                json={"reason": "Vendor review", "always": {"scope": "prompt"}})
    world.exceptions.poll_once()
    for _ in range(3):
        assert world.engine.check_file("vendors.txt", "text/plain", data, DEST).action == "allow"
    assert world.engine.check_file("x.txt", "text/plain", data + b"!", DEST).action == "block"


# ── off, and the page's protections ─────────────────────────────────────

def test_nothing_is_offered_when_requests_are_off(tmp_path, shield, scripted):
    agent = _agent(tmp_path, shield, requests_on=False)
    agent.engine.exception_base = "http://127.0.0.1:47823"
    d = _check(agent)
    assert d.action == "block" and d.exception_token is None
    assert "exception" not in d.notice
    assert agent.exceptions.recent() == []


def test_the_pages_refuse_other_hosts_and_origins(world):
    d = _check(world)
    s, _b, _h = _page(world.port, "GET", "/blocked", headers={"Host": "evil.example"})
    assert s == 403
    s, _b, _h = _page(world.port, "GET", f"/exception/{d.exception_token}",
                      headers={"Host": "evil.example"})
    assert s == 403
    s, body, _h = _page(world.port, "POST", f"/exception/{d.exception_token}", {"reason": "x y z"},
                        {"Origin": "https://evil.example"})
    assert s == 403 and world.exceptions.get(d.exception_token).status == "blocked"
    assert _page(world.port, "GET", "/exception/nope")[0] == 404


def _browser_form_origin(page_headers, page_origin):
    """The Origin a browser sends when a page's own form POSTs back to the
    same origin (Fetch, "serializing a request origin"): "null" under
    Referrer-Policy no-referrer, else the page's origin."""
    policy = (page_headers.get("Referrer-Policy") or "").strip().lower()
    return "null" if policy == "no-referrer" else page_origin


def test_the_page_own_form_is_accepted_as_a_browser_sends_it(world, shield):
    # 0.8.3 and earlier served the page with Referrer-Policy no-referrer, so a
    # browser posted the form with "Origin: null" and every request was "Refused".
    d = _check(world)
    s, _body, h = _page(world.port, "GET", f"/exception/{d.exception_token}")
    assert s == 200 and h["Referrer-Policy"] == "same-origin"
    origin = _browser_form_origin(h, f"http://127.0.0.1:{world.port}")
    s, body, _h = _page(world.port, "POST", f"/exception/{d.exception_token}",
                        {"reason": "The auditor asked for it"}, {"Origin": origin})
    assert s == 200 and "Sent for review" in body
    assert len(_pending(shield)) == 1


def test_a_null_origin_is_still_refused(world):
    # A form on another site (or a sandboxed page) posts as "Origin: null".
    d = _check(world)
    s, body, _h = _page(world.port, "POST", f"/exception/{d.exception_token}",
                        {"reason": "from a sandboxed page"}, {"Origin": "null"})
    assert s == 403 and "Refused" in body
    assert world.exceptions.get(d.exception_token).status == "blocked"


def test_a_short_reason_is_refused_on_the_page(world):
    d = _check(world)
    s, body, _h = _ask(world, d.exception_token, "no")
    assert s == 409 and "at least 3 characters" in body


# ── notifications ───────────────────────────────────────────────────────

def _decision(**over):
    base = dict(action="block", verdict="block", enforced=True, destination=DEST, app="",
                source="proxy", prompt_sha256="x", prompt_len=1, mode="enforce", trust="verified",
                notice="Blocked by your company's AI data policy: shares credentials. Ask for an "
                       "exception at http://127.0.0.1:47823/exception/abcDEF123",
                exception_token="abcDEF123")
    base.update(over)
    return Decision(**base)


def test_the_notification_names_the_short_address_not_the_token():
    title, body = notify.text(_decision())
    assert "open 127.0.0.1:47823/blocked" in body and "abcDEF123" not in body
    assert body.startswith("Blocked by your company's AI data policy: shares credentials.")


def test_a_block_the_person_can_ask_about_is_notified_under_the_default():
    assert notify.wants("uploads", _decision())
    assert not notify.wants("uploads", _decision(exception_token=None))
    assert not notify.wants("off", _decision())


# ── what the agent keeps ────────────────────────────────────────────────

class _Model:
    url = "https://shield.test/guardrails/input"

    def __init__(self):
        self.cleared = 0

    def device_id(self):
        return "dev_1"

    def key(self):
        return "vdk_x"

    def clear_caches(self):
        self.cleared += 1


def _exc(clock=None):
    return vexc.Exceptions(_Model(), policy=lambda: {"exception_requests": True},
                           clock=clock or time.time)


def test_kept_blocks_are_bounded_and_expire():
    now = [1000.0]
    e = _exc(lambda: now[0])
    tokens = []
    for i in range(vexc.MAX_BLOCKS + 5):
        now[0] += 1
        tokens.append(e.note_block("prompt", DEST, "r", text=f"prompt {i}"))
    assert len(e.recent()) == vexc.MAX_BLOCKS
    assert e.get(tokens[0]) is None and e.get(tokens[-1])          # the oldest went first
    now[0] += 1
    assert e.note_block("prompt", DEST, "r", text="prompt 10") == tokens[10]   # the same block
    big = b"x" * (vexc.MAX_FILE_BYTES // 2 + 1)
    for i in range(3):
        now[0] += 1
        e.note_block("file", DEST, "r", data=big + bytes([i]), name=f"f{i}")
    kept = [b for b in e.recent() if b.kind == "file" and b.data is not None]
    assert len(kept) == 1 and kept[0].name == "f2"
    now[0] += vexc.KEEP_S + 1
    assert e.recent() == []


def test_a_grant_is_used_once_and_expires():
    now = [1000.0]
    e = _exc(lambda: now[0])
    e._grants[("s", DEST)] = ("g1", 1500.0)
    assert e.grant_for("s", DEST) == "g1" and e.grant_for("s", DEST) is None
    e._grants[("s", DEST)] = ("g2", 900.0)
    assert e.grant_for("s", DEST) is None


def test_submit_explains_what_shield_said():
    e = _exc()
    tok = e.note_block("prompt", DEST, "r", text="hello CREDS")
    for status, body, want in [
        (404, {}, "does not accept exception requests"),
        (409, {"detail": {"message": "This prompt is not blocked"}}, "not blocked"),
        (429, {"detail": {"message": "You already have 3 requests"}}, "already have 3"),
        (500, {}, "HTTP 500"),
    ]:
        e.shield.http = lambda *a, s=status, b=body: (s, json.dumps(b).encode())
        ok, why = e.submit(tok, "a good reason")
        assert not ok and want in why
    e.shield.http = lambda *a: (_ for _ in ()).throw(OSError("down"))
    assert "could not be reached" in e.submit(tok, "a good reason")[1]


def test_off_keeps_nothing():
    e = vexc.Exceptions(_Model(), policy=lambda: {})
    assert e.note_block("prompt", DEST, "r", text="x") is None and e.recent() == []


def test_prompt_identity_matches_shields():
    from core.prompt_exceptions import prompt_sha256
    for text in ("  hello\n", "Café au lait", PROMPT):
        assert vexc.prompt_sha(text) == prompt_sha256(text)


# ── one check per upload (docs/specs/agent-extension-one-upload-check.md, task 1) ──

def test_a_chatgpt_upload_is_recorded_and_approved_under_chatgpt_com(world, shield):
    """ChatGPT's bytes go to a regional storage host; the request, the block
    list and the standing exception say chatgpt.com, so an approval holds
    whichever region the next upload goes to."""
    from votal_device_agent.engine import upload_destination
    assert upload_destination("sdmntprcentralus.oaiusercontent.com") == DEST
    assert upload_destination("files.oaiusercontent.com:443") == DEST
    assert upload_destination("claude.ai") == "claude.ai"
    assert upload_destination("notoaiusercontent.com") == "notoaiusercontent.com"

    data = b"vendor list with CREDS inside"
    d = world.engine.check_file("vendors.txt", "text/plain", data, "sdmntprcentralus.oaiusercontent.com")
    assert d.action == "block" and d.destination == DEST
    _s, body, _h = _page(world.port, "GET", "/blocked")
    assert f"Upload vendors.txt to <b>{DEST}</b>" in body and "oaiusercontent" not in body
    _ask(world, d.exception_token, "Vendor review")
    [req] = _pending(shield)
    assert req["destination"] == DEST
    shield.post(f"{REVIEW}/{req['request_id']}/approve",
                json={"reason": "Vendor review", "always": {"scope": "prompt"}})
    world.exceptions.poll_once()
    for region in ("sdmntprcentralus", "sdmntpreastus2", "sdmntprwestus"):
        assert world.engine.check_file("vendors.txt", "text/plain", data,
                                       f"{region}.oaiusercontent.com").action == "allow", region


def _local(port, path, body, secret="s" * 43):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    h = {"Host": f"127.0.0.1:{port}", "Content-Type": "application/json"}
    if secret:
        h["X-Votal-Local-Secret"] = secret
    c.request("POST", path, body=json.dumps(body), headers=h)
    r = c.getresponse()
    out = (r.status, json.loads(r.read() or b"{}"))
    c.close()
    return out


def test_the_agent_says_which_sites_uploads_it_checks(world, monkeypatch):
    """Task 2: the extension leaves an upload to the agent only on yes."""
    for site in ("chatgpt.com", "claude.ai"):
        assert _local(world.port, "/v1/local/uploads", {"destination": site}) == (200, {"screens": True})
    for site in ("gemini.google.com", "www.perplexity.ai", "example.com"):
        assert _local(world.port, "/v1/local/uploads", {"destination": site}) == (200, {"screens": False})
    assert _local(world.port, "/v1/local/uploads", {})[0] == 400
    assert _local(world.port, "/v1/local/uploads", {"destination": "chatgpt.com"}, secret="")[0] == 401
    # This laptop's switch, or no Shield to ask: the extension keeps checking.
    world.engine.file_screening = False
    assert _local(world.port, "/v1/local/uploads", {"destination": "chatgpt.com"})[1] == {"screens": False}
    world.engine.file_screening = True
    monkeypatch.setattr(world.engine, "uses_shield", lambda: False)
    assert _local(world.port, "/v1/local/uploads", {"destination": "chatgpt.com"})[1] == {"screens": False}


def test_no_upload_screening_in_the_bundle_means_no(tmp_path, shield, scripted):
    agent = _agent(tmp_path, shield)
    shield.put("/v1/tenant/me/dlp-policy", json={"fleet_modes": {"sales": "enforce"},
                                                 "file_screening": False})
    agent.sync_once()
    assert agent.engine.screens_uploads("chatgpt.com") is False



# ── prompts: one identity, one approval (same spec, section 9) ──────────

def test_the_extension_asks_through_the_agent_under_the_laptops_identity(world, shield):
    d = _check(world)
    tok = d.public()["exception_token"]
    assert _local(world.port, "/v1/local/exception", {"token": tok}) == \
        (200, {"status": "blocked", "always": False, "answer": ""})
    s, j = _local(world.port, "/v1/local/exception", {"token": tok, "reason": "x"})
    assert s == 409 and "3 characters" in j["message"]
    s, j = _local(world.port, "/v1/local/exception", {"token": tok, "reason": "Audit season"})
    assert s == 200 and j["status"] == "pending"
    [req] = _pending(shield)
    assert req["user_id"].startswith("device:dev_") and req["prompt"] == PROMPT
    shield.post(f"{REVIEW}/{req['request_id']}/approve",
                json={"reason": "Audit season", "always": {"scope": "prompt"}})
    world.exceptions.poll_once()
    assert _local(world.port, "/v1/local/exception", {"token": tok}) == \
        (200, {"status": "approved", "always": True, "answer": "Audit season"})
    assert _local(world.port, "/v1/local/exception", {"token": "nope"})[0] == 404
    assert _local(world.port, "/v1/local/exception", {"token": tok}, secret="")[0] == 401
    assert "exception_token" not in _check(world, "nothing to see here").public()


def _proxy(agent, turn=PROMPT, dest=DEST):
    body = json.dumps({"messages": [{"role": "user", "content": turn}]})
    return agent.engine.check(body, dest, source="proxy", last_user=turn)


def test_a_once_approval_covers_the_extension_check_and_the_send(world, shield, monkeypatch):
    """The extension's check spends the grant; the proxy then sees the same
    message going out. It must pass once more, not block, and only then."""
    now = [1000.0]
    monkeypatch.setattr(world.engine, "clock", lambda: now[0])
    d = _check(world)
    _local(world.port, "/v1/local/exception", {"token": d.exception_token, "reason": "Just this once"})
    [req] = _pending(shield)
    shield.post(f"{REVIEW}/{req['request_id']}/approve", json={"reason": "once"})
    world.exceptions.poll_once()
    assert _check(world).action == "allow"                       # extension, with the grant
    p = _proxy(world)
    assert p.action == "allow" and "approved exception" in p.reason   # the send itself
    assert _proxy(world).action == "block"                       # once, not twice
    assert _check(world).action == "block"


def test_a_released_turn_is_not_honoured_late_or_elsewhere(world, shield, monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(world.engine, "clock", lambda: now[0])
    d = _check(world)
    _local(world.port, "/v1/local/exception", {"token": d.exception_token, "reason": "Just this once"})
    [req] = _pending(shield)
    shield.post(f"{REVIEW}/{req['request_id']}/approve", json={"reason": "once"})
    world.exceptions.poll_once()
    assert _check(world).action == "allow"
    assert _proxy(world, dest="claude.ai").action == "block"     # another site
    now[0] += 61
    assert _proxy(world).action == "block"                       # too late


def test_a_once_approval_also_works_proxy_first(world, shield, monkeypatch):
    """A desktop app has no extension: the proxy alone spends the grant."""
    d = _proxy(world)
    assert d.action == "block" and d.exception_token
    _local(world.port, "/v1/local/exception", {"token": d.exception_token, "reason": "Just this once"})
    [req] = _pending(shield)
    shield.post(f"{REVIEW}/{req['request_id']}/approve", json={"reason": "once"})
    world.exceptions.poll_once()
    assert _proxy(world).action == "allow"
    assert _proxy(world).action == "block"


# ── 0.8.5: a desktop app resends the approved prompt with the retry in one turn ──

RETRY = "try now"


def _approve(world, shield, d, **decision):
    _local(world.port, "/v1/local/exception", {"token": d.exception_token, "reason": "Needed"})
    [req] = _pending(shield)
    shield.post(f"{REVIEW}/{req['request_id']}/approve", json=decision)
    world.exceptions.poll_once()


def test_an_approved_prompt_resent_with_the_retry_in_the_same_turn_passes(world, shield):
    """Claude's desktop app: blocked, approved, then the person types "try now"
    and the app sends "<blocked prompt>\\n<try now>" as one turn. 0.8.4 checked
    that turn as a new prompt and blocked it again."""
    d = _proxy(world)
    assert d.action == "block"
    _approve(world, shield, d, reason="once")
    d = _proxy(world, f"{PROMPT}\n{RETRY}")
    assert d.action == "allow", d.reason
    assert world.engine.counters.get("exception_inside_turn") == 1
    # Once: the grant is spent.
    assert _proxy(world, f"{PROMPT}\n{RETRY}\n{RETRY}").action == "block"


def test_an_every_time_approval_also_covers_the_longer_turn(world, shield):
    d = _proxy(world)
    _approve(world, shield, d, reason="Audit season", always={"scope": "prompt"})
    assert world.exceptions.get(d.exception_token).always
    for n in range(1, 4):
        assert _proxy(world, PROMPT + f"\n{RETRY}" * n).action == "allow"


def test_the_retry_text_is_still_checked_and_does_not_spend_the_approval(world, shield):
    d = _proxy(world)
    _approve(world, shield, d, reason="once")
    d = _proxy(world, f"{PROMPT}\n{OTHER}")              # the new text is blocked itself
    assert d.action == "block" and d.exception_token
    assert world.exceptions.get(d.exception_token).text == OTHER
    assert _proxy(world, f"{PROMPT}\n{RETRY}").action == "allow"    # approval still there


def test_an_approved_prompt_is_only_found_on_whole_lines(world, shield):
    d = _proxy(world)
    _approve(world, shield, d, reason="once")
    assert _proxy(world, f"please {PROMPT} now").action == "block"
    assert world.exceptions.approved_inside(f"x{PROMPT}\n{RETRY}", DEST) is None
    assert world.exceptions.approved_inside(f"{PROMPT}\n{RETRY}", "claude.ai") is None
    assert world.exceptions.approved_inside(f"{RETRY}\n{PROMPT}", DEST) == (PROMPT, RETRY)


def test_no_approval_means_the_longer_turn_is_checked_whole(world, shield):
    _proxy(world)
    assert world.exceptions.approved_inside(f"{PROMPT}\n{RETRY}", DEST) is None
    assert _proxy(world, f"{PROMPT}\n{RETRY}").action == "block"
