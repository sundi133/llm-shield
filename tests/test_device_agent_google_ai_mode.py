"""Task 3 of docs/specs/device-agent-google-ai-mode.md: the agent screens
Google Search AI Mode prompts, which are GETs with the prompt in `q`.

Only the two AI Mode requests are read: a first prompt (a /search page load)
and a follow-up (/async/folif), each with exactly one udm=50. Normal searches
and Google's own POSTs (gen_204, batchexecute) are never read, logged, counted
or sent to Shield. A prompt in a URL cannot be redacted, so redact blocks."""
from __future__ import annotations

import asyncio
import json
from urllib.parse import quote_plus

import pytest

from tests.test_device_agent import (  # noqa: F401  (fixtures: shield_model, audit)
    ROOT, audit, engine_for, make_policy, shield_model)
from tests.test_device_capture import AWS
from votal_device_agent import capture
from votal_device_agent.capture import ai_mode_prompt, screen_http, screen_url

G = "www.google.com"
SSN = "my ssn is 123-45-6789"
JUSTIFY = "http://127.0.0.1:47823"


# Shapes measured in Chrome on 2026-12-02, tokens replaced.
def first(q: str, extra: str = "") -> str:
    return f"/search?q={quote_plus(q)}&sca_esv=abc123&udm=50&source=hp&ei=XYZ{extra}"


def follow(q: str) -> str:
    return (f"/async/folif?ei=XYZ&yv=3&aep=22&sca_esv=abc123&udm=50&q={quote_plus(q)}"
            f"&stkp=Ab12&cs=0&async=_fmt:adl")


def eng(shield_model, audit=None, **over):
    return engine_for(make_policy(google_ai_mode=True, **over), shield_model, audit=audit)


def url(e, path, method="GET", host=G):
    return screen_url(e, method=method, host=host, path=path, app="Chrome",
                      justify_base=JUSTIFY)


# ── which requests are AI Mode ───────────────────────────────────────


@pytest.mark.parametrize("path, want", [
    (first("hello there"), "hello there"),
    (follow("and a follow up"), "and a follow up"),
    ("/search?udm=50&q=%E2%9C%93+caf%C3%A9", "✓ café"),
    ("/search?udm=50&q=%FF%FEbad", "��bad"),          # not UTF-8: replaced
    ("/search?udm=50&q=%ZZ", "%ZZ"),                            # a bad escape is kept as is
    ("/search?udm=50&q=++padded++", "padded"),
    ("/search?udm=50", ""),
    ("/search?udm=50&q=", ""),
    ("https://www.google.com/search?udm=50&q=absolute", "absolute"),
])
def test_ai_mode_prompts_are_read_from_q(path, want):
    assert ai_mode_prompt(path) == want


@pytest.mark.parametrize("path", [
    "/search?q=normal+search",                   # no udm: a normal search
    "/search?q=x&udm=2",                         # Images
    "/search?q=x&udm=500",
    "/search?q=x&udm=5",
    "/search?q=x&udm=50&udm=50",                 # repeated
    "/search?q=x&udm=50&udm=2",
    "/webhp?q=x&udm=50",                         # another path
    "/async/other?q=x&udm=50",
    "/searchx?q=x&udm=50",
    "/",
    "",
])
def test_other_requests_are_not_ai_mode(path):
    assert ai_mode_prompt(path) is None


# ── verdicts ─────────────────────────────────────────────────────────


def test_a_first_prompt_with_a_secret_gets_the_block_page(shield_model, audit):
    e = eng(shield_model, audit)
    out = url(e, first(SSN))
    assert out.kind == "block" and out.status == 403
    assert out.headers["Content-Type"].startswith("text/html")
    page = out.body.decode()
    assert "Not sent to Google AI Mode" in page and "Blocked by your company" in page
    assert "123-45-6789" not in page
    assert out.decision.destination == G and out.decision.enforced


def test_a_follow_up_gets_a_json_403_the_page_shows_as_an_error(shield_model):
    out = url(eng(shield_model), follow(SSN))
    assert out.kind == "block" and out.status == 403
    assert out.headers["Content-Type"] == "application/json"
    assert json.loads(out.body)["error"]["message"].startswith("Blocked by your company")


def test_shields_verdict_blocks_too(shield_model):
    out = url(eng(shield_model), first("please summarise CREDS for me"))
    assert out.kind == "block" and shield_model.seen == ["please summarise CREDS for me"]


def test_redact_blocks_because_a_url_cannot_be_rewritten(shield_model):
    out = url(eng(shield_model), first(f"deploy with {AWS}"))
    assert out.kind == "block" and out.decision.action == "redact"
    assert "cannot be removed from a prompt already in the address" in out.body.decode()
    assert AWS not in out.body.decode()


def test_justify_offers_the_reason_page(shield_model):
    e = eng(shield_model)
    out = url(e, first("about my HEALTH records"))
    assert out.kind == "block" and out.headers["X-Votal-DLP"] == "justify"
    assert f'href="{JUSTIFY}/justify/' in out.body.decode()
    token = out.body.decode().split(f"{JUSTIFY}/justify/", 1)[1].split('"', 1)[0]
    assert e.justify_token(token, "case review 42")
    assert url(e, first("about my HEALTH records")).kind == "pass"     # once, after the reason


def test_a_clean_prompt_goes_to_google_unchanged(shield_model):
    out = url(eng(shield_model), first("what is the capital of France"))
    assert out.kind == "pass" and out.decision.action == "allow"
    assert shield_model.seen == ["what is the capital of France"]


def test_monitor_mode_records_and_passes(shield_model, audit):
    out = url(eng(shield_model, audit, mode="monitor"), first(SSN))
    assert out.kind == "pass" and out.decision.verdict == "block" and not out.decision.enforced


def test_a_huge_prompt_is_cut_to_the_cap(shield_model):
    e = eng(shield_model)
    out = url(e, first("x" * 20000 + " CREDS"))
    assert out.decision.prompt_len == capture.MAX_URL_PROMPT
    assert e.counters.get("url_prompt_truncated") == 1


# ── what is never read ───────────────────────────────────────────────


@pytest.mark.parametrize("method, path", [
    ("GET", f"/search?q={quote_plus(SSN)}"),                 # a normal search
    ("GET", f"/search?q={quote_plus(SSN)}&udm=2"),
    ("GET", "/search?udm=50"),                               # AI Mode, no prompt
    ("POST", first(SSN)),                                    # not a GET
    ("GET", "/complete/search?q=" + quote_plus(SSN)),        # suggestions
])
def test_normal_google_traffic_is_not_read_counted_or_sent(shield_model, audit, method, path):
    e = eng(shield_model, audit)
    assert url(e, path, method=method).kind == "pass"
    assert shield_model.seen == [] and "checked" not in e.counters


def test_google_bodies_are_never_swept(shield_model):
    e = eng(shield_model)
    for path in ("/gen_204?atyp=i", "/wizrpcui/_/AiModeUi/data/batchexecute"):
        out = screen_http(e, method="POST", host=G, path=path,
                          headers={"content-type": "application/json"},
                          raw_body=json.dumps({"q": SSN}).encode())
        assert out.kind == "pass"
    assert shield_model.seen == [] and "checked" not in e.counters


def test_off_means_google_is_not_an_ai_host(shield_model):
    e = engine_for(make_policy(), shield_model)
    assert not e.is_ai_host(G) and G not in e.ai_hosts and not e.reads_urls(G)
    assert url(e, first(SSN)).kind == "pass" and shield_model.seen == []


def test_on_routes_only_www_google_com(shield_model):
    e = eng(shield_model)
    assert G in e.ai_hosts and e.is_ai_host(G) and e.reads_urls("WWW.Google.com:443")
    for other in ("google.com", "mail.google.com", "docs.google.com", "accounts.google.com"):
        assert not e.is_ai_host(other) and not e.reads_urls(other)
    assert not e.reads_urls("chatgpt.com")


def test_other_hosts_are_still_screened_from_bodies(shield_model):
    from tests.test_device_capture import chat
    out = screen_http(eng(shield_model), method="POST", host="chatgpt.com",
                      path="/backend-api/conversation",
                      headers={"content-type": "application/json"}, raw_body=chat(SSN))
    assert out.kind == "block"


# ── the proxy routes www.google.com to screen_url ────────────────────


class _Headers(dict):
    def get(self, k, default=None):
        return super().get(k.lower(), default)


class _Req:
    def __init__(self, method, path, host=G, body=b""):
        self.method, self.path, self.pretty_host = method, path, host
        self.headers = _Headers({"user-agent": "Chrome", "content-type": "application/json"})
        self.raw_content = body


class _Flow:
    def __init__(self, req):
        self.request, self.response = req, None


def _run(addon, req):
    flow = _Flow(req)
    asyncio.run(addon.request(flow))
    return flow


def test_the_proxy_blocks_an_ai_mode_prompt_and_leaves_the_rest(shield_model):
    proxy = pytest.importorskip("votal_device_agent.proxy")
    e = eng(shield_model)
    addon = proxy.DeviceProxyAddon(e, justify_base=JUSTIFY)
    blocked = _run(addon, _Req("GET", first(SSN)))
    assert blocked.response is not None and blocked.response.status_code == 403
    assert b"Not sent to Google AI Mode" in blocked.response.content
    assert _run(addon, _Req("GET", f"/search?q={quote_plus(SSN)}")).response is None
    post = _run(addon, _Req("POST", "/gen_204", body=json.dumps({"q": SSN}).encode()))
    assert post.response is None
    assert _run(addon, _Req("GET", first("hello"))).response is None
    assert shield_model.seen == ["hello"]
