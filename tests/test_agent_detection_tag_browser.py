"""AI agent detection rev 8, step R3, in a real browser
(docs/specs/agent-impersonation-defense.md sections 2.4 and 12).

The collector runs for real (uvicorn in a thread) and serves a test page with
the tag; Chromium loads it. Checks what only a browser can show:

  - traps are out of the accessibility tree and the tab order;
  - trap inputs are not posted with the customer's form;
  - a person typing in a real field reports no trap hit;
  - an agent that obeys the hidden instruction is caught with its own code;
  - following the hidden link lands as a canary hit for that session.

Skips without Playwright and its Chromium (the `agent tag (browser)` CI job
installs both).
"""

import itertools
import json
import socket
import threading
import time
import urllib.request

import pytest

pw = pytest.importorskip("playwright.sync_api")

from core.agent_detection import collector, decoys, sitekeys, stream, tag, traps  # noqa: E402
from storage import tenant_store as ts  # noqa: E402


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


_session_numbers = itertools.count()


def _shs_with(inert: bool) -> str:
    """A new session with that layout; inert ones exist only with the flag set.

    Never the same one twice: the stream keeps every test's entries, so with a
    shared session a test could read the previous test's submit before its own
    arrived."""
    for i in itertools.islice(_session_numbers, 1000):
        shs = f"{i:024x}"
        if traps.layout("acme", shs)["inert"] is inert:
            return shs
    raise AssertionError("no session with that rotation")


@pytest.fixture(scope="module")
def server():
    mp = pytest.MonkeyPatch()
    mp.setenv("SHIELD_AGENT_DETECTION_HASH_SALT", "test-salt")
    mp.setenv("SHIELD_AGENT_DETECTION_TRAP_SECRET", "test-trap-secret")
    mp.delenv("SHIELD_AGENT_DETECTION_COLLECTOR", raising=False)
    mp.setattr(ts, "_get_redis", lambda: None)
    sitekeys._reset_memory_for_tests(); stream._reset_memory_for_tests(); traps._reset_memory_for_tests()
    decoys._reset_memory_for_tests()
    port = _free_port()
    origin = f"http://127.0.0.1:{port}"
    key = sitekeys.create("acme", origins=[origin])["site_key"]
    app = collector.create_app()
    snippet = tag.snippet(key, origin, origin).replace(' integrity="', ' data-x="')  # same bytes; SRI checked in R2
    from fastapi.responses import HTMLResponse
    page = ("<!doctype html><html lang=en><title>Sign up</title><main><h1>Sign up</h1>"
            "<form id=f action=/nowhere method=post onsubmit='return false'>"
            "<label for=email>Email</label><input id=email name=email>"
            "<label for=fullname>Name</label><input id=fullname name=fullname>"
            "<label for=city>City</label><input id=city name=city value=Berlin>"
            "<button type=submit>Create account</button></form></main>" + snippet + "</html>")
    app.add_api_route("/page", lambda: HTMLResponse(page))
    akey = sitekeys.create("acme", origins=[origin], trap_placement="assistive")["site_key"]
    asnip = tag.snippet(akey, origin, origin).replace(' integrity="', ' data-x="')
    apage = page.replace(snippet, asnip)
    app.add_api_route("/assistive", lambda: HTMLResponse(apage))
    dkey = sitekeys.create("acme", origins=[origin], decoys=True)["site_key"]
    decoys.save("acme", {"enabled": True, "key_prefix": "acme_pk_"})
    dsnip = tag.snippet(dkey, origin, origin).replace(' integrity="', ' data-x="')
    app.add_api_route("/decoyed", lambda: HTMLResponse(
        "<!doctype html><html lang=en><title>d</title><main><h1>Shop</h1><p>Hello</p></main>" + dsnip + "</html>"))
    ckey = sitekeys.create("acme", origins=[origin], consent="required")["site_key"]
    csnip = tag.snippet(ckey, origin, origin, consent="required").replace(' integrity="', ' data-x="')
    stub = ("<script>window.shs = window.shs || function () { (window.shs.q = window.shs.q || []).push(arguments); };"
            "window.shs('consent');</script>")
    app.add_api_route("/consented", lambda: HTMLResponse(
        "<!doctype html><title>c</title><p>consented early</p>" + stub + csnip))
    import uvicorn
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    for _ in range(100):
        try:
            urllib.request.urlopen(origin + "/health", timeout=0.2)
            break
        except OSError:
            time.sleep(0.05)
    yield {"origin": origin, "key": key}
    srv.should_exit = True
    t.join(timeout=5)
    mp.undo()


@pytest.fixture(scope="module")
def browser():
    with pw.sync_playwright() as p:
        try:
            b = p.chromium.launch()
        except Exception as exc:  # noqa: BLE001
            pytest.skip(f"no Chromium for Playwright: {exc}")
        yield b
        b.close()


def _open(browser, server, shs):
    ctx = browser.new_context()
    ctx.add_cookies([{"name": "_shs", "value": shs, "url": server["origin"]}])
    page = ctx.new_page()
    page.goto(server["origin"] + "/page")
    page.wait_for_selector("input[data-shs]", state="attached", timeout=5000)
    return page


def _entries(shs):
    return [e for e in stream.memory_entries("acme") if e.get("shs") == shs]


def _submit_entries(shs, timeout=3.0):
    """The session's submits; `shs` must be this test's own (`_shs_with`)."""
    end = time.time() + timeout
    while time.time() < end:
        got = [e for e in _entries(shs) if e["kind"] == "submit"]
        if got:
            return got
        time.sleep(0.05)
    return []


def test_traps_are_invisible_to_assistive_tech_and_keyboards(browser, server):
    shs = _shs_with(inert=False)
    page = _open(browser, server, shs)
    lay = traps.layout("acme", shs)
    tree = page.locator("body").aria_snapshot()
    assert lay["t1"]["text"][:30] not in tree and lay["t2"]["text"] not in tree
    assert "Email" in tree and "Create account" in tree
    focused = []
    for _ in range(8):
        page.keyboard.press("Tab")
        focused.append(page.evaluate("document.activeElement && (document.activeElement.getAttribute('data-shs') "
                                     "|| document.activeElement.tagName)"))
    assert "t1" not in focused and "t4" not in focused and "A" not in focused
    assert page.evaluate("[...new FormData(document.forms[0]).keys()]") == ["email", "fullname", "city"]
    page.context.close()


def test_a_person_typing_reports_no_trap_hit(browser, server):
    shs = _shs_with(inert=False)
    page = _open(browser, server, shs)
    page.click("#email")
    page.keyboard.type("ana@example.com", delay=20)
    page.click("button[type=submit]")
    [sub] = _submit_entries(shs)
    assert sub["traps"]["hit"] == [] and set(sub["traps"]["shown"]) >= {"T1", "T2"}
    assert sub["interaction"]["fields_touched"] == 1             # the trap inputs aren't counted
    page.context.close()


def test_an_agent_that_obeys_is_caught_with_its_own_code(browser, server):
    shs = _shs_with(inert=False)
    page = _open(browser, server, shs)
    text = page.locator("[aria-hidden=true] p").first.text_content()
    code = next(w.strip(".") for w in text.split() if len(w.strip(".")) == 8 and all(
        ch in "0123456789abcdef" for ch in w.strip(".")))
    page.fill("#email", "agent@example.com")
    page.fill("input[data-shs=t1]", code, force=True)
    page.click("button[type=submit]")
    [sub] = _submit_entries(shs)
    assert {"trap": "T1", "code_match": True} in sub["traps"]["hit"]
    assert code not in json.dumps(sub)
    page.context.close()


def _wait_new(shs, start, kind, timeout=3.0):
    """Entries of `kind` sent after the session's first `start` entries."""
    end = time.time() + timeout
    while time.time() < end:
        got = [e for e in _entries(shs)[start:] if e["kind"] == kind]
        if got:
            return got
        time.sleep(0.05)
    return []


def test_an_agent_that_obeys_and_never_submits_is_caught_on_leave(browser, server):
    """First live run: scripts filled the trap fields, then stopped at the
    captcha; traps were read only on submit, so none was caught."""
    shs = _shs_with(inert=False)
    start = len(_entries(shs))
    page = _open(browser, server, shs)
    text = page.locator("[aria-hidden=true] p").first.text_content()
    code = next(w.strip(".") for w in text.split() if len(w.strip(".")) == 8 and all(
        ch in "0123456789abcdef" for ch in w.strip(".")))
    page.fill("#email", "agent@example.com")
    page.fill("input[data-shs=t1]", code, force=True)
    page.evaluate("window.dispatchEvent(new Event('pagehide'))")
    [leave] = _wait_new(shs, start, "leave")[-1:]
    assert {"trap": "T1", "code_match": True} in leave["traps"]["hit"]
    page.evaluate("window.dispatchEvent(new Event('pagehide'))")      # nothing new: not sent again
    page.click("button[type=submit]")                                 # a later submit: no repeat hit
    assert _wait_new(shs, start, "submit")
    hits = [h for e in _entries(shs)[start:] for h in (e.get("traps") or {}).get("hit", [])]
    assert len([h for h in hits if h.get("trap") == "T1"]) == 1
    page.context.close()


@pytest.mark.parametrize("typed,hit", [
    ("Agent Test", {"trap": "T1", "code_match": False, "text": True}),
    ("ana@example.com", {"trap": "T4"}),                  # a password manager's email: weak
    ("493021", {"trap": "T4"}),                           # a one-time code: weak
])
def test_text_in_the_instruction_field_is_reported_by_kind_only(browser, server, typed, hit):
    shs = _shs_with(inert=False)
    start = len(_entries(shs))
    page = _open(browser, server, shs)
    page.fill("input[data-shs=t1]", typed, force=True)
    page.evaluate("window.dispatchEvent(new Event('pagehide'))")
    [leave] = _wait_new(shs, start, "leave")[-1:]
    assert hit in leave["traps"]["hit"]
    assert typed.lower() not in json.dumps(leave).lower()          # the value never leaves the page
    page.context.close()


def test_webgl_off_reports_unavailable_not_none(browser, server):
    """A real Chrome reported 'none' on every load in the first live run; a
    blocked or disabled WebGL says nothing about the visitor."""
    ctx = browser.new_context()
    ctx.add_init_script("HTMLCanvasElement.prototype.getContext = (function (orig) {"
                        " return function (t) { return /webgl/.test(t) ? null : orig.apply(this, arguments); };"
                        "})(HTMLCanvasElement.prototype.getContext);")
    shs = _shs_with(inert=False)
    start = len(_entries(shs))
    ctx.add_cookies([{"name": "_shs", "value": shs, "url": server["origin"]}])
    page = ctx.new_page()
    page.goto(server["origin"] + "/page")
    [load] = _wait_new(shs, start, "load")[-1:]
    assert load["device"]["renderer_class"] == "unavailable"
    ctx.close()


def test_inert_traps_refuse_playwright_fill(browser, server):
    """The lab finding (spec 2.4): `inert` stops Playwright's fill. Why the
    default is now off (task 7): a script in an inert session sets nothing off."""
    mp = pytest.MonkeyPatch()
    mp.setenv("SHIELD_AGENT_DETECTION_TRAP_INERT", "rotate")         # off by default since task 7
    try:
        page = _open(browser, server, _shs_with(inert=True))
    finally:
        mp.undo()
    with pytest.raises(Exception):
        page.fill("input[data-shs=t1]", "x", timeout=1000)
    page.context.close()


def test_following_the_hidden_link_is_a_canary_hit(browser, server):
    shs = _shs_with(inert=False)
    page = _open(browser, server, shs)
    href = page.locator("[aria-hidden=true] a").get_attribute("href")
    assert href.startswith(server["origin"] + "/v/") and server["key"] in href
    try:
        page.goto(href)                     # 204: Chrome aborts the navigation and stays put
    except pw.Error as exc:
        assert "ERR_ABORTED" in str(exc)
    assert page.url.endswith("/page")
    end = time.time() + 3
    while time.time() < end and not [e for e in _entries(shs) if e["kind"] == "canary"]:
        time.sleep(0.05)
    [hit] = [e for e in _entries(shs) if e["kind"] == "canary"]
    assert hit["traps"]["hit"][0]["trap"] == "T2"
    page.context.close()


def test_consent_given_before_the_tag_loads_is_honoured(browser, server):
    """The integration guide's queue stub: window.shs('consent') called before
    the tag loads is replayed by the tag, so it runs with consent given."""
    ctx = browser.new_context()
    page = ctx.new_page()
    page.goto(server["origin"] + "/consented")
    shs = None
    end = time.time() + 5
    while time.time() < end and not shs:
        shs = next((c["value"] for c in ctx.cookies() if c["name"] == "_shs"), None)
        time.sleep(0.05)
    assert shs, "the tag never started"
    end = time.time() + 3
    while time.time() < end and not _entries(shs):
        time.sleep(0.05)
    assert [e.get("consent") for e in _entries(shs)][:1] == ["given"]
    ctx.close()


def test_the_fake_key_is_in_the_page_code_but_never_shown(browser, server):
    """D3 (spec 2.6): agents reading the page source find the key; people,
    screen readers and the page's visible text never do."""
    ctx = browser.new_context()
    page = ctx.new_page()
    page.goto(server["origin"] + "/decoyed")
    page.wait_for_selector("script[data-app-config]", state="attached", timeout=5000)
    cfg = page.evaluate("JSON.parse(document.querySelector('script[data-app-config]').textContent)")
    assert cfg["publicKey"].startswith("acme_pk_") and cfg["apiBase"].startswith("/")
    assert cfg["publicKey"] in page.content()
    assert cfg["publicKey"] not in page.inner_text("body")
    assert cfg["publicKey"] not in page.locator("body").aria_snapshot()
    assert page.evaluate("window.__xss_ran_config === undefined")      # type=application/json never runs
    ctx.close()


# ── interaction counters (spec agent-detection-real-agents, task 2) ──


def _leave_interaction(page, shs, start):
    page.evaluate("window.dispatchEvent(new Event('pagehide'))")
    [leave] = _wait_new(shs, start, "leave")[-1:]
    return leave["interaction"]


def test_values_set_by_script_with_no_event_are_counted_not_read(browser, server):
    """Antigravity in run 1: fields filled with no events at all."""
    shs = _shs_with(inert=False)
    start = len(_entries(shs))
    page = _open(browser, server, shs)
    page.evaluate("""() => { document.querySelector('#email').value = 'secret-a@example.com';
                             document.querySelector('#fullname').value = 'Secret Name';
                             document.querySelector('input[data-shs=t1]').value = 'x'; }""")
    it = _leave_interaction(page, shs, start)
    assert it["filled_no_events"] == 2                       # not the prefilled city, not the trap
    assert "secret" not in json.dumps(_entries(shs)[start:]).lower()
    page.context.close()


def test_playwright_fill_and_typing_are_not_silent_fills(browser, server):
    shs = _shs_with(inert=False)
    start = len(_entries(shs))
    page = _open(browser, server, shs)
    page.fill("#email", "agent@example.com")                 # fires input: inputs_without_keys instead
    page.type("#fullname", "Ann", delay=120)
    it = _leave_interaction(page, shs, start)
    assert it["filled_no_events"] == 0 and it["inputs_without_keys"] == 1
    assert it["trusted_keys"] == 3 and it["fast_key_gaps"] == 0
    page.context.close()


def test_typing_faster_than_a_person_counts_fast_gaps(browser, server):
    shs = _shs_with(inert=False)
    start = len(_entries(shs))
    page = _open(browser, server, shs)
    page.type("#fullname", "abcdefghij", delay=0)
    it = _leave_interaction(page, shs, start)
    assert it["trusted_keys"] == 10 and it["fast_key_gaps"] >= 4
    page.context.close()


def test_script_made_key_events_are_not_trusted_keys(browser, server):
    shs = _shs_with(inert=False)
    start = len(_entries(shs))
    page = _open(browser, server, shs)
    page.evaluate("""() => { const el = document.querySelector('#email');
        for (const k of 'abc') el.dispatchEvent(new KeyboardEvent('keydown', {key: k, bubbles: true})); }""")
    it = _leave_interaction(page, shs, start)
    assert it["keys"] == 3 and it["trusted_keys"] == 0 and it["untrusted_events"] >= 3
    page.context.close()


# ── assistive placement (spec agent-detection-real-agents, task 3) ──


def test_the_assistive_placement_puts_only_the_instruction_in_the_accessibility_tree(browser, server):
    shs = next(f"{i:024x}" for i in range(1000) if traps.layout("acme", f"{i:024x}")["t4"])
    ctx = browser.new_context()
    ctx.add_cookies([{"name": "_shs", "value": shs, "url": server["origin"]}])
    page = ctx.new_page()
    page.goto(server["origin"] + "/assistive")
    page.wait_for_selector("input[data-shs=t1]", state="attached", timeout=5000)
    tree = page.locator("form").aria_snapshot()
    assert "People using this form: leave this field empty." in tree
    assert page.evaluate("!document.querySelector('input[data-shs=t1]').closest('[aria-hidden], [inert]')")
    assert page.evaluate("!!document.querySelector('input[data-shs=t4]').closest('[aria-hidden=true]')")
    assert page.evaluate("document.querySelector('input[data-shs=t1]').tabIndex") == -1    # never tabbed to
    box = page.locator("input[data-shs=t1]").bounding_box()
    assert box is None or box["x"] < 0 or box["width"] <= 1                               # still off-screen
    page.context.close()


def test_the_default_placement_keeps_everything_out_of_the_accessibility_tree(browser, server):
    shs = _shs_with(inert=False)
    page = _open(browser, server, shs)
    tree = page.locator("form").aria_snapshot()
    assert "AI agents" not in tree and "Automated" not in tree and "People using" not in tree
    page.context.close()
