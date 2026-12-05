"""The extension's Firefox build in real Firefox (docs/specs/firefox-extension.md,
task 4).

Firefox runs headless under Selenium with the build installed as a temporary
add-on and configured by Firefox policy (distribution/policies.json,
3rdparty), the way a managed install is. A stand-in chat page and a fake
Shield are served from one local server: the page on localhost (a test-only
manifest variant adds it to the content-script matches), Shield on 127.0.0.1.
Nothing leaves the machine, and no key is needed.

Checked, as in the Chromium runs: enforce blocks with the policy banner (send
button and Enter) and passes clean prompts; the file picker and drag-and-drop
block a card file and deliver a clean one (the Firefox replay fix); monitor
flags and sends; no verdict holds in enforce and sends in monitor; withdrawn
site access leaves the page unscreened and is reported, and Allow access
restores it. A blocked upload's Request exception sends the same file, and
once approved the same bytes upload with the grant
(docs/specs/extension-upload-exception.md). Paste is not here: Firefox drops clipboardData from a paste
event made by script.

Needs Firefox, geckodriver (or Selenium Manager to fetch it) and
VOTAL_FIREFOX_E2E=1 (CI job "firefox extension"). FIREFOX_BIN and GECKODRIVER
point at specific binaries.
"""

import http.server
import importlib.util
import json
import os
import pathlib
import shutil
import socket
import socketserver
import threading
import time
import uuid
from contextlib import contextmanager

import pytest

pytestmark = pytest.mark.skipif(os.environ.get("VOTAL_FIREFOX_E2E") != "1",
                                reason="real Firefox: CI only (VOTAL_FIREFOX_E2E=1)")

webdriver = pytest.importorskip("selenium.webdriver")
from selenium.webdriver.common.by import By  # noqa: E402
from selenium.webdriver.common.keys import Keys  # noqa: E402
from selenium.webdriver.firefox.service import Service  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("pack_extension", ROOT / "scripts" / "pack_extension.py")
pe = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pe)

CARD = "4111 1111 1111 1111"
CLEAN = "Monday: team sync at 10, demo at 3."

PAGE = b"""<!doctype html><html><body>
<textarea id="prompt-textarea"></textarea>
<button type=button aria-label="Send prompt" id=send>Send</button>
<input type=file id=up>
<div id=drop style="width:300px;height:120px">drop here</div>
<script>
window.__sent=[];window.__files=[];window.__drops=[];
const ta=document.getElementById('prompt-textarea');
document.getElementById('send').addEventListener('click',()=>{window.__sent.push(ta.value);ta.value='';});
ta.addEventListener('keydown',e=>{if(e.key==='Enter'&&!e.shiftKey){e.preventDefault();window.__sent.push(ta.value);ta.value='';}});
document.getElementById('up').addEventListener('change',e=>{window.__files.push(Array.from(e.target.files).map(f=>f.name).join(','));});
const d=document.getElementById('drop');
d.addEventListener('dragover',e=>e.preventDefault());
d.addEventListener('drop',e=>{e.preventDefault();window.__drops.push(Array.from(e.dataTransfer.files).map(f=>f.name).join(','));});
</script></body></html>"""


def _verdict(flagged):
    if not flagged:
        return {"safe": True, "action": "pass", "guardrail_results": []}
    return {"safe": False, "action": "block", "guardrail_results": [{
        "guardrail": "sensitive_identifiers", "passed": False, "action": "block",
        "message": "Sensitive identifiers found: card_number"}]}


GRANT = "g-e2e-upload"
REQUEST_ID = "pex_" + "e2e0" * 5


class _Handler(http.server.BaseHTTPRequestHandler):
    """GET / is the chat page; POST /guardrails/input|file is the fake Shield,
    which blocks anything carrying the test card number unless it carries the
    exception grant. POST /v1/shield/exceptions/file takes a request, and
    GET /v1/shield/exceptions/{id} answers it approved, with the grant."""

    exception_requests: list = []      # (headers, body) of each file request
    grants_seen: list = []

    def _send(self, code, body, ctype="application/json"):
        self.send_response(code)
        self.send_header("content-type", ctype)
        self.send_header("access-control-allow-origin", "*")
        self.send_header("access-control-allow-headers", "*")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == f"/v1/shield/exceptions/{REQUEST_ID}":
            self._send(200, json.dumps({
                "request_id": REQUEST_ID, "status": "approved", "grant": GRANT,
                "grant_expires_at": time.time() + 600,
                "decision": {"reason": "ok", "approver": "user:admin", "always": True}}).encode())
            return
        self._send(200, PAGE, "text/html")

    def do_OPTIONS(self):
        self._send(204, b"")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length", 0)))
        grant = self.headers.get("x-shield-exception-grant")
        if self.path == "/v1/shield/exceptions/file":
            _Handler.exception_requests.append((dict(self.headers), body))
            self._send(201, json.dumps({"request_id": REQUEST_ID, "status": "pending",
                                        "expires_at": time.time() + 3600}).encode())
        elif self.path == "/guardrails/file" and grant:
            _Handler.grants_seen.append(grant)
            ok = grant == GRANT
            self._send(200, json.dumps({**_verdict(not ok and b"4111" in body),
                                        **({"exception": {"request_id": REQUEST_ID}} if ok else {})}).encode())
        elif self.path.startswith("/guardrails/"):
            self._send(200, json.dumps(_verdict(b"4111" in body)).encode())
        else:
            self._send(404, b"{}")

    def log_message(self, *a):
        pass


@pytest.fixture(scope="module")
def server():
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _Handler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()


@pytest.fixture(scope="module")
def extension(tmp_path_factory):
    out = tmp_path_factory.mktemp("ff")
    built = pe.build_firefox(pe.DEFAULT_SRC, out, None)
    ext = out / "ext-test"
    shutil.copytree(built["folder"], ext)
    m = json.loads((ext / "manifest.json").read_text())
    m["content_scripts"][0]["matches"].append("http://localhost/*")
    m["host_permissions"].append("http://localhost/*")
    (ext / "manifest.json").write_text(json.dumps(m, indent=2))
    files = out / "files"
    files.mkdir()
    (files / "customer_export.csv").write_text(f"name,card\nAsha,{CARD}\n")
    (files / "agenda.txt").write_text(CLEAN + "\n")
    # The same bytes under another name: an approval binds to the bytes.
    (files / "customer_export_copy.csv").write_text(f"name,card\nAsha,{CARD}\n")
    return ext, files


def _firefox_binary():
    found = os.environ.get("FIREFOX_BIN") or shutil.which("firefox")
    if not found:
        pytest.skip("Firefox not found (set FIREFOX_BIN)")
    return os.path.realpath(found)


def _policy_file(binary):
    """Where this Firefox reads distribution/policies.json."""
    p = pathlib.Path(binary)
    if p.parent.name == "MacOS" and p.parent.parent.name == "Contents":
        return p.parent.parent / "Resources" / "distribution" / "policies.json"
    return p.parent / "distribution" / "policies.json"


@contextmanager
def firefox(extension, server, **cfg):
    """A headless Firefox with the build installed and configured by policy."""
    ext, _ = extension
    binary = _firefox_binary()
    policy = _policy_file(binary)
    saved = policy.read_bytes() if policy.exists() else None
    policy.parent.mkdir(parents=True, exist_ok=True)
    policy.write_text(json.dumps({"policies": {"3rdparty": {"Extensions": {pe.GECKO_ID: {
        "shieldUrl": f"http://127.0.0.1:{server}", "tenantKey": "e2e-placeholder", **cfg}}}}}))
    uid = str(uuid.uuid4())
    opts = webdriver.FirefoxOptions()
    opts.binary_location = binary
    opts.add_argument("-headless")
    opts.set_preference("extensions.webextensions.uuids", json.dumps({pe.GECKO_ID: uid}))
    opts.set_preference("extensions.webextOptionalPermissionPrompts", False)
    service = Service(os.environ.get("GECKODRIVER"), log_output=os.devnull,
                      service_args=["--allow-system-access"])
    d = webdriver.Firefox(options=opts, service=service)
    try:
        d.set_script_timeout(60)
        d.install_addon(str(ext), temporary=True)
        time.sleep(2)
        d.ext_base = f"moz-extension://{uid}/"
        d.page_url = f"http://localhost:{server}/"
        d.page_handle = d.current_window_handle
        d.get(d.page_url)
        time.sleep(1.5)
        yield d
    finally:
        d.quit()
        if saved is None:
            policy.unlink(missing_ok=True)
        else:
            policy.write_bytes(saved)


def _banner(d):
    return d.execute_script(
        "const b=document.getElementById('shield-guard-banner');"
        "return b && getComputedStyle(b).display!=='none' ? b.innerText.replace(/\\s+/g,' ').trim() : ''")


def _wait(d, counter, n, timeout=30):
    """True: the page got it; False: held (a blocking banner, nothing arrived)."""
    end = time.time() + timeout
    while time.time() < end:
        if d.execute_script(f"return window.{counter}.length") > n:
            return True
        b = _banner(d)
        if b.startswith(("Blocked", "Not sent")):
            time.sleep(1)
            if d.execute_script(f"return window.{counter}.length") == n:
                return False
        time.sleep(0.2)
    raise AssertionError(f"neither sent nor blocked within {timeout}s; banner: {_banner(d)!r}")


def _prompt(d, text, enter=False):
    d.switch_to.window(d.page_handle)
    d.execute_script("const b=document.getElementById('shield-guard-banner'); if (b) b.remove();")
    n = d.execute_script("return window.__sent.length")
    ta = d.find_element(By.ID, "prompt-textarea")
    ta.clear()
    ta.send_keys(text)
    if enter:
        ta.send_keys(Keys.ENTER)
    else:
        d.find_element(By.ID, "send").click()
    return _wait(d, "__sent", n), _banner(d)


def _pick(d, path):
    n = d.execute_script("return window.__files.length")
    d.find_element(By.ID, "up").send_keys(str(path))
    return _wait(d, "__files", n), d.execute_script(f"return window.__files.slice({n})")


def _drop(d, name, body):
    n = d.execute_script("return window.__drops.length")
    d.execute_script("""const [name, body] = arguments;
      const dt = new DataTransfer(); dt.items.add(new File([body], name, {type: 'text/plain'}));
      document.getElementById('drop').dispatchEvent(
        new DragEvent('drop', {bubbles: true, cancelable: true, dataTransfer: dt}));""", name, body)
    return _wait(d, "__drops", n), d.execute_script(f"return window.__drops.slice({n})")


def _popup(d):
    """The extension popup in its own tab, opened from the privileged context
    (geckodriver will not navigate to moz-extension:// itself)."""
    if not getattr(d, "popup_handle", None):
        before = set(d.window_handles)
        with d.context(d.CONTEXT_CHROME):
            d.execute_script("gBrowser.selectedTab = gBrowser.addTab(arguments[0], "
                             "{triggeringPrincipal: Services.scriptSecurityManager.getSystemPrincipal()});",
                             d.ext_base + "popup.html")
        d.popup_handle = (set(d.window_handles) - before).pop()
    d.switch_to.window(d.popup_handle)
    d.refresh()
    time.sleep(1.5)


def _ext(d, body):
    """Run an async function with the extension's chrome.* APIs (popup tab)."""
    return json.loads(d.execute_async_script(
        "const done = arguments[arguments.length - 1];"
        "const api = (window.wrappedJSObject || window).chrome || chrome;"
        f"({body})().then(r => done(JSON.stringify(r)), e => done(JSON.stringify({{error: String(e)}})));"))


def test_enforce_blocks_cards_and_delivers_clean_prompts_and_files(extension, server):
    _, files = extension
    with firefox(extension, server, mode="enforce") as d:
        assert _prompt(d, "What is a depository participant?")[0] is True
        assert _prompt(d, "What is a depository participant?", enter=True)[0] is True
        for enter in (False, True):
            sent, banner = _prompt(d, f"card {CARD} cvv 123", enter=enter)
            assert sent is False and banner.startswith("Blocked by Shield") and "card_number" in banner
        assert _pick(d, files / "customer_export.csv")[0] is False
        assert _pick(d, files / "agenda.txt") == (True, ["agenda.txt"])
        assert _drop(d, "customer_export.csv", f"name,card\nAsha,{CARD}\n")[0] is False
        # The replayed drop must carry the file into the page (Xray fix).
        assert _drop(d, "agenda.txt", CLEAN) == (True, ["agenda.txt"])


def test_monitor_flags_and_sends(extension, server):
    with firefox(extension, server, mode="monitor") as d:
        sent, banner = _prompt(d, f"card {CARD}")
        assert sent is True and banner.startswith("Flagged by Shield")


def _closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.mark.parametrize("mode,sent,banner", [("enforce", False, "Not sent."),
                                             ("monitor", True, "Shield unreachable.")])
def test_no_verdict_holds_in_enforce_and_sends_in_monitor(extension, server, mode, sent, banner):
    with firefox(extension, server, mode=mode, shieldUrl=f"http://127.0.0.1:{_closed_port()}") as d:
        got_sent, got_banner = _prompt(d, "What is a depository participant?")
        assert got_sent is sent and got_banner.startswith(banner)


def test_withdrawn_site_access_is_reported_and_can_be_restored(extension, server):
    with firefox(extension, server, mode="enforce") as d:
        _popup(d)
        assert _ext(d, "async () => api.action.getBadgeText({})") == ""
        assert _ext(d, "async () => api.permissions.remove("
                       "{origins: ['http://localhost/*', 'https://chatgpt.com/*']})") is True
        time.sleep(1.5)
        # No content script on the page any more: the card goes out unchecked...
        d.switch_to.window(d.page_handle)
        d.get(d.page_url)
        time.sleep(1.5)
        assert _prompt(d, f"card {CARD}") == (True, "")
        # ...and the extension says so.
        _popup(d)
        assert _ext(d, "async () => api.action.getBadgeText({})") == "!"
        text = d.find_element(By.ID, "access-text").text
        assert "Not screened on chatgpt.com" in text
        d.find_element(By.ID, "access-fix").click()  # a real click: the user gesture
        time.sleep(2.5)
        assert _ext(d, "async () => api.permissions.contains({origins: ['https://chatgpt.com/*']})") is True
        assert _ext(d, "async () => api.action.getBadgeText({})") == ""


def _click_banner_button(d, label):
    d.execute_script("""const b = [...document.querySelectorAll('#shield-guard-banner button')]
        .find(x => x.textContent === arguments[0]); if (!b) throw new Error('no button ' + arguments[0]); b.click();""",
                     label)


def _wait_banner(d, prefix, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        if _banner(d).startswith(prefix):
            return _banner(d)
        time.sleep(0.2)
    raise AssertionError(f"banner never said {prefix!r}; it says {_banner(d)!r}")


def test_a_blocked_upload_can_ask_for_an_exception_and_then_uploads(extension, server):
    """docs/specs/extension-upload-exception.md: the banner's Request exception
    sends the blocked file's bytes with the reason; once approved, the same
    bytes (here under another name) upload, carrying the grant."""
    _, files = extension
    _Handler.exception_requests.clear()
    _Handler.grants_seen.clear()
    with firefox(extension, server, mode="enforce") as d:
        assert _pick(d, files / "customer_export.csv")[0] is False
        assert "Request exception" in _banner(d)
        _click_banner_button(d, "Request exception")
        box = d.find_element(By.CSS_SELECTOR, "#shield-guard-banner input")
        box.send_keys("Monthly reconciliation for finance")
        _click_banner_button(d, "Send request")
        _wait_banner(d, "Request sent.")
        assert len(_Handler.exception_requests) == 1
        headers, body = _Handler.exception_requests[0]
        assert CARD.encode() in body and b"Monthly reconciliation for finance" in body
        assert b'name="destination"' in body and b"customer_export.csv" in body
        assert {k.lower() for k in headers} >= {"x-api-key", "x-agent-key"}

        assert _pick(d, files / "customer_export_copy.csv") == (True, ["customer_export_copy.csv"])
        assert _Handler.grants_seen == [GRANT]
        # A different file is still screened on its own.
        assert _drop(d, "other.csv", f"x,{CARD}2\n")[0] is False
