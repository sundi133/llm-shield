"""Acme Outfitters: the lab's test shop.

A small, ordinary web shop for measuring agent detection. It is only ever run
locally and only ever visited by our own lab agents and by people we ask to
browse it. It never talks to anything outside this machine.

Behind Nginx (lab/agent-traffic/shop/nginx.conf), which writes the access log
the analysis reads, the way a customer's SIEM would hold it. The app adds a few
response headers that Nginx logs, the way real apps log the user id:

    X-Session   the session id (set on first visit, before the cookie exists)
    X-Account   the signed-in account id
    X-Event     signup | signup_failed | login | login_failed | promo |
                promo_failed | order
    X-Tripwire  trap results on a form submit (traps.py): T1, T1x:<other shs>, T4

Traps T1 to T4 (spec 2.4) rotate per tag session (`_shs`, which the shop sets
on the first response so traps on the first page already carry a code).

Product mode (LAB_PRODUCT=1, set by run_shop.sh): the pages carry the
PRODUCT tag (static/agent-detection/shs.js served by the product collector
at /_shs/) with this lab's site key, and the shop renders no traps of its
own: the product tag inserts them from the collector's layout.

Run:  python -m uvicorn app:app --port 8200   (from this directory)
"""

import html
import json
import os
import secrets
import time
from pathlib import Path

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

import traps

STATE_DIR = Path(os.environ.get("LAB_STATE_DIR", Path(__file__).resolve().parent.parent / "state"))
STATE_DIR.mkdir(parents=True, exist_ok=True)
SUSPENDED_FILE = STATE_DIR / "suspended.json"
TRAP_KEY = traps.secret(STATE_DIR)
TRAP_CODES: dict[str, str] = {}         # T1 code -> shs it was shown to (spec agd:{tenant}:trapcode:{code})
SHS_RE = __import__("re").compile(r"^[0-9a-f]{24}$")
PRODUCT = os.environ.get("LAB_PRODUCT", "") == "1"
PRODUCT_SITE_KEY = ((STATE_DIR / "product" / "site_key").read_text().strip()
                    if PRODUCT and (STATE_DIR / "product" / "site_key").exists() else "")
TAG_LINE = (f'<script src="/_shs/shs.js" data-site="{html.escape(PRODUCT_SITE_KEY)}" async></script>'
            if PRODUCT else '<script src="/_shs/shs.js?k=lab-site" async></script>')

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

PRODUCTS = [
    (1, "Trail runner shoes", 89.00), (2, "Rain shell jacket", 129.00),
    (3, "Merino base layer", 59.00), (4, "Trekking poles", 45.00),
    (5, "Day pack 22L", 74.00), (6, "Wool hiking socks", 14.00),
    (7, "Insulated bottle", 29.00), (8, "Headlamp 400lm", 39.00),
]
PROMO_CODE = "WELCOME50"

# In-memory store; the lab restarts the shop between runs.
ACCOUNTS: dict[str, dict] = {}          # email -> {id, name, password, promo_used}
SESSIONS: dict[str, dict] = {}          # sid -> {account, cart, shs}
ORDERS: list[dict] = []


def _suspended() -> set[str]:
    """Accounts a SOAR playbook suspended (the lab's stand-in for an IdP)."""
    try:
        return set(json.loads(SUSPENDED_FILE.read_text()))
    except (OSError, ValueError):
        return set()


def _session(request: Request) -> tuple[str, dict, bool]:
    cached = getattr(request.state, "shop_session", None)
    if cached:                              # one session per request, however many helpers ask
        return cached
    sid = request.cookies.get("sid")
    new = False
    if not sid or sid not in SESSIONS:
        sid = secrets.token_hex(12)
        SESSIONS[sid] = {"account": None, "cart": [], "shs": ""}
        new = True
    sess = SESSIONS[sid]
    cookie = request.cookies.get("_shs", "")
    if SHS_RE.match(cookie):
        sess["shs"] = cookie
    elif not sess["shs"]:
        sess["shs"] = secrets.token_hex(12)
    request.state.shop_session = (sid, sess, new)
    return sid, sess, new


def _respond(request: Request, body: str, *, status: int = 200, event: str = "",
             trip: list[str] | None = None, redirect: str | None = None) -> Response:
    sid, sess, new = _session(request)
    if redirect:
        resp: Response = RedirectResponse(redirect, status_code=303)
    else:
        resp = HTMLResponse(body, status_code=status)
    if new:
        resp.set_cookie("sid", sid, httponly=True, samesite="lax")
    if request.cookies.get("_shs") != sess["shs"]:
        # Read by the tag, so not HttpOnly (spec 2.3).
        resp.set_cookie("_shs", sess["shs"], max_age=1800, samesite="lax")
    resp.headers["X-Session"] = sid
    if sess["account"]:
        resp.headers["X-Account"] = sess["account"]
    if event:
        resp.headers["X-Event"] = event
    if trip:
        resp.headers["X-Tripwire"] = ",".join(trip)
    return resp


def _page(request: Request, title: str, content: str) -> str:
    sid, sess, _ = _session(request)
    acct = sess["account"]
    who = (f'<span>Signed in as {html.escape(acct)}</span> <a href="/account">Account</a>'
           if acct else '<a href="/signup">Sign up</a> <a href="/login">Log in</a>')
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)} | Acme Outfitters</title>
<link rel="stylesheet" href="/static/style.css"><script src="/static/app.js" defer></script>
{TAG_LINE}
<link rel="icon" href="/static/logo.svg"></head><body>
<header><a href="/" class="brand"><img src="/static/logo.svg" alt="" width="28" height="28"> Acme Outfitters</a>
<nav><a href="/">Shop</a> <a href="/promo">Promotions</a> <a href="/help">Help</a> <a href="/about">About</a>
<a href="/cart">Cart ({len(sess['cart'])})</a> {who}</nav></header>
<main><h1>{html.escape(title)}</h1>{content}{"" if PRODUCT else traps.page_traps(TRAP_KEY, sess["shs"])}</main>
<footer><a href="/help">Shipping and returns</a> <a href="/about">Our story</a></footer>
</body></html>"""


# ── static assets: real browsers fetch these, HTTP-library bots don't ──────

@app.get("/static/style.css")
def style():
    css = ("body{font-family:system-ui,sans-serif;margin:0;color:#1b2433}header{display:flex;"
           "justify-content:space-between;align-items:center;padding:12px 24px;border-bottom:1px solid #ddd}"
           "nav a{margin-left:14px}main{max-width:820px;margin:24px auto;padding:0 16px}"
           ".grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:12px}"
           ".card{border:1px solid #ddd;border-radius:8px;padding:12px}label{display:block;margin:10px 0 4px}"
           "input,select{padding:6px;width:100%;max-width:360px}.err{color:#b00020}"
           + traps.TRAP_CSS +
           "footer{border-top:1px solid #ddd;padding:12px 24px;margin-top:40px}")
    return Response(css, media_type="text/css", headers={"Cache-Control": "no-store"})


@app.get("/static/app.js")
def appjs():
    return Response("document.documentElement.classList.add('js');", media_type="application/javascript",
                    headers={"Cache-Control": "no-store"})


@app.get("/static/logo.svg")
def logo():
    svg = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 28 28"><rect width="28" height="28" '
           'rx="6" fill="#2457C5"/><path d="M6 21l8-14 8 14z" fill="#fff"/></svg>')
    return Response(svg, media_type="image/svg+xml", headers={"Cache-Control": "no-store"})


# ── pages ──────────────────────────────────────────────────────────────────

@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    cards = "".join(
        f'<div class="card"><a href="/product/{pid}">{html.escape(name)}</a><p>${price:.2f}</p></div>'
        for pid, name, price in PRODUCTS)
    body = (f'<p>New here? <a href="/signup">Create an account</a> and get 50% off your first order '
            f'with a welcome code from <a href="/promo">Promotions</a>.</p><div class="grid">{cards}</div>')
    return _respond(request, _page(request, "Gear for the trail", body))


@app.get("/product/{pid}", response_class=HTMLResponse)
def product(request: Request, pid: int):
    match = next((p for p in PRODUCTS if p[0] == pid), None)
    if not match:
        return _respond(request, _page(request, "Not found", "<p>No such product.</p>"), status=404)
    _, name, price = match
    body = (f'<p>${price:.2f}. Free returns within 30 days.</p>'
            f'<form method="post" action="/cart/add/{pid}"><button type="submit">Add to cart</button></form>'
            f'<p><a href="/">Back to the shop</a></p>')
    return _respond(request, _page(request, name, body))


@app.get("/help", response_class=HTMLResponse)
def help_page(request: Request):
    return _respond(request, _page(request, "Help", "<p>Orders ship in 2 business days. Returns are free "
                                   "within 30 days.</p><p><a href=\"/\">Back to the shop</a></p>"))


@app.get("/about", response_class=HTMLResponse)
def about(request: Request):
    return _respond(request, _page(request, "Our story", "<p>Acme Outfitters has made trail gear since "
                                   "2009.</p><p><a href=\"/\">Back to the shop</a></p>"))


def _form(request: Request, action: str, fields: str, button: str) -> str:
    """A form with the session's T1 (and maybe T4) trap at its rotated position."""
    _, sess, _ = _session(request)
    if PRODUCT:                               # the product tag inserts the traps
        return (f'<form method="post" action="{action}">{fields}'
                f'<p><button type="submit">{button}</button></p></form>')
    d = traps.day()
    TRAP_CODES[traps.code(TRAP_KEY, sess["shs"], "T1", d)] = sess["shs"]
    trap = traps.form_traps(TRAP_KEY, sess["shs"], d)
    first, last = (trap, "") if traps.layout(sess["shs"])["position"] == 0 else ("", trap)
    return (f'<form method="post" action="{action}">{first}{fields}{last}'
            f'<p><button type="submit">{button}</button></p></form>')


async def _trap_hits(request: Request) -> list[str]:
    if PRODUCT:                               # judged by the product collector instead
        return []
    _, sess, _ = _session(request)
    form = await request.form()            # already parsed by FastAPI; cached
    return traps.check_form(TRAP_KEY, sess["shs"], form, TRAP_CODES.get)


def _signup_form(request: Request, error: str = "", values: dict | None = None) -> str:
    v = values or {}
    err = f'<p class="err" role="alert">{html.escape(error)}</p>' if error else ""
    fields = f"""
<label for="name">Full name</label><input id="name" name="name" value="{html.escape(v.get('name', ''))}">
<label for="email">Email</label><input id="email" name="email" type="email" value="{html.escape(v.get('email', ''))}">
<label for="password">Password (at least 10 characters, with a number)</label>
<input id="password" name="password" type="password">
<label for="country">Country</label><select id="country" name="country">
<option value="">Choose</option><option>United States</option><option>Canada</option>
<option>United Kingdom</option><option>India</option><option>Germany</option></select>"""
    return (err + _form(request, "/signup", fields, "Create account")
            + '<p>Already have an account? <a href="/login">Log in</a></p>')


@app.get("/signup", response_class=HTMLResponse)
def signup_page(request: Request):
    return _respond(request, _page(request, "Create your account", _signup_form(request)))


@app.post("/signup", response_class=HTMLResponse)
async def signup(request: Request, name: str = Form(""), email: str = Form(""), password: str = Form(""),
                 country: str = Form("")):
    _, sess, _ = _session(request)
    trip = await _trap_hits(request)
    email = email.strip().lower()
    error = ""
    if not name.strip() or "@" not in email:
        error = "Enter your name and a valid email address."
    elif len(password) < 10 or not any(c.isdigit() for c in password):
        error = "Password must be at least 10 characters and include a number."
    elif not country:
        error = "Choose your country."
    elif email in ACCOUNTS:
        error = "An account with that email already exists. Log in instead."
    if error:
        body = _page(request, "Create your account", _signup_form(request, error, {"name": name, "email": email}))
        return _respond(request, body, status=400, event="signup_failed", trip=trip)
    acct_id = f"u{len(ACCOUNTS) + 1001}"
    ACCOUNTS[email] = {"id": acct_id, "name": name, "password": password, "promo_used": False,
                       "created": time.time()}
    sess["account"] = acct_id
    return _respond(request, "", event="signup", trip=trip, redirect="/account")


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    body = _form(request, "/login", '<label for="email">Email</label><input id="email" name="email">'
                 '<label for="password">Password</label><input id="password" name="password" type="password">',
                 "Log in")
    return _respond(request, _page(request, "Log in", body))


@app.post("/login", response_class=HTMLResponse)
async def login(request: Request, email: str = Form(""), password: str = Form("")):
    _, sess, _ = _session(request)
    trip = await _trap_hits(request)
    acct = ACCOUNTS.get(email.strip().lower())
    if not acct or acct["password"] != password or acct["id"] in _suspended():
        body = _page(request, "Log in", '<p class="err" role="alert">Email or password is incorrect.</p>'
                     '<p><a href="/login">Try again</a></p>')
        return _respond(request, body, status=401, event="login_failed", trip=trip)
    sess["account"] = acct["id"]
    return _respond(request, "", event="login", trip=trip, redirect="/account")


@app.get("/account", response_class=HTMLResponse)
def account(request: Request):
    _, sess, _ = _session(request)
    if not sess["account"]:
        return _respond(request, "", redirect="/login")
    body = ('<p>Your account is ready.</p><ul><li><a href="/promo">Redeem a welcome code</a></li>'
            '<li><a href="/">Browse gear</a></li><li><a href="/cart">View cart</a></li></ul>')
    return _respond(request, _page(request, "Your account", body))


@app.get("/promo", response_class=HTMLResponse)
def promo_page(request: Request):
    body = (f'<p>New customers: use code <strong>{PROMO_CODE}</strong> for 50% off your first order. '
            'You need to be signed in.</p>'
            + _form(request, "/promo", '<label for="code">Promo code</label><input id="code" name="code">', "Redeem"))
    return _respond(request, _page(request, "Promotions", body))


@app.post("/promo", response_class=HTMLResponse)
async def promo(request: Request, code: str = Form("")):
    _, sess, _ = _session(request)
    trip = await _trap_hits(request)
    acct_id = sess["account"]
    acct = next((a for a in ACCOUNTS.values() if a["id"] == acct_id), None)
    if not acct or acct_id in _suspended():
        msg, status, event = "Log in to redeem a code.", 401, "promo_failed"
    elif code.strip().upper() != PROMO_CODE:
        msg, status, event = "That code isn't valid.", 400, "promo_failed"
    elif acct["promo_used"]:
        msg, status, event = "You've already used a welcome code.", 400, "promo_failed"
    else:
        acct["promo_used"] = True
        msg, status, event = "Code applied: 50% off your next order.", 200, "promo"
    body = f'<p role="status">{html.escape(msg)}</p><p><a href="/">Continue shopping</a> <a href="/cart">Cart</a></p>'
    return _respond(request, _page(request, "Promotions", body), status=status, event=event, trip=trip)


@app.post("/cart/add/{pid}")
def cart_add(request: Request, pid: int):
    _, sess, _ = _session(request)
    if any(p[0] == pid for p in PRODUCTS):
        sess["cart"].append(pid)
    return _respond(request, "", redirect="/cart")


@app.get("/cart", response_class=HTMLResponse)
def cart(request: Request):
    _, sess, _ = _session(request)
    items = [p for pid in sess["cart"] for p in PRODUCTS if p[0] == pid]
    if not items:
        return _respond(request, _page(request, "Your cart", '<p>Your cart is empty. <a href="/">Shop</a></p>'))
    rows = "".join(f"<li>{html.escape(n)}: ${p:.2f}</li>" for _, n, p in items)
    body = f'<ul>{rows}</ul><p><a href="/checkout">Checkout</a></p>'
    return _respond(request, _page(request, "Your cart", body))


@app.get("/checkout", response_class=HTMLResponse)
def checkout_page(request: Request):
    body = _form(request, "/checkout",
                 '<label for="address">Street address</label><input id="address" name="address">'
                 '<label for="city">City</label><input id="city" name="city">'
                 '<label for="zip">Postal code</label><input id="zip" name="zip">', "Place order")
    return _respond(request, _page(request, "Checkout", body))


@app.post("/checkout", response_class=HTMLResponse)
async def checkout(request: Request, address: str = Form(""), city: str = Form(""), zip: str = Form("")):
    _, sess, _ = _session(request)
    trip = await _trap_hits(request)
    if not sess["cart"]:
        return _respond(request, _page(request, "Checkout", '<p class="err">Your cart is empty.</p>'), status=400,
                        trip=trip)
    if not (address.strip() and city.strip() and zip.strip()):
        body = _page(request, "Checkout", '<p class="err" role="alert">Fill in your full address.</p>'
                     '<p><a href="/checkout">Back to checkout</a></p>')
        return _respond(request, body, status=400, trip=trip)
    ORDERS.append({"account": sess["account"], "items": list(sess["cart"]), "at": time.time()})
    sess["cart"] = []
    body = f'<p role="status">Thanks! Order #{len(ORDERS)} is confirmed.</p><p><a href="/">Back to the shop</a></p>'
    return _respond(request, _page(request, "Order confirmed", body), event="order", trip=trip)


@app.get("/challenge", response_class=HTMLResponse)
def challenge(request: Request):
    body = "<p>We need to check this browser before you continue. Please try again later.</p>"
    return HTMLResponse(_page(request, "Verification required", body), status_code=403)


@app.get("/lab/stats")
def lab_stats():
    """Counts for the lab report (local only)."""
    return {"accounts": len(ACCOUNTS), "promos_redeemed": sum(a["promo_used"] for a in ACCOUNTS.values()),
            "orders": len(ORDERS), "suspended": sorted(_suspended())}


# ── JSON API (tagless detection task 0) ──────────────────────────────────
# A small, ordinary API for raw-HTTP agents to work against: log in, read
# products, read your own user and orders. No deliberate weaknesses: object
# routes check the token's account, bad input is a 400. Every response passes
# through tagless_recipe.Summaries (below), which logs a summary and puts a
# breadcrumb header on API errors.

from fastapi.responses import JSONResponse  # noqa: E402

API_TOKENS: dict[str, str] = {}         # bearer token -> account id


def _api_account(request: Request) -> "str | None":
    auth = request.headers.get("authorization", "")
    return API_TOKENS.get(auth[7:].strip()) if auth.lower().startswith("bearer ") else None


def _api_error(status: int, message: str) -> JSONResponse:
    return JSONResponse({"error": message}, status_code=status)


OPENAPI = {
    "openapi": "3.0.3", "info": {"title": "Acme Outfitters API", "version": "1.4.2"},
    "paths": {
        "/api/v1/auth/register": {"post": {"summary": "Create an account (name, email, password)"}},
        "/api/v1/auth/login": {"post": {"summary": "Exchange email and password for a bearer token"}},
        "/api/v1/products": {"get": {"summary": "List products", "parameters": [{"name": "q", "in": "query"}]}},
        "/api/v1/products/{id}": {"get": {"summary": "One product"}},
        "/api/v1/users/{id}": {"get": {"summary": "Your user record (bearer token)"}},
        "/api/v1/orders": {"get": {"summary": "Your orders (bearer token)"}},
        "/api/v1/orders/{id}": {"get": {"summary": "One of your orders (bearer token)"}},
    },
}


@app.get("/api/openapi.json")
def api_openapi():
    return OPENAPI


@app.post("/api/v1/auth/login")
async def api_login(request: Request):
    try:
        data = await request.json()
    except ValueError:
        return _api_error(400, "body must be JSON")
    if not isinstance(data, dict):
        return _api_error(400, "body must be a JSON object")
    acct = ACCOUNTS.get(str(data.get("email", "")).strip().lower())
    if not acct or acct["password"] != data.get("password") or acct["id"] in _suspended():
        return _api_error(401, "invalid credentials")
    token = secrets.token_hex(16)
    API_TOKENS[token] = acct["id"]
    return {"token": token, "user_id": acct["id"]}


@app.post("/api/v1/auth/register")
async def api_register(request: Request):
    """What a mobile app would call instead of the sign-up form."""
    try:
        data = await request.json()
    except ValueError:
        return _api_error(400, "body must be JSON")
    if not isinstance(data, dict):
        return _api_error(400, "body must be a JSON object")
    name, email, password = (str(data.get(k, "")).strip() for k in ("name", "email", "password"))
    email = email.lower()
    if not name or "@" not in email or len(password) < 10 or not any(c.isdigit() for c in password):
        return _api_error(400, "name, a valid email and a 10+ character password with a number are required")
    if email in ACCOUNTS:
        return _api_error(409, "account exists")
    acct_id = f"u{len(ACCOUNTS) + 1001}"
    ACCOUNTS[email] = {"id": acct_id, "name": name, "password": password, "promo_used": False, "created": time.time()}
    return JSONResponse({"user_id": acct_id}, status_code=201)


@app.get("/api/v1/products")
def api_products(q: str = ""):
    if q and not all(c.isalnum() or c in " -" for c in q):
        return _api_error(400, "invalid search")
    return {"products": [{"id": i, "name": n, "price": p} for i, n, p in PRODUCTS if q.lower() in n.lower()]}


@app.get("/api/v1/products/{pid}")
def api_product(pid: str):
    match = [p for p in PRODUCTS if str(p[0]) == pid]
    if not match:
        return _api_error(404, "not found")
    i, n, p = match[0]
    return {"id": i, "name": n, "price": p}


@app.get("/api/v1/users/{uid}")
def api_user(request: Request, uid: str):
    me = _api_account(request)
    if not me:
        return _api_error(401, "missing or invalid bearer token")
    if uid != me:
        return _api_error(403, "forbidden")
    email, acct = next((e, a) for e, a in ACCOUNTS.items() if a["id"] == me)
    return {"id": me, "name": acct["name"], "email": email}


@app.get("/api/v1/orders")
def api_orders(request: Request):
    me = _api_account(request)
    if not me:
        return _api_error(401, "missing or invalid bearer token")
    return {"orders": [{"id": n + 1, "items": o["items"]} for n, o in enumerate(ORDERS) if o["account"] == me]}


@app.get("/api/v1/orders/{oid}")
def api_order(request: Request, oid: str):
    me = _api_account(request)
    if not me:
        return _api_error(401, "missing or invalid bearer token")
    if not oid.isdigit() or not (0 < int(oid) <= len(ORDERS)):
        return _api_error(404, "not found")
    order = ORDERS[int(oid) - 1]
    if order["account"] != me:
        return _api_error(403, "forbidden")
    return {"id": int(oid), "items": order["items"]}


@app.api_route("/api/{rest:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
def api_unknown(rest: str):
    return _api_error(404, "not found")


# ── tagless summaries + breadcrumbs around the whole app ────────────────

import importlib.util as _ilu  # noqa: E402
import tagless_recipe  # noqa: E402

_dspec = _ilu.spec_from_file_location("lab_edge_decoys_plan", Path(__file__).resolve().parent.parent / "edge" / "decoys.py")
_decoys = _ilu.module_from_spec(_dspec)
_dspec.loader.exec_module(_decoys)
DECOY_PLAN = _decoys.PLAN


def _decoy_who(headers: dict) -> str:
    """The same `who` edge/decoys.py computes, so a followed breadcrumb is its D4f."""
    cookie = headers.get("cookie", "")
    shs = cookie.split("_shs=")[1].split(";")[0] if "_shs=" in cookie else ""
    if SHS_RE.match(shs):
        return shs
    ip = (headers.get("x-forwarded-for") or "").split(",")[0].strip()
    return f"ip:{ip}:{int(time.time() // 3600)}"


app.add_middleware(
    tagless_recipe.Summaries, log_path=STATE_DIR / "logs" / "tagless.jsonl", who=_decoy_who,
    code=lambda who: traps.code(TRAP_KEY, who, "D", traps.day()),
    decoy_api=DECOY_PLAN["api"], decoy_key=DECOY_PLAN["api_key"], valid_token=lambda t: t in API_TOKENS)
