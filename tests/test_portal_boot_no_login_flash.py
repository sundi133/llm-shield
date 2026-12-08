"""Refreshing a signed-in tenant portal must not flash the sign-in card.

The card is in the markup from the first byte, while the check for an existing
session (boot(), at the end of a ~1 MB page) only runs after the whole script
has parsed and GET /v1/tenant/me has answered. Until then the card is held
back by the portal-booting class, which boot() must lift on every outcome and
which a head-script failsafe lifts if boot() never runs.
"""
import re
from pathlib import Path

HTML = (Path(__file__).resolve().parent.parent / "static" / "tenant.html").read_text()
HEAD = HTML[: HTML.index("</head>")]


def _boot_body():
    start = HTML.index("(async function boot()")
    return HTML[start: HTML.index("})();", start)]


def test_login_card_hidden_while_booting():
    assert re.search(r"html\.portal-booting\s+#login-screen\s*\{[^}]*visibility:\s*hidden", HEAD)


def test_class_set_before_first_paint_with_failsafe():
    assert "classList.add('portal-booting')" in HEAD
    assert re.search(r"setTimeout\([^;]*classList\.remove\('portal-booting'\)", HEAD)


def test_boot_lifts_class_on_every_outcome():
    body = _boot_body()
    assert "finally" in body
    assert body.rindex("classList.remove('portal-booting')") > body.rindex("finally")
    # The stored-key path is awaited, so the class is not lifted before it answers.
    assert "await fetch(`${BASE_URL}/v1/tenant/me`, { headers: { 'X-API-Key': API_KEY } })" in body
