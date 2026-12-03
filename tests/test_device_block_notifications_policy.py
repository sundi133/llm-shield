"""Task 1 of docs/specs/device-agent-block-notifications.md: the
block_notifications policy setting and its portal control.

"uploads" is the default and is never stored, so a policy that does not set
it keeps its hash and its bundles. "all" and "off" are stored and reach every
fleet's bundle."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.test_device_agent import (  # noqa: F401  (fixtures: shield_model, shield)
    shield, shield_app, shield_model)

from core.dlp.device_policy import (
    BLOCK_NOTIFICATIONS, DEFAULT_BLOCK_NOTIFICATIONS, PolicyError, default_policy, for_fleet,
    policy_hash, validate_policy)

POLICY_URL = "/v1/tenant/me/dlp-policy"


def test_the_values_and_default():
    assert BLOCK_NOTIFICATIONS == ("uploads", "all", "off")
    assert DEFAULT_BLOCK_NOTIFICATIONS == "uploads"


# ── validation ───────────────────────────────────────────────────────


def test_absent_by_default():
    p = validate_policy({})
    assert "block_notifications" not in p and set(p) == set(default_policy())


def test_the_default_is_never_stored_and_keeps_the_hash():
    base = validate_policy({"ai_hosts": ["chatgpt.com"]})
    same = validate_policy({"ai_hosts": ["chatgpt.com"], "block_notifications": "uploads"})
    assert "block_notifications" not in same and policy_hash(same) == policy_hash(base)


@pytest.mark.parametrize("value", ["all", "off"])
def test_other_values_are_stored_and_stable(value):
    p = validate_policy({"block_notifications": value})
    assert p["block_notifications"] == value
    assert policy_hash(validate_policy(p)) == policy_hash(p)


@pytest.mark.parametrize("bad", ["ALL", "on", "", True, 1, None, [], {}])
def test_anything_else_is_refused_naming_the_field(bad):
    with pytest.raises(PolicyError) as e:
        validate_policy({"block_notifications": bad})
    assert any(x.startswith("block_notifications: one of uploads, all, off") for x in e.value.errors)


def test_every_fleet_bundle_carries_it():
    p = validate_policy({"block_notifications": "all", "fleet_modes": {"mac-test": "enforce"}})
    assert for_fleet(p, "mac-test")["block_notifications"] == "all"
    assert for_fleet(p, "other")["block_notifications"] == "all"
    assert "block_notifications" not in for_fleet(validate_policy({}), "mac-test")


# ── through the admin API ────────────────────────────────────────────


def test_the_api_stores_it_and_refuses_a_bad_value(shield):
    r = shield.put(POLICY_URL, json={"block_notifications": "off"})
    assert r.status_code == 200, r.text
    got = shield.get(POLICY_URL).json()
    assert got.get("policy", got)["block_notifications"] == "off"
    bad = shield.put(POLICY_URL, json={"block_notifications": "loud"})
    assert bad.status_code == 422
    assert any("block_notifications" in e for e in bad.json()["detail"]["errors"])
    back = shield.put(POLICY_URL, json={"block_notifications": "uploads"})
    assert "block_notifications" not in back.json()["policy"]


# ── the portal select (static/tenant.html, Device DLP > Policy) ──────

HTML = (Path(__file__).resolve().parent.parent / "static" / "tenant.html").read_text()


def _fn(name: str) -> str:
    m = re.search(rf"^(?:async )?function {name}\(", HTML, re.M)
    assert m, name
    nxt = re.search(r"^(?:async )?function \w+\(|^const |^let |^//", HTML[m.end():], re.M)
    return HTML[m.start():m.end() + (nxt.start() if nxt else len(HTML))]


def _const(name: str) -> str:
    m = re.search(rf"^const {name} = .*?;\n", HTML, re.M | re.S)
    assert m, name
    return m.group(0)


def _portal(scenario: str) -> dict:
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    prelude = """
        const els = {};
        const document = { getElementById: id => els[id] || (els[id] = { id, innerHTML: '', value: '' }) };
        const msgs = [];
        const xfMsg = (id, m, kind) => msgs.push(m);
    """
    code = prelude + _const("DD_NOTIFY") + "\n".join(
        _fn(n) for n in ("ddPolicyJson", "ddRenderNotify", "ddSetNotify"))
    r = subprocess.run([node, "-e", code + f"\n(async () => {{ {scenario} }})();"],
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr[:1500]
    return json.loads(r.stdout.strip().splitlines()[-1])


def test_the_portal_values_match_the_server():
    assert [v for v, _ in json.loads(
        _const("DD_NOTIFY").split("=", 1)[1].strip().rstrip(";").replace("'", '"'))] \
        == list(BLOCK_NOTIFICATIONS)


def test_the_select_shows_the_default_and_writes_or_removes_the_field():
    out = _portal("""
        els['dd-policy'] = { value: JSON.stringify({ ai_hosts: ['chatgpt.com'] }) };
        ddRenderNotify(); const first = els['dd-notify'].innerHTML;
        ddSetNotify('all'); const all = JSON.parse(els['dd-policy'].value);
        const shown = els['dd-notify'].innerHTML;
        ddSetNotify('off'); const off = JSON.parse(els['dd-policy'].value);
        ddSetNotify('uploads'); const back = JSON.parse(els['dd-policy'].value);
        console.log(JSON.stringify({ first, all, shown, off, back, msgs }));
    """)
    assert "Tell people when something is blocked" in out["first"]
    assert '<option value="uploads" selected>' in out["first"]
    assert "never the file name" in out["first"] and "network issue" in out["first"]
    assert out["all"]["block_notifications"] == "all"
    assert '<option value="all" selected>' in out["shown"]
    assert out["off"]["block_notifications"] == "off"
    assert "block_notifications" not in out["back"] and out["back"]["ai_hosts"] == ["chatgpt.com"]
    assert all("Save the policy" in m for m in out["msgs"])


def test_an_unknown_stored_value_shows_as_the_default():
    out = _portal("""
        els['dd-policy'] = { value: JSON.stringify({ block_notifications: 'loud' }) };
        ddRenderNotify();
        console.log(JSON.stringify({ html: els['dd-notify'].innerHTML }));
    """)
    assert '<option value="uploads" selected>' in out["html"]


def test_bad_json_renders_nothing():
    out = _portal("""
        els['dd-policy'] = { value: '{not json' };
        ddRenderNotify();
        console.log(JSON.stringify({ html: els['dd-notify'].innerHTML }));
    """)
    assert out["html"] == ""


def test_the_portal_renders_it_on_load_and_after_save():
    assert "ddRenderNotify()" in _fn("ddPolicy")
    save = HTML[HTML.index("async function ddSave()"):]
    assert "ddRenderNotify()" in save[:save.index("\n}\n")]
    assert '<div id="dd-notify"' in HTML
