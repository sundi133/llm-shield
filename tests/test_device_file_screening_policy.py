"""Task 2 of docs/specs/device-agent-file-screening.md: the file_screening
policy switch.

Optional and stored only when on, so a policy that never uses it keeps its
hash and its bundles. When on, oaiusercontent.com (where ChatGPT uploads
files) joins the hosts the tenant root and each laptop's CA cover and kits
route, even on a policy whose ai_hosts predate it, but never the stored
`ai_hosts`."""
from __future__ import annotations

import pytest
from cryptography import x509

from tests.test_device_agent import (  # noqa: F401  (fixtures: shield_model, shield)
    shield, shield_app, shield_model)
from tests.test_device_ca import ROOT_URL, _csr, _device, master  # noqa: F401

from core.dlp.device_policy import (
    FILE_UPLOAD_HOSTS, GOOGLE_AI_MODE_HOST, PolicyError, default_policy, effective_ai_hosts,
    for_fleet, policy_hash, validate_policy)

POLICY_URL = "/v1/tenant/me/dlp-policy"
UPLOAD_HOST = "oaiusercontent.com"
CUSTOM = ["chatgpt.com", "claude.ai"]       # a tenant's own list, as bankco's


def test_the_upload_host_is_chatgpts():
    assert FILE_UPLOAD_HOSTS == (UPLOAD_HOST,)


# ── validation ───────────────────────────────────────────────────────


def test_off_by_default_and_absent_from_the_policy():
    p = validate_policy({"ai_hosts": CUSTOM})
    assert "file_screening" not in p
    assert effective_ai_hosts(p) == CUSTOM


def test_an_untouched_policy_keeps_its_hash():
    p = validate_policy({})
    assert set(p) == set(default_policy())
    assert policy_hash(validate_policy(p)) == policy_hash(p)
    on = validate_policy({"file_screening": True})
    assert policy_hash(validate_policy(on)) == policy_hash(on)


def test_switching_it_off_brings_back_the_original_hash():
    base = validate_policy({"ai_hosts": CUSTOM})
    off = validate_policy({"ai_hosts": CUSTOM, "file_screening": False})
    assert "file_screening" not in off and policy_hash(off) == policy_hash(base)


def test_on_adds_the_upload_host_to_the_effective_hosts_only():
    p = validate_policy({"ai_hosts": CUSTOM, "file_screening": True})
    assert p["file_screening"] is True
    assert p["ai_hosts"] == CUSTOM
    assert effective_ai_hosts(p) == sorted(CUSTOM + [UPLOAD_HOST])


def test_a_list_that_already_covers_it_is_not_repeated():
    for listed in (UPLOAD_HOST,):
        p = validate_policy({"ai_hosts": CUSTOM + [listed], "file_screening": True})
        assert effective_ai_hosts(p).count(UPLOAD_HOST) == 1


def test_a_subdomain_in_the_list_still_gets_the_parent():
    # files.oaiusercontent.com alone would miss the regional upload hosts
    # (sdmntprwestus3.oaiusercontent.com and others, spec section 10).
    p = validate_policy({"ai_hosts": CUSTOM + ["files.oaiusercontent.com"], "file_screening": True})
    assert UPLOAD_HOST in effective_ai_hosts(p)


def test_it_combines_with_google_ai_mode():
    p = validate_policy({"ai_hosts": CUSTOM, "file_screening": True, "google_ai_mode": True})
    assert effective_ai_hosts(p) == sorted(CUSTOM + [UPLOAD_HOST, GOOGLE_AI_MODE_HOST])


@pytest.mark.parametrize("bad", ["yes", 1, 0, None, [], {}])
def test_only_a_bool(bad):
    with pytest.raises(PolicyError) as e:
        validate_policy({"file_screening": bad})
    assert any("file_screening" in x for x in e.value.errors)


def test_the_fleet_bundle_carries_the_switch_and_keeps_ai_hosts():
    p = validate_policy({"ai_hosts": CUSTOM, "file_screening": True})
    b = for_fleet(p, "sales")
    assert b["file_screening"] is True and b["ai_hosts"] == CUSTOM
    assert "file_screening" not in for_fleet(validate_policy({}), "sales")


# ── the tenant root and each laptop's CA ─────────────────────────────


def _nc(cert):
    return {n.value for n in cert.extensions.get_extension_for_class(
        x509.NameConstraints).value.permitted_subtrees}


def test_switching_it_on_makes_the_root_stale_until_reissued(shield):
    assert shield.put(POLICY_URL, json={"ai_hosts": CUSTOM}).status_code == 200
    shield.post(ROOT_URL + "/reissue")
    first = shield.get(ROOT_URL).json()
    assert first["covers_policy"] and UPLOAD_HOST not in first["hosts"]
    r = shield.put(POLICY_URL, json={"ai_hosts": CUSTOM, "file_screening": True})
    assert r.status_code == 200, r.text
    stale = shield.get(ROOT_URL).json()
    assert not stale["covers_policy"] and stale["missing_hosts"] == [UPLOAD_HOST]
    again = shield.post(ROOT_URL + "/reissue").json()
    assert UPLOAD_HOST in again["hosts"]
    assert shield.get(ROOT_URL).json()["covers_policy"]


def test_a_laptop_intermediate_covers_the_upload_host_when_on(shield):
    shield.put(POLICY_URL, json={"ai_hosts": CUSTOM, "file_screening": True})
    shield.post(ROOT_URL + "/reissue")
    device = _device(shield)
    body = device.post("/v1/devices/ca", json={"csr_pem": _csr()[1]}).json()
    inter = x509.load_pem_x509_certificate(body["certificate_pem"].encode())
    assert UPLOAD_HOST in _nc(inter)


def test_the_stored_policy_never_lists_it(shield):
    shield.put(POLICY_URL, json={"ai_hosts": CUSTOM, "file_screening": True})
    got = shield.get(POLICY_URL).json()
    policy = got.get("policy", got)
    assert policy["file_screening"] is True
    assert UPLOAD_HOST not in policy["ai_hosts"]


# ── the portal checkbox (static/tenant.html, Device DLP > Policy) ────

import json as _json  # noqa: E402
import re as _re  # noqa: E402
import shutil as _shutil  # noqa: E402
import subprocess as _subprocess  # noqa: E402
from pathlib import Path as _Path  # noqa: E402

HTML = (_Path(__file__).resolve().parent.parent / "static" / "tenant.html").read_text()


def _fn(name: str) -> str:
    m = _re.search(rf"^(?:async )?function {name}\(", HTML, _re.M)
    assert m, name
    nxt = _re.search(r"^(?:async )?function \w+\(|^const |^let |^//", HTML[m.end():], _re.M)
    return HTML[m.start():m.end() + (nxt.start() if nxt else len(HTML))]


def _dd_file_consts() -> str:
    """The portal's DD_FILE_* constants, as the page defines them."""
    return "\n".join(_re.findall(r"^const DD_FILE_\w+ = .*;$", HTML, _re.M))


def _portal(scenario: str, root: dict | None) -> dict:
    node = _shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    prelude = f"""
        const els = {{}};
        const document = {{ getElementById: id => els[id] || (els[id] = {{ id, innerHTML: '', value: '' }}) }};
        const msgs = [];
        const xfMsg = (id, m, kind) => msgs.push(m);
        const xfEsc = s => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;');
        const ROOT = {_json.dumps(root)};
        const ddApi = async path => {{ if (!ROOT) throw new Error('down'); return ROOT; }};
        {_dd_file_consts()}
    """
    fns = "\n".join(_fn(n) for n in ("ddPolicyJson", "ddFileApps", "ddFilesWarning",
                                      "ddRenderFiles", "ddFileAppsHtml", "ddSetFileApp",
                                      "ddSetFiles"))
    r = _subprocess.run([node, "-e", prelude + fns + f"\n(async () => {{ {scenario} }})();"],
                        capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr[:1500]
    return _json.loads(r.stdout.strip().splitlines()[-1])


TICK = "await new Promise(r => setTimeout(r, 0));"


def test_the_portal_host_list_matches_the_server():
    assert f"const DD_FILE_HOSTS = {_json.dumps(list(FILE_UPLOAD_HOSTS))};".replace('"', "'") in HTML


def test_the_checkbox_writes_and_removes_the_switch():
    out = _portal(f"""
        els['dd-policy'] = {{ value: JSON.stringify({{ ai_hosts: ['chatgpt.com'] }}) }};
        await ddRenderFiles(); const off = els['dd-files'].innerHTML;
        ddSetFiles(true); {TICK} const on = JSON.parse(els['dd-policy'].value);
        const checked = els['dd-files'].innerHTML;
        ddSetFiles(false); {TICK} const again = JSON.parse(els['dd-policy'].value);
        console.log(JSON.stringify({{ off, on, checked, again, msgs }}));
    """, {"missing_hosts": [], "covers_policy": True})
    assert "File and image uploads" in out["off"] and "data-config-write checked" not in out["off"]
    assert "Read Text in Images" in out["off"] and "Identity Document Images" in out["off"]
    assert out["on"]["file_screening"] is True and "data-config-write checked" in out["checked"]
    assert "file_screening" not in out["again"]
    assert out["again"]["ai_hosts"] == ["chatgpt.com"]
    assert any("Save the policy" in m for m in out["msgs"])


def test_the_reissue_warning_shows_while_the_root_misses_the_upload_host():
    out = _portal(f"""
        els['dd-policy'] = {{ value: JSON.stringify({{ ai_hosts: ['chatgpt.com'], file_screening: true }}) }};
        await ddRenderFiles(); {TICK}
        console.log(JSON.stringify({{ warn: els['dd-files-warn'].innerHTML }}));
    """, {"missing_hosts": ["oaiusercontent.com"], "covers_policy": False})
    assert "does not cover oaiusercontent.com" in out["warn"] and "Reissue" in out["warn"]


def test_no_warning_for_another_missing_host():
    out = _portal(f"""
        els['dd-policy'] = {{ value: JSON.stringify({{ ai_hosts: ['chatgpt.com'], file_screening: true }}) }};
        await ddRenderFiles(); {TICK}
        console.log(JSON.stringify({{ warn: els['dd-files-warn'].innerHTML }}));
    """, {"missing_hosts": ["www.google.com"], "covers_policy": False})
    assert out["warn"] == ""


def test_the_portal_renders_it_on_load_and_after_save():
    load = _fn("ddPolicy")
    assert "ddRenderFiles()" in load
    save = HTML[HTML.index("async function ddSave()"):]
    assert "ddRenderFiles()" in save[:save.index("\n}\n")]
    assert '<div id="dd-files"' in HTML
