"""Task 1 of docs/specs/device-agent-more-app-uploads.md: which apps' uploads
the agent screens (`file_screening_apps`), admin plane.

Absent means ChatGPT and Claude, as before, and the field is stored only when
it differs, so saved policies keep their hash. An app's storage hosts join the
hosts the tenant root covers only while that app is on, and are never a
shared cloud parent. Apps with no agent support yet cannot be turned on.
"""
from __future__ import annotations

import json
import re

import pytest

from core.dlp import device_policy as dp
from core.dlp.device_policy import (
    CLOUD_PARENT_HOSTS, DEFAULT_FILE_SCREENING_APPS, FILE_SCREENING_APPS,
    FILE_UPLOAD_HOSTS, FILE_UPLOAD_HOSTS_BY_APP, READY_FILE_SCREENING_APPS, PolicyError,
    effective_ai_hosts, file_screening_apps, for_fleet, policy_hash, validate_policy)
from tests.test_device_agent import shield, shield_app, shield_model  # noqa: F401  (fixtures)
from tests.test_device_file_screening_policy import HTML, TICK, _portal

CUSTOM = ["chatgpt.com", "claude.ai"]
UPLOAD_HOST = "oaiusercontent.com"


def _p(**over):
    return validate_policy({"ai_hosts": CUSTOM, "file_screening": True, **over})


# ── the field ────────────────────────────────────────────────────────


def test_absent_means_chatgpt_and_claude():
    p = _p()
    assert "file_screening_apps" not in p
    assert file_screening_apps(p) == ("chatgpt", "claude") == DEFAULT_FILE_SCREENING_APPS
    assert effective_ai_hosts(p) == sorted(CUSTOM + [UPLOAD_HOST])


def test_the_default_is_never_stored_so_the_hash_is_unchanged():
    base = _p()
    for same in (["chatgpt", "claude"], ["claude", "chatgpt"], ["claude", "chatgpt", "claude"]):
        p = _p(file_screening_apps=same)
        assert "file_screening_apps" not in p
        assert policy_hash(p) == policy_hash(base)


def test_a_different_list_is_stored_in_portal_order():
    p = _p(file_screening_apps=["claude"])
    assert p["file_screening_apps"] == ["claude"]
    assert policy_hash(validate_policy(p)) == policy_hash(p)        # stable on re-read
    assert policy_hash(p) != policy_hash(_p())


def test_chatgpt_off_drops_its_upload_host():
    p = _p(file_screening_apps=["claude"])
    assert file_screening_apps(p) == ("claude",)
    assert UPLOAD_HOST not in effective_ai_hosts(p)
    assert effective_ai_hosts(p) == CUSTOM


def test_file_screening_off_screens_no_app_and_adds_no_host():
    p = validate_policy({"ai_hosts": CUSTOM})
    assert file_screening_apps(p) == ()
    assert effective_ai_hosts(p) == CUSTOM


def test_the_fleet_bundle_carries_it():
    b = for_fleet(_p(file_screening_apps=["claude"]), "sales")
    assert b["file_screening_apps"] == ["claude"] and b["file_screening"] is True


@pytest.mark.parametrize("bad", [[], "chatgpt", None, {}, [1], ["chatgpt", None]])
def test_a_non_empty_list_of_names_only(bad):
    with pytest.raises(PolicyError) as e:
        _p(file_screening_apps=bad)
    assert "file_screening_apps" in str(e.value)


def test_an_unknown_app_is_refused():
    with pytest.raises(PolicyError) as e:
        _p(file_screening_apps=["chatgpt", "myspace"])
    assert "unknown myspace" in str(e.value)


@pytest.mark.parametrize("app", [a for a in FILE_SCREENING_APPS if a not in READY_FILE_SCREENING_APPS])
def test_an_app_without_agent_support_cannot_be_turned_on_yet(app):
    with pytest.raises(PolicyError) as e:
        _p(file_screening_apps=["chatgpt", app])
    assert "not available yet" in str(e.value) and app in str(e.value)


# ── upload hosts: the table and its rules ────────────────────────────


def test_every_app_has_an_entry_and_chatgpt_keeps_its_host():
    assert set(FILE_UPLOAD_HOSTS_BY_APP) == set(FILE_SCREENING_APPS)
    assert FILE_UPLOAD_HOSTS_BY_APP["chatgpt"] == FILE_UPLOAD_HOSTS == (UPLOAD_HOST,)
    assert set(DEFAULT_FILE_SCREENING_APPS) <= set(READY_FILE_SCREENING_APPS) <= set(FILE_SCREENING_APPS)


def test_no_upload_host_is_a_shared_cloud_parent():
    for app, hosts in FILE_UPLOAD_HOSTS_BY_APP.items():
        for h in hosts:
            assert h not in CLOUD_PARENT_HOSTS, (app, h)
            assert "." in h and h == h.lower() and not h.startswith(("*", ".")), (app, h)


def test_a_new_apps_host_joins_only_while_that_app_is_on(monkeypatch):
    """The rule task 2 relies on, checked now with a made-up host."""
    monkeypatch.setitem(dp.FILE_UPLOAD_HOSTS_BY_APP, "perplexity", ("files.example-ai.test",))
    monkeypatch.setattr(dp, "READY_FILE_SCREENING_APPS", (*READY_FILE_SCREENING_APPS, "perplexity"))
    off = _p()
    on = _p(file_screening_apps=["chatgpt", "claude", "perplexity"])
    assert "files.example-ai.test" not in effective_ai_hosts(off)
    assert "files.example-ai.test" in effective_ai_hosts(on)
    assert on["ai_hosts"] == CUSTOM                                   # never stored


# ── the portal (static/tenant.html, Device DLP > Policy) ─────────────


def _js_const(name: str):
    m = re.search(rf"^const {name} = (.*);$", HTML, re.M)
    assert m, name
    return json.loads(m.group(1).replace("'", '"'))


def test_the_portal_lists_match_the_server():
    assert [a[0] for a in _js_const("DD_FILE_APPS")] == list(FILE_SCREENING_APPS)
    assert _js_const("DD_FILE_APPS_DEFAULT") == list(DEFAULT_FILE_SCREENING_APPS)
    assert _js_const("DD_FILE_APPS_READY") == list(READY_FILE_SCREENING_APPS)
    assert _js_const("DD_FILE_APP_HOSTS") == {a: list(h) for a, h in FILE_UPLOAD_HOSTS_BY_APP.items() if h}


def _pol(**over):
    return json.dumps({"ai_hosts": ["chatgpt.com"], "file_screening": True, **over})


def test_the_app_boxes_show_only_while_screening_is_on():
    out = _portal(f"""
        els['dd-policy'] = {{ value: JSON.stringify({{ ai_hosts: ['chatgpt.com'] }}) }};
        await ddRenderFiles(); const off = els['dd-files'].innerHTML;
        els['dd-policy'] = {{ value: {json.dumps(_pol())} }};
        await ddRenderFiles(); const on = els['dd-files'].innerHTML;
        console.log(JSON.stringify({{ off, on }}));
    """, {"missing_hosts": [], "covers_policy": True})
    assert "ddSetFileApp" not in out["off"]
    on = out["on"]
    assert "Perplexity" in on and "Microsoft Copilot" in on and "generic" in on
    assert on.count("ddSetFileApp(") == len(FILE_SCREENING_APPS)
    for k in ("chatgpt", "claude"):                              # ticked, can be changed
        assert re.search(rf"checked onchange=\"ddSetFileApp\('{k}'", on), k
    for k in ("copilot",):                                       # greyed until supported
        assert re.search(rf"disabled onchange=\"ddSetFileApp\('{k}'", on), k
    assert re.search(r"data-config-write onchange=\"ddSetFileApp\('generic'", on)   # unticked, open
    assert "every upload to an AI site waits for Shield" in on
    assert on.count("not available yet") == len(FILE_SCREENING_APPS) - len(READY_FILE_SCREENING_APPS)


def test_unticking_writes_the_list_and_ticking_back_removes_it():
    out = _portal(f"""
        els['dd-policy'] = {{ value: {json.dumps(_pol())} }};
        ddSetFileApp('chatgpt', false); {TICK} const one = JSON.parse(els['dd-policy'].value);
        ddSetFileApp('chatgpt', true); {TICK} const back = JSON.parse(els['dd-policy'].value);
        console.log(JSON.stringify({{ one, back, msgs }}));
    """, {"missing_hosts": [], "covers_policy": True})
    assert out["one"]["file_screening_apps"] == ["claude"]
    assert "file_screening_apps" not in out["back"]                 # default: not written
    assert out["back"]["file_screening"] is True
    assert any("Save the policy" in m for m in out["msgs"])


def test_the_last_app_cannot_be_unticked():
    out = _portal(f"""
        els['dd-policy'] = {{ value: {json.dumps(_pol(file_screening_apps=["claude"]))} }};
        ddSetFileApp('claude', false); {TICK}
        console.log(JSON.stringify({{ pol: JSON.parse(els['dd-policy'].value), msgs }}));
    """, {"missing_hosts": [], "covers_policy": True})
    assert out["pol"]["file_screening_apps"] == ["claude"]
    assert any("at least one app" in m for m in out["msgs"])


def test_the_root_warning_follows_the_ticked_apps():
    root = {"missing_hosts": [UPLOAD_HOST], "covers_policy": False}
    out = _portal(f"""
        els['dd-policy'] = {{ value: {json.dumps(_pol())} }};
        await ddRenderFiles(); {TICK} const withChatgpt = els['dd-files-warn'].innerHTML;
        els['dd-policy'] = {{ value: {json.dumps(_pol(file_screening_apps=["claude"]))} }};
        await ddRenderFiles(); {TICK} const without = els['dd-files-warn'].innerHTML;
        console.log(JSON.stringify({{ withChatgpt, without }}));
    """, root)
    assert "does not cover oaiusercontent.com" in out["withChatgpt"]
    assert out["without"] == ""


def test_the_policy_route_accepts_and_refuses(shield):
    from tests.test_device_file_screening_policy import POLICY_URL
    ok = shield.put(POLICY_URL, json={"ai_hosts": CUSTOM, "file_screening": True,
                                      "file_screening_apps": ["claude"]})
    assert ok.status_code == 200, ok.text
    got = shield.get(POLICY_URL).json()
    assert got.get("policy", got)["file_screening_apps"] == ["claude"]
    bad = shield.put(POLICY_URL, json={"ai_hosts": CUSTOM, "file_screening": True,
                                       "file_screening_apps": ["copilot"]})
    assert bad.status_code in (400, 422) and "not available yet" in bad.text
