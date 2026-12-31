"""A customer's own DLP rules, made with a form (docs/specs/own-dlp-rules.md)."""
import json
import shutil
import subprocess
import time
import uuid
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi import FastAPI, HTTPException
from starlette.testclient import TestClient

from api import routes_dlp_rules as api
from core.dlp_rules import own
from core.sigma import evaluate_rules, policy_event
from core.sigma_policy import rule_to_policy_data, sigma_policy_to_rule
from storage import custom_policies, tenant_store
from tests.test_builtin_dlp_guardrail import app, shield  # noqa: F401

URL = "/v1/tenant/me/dlp-rules/own"
PROMPTS, REPLIES, BOTH = ({"input": i, "output": o} for i, o in ((True, False), (False, True), (True, True)))
CODE = {"name": "Acme customer number", "kind": "code", "example": "ACME-20417733",
        "stages": PROMPTS, "action": "warn"}
WORDS = {"name": "Secret projects", "kind": "words", "words": ["Project Falcon", "Neptune"],
         "stages": BOTH, "action": "block"}


def _finds(form, text):
    clean, errors = own.validate_form(form)
    assert errors == []
    o = evaluate_rules([own.build("t", clean, "input", "warn", own.new_id())], policy_event(text, None, "input"))[0]
    assert o.error is None
    return o.matched


def _words(*words):
    return {"kind": "words", "words": list(words)}


def _code(example, **more):
    return {"kind": "code", "example": example, **more}


# ── building the rule ───────────────────────────────────────────────────

@pytest.mark.parametrize("text, found", [
    ("about Project Falcon today", True), ("PROJECT   falcon", True), ("project\nfalcon.", True),
    ("(neptune)", True), ("Project Falcons", False), ("Neptunes", False), ("projectfalcon", False),
    ("Project the Falcon", False)])
def test_words_are_whole_words_in_any_case(text, found):
    assert _finds(_words("Project Falcon", "Neptune"), text) is found


@pytest.mark.parametrize("text, found", [
    ("ACME-20417733", True), ("see acme-99999999.", True), ("ACME-2041773", False), ("ACME-204177331", False),
    ("XACME-20417733", False), ("ACME 20417733", False), ("ACMX-20417733", False)])
def test_a_code_matches_the_same_shape_only(text, found):
    assert _finds(_code("ACME-20417733"), text) is found


def test_letters_can_be_any_and_a_second_word_is_then_needed():
    form = _code("AB-1234", letters="any", also=["membership", "member id"])
    assert _finds(form, "Membership XY-9876") and _finds(form, "xy-9876 is my MEMBER  ID")
    assert not _finds(form, "XY-9876") and not _finds(form, "membership XYZ-9876")


def test_digits_alone_need_a_second_word():
    _, errors = own.validate_form(_code("20417733"))
    assert len(errors) == 1 and "must also mention" in errors[0]
    assert _finds(_code("20417733", also=["membership"]), "membership 11112222")
    assert not _finds(_code("20417733", also=["membership"]), "order 11112222")


@pytest.mark.parametrize("ch", list(r"\.^$*+?{}[]|()-#&~/<>=!:,'\"%@") + ["\u20b9", "\u2013"])
def test_every_special_character_means_itself(ch):
    assert _finds(_words(f"a{ch}b"), f"x a{ch}b y") and not _finds(_words(f"a{ch}b"), "x a0b ab aab y")
    assert _finds(_code(f"AC{ch}12"), f"AC{ch}34") and not _finds(_code(f"AC{ch}12"), "AC034 AC34 ACC34")


def test_other_scripts():
    assert _finds(_words("गोपनीय परियोजना"), "यह गोपनीय  परियोजना है")
    assert not _finds(_words("गोपनीय"), "गोपनीयता")
    assert _finds(_words("Überweisung"), "ÜBERWEISUNG heute")
    assert _finds(_code("क्ष-1234"), "क्ष-9876")


def test_phrases_that_begin_alike_are_all_found():
    words = ["Red", "Red Fox", "red fox two", "Redwood", "Reed", "a b", "a c"]
    for w in words:
        assert _finds(_words(*words), f"x {w.upper()}, y") and _finds(_words(*reversed(words)), w), w
    for text in ("Re", "Redw", "Redwoods", "Reeds", "a", "a d", "foxy"):
        assert not _finds(_words(*words), text), text


def test_the_largest_rules_finish_on_near_matches():
    alike = [("a " * 38 + f"b{i:02d}") for i in range(50)]
    for form, text in ((_words(*alike), "a " * 32768), (_words(*alike), ("a" + " " * 10) * 5957),
                       (_words(*(("(*" * 38 + f"a{i:02d}") for i in range(50))), "(*" * 32768),
                       (_code("a1" * 32, letters="any", also=["zz"]), "a1" * 32767 + " zz")):
        assert not _finds(form, text)           # _finds fails when the rule ran out of time


def test_a_wildcard_in_a_word_is_plain_text():
    assert _finds(_words("a*b"), "a*b") and not _finds(_words("a*b"), "a123b")


@pytest.mark.parametrize("form, said", [
    (_words("Falcon"), "Falcon"), (_words("Falcon", "Neptune"), "Falcon or Neptune"),
    (_code("ACME-20417733"), "ACME-, then 8 digits"), (_code("A-12"), "A-, then 2 digits"),
    (_words("One", "Two", "Three"), "One, Two or Three"),
    (_code("AB-1234", letters="any", also=["member"]),
     "2 letters, then -, then 4 digits, when the text also mentions member")])
def test_the_rule_in_words(form, said):
    assert own.summary(own.validate_form(form)[0]) == said


@pytest.mark.parametrize("form", [
    None, {}, {"kind": "regex"}, _words(), _words(" ", ""), _words("a"), _words("x" * 81), _words("--"),
    {"kind": "words", "words": "Falcon"}, {"kind": "words", "words": [1]}, _words(*(f"word{i}" for i in range(51))),
    _code("AB1"), _code("A1" * 33), _code("ACME-CODE"), _code("----"), {"kind": "code", "example": 5},
    _code("ACME-1", letters="some"), _code("ACME-1", also=[f"word{i}" for i in range(11)])])
def test_a_bad_form_is_refused(form):
    assert own.validate_form(form)[1]


def test_words_are_cleaned_and_repeats_dropped():
    assert own.validate_form(_words(" Falcon ", "FALCON", "Red\u200b  Fox"))[0]["words"] == ["Falcon", "Red Fox"]


def test_a_hundred_rules_on_long_near_matches_are_quick():
    forms = [_code(f"AC{i:02d}X-20417733") for i in range(50)] + [_words(f"project falcon {i}") for i in range(50)]
    rules = [own.build("t", own.validate_form(f)[0], "input", "warn", own.new_id()) for f in forms]
    text = ("ac11x-2041773 project   falcon " * 2200)[:65536]
    start = time.monotonic()
    outcomes = evaluate_rules(rules, policy_event(text, None, "input"))
    assert time.monotonic() - start < 1.0 and not any(o.error or o.matched for o in outcomes)


# ── the API ─────────────────────────────────────────────────────────────

@pytest.fixture
def make(monkeypatch):
    monkeypatch.setattr(tenant_store, "_get_redis", lambda: None)
    monkeypatch.setattr(tenant_store, "_fallback_store", {})
    app = FastAPI()
    app.include_router(api.router)

    def go(**config):
        t = "own" + uuid.uuid4().hex[:10]
        tenant_store.create_tenant(t, {"name": t, **config}, api_keys=["sk-" + uuid.uuid4().hex])
        monkeypatch.setattr(api, "get_tenant_from_request", lambda request: t)
        return TestClient(app), t
    return go


def _stored(t, stage):
    g = (tenant_store.get_tenant(t).get(f"{stage}_guardrails") or {}).get(f"custom_policy_{stage}") or {}
    return (g.get("settings") or {}).get("policies") or []


def test_create_list_change_and_delete(make):
    c, t = make(input_guardrails={"toxicity": {"enabled": True}})
    assert c.get(URL).json()["rules"] == []
    r = c.post(URL, json=CODE)
    assert r.status_code == 201, r.text
    e = r.json()
    assert e["summary"] == "ACME-, then 8 digits" and e["stages"] == PROMPTS and e["enabled"] and not e["edited"]
    assert _stored(t, "output") == [] and _stored(t, "input")[0]["format"] == "sigma"
    first = _stored(t, "input")[0]["policy_id"]
    assert e["policies"] == {"input": first}

    r = c.put(f"{URL}/{e['id']}", json={**CODE, "name": "New name", "stages": BOTH, "action": "block"})
    assert r.status_code == 200 and r.json()["stages"] == BOTH and not r.json()["stages_differ"]
    assert [p["policy_id"] for p in _stored(t, "input")] == [first] and _stored(t, "input")[0]["version"] == 2
    assert _stored(t, "output")[0]["name"] == "New name" and _stored(t, "output")[0]["action"] == "block"

    assert c.put(f"{URL}/{e['id']}", json={**CODE, "stages": REPLIES}).json()["stages"] == REPLIES
    assert _stored(t, "input") == []
    listed = c.get(URL).json()
    assert [x["id"] for x in listed["rules"]] == [e["id"]] and listed["used"] == {"input": 0, "output": 1}
    assert c.delete(f"{URL}/{e['id']}").status_code == 200
    assert c.get(URL).json()["rules"] == [] and _stored(t, "output") == []
    assert tenant_store.get_tenant(t)["input_guardrails"]["toxicity"] == {"enabled": True}


def test_both_stages_are_one_save_in_the_history(make):
    c, _ = make()
    with patch.object(tenant_store, "_history_after") as after:
        assert c.post(URL, json=WORDS).status_code == 201
    assert after.call_count == 1


def test_other_policies_and_a_switched_off_check_are_kept(make):
    c, t = make()
    custom_policies.save_custom_policy(t, {"name": "Mine", "description": "d", "action": "warn", "prompt": "no"})
    config = tenant_store.get_tenant(t)
    config["input_guardrails"]["custom_policy_input"]["enabled"] = False
    tenant_store.set_tenant_policies(t, input_guardrails=config["input_guardrails"])
    c.post(URL, json=CODE)
    assert [p["name"] for p in _stored(t, "input")] == ["Mine", CODE["name"]]
    r = c.get(URL).json()
    assert r["check_off"] == ["input"] and len(r["rules"]) == 1       # said on the page, not switched on silently


def test_a_full_stage_saves_neither(make, monkeypatch):
    monkeypatch.setenv("SHIELD_SIGMA_MAX_POLICIES_PER_STAGE", "1")
    c, t = make()
    assert c.post(URL, json={**CODE, "stages": REPLIES}).status_code == 201
    r = c.post(URL, json=WORDS)
    assert r.status_code == 409 and "output" in r.json()["detail"]
    assert _stored(t, "input") == [] and len(_stored(t, "output")) == 1
    assert c.post(URL, json={**WORDS, "enabled": False}).status_code == 201       # off takes no slot


@pytest.mark.parametrize("change", [
    {"name": " "}, {"name": "x" * 101}, {"name": 5}, {"action": "redact"}, {"stages": {"input": True}},
    {"stages": {"input": False, "output": False}}, {"stages": {"input": 1, "output": 0}}, {"enabled": "yes"},
    {"example": "12345678"}, {"words": ["Falcon"]}, {"pattern": ".*"}])
def test_a_bad_rule_is_refused_and_nothing_changes(make, change):
    c, t = make()
    r = c.post(URL, json={**CODE, **change})
    assert r.status_code == 422 and r.json()["detail"]["errors"]
    assert _stored(t, "input") == []


def test_every_problem_is_listed_at_once(make):
    r = make()[0].post(URL, json={"name": "", "kind": "words", "words": [], "stages": {}, "action": ""})
    assert len(r.json()["detail"]["errors"]) == 4


def test_a_viewer_cannot_write(make):
    c, t = make()
    e = c.post(URL, json=CODE).json()
    before = json.dumps(tenant_store._fallback_store, sort_keys=True)
    with patch.object(api, "require_config_write", side_effect=HTTPException(403, "read only")):
        assert c.post(URL, json=WORDS).status_code == 403
        assert c.put(f"{URL}/{e['id']}", json=CODE).status_code == 403
        assert c.delete(f"{URL}/{e['id']}").status_code == 403
        assert c.get(URL).status_code == 200
    assert json.dumps(tenant_store._fallback_store, sort_keys=True) == before


def test_another_customers_rule_is_not_found(make):
    form_id = make()[0].post(URL, json=CODE).json()["id"]
    c, _ = make()
    assert c.put(f"{URL}/{form_id}", json=CODE).status_code == 404
    assert c.delete(f"{URL}/{form_id}").status_code == 404 and c.get(URL).json()["rules"] == []


def test_the_audit_has_no_words(make):
    c, _ = make()
    with patch.object(api, "log_admin_action") as audit:
        e = c.post(URL, json=WORDS).json()
        c.put(f"{URL}/{e['id']}", json=WORDS)
        c.delete(f"{URL}/{e['id']}")
    assert [k.kwargs["action"] for k in audit.call_args_list] == [
        f"tenant_{d}_own_dlp_rule" for d in ("created", "changed", "deleted")]
    said = json.dumps([k.kwargs for k in audit.call_args_list])
    assert "Falcon" not in said and "Neptune" not in said and '"words": 2' in said


# ── trying a sample ─────────────────────────────────────────────────────

def test_a_draft_is_tried_and_not_kept(make, caplog):
    c, _ = make()
    before = json.dumps(tenant_store._fallback_store, sort_keys=True)
    r = c.post(URL + "/test", json={**CODE, "text": "my id is acme-55556666"}).json()
    assert r == {"summary": "ACME-, then 8 digits", "notes": [], "matched": True}
    assert c.post(URL + "/test", json={**CODE, "text": "nothing"}).json()["matched"] is False
    assert c.post(URL + "/test", json=_words("ab")).json()["matched"] is None
    assert "ab" in c.post(URL + "/test", json=_words("ab")).json()["notes"][0]
    assert "55556666" not in caplog.text and json.dumps(tenant_store._fallback_store, sort_keys=True) == before
    for bad in ({"text": 5}, {"text": "x" * 20_001}, {"example": "1"}):
        assert c.post(URL + "/test", json={**CODE, **bad}).status_code == 422


def test_an_example_that_looks_real_is_pointed_out(make):
    aws = "AKIA" + "A1B2C3D4E5F6G7H8"
    assert "made-up" in make()[0].post(URL + "/test", json=_code(aws)).json()["notes"][0]


def test_the_pages_test_box_shows_own_rules_too(make):
    c, _ = make()
    c.post(URL, json=CODE)
    c.post(URL, json={**WORDS, "enabled": False})
    test = lambda **b: c.post("/v1/tenant/me/dlp-rules/test", json=b).json()["own_matches"]      # noqa: E731
    found = test(text="Neptune ACME-11112222")
    assert [(m["title"], m["action"]) for m in found] == [(CODE["name"], "warn"), (WORDS["name"], "off")]
    assert [m["title"] for m in test(text="Neptune ACME-11112222", stage="output")] == [WORDS["name"]]


# ── edited elsewhere, export and import ─────────────────────────────────

def test_a_rule_edited_by_hand_is_shown_but_not_overwritten(make):
    c, t = make()
    e = c.post(URL, json=CODE).json()
    p = _stored(t, "input")[0]
    rule = {**p["sigma_rule"], "detection": {"x": {"message|contains": "acme"}, "condition": "x"}}
    custom_policies.update_custom_policy(t, p["policy_id"], {"sigma_rule": rule}, "someone")
    assert c.get(URL).json()["rules"][0]["edited"]
    assert c.put(f"{URL}/{e['id']}", json=CODE).status_code == 409
    assert c.delete(f"{URL}/{e['id']}").status_code == 200 and _stored(t, "input") == []


def test_a_rule_left_in_one_stage_is_listed_for_that_stage(make):
    c, t = make()
    c.post(URL, json=WORDS)
    custom_policies.delete_custom_policy(t, _stored(t, "input")[0]["policy_id"])
    assert c.get(URL).json()["rules"][0]["stages"] == REPLIES


def test_stages_changed_apart_are_reported(make):
    c, t = make()
    e = c.post(URL, json=WORDS).json()
    custom_policies.update_custom_policy(t, e["policies"]["output"], {"action": "warn"}, "someone")
    assert c.get(URL).json()["rules"][0]["stages_differ"]
    assert not c.put(f"{URL}/{e['id']}", json=WORDS).json()["stages_differ"]


def test_export_and_import_keep_the_form(make):
    c, t = make()
    c.post(URL, json=CODE)
    exported = sigma_policy_to_rule(_stored(t, "input")[0])
    assert exported["votal"]["form"]["example"] == CODE["example"]
    c2, t2 = make()
    data, stage = rule_to_policy_data(exported)
    custom_policies.save_custom_policy(t2, data, stage=stage)
    [e] = c2.get(URL).json()["rules"]
    assert e["example"] == CODE["example"] and not e["edited"] and e["action"] == "warn"


@pytest.mark.parametrize("votal", [None, "x", {}, {"form": None}, {"form": {"id": "x"}}, {"form": {"id": "a" * 12}},
                                   {"form": {"id": "a" * 12, "kind": "words", "words": []}}])
def test_a_rule_the_form_did_not_make_is_not_listed(votal):
    assert own.read({"title": "t", "detection": {}, "votal": votal}) is None


# ── enforcement ─────────────────────────────────────────────────────────

@pytest.mark.parametrize("stage", ["input", "output"])
def test_a_saved_rule_warns_and_blocks_over_http(make, shield, stage):
    c, t = make()
    c.post(URL, json=WORDS)
    c.post(URL, json={**CODE, "stages": BOTH})
    shield.cfg[f"{stage}_guardrails"] = tenant_store.get_tenant(t)[f"{stage}_guardrails"]
    for text, action, name in (("the neptune plan", "block", WORDS["name"]),
                               ("for ACME-11112222", "warn", CODE["name"]), ("hello there", "pass", "")):
        out = shield.send(text, stage)
        assert (out["action"], out["safe"]) == (action, action != "block"), out
        got = next(g for g in out["guardrail_results"] if g["guardrail"] == f"custom_policy_{stage}")
        said = json.dumps(got).lower()
        assert name.lower() in said
        assert "falcon" not in said and "11112222" not in said      # neither the words nor the match


# ── the page ────────────────────────────────────────────────────────────

@pytest.mark.skipif(not shutil.which("node"), reason="needs node")
def test_the_page_sends_what_the_api_takes():
    html = (Path(__file__).resolve().parent.parent / "static" / "tenant.html").read_text()
    js = html[html.index("function bdrOwnFind("):html.index("function bdrOwnWhy(")]
    form = {"name": "N", "words": " Project Falcon \n\nNeptune", "example": "AB-1234", "any": True,
            "also": "member, , member id", "input": True, "output": False, "action": "block"}
    script = js + f"""
      const d = {json.dumps(form)};
      console.log(JSON.stringify([bdrOwnBody({{ ...d, kind: 'words', setting: 'warn' }}),
                                  bdrOwnBody({{ ...d, kind: 'code', setting: 'off' }})]));"""
    out = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    words, code = json.loads(out.stdout)
    assert own.validate(words) == ({"name": "N", "form": {"kind": "words", "words": ["Project Falcon", "Neptune"]},
                                    "stages": PROMPTS, "action": "warn", "enabled": True}, [])
    clean, errors = own.validate(code)
    assert errors == [] and clean["form"]["also"] == ["member", "member id"] and clean["form"]["letters"] == "any"
    assert clean["action"] == "block" and clean["enabled"] is False         # off keeps the action it had
