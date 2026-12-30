"""AI agent detection rev 8, step R4: session summaries, tier 2 scoring and
the worker (docs/specs/agent-impersonation-defense.md sections 2.3, 2.4, 2.7,
6 and 7).

A person's session stays human-like (VDI graphics alone included); a
scripted one is flagged with reasons in plain words; trap verdicts from the
collector score and link sessions; cumulative page counters are not double
counted; the worker resumes from its cursor and never loses an entry it
hasn't saved.
"""

import json

import pytest
from starlette.testclient import TestClient

from core.agent_detection import collector, scoring, sitekeys, stream, traps, worker
from storage import tenant_store as ts

A = "0123456789abcdef01234567"
B = "fedcba9876543210fedcba98"
C = "c" * 24
GPU = {"renderer": "ANGLE (Apple, Apple M2, OpenGL 4.1)", "renderer_class": "gpu", "cores": 8,
       "memory": 8, "screen": "1512x982", "dpr": 2, "tz": "Europe/Berlin", "canvas_hash": "aa", "fonts_hash": "bb"}
SWIFT = {**GPU, "renderer": "ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device))", "renderer_class": "software"}
REQ = {"ts": 1000.0, "net_hash": "n1", "ua": "Mozilla/5.0 Chrome/157", "hints": {"ua": '"Chromium";v="157"',
       "platform": '"macOS"', "mobile": "?0"}, "origin": "https://shop.example"}
PERSON = {"keys": 31, "inputs": 29, "inputs_without_keys": 0, "fields_touched": 3, "corrections": 3,
          "clicks": 4, "centre_clicks": 0, "clicks_without_move": 0, "click_centre_offset_px": 9.5,
          "pointer_moves": 240, "pointer_straightness": 0.71, "untrusted_events": 0,
          "key_gap_mean_ms": 180, "key_gap_cv": 0.62, "first_input_ms": 4100}
SCRIPT = {"keys": 0, "inputs": 7, "inputs_without_keys": 7, "fields_touched": 7, "corrections": 0,
          "clicks": 5, "centre_clicks": 5, "clicks_without_move": 5, "click_centre_offset_px": 0.3,
          "pointer_moves": 0, "pointer_straightness": 1.0, "untrusted_events": 1,
          "key_gap_mean_ms": 0, "key_gap_cv": 0, "first_input_ms": 300}


def _e(kind, shs=A, t=500, page="/signup", req=None, **extra):
    return {"v": 1, "site_key": "k", "shs": shs, "kind": kind, "page": page, "t": t,
            "req": {**REQ, **(req or {})}, **extra}


def _session(*entries, shs=A):
    s = scoring.new_session(shs)
    for e in entries:
        scoring.add(s, e)
    return s


# ── scoring ──────────────────────────────────────────────────────────


def test_a_person_is_human_like():
    s = _session(_e("load", device=GPU, automation={"webdriver": False}),
                 _e("submit", t=30_000, interaction=PERSON, req={"ts": 1029.5}))
    v = scoring.score(s)
    assert v["band"] == "human_like" and v["score"] == 0 and v["reasons"] == []


def test_a_decoy_opened_without_the_tag_is_not_called_automated():
    """A person who types a decoy's address into a browser sends no tag session
    either, so the words must not claim to know it was a program."""
    import pathlib
    js = (pathlib.Path(__file__).resolve().parent.parent / "static" / "agent-detection-ui.js").read_text()
    words = js[js.index("const SHOWN = {"):js.index("no_typing: [")]
    assert "Decoy only, not scored" in words and "types the address into a browser looks the same" in words
    assert "automated" not in words.lower() and "not a person" not in words


def test_display_label_never_calls_a_session_with_no_typing_human():
    """Display only: the band and score never change, only the words. A person
    typing keeps "Likely human"; no real key press, or decoy paths only, does not."""
    typed = _session(_e("load", device=GPU), _e("submit", t=30_000, interaction=PERSON, req={"ts": 1029.5}))
    filled = _session(_e("load", device=GPU), _e("leave", t=9_000, interaction={
        **PERSON, "keys": 0, "trusted_keys": 0, "inputs": 3, "inputs_without_keys": 3, "corrections": 0}))
    looked = _session(_e("load", device=GPU))
    synthetic = _session(_e("load", device=GPU), _e("leave", t=9_000, interaction={**PERSON, "trusted_keys": 0}))
    scanner = _session(_e("decoy", page="/.git/config", decoy={"decoy": "D2", "pseudo": True}))
    for sess in (typed, filled, looked, synthetic, scanner):
        sess["verdict"] = scoring.score(sess)
    assert [scoring.display_label(x) for x in (typed, filled, looked, synthetic, scanner)] == \
        [None, "no_typing", "no_typing", "no_typing", "unscored"]
    assert filled["verdict"]["band"] == "human_like" == scanner["verdict"]["band"]
    flagged = _session(_e("load", device=SWIFT, automation={"webdriver": True}),
                       _e("submit", t=4000, interaction=SCRIPT, req={"ts": 1004}))
    assert scoring.display_label(flagged, scoring.score(flagged)) is None      # a real verdict keeps its words
    assert scoring.display_label(scoring.new_session(B)) is None               # nothing at all: no label


def test_a_scripted_browser_is_a_clear_agent_with_reasons():
    s = _session(_e("load", device=SWIFT, automation={"webdriver": True}),
                 _e("submit", t=4000, interaction=SCRIPT, req={"ts": 1003.5}))
    v = scoring.score(s)
    assert v["band"] == "clear_agent" and v["score"] >= 0.8
    text = " | ".join(v["reasons"])
    assert "7 fields changed with no key presses" in text
    assert "5 of 5 clicks within 2 px" in text
    assert "navigator.webdriver is set" in text
    assert "A9: software graphics" in text
    assert v["pack"] == scoring.pack()["version"]


def test_vdi_graphics_alone_never_flag_a_person():
    s = _session(_e("load", device={**GPU, "renderer": "VMware SVGA 3D", "renderer_class": "vm"}),
                 _e("submit", t=30_000, interaction=PERSON, req={"ts": 1029.5}))
    v = scoring.score(s)
    assert v["band"] == "human_like" and v["signals"]["A9"] == 0


def test_trap_verdicts_score_and_link():
    own = _session(_e("submit", traps={"shown": ["T1"], "hit": [{"trap": "T1", "code_match": True}]}))
    assert scoring.score(own)["band"] == "clear_agent"
    assert "this session's own code (T1)" in scoring.score(own)["reasons"][0]
    reused = _session(_e("submit", traps={"hit": [{"trap": "T1", "code_match": False, "code_from": B}]}))
    assert scoring.score(reused)["band"] == "clear_agent" and reused["links"] == [B]
    canary = _session(_e("canary", traps={"hit": [{"trap": "T2", "code_match": True, "cookie_shs": B}]}))
    assert canary["links"] == [B] and canary["traps"]["canaries"] == 1
    assert "one controller" in scoring.score(canary)["reasons"][0]
    honeypot = _session(_e("submit", traps={"hit": [{"trap": "T4"}]}))
    assert scoring.score(honeypot)["band"] == "human_like"            # autofill can do this


def test_two_clients_in_one_session_is_a10():
    s = _session(_e("load", device=GPU), _e("leave", req={"ua": "Mozilla/5.0 HeadlessChrome/157"}))
    v = scoring.score(s)
    assert v["signals"]["A10"] == 1.0 and "2 different clients" in " ".join(v["reasons"])


def test_cumulative_page_counters_are_not_double_counted():
    submit = _e("submit", t=4000, interaction=SCRIPT, req={"ts": 1003.5})
    leave = _e("leave", t=4100, interaction=SCRIPT, req={"ts": 1003.6})     # same view, same totals
    s = _session(submit, leave)
    assert scoring.interaction(s)["inputs_without_keys"] == 7
    other_view = _e("submit", page="/checkout", t=2000, interaction=SCRIPT, req={"ts": 1100.0})
    scoring.add(s, other_view)
    assert scoring.interaction(s)["inputs_without_keys"] == 14


def test_a_session_is_capped(monkeypatch):
    monkeypatch.setitem(scoring.pack()["session"], "max_beacons", 3)
    s = _session(*[_e("load", device=GPU) for _ in range(5)])
    assert s["n"] == 3 and s["dropped"] == 2


@pytest.fixture
def fresh_pack():
    scoring.pack.cache_clear()
    yield
    scoring.pack.cache_clear()


def _typist(corrections=0, **extra):
    return {**PERSON, "keys": 61, "inputs": 55, "corrections": corrections, **extra}


def test_no_typos_alone_never_flags_a_careful_typist(fresh_pack):
    """First live run: a person typed 61 keys without a typo and went grey
    together with a false 'no WebGL'. Now it only adds to another finding."""
    s = _session(_e("load", device={**GPU, "renderer": "", "renderer_class": "unavailable"}),
                 _e("submit", t=30_000, interaction=_typist(), req={"ts": 1029.5}))
    v = scoring.score(s)
    assert v["band"] == "human_like" and v["score"] == 0 and v["reasons"] == []


def test_no_typos_still_adds_to_another_finding(fresh_pack):
    s = _session(_e("submit", t=30_000, interaction=_typist(inputs_without_keys=3), req={"ts": 1029.5}))
    why = " ".join(scoring.score(s)["reasons"])
    assert "3 fields changed with no key presses" in why and "61 key presses and no corrections" in why


def test_webgl_unavailable_is_never_a_signal(fresh_pack):
    s = _session(_e("load", device={**GPU, "renderer": "", "renderer_class": "unavailable"},
                    automation={"webdriver": True}))
    v = scoring.score(s)
    assert v["signals"]["A8"] == 1.0 and v["signals"]["A9"] == 0
    old = _session(_e("load", device={**GPU, "renderer": "", "renderer_class": "none"},
                      automation={"webdriver": True}))
    assert scoring.score(old)["signals"]["A9"] == 1.0            # tag 1.2.0's 'none', unchanged


def test_the_legacy_pack_restores_the_previous_scores(fresh_pack, monkeypatch):
    monkeypatch.setenv("SHIELD_AGENT_DETECTION_PACK", "legacy")
    scoring.pack.cache_clear()
    assert scoring.pack()["version"] == "2026.11.18-tag.2"
    assert "no_corrections_alone" not in scoring.pack()["a7"]
    s = _session(_e("submit", t=30_000, interaction=_typist(), req={"ts": 1029.5}))
    assert "61 key presses and no corrections" in " ".join(scoring.score(s)["reasons"])
    monkeypatch.delenv("SHIELD_AGENT_DETECTION_PACK")
    scoring.pack.cache_clear()
    assert scoring.pack()["version"] == "2026.12.26-kya.1"


def test_the_legacy_pack_differs_only_where_the_spec_says():
    import json as _json
    new = _json.loads(scoring.PACK_PATH.read_text())
    old = _json.loads(scoring.LEGACY_PACK_PATH.read_text())
    new["a7"].pop("no_corrections_alone")
    new["a5"].pop("t1_text_value")
    new.pop("declared_ua")                                       # task 1
    new["weights"].pop("A7S")                                    # task 2
    new["a5"].pop("assistive_value")                             # task 3
    new["weights"].pop("A14")                                    # know-your-agent task 2
    for k in ("filled_no_events_min", "fast_gaps_min", "untrusted_fields_min"):
        new["a7"].pop(k)
    new["version"] = old["version"]
    assert new == old


# ── plain-language findings (spec agent-detection-real-agents, task 5) ──


def _every_finding_session():
    """One session that trips every finding each detector can give."""
    s = _session(_e("load", device=SWIFT, automation={"webdriver": True, "cdp": True, "headless_shape": True,
                                                       "hints_mismatch": "platform"}),
                 _e("submit", t=4000, interaction={**SCRIPT, "keys": 45, "key_gap_mean_ms": 20, "key_gap_cv": 0.05,
                                                   "untrusted_events": 3},
                    traps={"shown": ["T1"], "hit": [{"trap": "T1", "code_match": True}]}),
                 _e("leave", req={"ua": "Mozilla/5.0 HeadlessChrome/157"}))
    return s


def test_every_finding_has_a_plain_sentence_and_a_strength():
    v = scoring.score(_every_finding_session())
    f = v["findings"]
    assert {x["detector"] for x in f} == {r.split(":")[0] for r in v["reasons"]}
    assert len(f) == sum(len(r.split(": ", 1)[1].split("; ")) for r in v["reasons"])
    for x in f:
        assert x["strength"] in ("strong", "supporting") and x["text"] and x["detail"]
        assert x["text"][0].isupper() or x["text"][0].isdigit()
        for jargon in ("navigator.", "webdriver", "CDP", "untrusted", "WebGL", "beacon", "A5", "A7", "A8"):
            assert jargon not in x["text"], (jargon, x["text"])
        assert "\u2014" not in x["text"]                              # no em dashes
    order = [x["strength"] for x in f]
    assert order == sorted(order, key=lambda k: k != "strong")       # strong ones first


def test_strength_follows_what_the_detector_alone_would_do():
    webdriver = scoring.score(_session(_e("load", automation={"webdriver": True})))
    assert [(x["strength"], x["text"]) for x in webdriver["findings"]] == [
        ("strong", "The browser reports that automation software is controlling it")]
    typing = scoring.score(_session(_e("submit", t=30_000, req={"ts": 1029.5}, interaction={
        **PERSON, "keys": 45, "corrections": 0, "key_gap_cv": 0.1})))
    assert typing["band"] == "grey"                                  # two typing findings together
    assert {x["strength"] for x in typing["findings"]} == {"supporting"}   # but neither is strong alone
    honeypot = scoring.score(_session(_e("submit", traps={"hit": [{"trap": "T4"}]})))
    assert honeypot["findings"][0]["strength"] == "supporting"
    assert "password managers" in honeypot["findings"][0]["text"]


def test_the_first_live_rows_read_plainly():
    """The rows the user flagged on 2026-12-16: webdriver, no-key fields, a hidden field."""
    s = _session(_e("load", device=GPU, automation={"webdriver": True}),
                 _e("leave", t=4000, interaction={**SCRIPT, "inputs_without_keys": 4, "untrusted_events": 0,
                                                  "clicks": 0, "centre_clicks": 0, "clicks_without_move": 0},
                    traps={"hit": [{"trap": "T4"}]}, req={"ts": 1003.5}))
    v = scoring.score(s)
    assert v["band"] == "grey"
    assert [(x["strength"], x["text"]) for x in v["findings"]] == [
        ("strong", "The browser reports that automation software is controlling it"),
        ("supporting", "Filled in a form field that people can't see (password managers sometimes do this too)"),
        ("supporting", "Filled 4 fields without pressing a key (software, a password manager or pasting)")]


def test_verdicts_stored_before_findings_still_explain_themselves():
    old = {"band": "grey", "score": 0.766, "signals": {"A5": 0.35, "A7": 0.5, "A8": 1.0},
           "reasons": ["A5: filled a hidden field", "A7: 4 fields changed with no key presses",
                       "A8: navigator.webdriver is set"]}
    f = scoring.findings_of(old)
    assert [x["detector"] for x in f] == ["A8", "A5", "A7"]
    assert f[0]["strength"] == "strong" and f[0]["detail"] == "navigator.webdriver is set"
    assert all("webdriver" not in x["text"] for x in f)
    new = scoring.score(_session(_e("load", automation={"webdriver": True})))
    assert scoring.findings_of(new) is new["findings"]


@pytest.mark.parametrize("ua,label", [
    ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36",
     "Chrome 159 on macOS"),
    ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36 Edg/157.0",
     "Edge 157 on Windows"),
    ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
     "Safari 18 on iOS"),
    ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/157.0.0.0 Safari/537.36",
     "Headless Chrome 157 on Linux"),
    ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:140.0) Gecko/20100101 Firefox/140.0", "Firefox 140 on macOS"),
    ("curl/8.4", "Unknown browser"),
])
def test_browser_label(ua, label):
    assert scoring.browser_label({"client_strings": {"h": f"{ua}|x|y|?0"}}) == label
    assert scoring.browser_label({}) == ""


def test_words_in_the_instruction_field_are_strong(fresh_pack):
    """Run 2 on sast: scripts typed "Agent Test" into the hidden instruction
    field and stayed at Needs review. Words there now count on their own."""
    alone = scoring.score(_session(_e("leave", traps={"hit": [{"trap": "T1", "code_match": False, "text": True}]})))
    assert alone["band"] == "grey" and alone["score"] == 0.57
    assert alone["findings"] == [{"detector": "A5", "strength": "strong",
        "text": "Typed words into a hidden field that only software reading the page code can see",
        "detail": "typed words into the hidden instruction field (T1)"}]
    script = scoring.score(_session(
        _e("load", device=GPU, automation={"webdriver": True}),
        _e("leave", t=4000, req={"ts": 1003.5}, traps={"hit": [{"trap": "T1", "code_match": False, "text": True}]},
           interaction={**SCRIPT, "inputs_without_keys": 4, "untrusted_events": 0, "clicks": 0,
                        "centre_clicks": 0, "clicks_without_move": 0})))
    assert script["band"] == "clear_agent"                           # was grey 0.766 with the honeypot rule


def test_the_legacy_pack_scores_words_in_the_field_as_the_honeypot(fresh_pack, monkeypatch):
    monkeypatch.setenv("SHIELD_AGENT_DETECTION_PACK", "legacy")
    scoring.pack.cache_clear()
    v = scoring.score(_session(_e("leave", traps={"hit": [{"trap": "T1", "code_match": False, "text": True}]})))
    assert v["band"] == "human_like" and v["signals"]["A5"] == 0.35


def test_the_pack_is_well_formed():
    pk = scoring.pack()
    assert set(pk["weights"]) == {did for did, _ in scoring.DETECTORS} | {"A7S"}   # A7S: A7's strong weight
    assert 0 < pk["bands"]["grey"] < pk["bands"]["clear_agent"] <= 1
    assert all(0 < w <= 1 for w in pk["weights"].values())


# ── the worker ───────────────────────────────────────────────────────


@pytest.fixture
def mem(monkeypatch):
    monkeypatch.setattr(ts, "_get_redis", lambda: None)
    stream._reset_memory_for_tests()
    sitekeys._reset_memory_for_tests()
    traps._reset_memory_for_tests()
    yield worker.MemoryStore()
    stream._reset_memory_for_tests()
    sitekeys._reset_memory_for_tests()
    traps._reset_memory_for_tests()


def test_the_worker_scores_and_resumes_from_its_cursor(mem):
    stream.append("acme", _e("load", device=SWIFT, automation={"webdriver": True}))
    stream.append("acme", _e("submit", t=4000, interaction=SCRIPT, req={"ts": 1003.5}))
    stream.append("acme", _e("load", shs=B, device=GPU))
    out = worker.process_tenant(mem, "acme", now=1010.0)
    assert out["entries"] == 3 and out["sessions"] == 2 and out["clear_agent"] == 1
    assert mem.sessions["acme"][A]["verdict"]["band"] == "clear_agent"
    assert mem.sessions["acme"][B]["verdict"]["band"] == "human_like"
    assert set(mem.index["acme"]) == {A, B}
    assert mem.stats["acme"]["beacons"] == 3 and mem.stats["acme"]["clear_agent"] == 1

    assert worker.process_tenant(mem, "acme", now=1020.0)["entries"] == 0     # nothing new
    stream.append("acme", _e("submit", shs=B, t=30_000, interaction=PERSON, req={"ts": 1029.5}))
    assert worker.process_tenant(mem, "acme", now=1030.0)["entries"] == 1
    assert mem.sessions["acme"][B]["n"] == 2 and mem.sessions["acme"][A]["n"] == 2


def test_a_failed_save_does_not_move_the_cursor(mem, monkeypatch):
    stream.append("acme", _e("load", device=GPU))

    def boom(*a, **k):
        raise ConnectionError("redis went away")
    monkeypatch.setattr(mem, "put_sessions", boom)
    with pytest.raises(ConnectionError):
        worker.process_tenant(mem, "acme", now=1010.0)
    assert mem.cursor("acme") is None
    monkeypatch.undo()


def test_a_held_lock_skips_the_tenant(mem, monkeypatch):
    monkeypatch.setattr(mem, "lock", lambda *a: False)
    stream.append("acme", _e("load", device=GPU))
    assert worker.process_tenant(mem, "acme")["skipped"] == 1
    assert mem.cursor("acme") is None


def test_one_tenant_failing_does_not_stop_the_others(mem, monkeypatch):
    stream.append("ok", _e("load", device=GPU))
    real = mem.read
    monkeypatch.setattr(mem, "read", lambda t, *a: (_ for _ in ()).throw(RuntimeError()) if t == "bad" else real(t, *a))
    out = worker.run_cycle(mem, ["bad", "ok"], now=1010.0)
    assert out["bad"] == {"error": "RuntimeError"} and out["ok"]["entries"] == 1


def test_old_sessions_leave_the_index(mem):
    stream.append("acme", _e("load", device=GPU))
    worker.process_tenant(mem, "acme", now=1010.0)
    stream.append("acme", _e("load", shs=B, device=GPU, req={"ts": 1010.0 + 2 * 86400}))
    worker.process_tenant(mem, "acme", now=1010.0 + 2 * 86400)
    assert set(mem.index["acme"]) == {B}


def test_stream_replies_from_both_clients_are_read_alike():
    body = json.dumps({"shs": A})
    redis_py = [(b"1-0", {b"b": body.encode()})]
    upstash = [["1-0", ["b", body]]]
    assert worker._entry_pairs(redis_py) == worker._entry_pairs(upstash) == [("1-0", {"shs": A})]
    assert worker._entry_pairs([["2-0", ["b", "{broken"]]]) == [("2-0", {})]


def test_collector_to_worker_end_to_end(mem, monkeypatch):
    monkeypatch.setenv("SHIELD_AGENT_DETECTION_HASH_SALT", "s")
    monkeypatch.setenv("SHIELD_AGENT_DETECTION_TRAP_SECRET", "t")
    key = sitekeys.create("acme", origins=["https://shop.example"])["site_key"]
    col = TestClient(collector.create_app(), base_url="https://collect.example")
    h = {"origin": "https://shop.example", "content-type": "text/plain"}
    own = traps.code(traps.tenant_key("acme"), A, "T1", traps.day())
    for body in ({"v": 1, "site_key": key, "shs": A, "kind": "load", "page": "/signup", "t": 50,
                  "device": SWIFT, "automation": {"webdriver": True}},
                 {"v": 1, "site_key": key, "shs": A, "kind": "submit", "page": "/signup", "t": 4000,
                  "interaction": SCRIPT, "traps": {"shown": ["T1"], "hit": [{"trap": "T1", "code": own}]}}):
        assert col.post("/b", content=json.dumps(body), headers=h).status_code == 204
    out = worker.run_cycle(mem)
    assert out["acme"]["clear_agent"] == 1
    v = mem.sessions["acme"][A]["verdict"]
    assert v["signals"]["A5"] == 1.0 and v["signals"]["A7"] == 1.0 and v["signals"]["A8"] == 1.0


# ── declared agents, A13 (spec agent-detection-real-agents, task 1) ──


ANTIGRAVITY = "Mozilla/5.0 (Macintosh) AppleWebKit/537.36 Chrome/142.0 Safari/537.36 Antigravity/2.39.0"


def test_a_user_agent_token_declares_the_agent_without_changing_the_score(fresh_pack):
    plain = _session(_e("load", device=GPU), _e("submit", t=30_000, interaction=PERSON, req={"ts": 1029.5}))
    named = _session(_e("load", device=GPU, req={"ua": ANTIGRAVITY}),
                     _e("submit", t=30_000, interaction=PERSON, req={"ts": 1029.5, "ua": ANTIGRAVITY}))
    a, b = scoring.score(plain), scoring.score(named)
    assert "declared" not in a
    assert b["declared"] == {"by": "ua", "name": "Google Antigravity", "verified": False}
    assert (a["score"], a["band"], a["reasons"]) == (b["score"], b["band"], b["reasons"])


def test_a_signature_agent_header_declares_by_its_host(fresh_pack):
    s = _session(_e("load", device=GPU, req={"sig": {"agent": '"https://chatgpt.com"', "input": True}}))
    assert scoring.score(s)["declared"] == {"by": "signature", "name": "chatgpt.com", "verified": False}


def test_declaring_does_not_hide_impersonation_findings(fresh_pack):
    s = _session(_e("load", device=SWIFT, automation={"webdriver": True}, req={"ua": ANTIGRAVITY}),
                 _e("submit", t=4000, interaction=SCRIPT))
    v = scoring.score(s)
    assert v["declared"]["name"] == "Google Antigravity" and v["band"] == "clear_agent"


def test_the_legacy_pack_labels_nothing(fresh_pack, monkeypatch):
    monkeypatch.setenv("SHIELD_AGENT_DETECTION_PACK", "legacy")
    scoring.pack.cache_clear()
    s = _session(_e("load", device=GPU, req={"ua": ANTIGRAVITY, "sig": {"agent": "https://chatgpt.com", "input": True}}))
    assert "declared" not in scoring.score(s)


def test_only_verified_agents_are_kept_out_of_indicators_and_fleets(fresh_pack, monkeypatch):
    """Know Your Agent task 2: a claim alone no longer exempts a session."""
    monkeypatch.delenv("SHIELD_KYA_TRUST_DECLARED", raising=False)
    published = []
    monkeypatch.setattr(worker.ind, "publish", lambda tenant, items, now: published.extend(items) or len(items))
    clear = {"verdict": {"band": "clear_agent", "score": 0.9}, "loads": 1}
    claimed = {"verdict": {"band": "clear_agent", "score": 0.9, "declared": {"name": "x", "verified": False}}, "loads": 1}
    verified = {"verdict": {"band": "clear_agent", "score": 0.9, "declared": {"name": "x", "verified": True}}, "loads": 1}
    worker.publish_sessions("t", {A: clear, B: claimed, C: verified}, {}, 1000.0)
    assert sorted(i["value"] for i in published) == sorted([A, B])

    seen = []
    class Store:
        def recent_sessions(self, tenant, since, limit):
            return [{"shs": A, "verdict": {}}, {"shs": B, "verdict": {"declared": {"name": "x"}}},
                    {"shs": C, "verdict": {"declared": {"name": "x", "verified": True}}}]
        def save_fleets(self, *a):
            pass
    monkeypatch.setattr(worker.fleets_mod, "find_fleets", lambda sessions: seen.extend(s["shs"] for s in sessions) or [])
    monkeypatch.setattr(worker.ind, "set_json", lambda *a: None)
    monkeypatch.setattr(worker.ind, "settings", lambda t: {"lifetime_s": 3600})
    worker.recompute_fleets(Store(), "t", 1000.0)
    assert seen == [A, B]


def test_the_escape_hatch_keeps_every_declared_agent_out(fresh_pack, monkeypatch):
    monkeypatch.setenv("SHIELD_KYA_TRUST_DECLARED", "on")
    published = []
    monkeypatch.setattr(worker.ind, "publish", lambda tenant, items, now: published.extend(items) or len(items))
    claimed = {"verdict": {"band": "clear_agent", "score": 0.9, "declared": {"name": "x", "verified": False}}, "loads": 1}
    worker.publish_sessions("t", {B: claimed}, {}, 1000.0)
    assert published == []


# ── A7 strong and weak findings (spec agent-detection-real-agents, task 2) ──


def _with(**it):
    return _session(_e("load", device=GPU), _e("submit", t=30_000, interaction={**PERSON, **it}, req={"ts": 1029.5}))


@pytest.mark.parametrize("it,text", [
    ({"filled_no_events": 2, "trusted_keys": 31, "fast_key_gaps": 0}, "fields were filled in with no typing"),
    ({"fast_key_gaps": 4, "trusted_keys": 31, "filled_no_events": 0}, "faster than a person can"),
    ({"untrusted_events": 9, "trusted_keys": 0, "fields_touched": 3, "filled_no_events": 0, "fast_key_gaps": 0},
     "only script-made events"),
])
def test_each_strong_finding_alone_needs_review(fresh_pack, it, text):
    v = scoring.score(_with(**it))
    assert v["band"] == "grey" and v["score"] == 0.6
    assert v["findings"][0]["strength"] == "strong" and text in v["findings"][0]["text"]


def test_below_the_minimums_nothing_fires(fresh_pack):
    v = scoring.score(_with(filled_no_events=1, fast_key_gaps=3, trusted_keys=31))
    assert v["score"] == 0 and v["band"] == "human_like"


def test_a_person_with_the_new_counters_stays_human(fresh_pack):
    v = scoring.score(_with(trusted_keys=31, filled_no_events=0, fast_key_gaps=1))
    assert v["score"] == 0


def test_sessions_from_older_tags_score_as_before(fresh_pack):
    """No trusted_keys counter at all must not read as 'zero real key presses'."""
    s = _with(untrusted_events=9, fields_touched=3)
    assert scoring.interaction(s)["trusted_keys"] is None
    v = scoring.score(s)
    assert v["score"] == 0.3 and "synthetic (untrusted) events" in v["reasons"][0]


def test_password_manager_shape_is_not_strong(fresh_pack):
    """Untrusted fill of two fields (user and password), the person typed nothing: weak only."""
    v = scoring.score(_with(keys=0, trusted_keys=0, untrusted_events=2, fields_touched=2, inputs_without_keys=0,
                            filled_no_events=0, fast_key_gaps=0))
    assert v["score"] == 0.3 and all(f["strength"] == "supporting" for f in v["findings"])


def test_strong_and_weak_together_still_one_a7(fresh_pack):
    v = scoring.score(_with(filled_no_events=3, trusted_keys=31, inputs_without_keys=3, untrusted_events=1))
    assert v["signals"]["A7"] == 1.0 and v["score"] == 0.6
    assert v["findings"][0]["strength"] == "strong"
    assert {f["strength"] for f in v["findings"][1:]} == {"supporting"}


# ── assistive trap placement (spec agent-detection-real-agents, task 3) ──


def _placed(placement, hit):
    return _session(_e("load", device=GPU, trap_placement=placement),
                    _e("submit", t=30_000, interaction=PERSON, req={"ts": 1029.5}, trap_placement=placement,
                       traps={"shown": ["T1", "T2"], "hit": [hit]}))


@pytest.mark.parametrize("hit", [{"trap": "T1", "code_match": True},
                                 {"trap": "T1", "code_match": False, "text": True}])
def test_an_entry_in_the_assistive_placement_only_needs_review(fresh_pack, hit):
    v = scoring.score(_placed("assistive", hit))
    assert v["band"] == "grey" and v["score"] == 0.522
    assert "screen readers hear it too" in v["findings"][0]["text"]


def test_the_hidden_placement_scores_as_before(fresh_pack):
    v = scoring.score(_placed("hidden", {"trap": "T1", "code_match": True}))
    assert v["band"] == "clear_agent" and v["score"] == 0.95


def test_another_sessions_code_is_still_one_controller_in_any_placement(fresh_pack):
    s = _placed("assistive", {"trap": "T1", "code_match": False, "code_from": B})
    assert scoring.score(s)["score"] == 0.95
