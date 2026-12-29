"""Spec agd-one-controller-return-alerts, task 1 (A): the session a code was
issued to gets the same verdict as the session that used it.

Pins: a decoy code, a breadcrumb (T7) or a hidden-trap code issued to O and
used by U makes O Likely AI agent with a plain reason and links both ways;
an assistive-placement trap code gives O only Needs review; a missing owner
is skipped; owner in the same batch or an older one ends the same; an
already linked owner is not rescored; a linked owner is a controller link for
fleets; the detections row carries linked_by.
"""
import pytest

from core.agent_detection import fleets, scoring, sitekeys, stream, traps, worker
from storage import tenant_store as ts

T = "acme"
O = "0" * 23 + "1"          # the session the code was issued to
U = "f" * 23 + "e"          # the session that used it
REQ = {"ts": 1000.0, "net_hash": "n1", "ua": "python-requests/2.32.3", "hints": {}, "origin": ""}


def _e(kind, shs, ts=1000.0, **extra):
    return {"v": 1, "site_key": "k", "shs": shs, "kind": kind, "page": "/x", "t": 0,
            "req": {**REQ, "ts": ts}, **extra}


def _owner_fetches_decoy(ts=1000.0, placement=None):
    e = _e("decoy", O, ts, decoy={"decoy": "D2", "pseudo": True})
    if placement:
        e["trap_placement"] = placement
    return e


def _user_uses_code(kind="D3", ts=1005.0):
    return _e("decoy", U, ts, decoy={"decoy": kind, "followed": True, "code_from": O, "pseudo": True})


def _user_types_trap_code(ts=1005.0):
    return _e("submit", U, ts, traps={"hit": [{"trap": "T1", "code_match": False, "code_from": O}]})


@pytest.fixture
def mem(monkeypatch):
    monkeypatch.setattr(ts, "_get_redis", lambda: None)
    for m in (stream, sitekeys, traps, worker):
        m._reset_memory_for_tests()
    yield worker.MemoryStore()
    for m in (stream, sitekeys, traps, worker):
        m._reset_memory_for_tests()


def _run(mem, *entries):
    for e in entries:
        stream.append(T, e)
    return worker.process_tenant(mem, T, now=2000.0)


def _sess(mem, shs):
    return mem.sessions[T][shs]


def _why(sess):
    return " ".join(f["text"] for f in scoring.findings_of(sess["verdict"]))


# ── the owner gets the verdict ───────────────────────────────────────

@pytest.mark.parametrize("kind,via", [("D3", "decoy"), ("T6", "decoy"), ("T7", "crumb")])
def test_a_code_used_by_another_session_flags_the_owner(mem, kind, via):
    done = _run(mem, _owner_fetches_decoy(), _user_uses_code(kind))
    o, u = _sess(mem, O), _sess(mem, U)
    assert u["verdict"]["band"] == "clear_agent" and o["verdict"]["band"] == "clear_agent"
    assert worker.proven(o["verdict"])
    assert "then used: one program runs them all" in _why(o)
    assert o["linked_by"] == [U] and U in o["links"] and O in u["links"] and o["linked_via"] == [via]
    assert done["clear_agent"] == 2


def test_before_this_the_owner_alone_was_automated_not_scored(mem):
    _run(mem, _owner_fetches_decoy())
    o = _sess(mem, O)
    assert o["verdict"]["band"] == "human_like" and scoring.display_label(o) == "unscored"


def test_the_owner_from_an_older_batch_ends_the_same(mem):
    _run(mem, _owner_fetches_decoy())
    done = _run(mem, _user_uses_code())
    assert _sess(mem, O)["verdict"]["band"] == "clear_agent" and _sess(mem, O)["linked_by"] == [U]
    assert done["clear_agent"] == 2 and done["sessions"] == 2


def test_a_hidden_trap_code_flags_the_owner(mem):
    _run(mem, _e("load", O, traps={"shown": ["T1"]}, trap_placement="hidden"), _user_types_trap_code())
    o = _sess(mem, O)
    assert o["verdict"]["band"] == "clear_agent" and o["linked_via"] == ["trap"]
    assert "Was shown a hidden code that 1 other session(s) then used" in _why(o)


def test_an_assistive_trap_code_gives_the_owner_only_needs_review(mem):
    _run(mem, _e("load", O, traps={"shown": ["T1"]}, trap_placement="assistive"), _user_types_trap_code())
    o = _sess(mem, O)
    assert o["verdict"]["band"] == "grey" and not worker.proven(o["verdict"])
    assert "screen readers hear it too" in _why(o)


def test_a_missing_owner_is_skipped_and_the_user_is_still_flagged(mem):
    done = _run(mem, _user_uses_code())
    assert O not in mem.sessions[T] and _sess(mem, U)["verdict"]["band"] == "clear_agent"
    assert done["clear_agent"] == 1


def test_an_already_linked_owner_is_not_rescored(mem, monkeypatch):
    _run(mem, _owner_fetches_decoy(), _user_uses_code())
    calls = []
    real = scoring.score
    monkeypatch.setattr(scoring, "score", lambda s: calls.append(s["shs"]) or real(s))
    _run(mem, _user_uses_code(ts=1010.0))
    assert calls == [U]


def test_cookie_reuse_is_not_a_code_and_links_no_owner(mem):
    _run(mem, _owner_fetches_decoy(),
         _e("submit", U, traps={"hit": [{"trap": "T1", "code_match": False, "cookie_shs": O}]}))
    assert "linked_by" not in _sess(mem, O)


def test_a_linked_owner_is_a_controller_link_for_fleets(mem):
    _run(mem, _owner_fetches_decoy(), _user_uses_code())
    o, u = _sess(mem, O), _sess(mem, U)
    ctx = {"shingles": {O: set(), U: set()}, "profile": {O: None, U: None}}
    assert "controller" in fleets.link_traits(o, u, ctx, fleets.Prevalence([o, u]))


def test_add_link_ignores_itself_and_unknown_kinds():
    s = scoring.new_session(O)
    assert not scoring.add_link(s, O, "decoy") and not scoring.add_link(s, U, "cookie")
    assert scoring.add_link(s, U, "decoy") and not scoring.add_link(s, U, "decoy")
    assert s["linked_by"] == [U]


def test_the_detections_row_carries_linked_by(mem):
    from api.routes_agent_detection import _summary
    _run(mem, _owner_fetches_decoy(), _user_uses_code())
    assert _summary(_sess(mem, O))["linked_by"] == [U]
