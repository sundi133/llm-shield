"""Directory facts on Telemetry and Devices (docs/specs/directory-ad-sync.md, task 4)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from core.directory import store as st
from tests.test_device_agent import shield, shield_app  # noqa: F401  (fixtures)
from tests.test_device_user_identity import _beat, _enroll, _on

DIR = "/v1/tenant/me/directory"
DEV = "/v1/tenant/me/devices"
SID_A = "-".join(["S-1-5-21", "1004336348", "1177238915", "682003330", "1104"])
SID_B = "-".join(["S-1-5-21", "1004336348", "1177238915", "682003330", "1201"])


def em(local: str) -> str:
    return local + "@" + "ndml.test"


JDOE = {"key": f"sid:{SID_A}", "name": "NDML\\jdoe", "upn": em("jdoe")}
ASMITH = {"key": f"sid:{SID_B}", "name": "NDML\\asmith"}
MACUSER = {"key": "local:priya", "name": "priya", "upn": em("priya")}
CSV = ("sid,upn,mail,display,department,enabled\n"
       f"{SID_A},{em('jdoe')},{em('john.doe')},John Doe,Finance,True\n"
       f",{em('priya')},,Priya Rao,Operations,True\n"
       f"{SID_B},{em('asmith')},,Anita Smith,Operations,False\n")


@pytest.fixture(autouse=True)
def _clean():
    st.reset_memory()
    yield
    st.reset_memory()


@pytest.fixture
def lap(shield):
    _on(shield)
    dev = _enroll(shield)
    _beat(shield, dev, {"console": JDOE, "sessions": []})
    return dev


def _import(shield, body=CSV):
    r = shield.post(f"{DIR}/import", content=body.encode(), headers={"Content-Type": "text/csv"})
    assert r.status_code == 200, r.text


def _rows(shield, monkeypatch, entries, **params):
    import api.routes_tenant_self as rts

    async def q(filters=None, limit=100, offset=0, tenant_id=None, **_):
        return list(entries)
    monkeypatch.setattr(rts.audit_logger, "query", q)
    monkeypatch.setenv("SHIELD_TELEMETRY_INCLUDE_CODING_AGENT", "off")
    r = shield.get("/v1/tenant/me/telemetry", params=params)
    assert r.status_code == 200, r.text
    return r.json()["entries"]


def _entry(tid, device_id, user, n=1, text=""):
    return {"id": f"d-{n}", "timestamp": f"2026-12-07T01:00:0{n}Z", "agent_key": "",
            "input_text": text, "action_taken": "block", "latency_ms": 80,
            "metadata": {"kind": "agent_chat_telemetry", "tenant_id": tid, "stage": "input",
                         "device_id": device_id, "tool_calls": [],
                         "device_user": {"key": user["key"], "name": user["name"]},
                         "device_prompt": {"input_sha256": "ab" * 32, "input_len": 5,
                                           "capture": "hash", "source": "device-agent"}}}


# ── Telemetry ────────────────────────────────────────────────────────


def test_a_device_row_gains_email_name_and_department(shield, lap, monkeypatch):
    _import(shield)
    got = _rows(shield, monkeypatch, [_entry(shield.tenant_id, lap["device_id"], JDOE)])[0]["device_user"]
    assert got == {"key": JDOE["key"], "name": "NDML\\jdoe", "upn": em("jdoe"), "verified": True,
                   "email": em("john.doe"), "display": "John Doe", "department": "Finance",
                   "match": "sid"}


def test_upn_matches_are_marked_and_disabled_accounts_shown(shield, monkeypatch):
    _on(shield)
    mac, win = _enroll(shield, 1), _enroll(shield, 2)
    _beat(shield, mac, {"console": MACUSER})
    _beat(shield, win, {"console": ASMITH})
    _import(shield)
    rows = _rows(shield, monkeypatch, [_entry(shield.tenant_id, mac["device_id"], MACUSER, 1),
                                       _entry(shield.tenant_id, win["device_id"], ASMITH, 2)])
    by = {r["device_user"]["key"]: r["device_user"] for r in rows}
    assert by["local:priya"]["match"] == "upn" and by["local:priya"]["display"] == "Priya Rao"
    assert by[ASMITH["key"]]["enabled"] is False


def test_filter_by_department_and_search_by_email(shield, monkeypatch):
    _on(shield)
    a, b = _enroll(shield, 1), _enroll(shield, 2)
    _beat(shield, a, {"console": JDOE})
    _beat(shield, b, {"console": MACUSER})
    _import(shield)
    entries = [_entry(shield.tenant_id, a["device_id"], JDOE, 1),
               _entry(shield.tenant_id, b["device_id"], MACUSER, 2)]
    assert [r["device_user"]["display"] for r in _rows(shield, monkeypatch, entries,
                                                       department="finance")] == ["John Doe"]
    assert [r["device_user"]["display"] for r in _rows(shield, monkeypatch, entries,
                                                       department="Operations")] == ["Priya Rao"]
    assert _rows(shield, monkeypatch, entries, department="legal") == []
    assert [r["device_user"]["display"] for r in _rows(shield, monkeypatch, entries,
                                                       q="john.doe@")] == ["John Doe"]
    assert len(_rows(shield, monkeypatch, entries, q="operations")) == 1


def test_no_directory_no_change_and_no_directory_reads(shield, lap, monkeypatch):
    calls = []
    for name in ("hmget", "hmget_str"):
        real = getattr(st, name)
        monkeypatch.setattr(st, name, lambda *a, _r=real, _n=name: (calls.append(_n), _r(*a))[1])
    got = _rows(shield, monkeypatch, [_entry(shield.tenant_id, lap["device_id"], JDOE)])[0]["device_user"]
    assert set(got) == {"key", "name", "upn", "verified"} and calls == []
    assert _rows(shield, monkeypatch, [_entry(shield.tenant_id, lap["device_id"], JDOE)],
                 department="finance") == []


def test_a_page_costs_two_directory_reads(shield, lap, monkeypatch):
    _import(shield)
    entries = [_entry(shield.tenant_id, lap["device_id"], JDOE, n) for n in range(1, 9)]
    calls = []
    for name in ("hmget", "hmget_str"):
        real = getattr(st, name)
        monkeypatch.setattr(st, name, lambda *a, _r=real, _n=name: (calls.append(_n), _r(*a))[1])
    _rows(shield, monkeypatch, entries)
    assert calls == ["hmget_str", "hmget"]


def test_a_store_error_leaves_the_2a_names(shield, lap, monkeypatch):
    _import(shield)

    def boom(*a, **kw):
        raise ConnectionError("redis down")
    monkeypatch.setattr(st, "resolve", boom)
    got = _rows(shield, monkeypatch, [_entry(shield.tenant_id, lap["device_id"], JDOE)])[0]["device_user"]
    assert got["name"] == "NDML\\jdoe" and "email" not in got


def test_a_renamed_or_moved_person_shows_the_current_directory_on_old_rows(shield, lap, monkeypatch):
    _import(shield)
    entries = [_entry(shield.tenant_id, lap["device_id"], JDOE)]
    _import(shield, CSV.replace("John Doe,Finance", "John Doe,Treasury"))
    assert _rows(shield, monkeypatch, entries)[0]["device_user"]["department"] == "Treasury"


# ── Devices ──────────────────────────────────────────────────────────


def test_device_rows_show_email_and_department_in_every_list(shield, lap):
    _import(shield)
    full = next(d for d in shield.get(DEV).json()["devices"] if d["device_id"] == lap["device_id"])
    paged = shield.get(DEV, params={"limit": 50}).json()["devices"][0]
    found = shield.get(f"{DEV}/by-user", params={"q": "jdoe"}).json()["devices"][0]
    for row in (full, paged, found):
        assert row["user"]["email"] == em("john.doe") and row["user"]["department"] == "Finance"
        assert row["recent_users"][0]["department"] == "Finance"
    assert found["matched_user"]["email"] == em("john.doe")


# ── unmatched users and a user's laptops ─────────────────────────────


def test_laptop_users_the_directory_does_not_know(shield):
    _on(shield)
    a, b = _enroll(shield, 1), _enroll(shield, 2)
    _beat(shield, a, {"console": JDOE})
    _beat(shield, b, {"console": {"key": "local:guest", "name": "guest"}})
    _beat(shield, a, {"console": {"key": "local:guest", "name": "guest"}})
    before = shield.get(f"{DIR}/unmatched").json()["users"]
    assert {u["key"] for u in before} == {JDOE["key"], "local:guest"}      # nothing imported yet
    _import(shield)
    after = shield.get(f"{DIR}/unmatched").json()["users"]
    assert [(u["key"], u["name"], u["devices"]) for u in after] == [("local:guest", "guest", 2)]


def test_a_users_page_lists_the_laptops_that_reported_them(shield, lap):
    from core.directory import csv_import
    _import(shield)
    uid = csv_import.user_id(SID_A, em("jdoe"))
    u = shield.get(f"{DIR}/users/{uid}").json()["user"]
    assert [d["hostname"] for d in u["devices"]] == ["lap-1"]


def _user_page(shield, sid, upn):
    from core.directory import csv_import
    return shield.get(f"{DIR}/users/{csv_import.user_id(sid, upn)}").json()["user"]


@pytest.mark.parametrize("index", ["on", "off"])
def test_a_users_laptops_are_found_by_sid_when_the_upn_differs(shield, lap, monkeypatch, index):
    # The 2026-12-28 report: a CSV row with the laptop's SID but another UPN
    # showed "none reported", although Devices showed the person on the laptop.
    monkeypatch.setenv("SHIELD_DEVICE_INDEX", index)
    other = em("someone.else")
    _import(shield, "sid,upn,display,department,enabled\n"
                    f"{SID_A},{other},Someone Else,Finance,True\n")
    u = _user_page(shield, SID_A, other)
    assert [(d["hostname"], d["key"]) for d in u["devices"]] == [("lap-1", f"sid:{SID_A}")]


@pytest.mark.parametrize("index", ["on", "off"])
def test_a_sid_only_row_finds_its_laptop(shield, lap, monkeypatch, index):
    monkeypatch.setenv("SHIELD_DEVICE_INDEX", index)
    _import(shield, f"sid,display,department,enabled\n{SID_A},No UPN,Finance,True\n")
    u = _user_page(shield, SID_A, "")
    assert [d["hostname"] for d in u["devices"]] == ["lap-1"]


def test_another_persons_sid_finds_no_laptop(shield, lap):
    _import(shield, f"sid,display,department,enabled\n{SID_B},Anita Smith,Operations,True\n")
    assert _user_page(shield, SID_B, "")["devices"] == []


def test_user_terms_carry_sid_keys_only():
    from core.dlp import device_index
    assert f"sid:{SID_A}".lower() in device_index.user_terms(JDOE)
    assert device_index.user_terms(MACUSER) == {"priya", em("priya")}     # no local: key
    assert device_index.VERSION == "4"      # rebuilds indexes built without SID terms


# ── guarantees ───────────────────────────────────────────────────────


def test_only_read_routes_and_the_admin_plane_import_the_directory():
    root = Path(__file__).resolve().parent.parent
    allowed = {"api/routes_directory.py", "api/routes_tenant_self.py", "api/routes_devices.py",
               "api/routes_policy_scopes.py",       # identity assignments + effective view (3b)
               # the self-approval check when a request is decided, lazily
               # (docs/specs/identity-ai-access-exceptions.md §4.3); never on the guard path
               "core/exception_approvers.py",
               "admin_app.py", "core/app.py",
               # names it to clear its caches only if already loaded; never imports it
               "storage/process_cache.py"}
    found = set()
    for base in ("api", "core", "storage", "guardrails", "admin_app.py"):
        p = root / base
        for f in ([p] if p.is_file() else p.rglob("*.py")):
            rel = str(f.relative_to(root))
            if rel.startswith("core/directory/"):
                continue
            text = f.read_text(errors="ignore")
            if "core.directory" in text or "routes_directory" in text:
                found.add(rel)
    assert found <= allowed, found - allowed


def test_the_guard_path_never_touches_the_directory(shield, lap, monkeypatch):
    _import(shield)
    n = {"c": 0}
    real = st._r
    monkeypatch.setattr(st, "_r", lambda: (n.__setitem__("c", n["c"] + 1), real())[1])
    status, _h, raw = shield.http(
        "POST", "https://s/guardrails/input",
        {"X-API-Key": lap["api_key"], "Content-Type": "application/json",
         "X-Shield-Source": "device-agent", "X-Shield-Destination": "chatgpt.com",
         "X-Shield-User": JDOE["key"], "X-Shield-User-Name": JDOE["name"]},
        json.dumps({"message": "hello"}).encode())
    assert status == 200 and n["c"] == 0
