"""Exceptions for file uploads (docs/specs/prompt-exception-always.md §1a, task 5).

A blocked upload can be requested; once approved every time, the same file
(same bytes) passes every time for that person and AI app.
"""
import hashlib
from unittest.mock import patch

import pytest

from tests.test_prompt_exceptions import (  # noqa: F401  (fixtures)
    ALICE, ASK, BAD, BOB, KEY, REVIEW, SETTINGS, TENANT, app, client, enabled)

FILE_ASK = f"{ASK}/file"
DOC = f"Quarterly numbers\nthe {BAD} figures are attached\n".encode()
OTHER_DOC = b"meeting notes: hardword appears here\n"
AT = {**ALICE, "x-shield-destination": "chatgpt.com"}


@pytest.fixture(autouse=True)
def _fresh_rules(monkeypatch):
    from core import prompt_exception_rules as pxr
    from storage import tenant_store
    monkeypatch.setattr(tenant_store, "_get_redis", lambda: None)
    pxr._mem_h.clear()
    pxr.reset_caches()
    yield
    pxr._mem_h.clear()
    pxr.reset_caches()


def _upload(client, data=DOC, name="q3.txt", headers=AT, grant=None):
    h = {**headers, **({"x-shield-exception-grant": grant} if grant else {})}
    r = client.post("/guardrails/file", files={"file": (name, data, "text/plain")}, headers=h)
    assert r.status_code == 200, r.text
    return r.json()


def _ask_file(client, data=DOC, name="q3.txt", headers=ALICE, reason="Board pack, approved",
              destination="chatgpt.com"):
    return client.post(FILE_ASK, files={"file": (name, data, "text/plain")},
                       data={"reason": reason, "destination": destination}, headers=headers)


def _approve(client, rid, **body):
    r = client.post(f"{REVIEW}/{rid}/approve", json=body, headers=KEY)
    assert r.status_code == 200, r.text
    return r.json()


def test_a_blocked_upload_becomes_a_file_request(client, enabled):
    assert _upload(client)["action"] == "block"
    r = _ask_file(client)
    assert r.status_code == 201, r.text
    out = r.json()
    assert out["kind"] == "file" and out["file_name"] == "q3.txt"
    assert out["prompt_sha256"] == hashlib.sha256(DOC).hexdigest()
    assert [b["guardrail"] for b in out["blocked_by"]] == ["keyword_blocklist"]
    rec = client.get(f"{REVIEW}/{out['request_id']}", headers=KEY).json()
    assert rec["kind"] == "file" and rec["file_size"] == len(DOC)
    assert BAD in rec["prompt"]                    # the reviewer reads the text
    # Asking again for the same file returns the same request.
    assert _ask_file(client).json()["request_id"] == out["request_id"]


def test_approved_every_time_the_same_file_passes_every_time(client, enabled):
    rid = _ask_file(client).json()["request_id"]
    _approve(client, rid, reason="Board pack", always={"scope": "prompt"})
    for _ in range(3):
        out = _upload(client)
        assert out["action"] == "pass" and out["exception"]["scope"] == "prompt"
    # Another name, the same bytes: the same file.
    assert _upload(client, name="copy.txt")["action"] == "pass"
    # Different bytes, another person, another AI app: still blocked.
    assert _upload(client, data=DOC + b"!")["action"] == "block"
    assert _upload(client, headers={**BOB, "x-shield-destination": "chatgpt.com"})["action"] == "block"
    assert _upload(client, headers={**ALICE, "x-shield-destination": "claude.ai"})["action"] == "block"
    rule = client.get(f"{REVIEW}/allow-rules", headers=KEY).json()["rules"][0]
    assert rule["kind"] == "file" and rule["file_name"] == "q3.txt" and rule["uses"] == 4


def test_a_policy_rule_from_a_file_covers_other_files_and_prompts(client, enabled):
    rid = _ask_file(client).json()["request_id"]
    _approve(client, rid, reason="Finance team", always={"scope": "policy"})
    assert _upload(client, data=OTHER_DOC, name="notes.txt")["action"] == "pass"
    out = client.post("/guardrails/input", json={"message": f"the {BAD} one"},
                      headers=AT).json()
    assert out["action"] == "pass"


def test_a_one_time_grant_releases_the_file_once(client, enabled):
    rid = _ask_file(client).json()["request_id"]
    _approve(client, rid)
    grant = client.get(f"{ASK}/{rid}", headers=ALICE).json()["grant"]
    assert _upload(client, grant=grant)["action"] == "pass"
    assert _upload(client, grant=grant)["action"] == "block"
    # A grant for this file does not release another file.
    rid2 = _ask_file(client, data=OTHER_DOC, name="n.txt").json()["request_id"]
    _approve(client, rid2)
    g2 = client.get(f"{ASK}/{rid2}", headers=ALICE).json()["grant"]
    out = _upload(client, grant=g2)
    assert out["action"] == "block" and out["exception_error"] == "grant_mismatch"


def test_the_upload_block_is_remembered_for_the_request(client, enabled):
    """A model-judged policy can block a file and pass it a moment later; the
    request uses the block the person saw."""
    assert _upload(client)["action"] == "block"
    with patch("api.routes_classify.screen_file_text",
               side_effect=AssertionError("should use the remembered block")):
        assert _ask_file(client).status_code == 201


def test_a_file_that_is_not_blocked_is_409(client, enabled):
    r = _ask_file(client, data=b"lunch menu", name="menu.txt")
    assert r.status_code == 409 and r.json()["detail"]["error"] == "not_blocked"


@pytest.mark.parametrize("over,field", [
    ({"reason": ""}, "reason"), ({"destination": ""}, "destination"),
    ({"data": b""}, "file"),
])
def test_bad_file_requests_are_400(client, enabled, over, field):
    r = _ask_file(client, **over)
    assert r.status_code == 400
    assert any(e.startswith(field) for e in r.json()["detail"]["errors"])


def test_file_requests_are_off_with_the_setting(client):
    assert _ask_file(client).status_code == 404


def test_a_hard_rule_file_cannot_be_requested(client, enabled):
    client.put(SETTINGS, json={"enabled": True, "non_appealable": ["keyword_blocklist"]},
               headers=KEY)
    assert _ask_file(client).status_code == 403


def test_a_pass_upload_reads_no_rules(client, enabled):
    with patch("core.prompt_exception_rules._cached") as cached:
        assert _upload(client, data=b"lunch menu", name="menu.txt")["action"] == "pass"
    cached.assert_not_called()
