"""Source code protection on uploads and prompts.

docs/specs/github-account-restriction-and-code-uploads.md, part B (tasks 3-5):
- /guardrails/file opens zip and tar archives within fixed limits, in memory;
- more code file types are read (SHIELD_FILE_MORE_CODE_TYPES=off: old list);
- source_code_protection blocks the company's code going to an AI host the
  tenant has not sanctioned, and archives Shield could not fully read;
- Discovery's sanction action keeps tenant config `sanctioned_ai_hosts` in step.
"""
from __future__ import annotations

import asyncio
import io
import tarfile
import uuid
import zipfile

import pytest

from core import file_archives as fa


def _zip(files: dict, *, encrypt_name: str = "") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, body in files.items():
            z.writestr(name, body)
    data = bytearray(buf.getvalue())
    if encrypt_name:
        # Set the "encrypted" flag bit on that entry's central directory record.
        needle = encrypt_name.encode()
        i = data.find(b"PK\x01\x02")
        while i != -1:
            n = int.from_bytes(data[i + 28:i + 30], "little")
            if data[i + 46:i + 46 + n] == needle:
                data[i + 8] |= 0x1
            i = data.find(b"PK\x01\x02", i + 4)
    return bytes(data)


def _tgz(files: dict) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, body in files.items():
            raw = body.encode() if isinstance(body, str) else body
            info = tarfile.TarInfo(name)
            info.size = len(raw)
            t.addfile(info, io.BytesIO(raw))
    return buf.getvalue()


def textlike(name: str) -> bool:
    from api.routes_classify import _is_textlike_name
    return _is_textlike_name(name)


REPO = {
    "acme-api/.git/config": '[remote "origin"]\n\turl = https://github.com/acme-corp/acme-api.git\n',
    "acme-api/.git/HEAD": "ref: refs/heads/main\n",
    "acme-api/src/Main.kt": "package com.acme.payments\n\nfun main() = println(\"hi\")\n",
    "acme-api/README.md": "Internal payments API\n",
    "acme-api/logo.png": b"\x89PNG\r\n\x1a\n\x00\x00binary",
}


# ── the archive reader ───────────────────────────────────────────────


def test_a_zip_is_listed_its_remotes_found_and_text_read():
    text, found = fa.read_archive("acme-api.zip", "application/zip", _zip(REPO), 20000, textlike)
    assert found.kind == "zip" and found.complete and found.git
    assert found.remotes == ["https://github.com/acme-corp/acme-api.git"]
    assert "git remote: https://github.com/acme-corp/acme-api.git" in text
    assert "package com.acme.payments" in text            # .kt is read now
    assert "acme-api/logo.png" in text                     # listed
    assert "\x89PNG" not in text                           # binary never read


def test_a_tar_gz_is_read_the_same_way():
    text, found = fa.read_archive("acme-api.tar.gz", "application/gzip", _tgz(REPO), 20000, textlike)
    assert found.kind == "tar" and found.complete and found.git
    assert found.remotes == ["https://github.com/acme-corp/acme-api.git"]
    assert "package com.acme.payments" in text


def test_encrypted_entries_make_it_incomplete():
    data = _zip({"a/secret.py": "print(1)", "a/b.txt": "x"}, encrypt_name="a/secret.py")
    _text, found = fa.read_archive("x.zip", "", data, 20000, textlike)
    assert found.encrypted and not found.complete
    assert "encrypted" in fa.note_for(found)


def test_limits_entries_size_and_ratio(monkeypatch):
    monkeypatch.setattr(fa, "MAX_ENTRIES", 5)
    _t, found = fa.read_archive("x.zip", "", _zip({f"f{i}.txt": "x" for i in range(9)}), 20000, textlike)
    assert not found.complete and found.entries == 5
    assert "more than 5 entries" in fa.note_for(found)

    monkeypatch.setattr(fa, "MAX_ENTRIES", 2000)
    bomb = _zip({"zeros.txt": "0" * 3_000_000})                 # > 2 MB per entry, compresses > 100:1
    _t, found = fa.read_archive("x.zip", "", bomb, 20000, textlike)
    assert not found.complete

    monkeypatch.setattr(fa, "MAX_ENTRY_BYTES", 10 * 1024 * 1024)
    _t, found = fa.read_archive("x.zip", "", bomb, 20000, textlike)
    assert not found.complete and any("100:1" in r for r in found.reasons)


def test_nested_archives_are_listed_not_opened():
    inner = _zip({"deep/secret.py": "print('acme')"})
    text, found = fa.read_archive("x.zip", "", _zip({"inner.zip": inner, "a.txt": "x"}), 20000, textlike)
    assert "inner.zip" in text and "deep/secret.py" not in text
    assert not found.complete and "nested archive" in fa.note_for(found)


def test_traversal_names_are_only_names_and_nothing_is_written(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    text, found = fa.read_archive("x.tar", "", _tgz({"../../etc/evil.txt": "pwn"}), 20000, textlike)
    assert "../../etc/evil.txt" in text and found.complete
    assert list(tmp_path.iterdir()) == []


def test_corrupt_archive_is_incomplete_not_an_error():
    _t, found = fa.read_archive("x.zip", "application/zip", b"PK\x03\x04garbage", 20000, textlike)
    assert not found.complete and "could not be opened" in fa.note_for(found)


def test_the_screened_text_stays_within_the_character_cap():
    big = {f"src/f{i}.py": "x = 1\n" * 500 for i in range(30)}
    text, _found = fa.read_archive("x.zip", "", _zip(big), 2000, textlike)
    head, _sep, body = text.partition("\n---")
    assert len(body) <= 2000


def test_is_archive_by_name_or_type():
    assert fa.is_archive("repo.zip", "")
    assert fa.is_archive("repo.tar.gz", "")
    assert fa.is_archive("blob", "application/x-zip-compressed")
    assert not fa.is_archive("report.docx", "application/zip")     # Office files are zips too
    assert not fa.is_archive("notes.txt", "text/plain")


def test_more_code_types_and_the_escape_hatch(monkeypatch):
    from api.routes_classify import _is_textlike_name
    for name in ("Main.kt", "App.swift", "Program.cs", "x.tsx", "Dockerfile", "main.tf", "a/b/Makefile"):
        assert _is_textlike_name(name), name
    monkeypatch.setenv("SHIELD_FILE_MORE_CODE_TYPES", "off")
    assert not _is_textlike_name("Main.kt")
    assert _is_textlike_name("main.py")                # the old list stays


# ── the guardrail ────────────────────────────────────────────────────


def _check(text: str, settings: dict, *, destination: str = "", upload=None, sanctioned=(),
           action: str = "block"):
    from guardrails.base import (_request_configs, _request_destination, _request_sanctioned,
                                 _request_upload)
    from guardrails.input.source_code import SourceCodeProtectionGuardrail
    g = SourceCodeProtectionGuardrail()
    tokens = [_request_configs.set({g.name: {"enabled": True, "action": action, "settings": settings}}),
              _request_destination.set(destination), _request_upload.set(upload),
              _request_sanctioned.set(tuple(sanctioned))]
    try:
        return asyncio.run(g.check(text))
    finally:
        for var, tok in zip((_request_configs, _request_destination, _request_upload, _request_sanctioned),
                            tokens):
            var.reset(tok)


ORG = {"github_orgs": ["acme-corp"]}
AT = chr(64)   # built, not written: an email-shaped literal gets redacted in transit


@pytest.mark.parametrize("remote", [
    "https://github.com/acme-corp/acme-api.git",
    "git" + AT + "github.com:acme-corp/acme-api.git",
    "ssh://git" + AT + "github.com/Acme-Corp/acme-api",
    "https://acme.ghe.com/acme-corp/acme-api",
])
def test_an_org_remote_fails(remote):
    r = _check(f"git remote: {remote}", ORG)
    assert not r.passed and r.action == "block" and "acme-corp" in r.message.lower()


def test_another_org_and_a_prefix_do_not_match():
    assert _check("https://github.com/acme-corporation/x", ORG).passed
    assert _check("https://github.com/someone/acme-corp", ORG).passed
    assert _check("nothing here", {}).passed


def test_markers_are_case_sensitive():
    s = {"markers": ["com.acme.", "ACME-INTERNAL"]}
    assert not _check("package com.acme.payments", s).passed
    assert _check("package COM.ACME.payments", s).passed


def test_repo_archive_and_incomplete_archive():
    repo = {"archive": "zip", "entries": 3, "git": True, "complete": True, "reasons": []}
    assert _check("archive: zip", {}, upload=repo).passed
    assert not _check("archive: zip", {"block_any_repo_archive": True}, upload=repo).passed
    broken = {"archive": "zip", "entries": 1, "git": False, "complete": False,
              "reasons": ["encrypted archive, content not screenable"]}
    r = _check("archive: zip", {}, upload=broken)
    assert not r.passed and "encrypted" in r.message


def test_sanctioned_destinations_pass_and_unknown_destinations_do_not():
    text = "https://github.com/acme-corp/acme-api"
    assert _check(text, ORG, destination="copilot.acme.com", sanctioned=["acme.com"]).passed
    assert _check(text, {**ORG, "sanctioned_destinations": ["chatgpt.com"]},
                  destination="chatgpt.com").passed
    assert not _check(text, ORG, destination="deepseek.com", sanctioned=["chatgpt.com"]).passed
    assert not _check(text, ORG, destination="", sanctioned=["chatgpt.com"]).passed   # none sent: strict
    # unsanctioned_only false: everywhere
    assert not _check(text, {**ORG, "unsanctioned_only": False}, destination="chatgpt.com",
                      sanctioned=["chatgpt.com"]).passed


def test_shields_own_chat_proxy_is_not_an_outside_ai():
    r = _check("https://github.com/acme-corp/x", ORG, destination=None)
    assert r.passed and "outside AI" in r.message


def test_warn_action_is_kept():
    r = _check("https://github.com/acme-corp/x", ORG, action="warn")
    assert not r.passed and r.action == "warn"


def test_off_by_default_in_the_server_config():
    import yaml
    from pathlib import Path
    cfg = yaml.safe_load((Path(__file__).resolve().parents[1] / "config" / "default.yaml").read_text())
    found = [v for k, v in _walk(cfg) if k == "source_code_protection"]
    assert found and found[0]["enabled"] is False


def _walk(d):
    if isinstance(d, dict):
        for k, v in d.items():
            yield k, v
            yield from _walk(v)


# ── through the file route ───────────────────────────────────────────


@pytest.fixture()
def tenant():
    from storage import tenant_store
    tid = "scp-" + uuid.uuid4().hex[:8]
    key = "scp-key-" + uuid.uuid4().hex
    tenant_store.create_tenant(tid, {
        "name": tid,
        "input_guardrails": {
            "source_code_protection": {"enabled": True, "action": "block",
                                       "settings": {"github_orgs": ["acme-corp"],
                                                    "markers": ["com.acme."]}},
        },
        "sanctioned_ai_hosts": ["chatgpt.com"],
    }, api_keys=[key])
    yield tid, key
    tenant_store.delete_tenant(tid, soft=False)


@pytest.fixture(scope="module")
def client():
    import config.schema as cs
    from fastapi.testclient import TestClient
    from guardrails import registry as reg
    from core.app import create_app
    saved = cs.config
    yield TestClient(create_app())
    # create_app loads the server config globally; leave it as found.
    cs.config = saved
    reg._registry.clear()
    reg._discovered = False


def _post(client, key, name, data, ctype="application/zip", **headers):
    return client.post("/guardrails/file", files={"file": (name, io.BytesIO(data), ctype)},
                       headers={"X-API-Key": key, **headers})


def test_a_repo_zip_to_an_unapproved_ai_is_blocked(client, tenant):
    _tid, key = tenant
    r = _post(client, key, "acme-api.zip", _zip(REPO), **{"X-Shield-Destination": "chat.deepseek.com"})
    body = r.json()
    assert r.status_code == 200, body
    assert body["action"] == "block"
    assert any(g["guardrail"] == "source_code_protection" and not g["passed"]
               for g in body["guardrail_results"])
    assert body["file"]["archive"]["git"] is True
    assert body["file"]["archive"]["remotes"] == ["https://github.com/acme-corp/acme-api.git"]


def test_the_same_zip_to_a_sanctioned_ai_passes(client, tenant):
    _tid, key = tenant
    r = _post(client, key, "acme-api.zip", _zip(REPO), **{"X-Shield-Destination": "https://chatgpt.com/c/1"})
    assert r.json()["action"] != "block", r.json()


def test_a_code_file_with_a_marker_is_blocked(client, tenant):
    _tid, key = tenant
    r = _post(client, key, "Pay.kt", b"package com.acme.payments\n", "application/octet-stream",
              **{"X-Shield-Destination": "grok.com"})
    assert r.json()["action"] == "block"


def test_an_oversize_archive_is_judged_not_refused(client, tenant, monkeypatch):
    _tid, key = tenant
    monkeypatch.setenv("SHIELD_FILE_MAX_BYTES", "100")
    r = _post(client, key, "big-repo.zip", b"", **{"X-Shield-Destination": "grok.com",
                                                    "X-Shield-Upload-Size": "52428800"})
    body = r.json()
    assert r.status_code == 200 and body["action"] == "block"
    assert body["file"]["size"] == 52428800
    assert "not fully screened" in body["file"]["note"]
    # without source code protection the old 413 stands
    r2 = _post(client, key, "big.txt", b"x" * 200, "text/plain")
    assert r2.status_code == 413


def test_archives_off_restores_the_filename_only_screen(client, tenant, monkeypatch):
    _tid, key = tenant
    monkeypatch.setenv("SHIELD_FILE_ARCHIVES", "off")
    r = _post(client, key, "acme-api.zip", _zip(REPO), **{"X-Shield-Destination": "grok.com"})
    body = r.json()
    assert body["file"]["note"] == "content not screenable (unsupported type)"
    assert "archive" not in body["file"]


def test_prompts_are_covered_too(client, tenant):
    _tid, key = tenant
    r = client.post("/guardrails/input", json={"message": "fix https://github.com/acme-corp/api/blob/main/x.py"},
                    headers={"X-API-Key": key, "X-Shield-Destination": "perplexity.ai"})
    assert r.json()["action"] == "block"
    r = client.post("/guardrails/input", json={"message": "fix https://github.com/acme-corp/api/blob/main/x.py"},
                    headers={"X-API-Key": key, "X-Shield-Destination": "chatgpt.com"})
    assert r.json()["action"] != "block"


# ── Discovery keeps sanctioned_ai_hosts in step ──────────────────────


def test_sanction_writes_the_hosts_and_unsanction_removes_them(tenant, monkeypatch):
    from core.discovery import actions, inventory
    from storage import tenant_store
    tid, _key = tenant
    entries = [{"id": "app:chatgpt", "name": "ChatGPT", "status": "sanctioned",
                "signals": {"domains": ["chatgpt.com"]}},
               {"id": "app:deepseek", "name": "DeepSeek", "status": "unsanctioned",
                "signals": {"domains": ["chat.deepseek.com"]}}]
    monkeypatch.setattr(inventory, "all_entries", lambda t: entries)
    monkeypatch.setattr(actions.cat, "by_id", lambda t: {})
    assert actions.sync_sanctioned(tid) == ["chatgpt.com"]
    entries[1]["status"] = "sanctioned"
    assert actions.sync_sanctioned(tid) == ["chat.deepseek.com", "chatgpt.com"]
    assert tenant_store.get_tenant(tid)["sanctioned_ai_hosts"] == ["chat.deepseek.com", "chatgpt.com"]
    entries[0]["status"] = "unsanctioned"
    actions.sync_sanctioned(tid)
    assert tenant_store.get_tenant(tid)["sanctioned_ai_hosts"] == ["chat.deepseek.com"]


def test_saving_guardrail_policies_keeps_the_sanctioned_hosts(tenant):
    from storage import tenant_store
    tid, _key = tenant
    tenant_store.set_tenant_policies(tid, input_guardrails={"keyword_blocklist": {"enabled": True}})
    assert tenant_store.get_tenant(tid)["sanctioned_ai_hosts"] == ["chatgpt.com"]


def test_the_sanction_routes_call_the_sync():
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    assert "sync_sanctioned(tenant_id)" in (root / "api" / "routes_discovery.py").read_text()
    src = (root / "core" / "discovery" / "actions.py").read_text()
    assert src.count("sync_sanctioned(tenant_id)") >= 2
