"""Device agent 0.16.2: the audit chain never forks, a forked log heals, and a
browser closing the page early is not a traceback.
Spec: docs/specs/device-agent-audit-fork.md
"""
import hashlib
import io
import json
import os
import sys
import threading
from contextlib import redirect_stderr
from pathlib import Path

import pytest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
for sub in ("packages/votal-device-agent", "packages/shield-mavlink"):
    p = os.path.join(ROOT, sub)
    if p not in sys.path:
        sys.path.insert(0, p)

from shield_mavlink import audit as chain_mod  # noqa: E402
from shield_mavlink.audit import OfflineAuditChain, record_hash  # noqa: E402
from votal_device_agent import sync as vsync  # noqa: E402
from votal_device_agent.audit import RESTART, AuditLog, to_event  # noqa: E402
from votal_device_agent.local_api import _QuietServer  # noqa: E402


def _core(i):
    return {"at": 1.0 + i, "device_id": "dev_x", "verdict": "allow", "n": i}


def test_concurrent_appends_never_fork_the_chain(tmp_path):
    chain = OfflineAuditChain(tmp_path)
    go = threading.Barrier(16)

    def w(k):
        go.wait()
        for i in range(25):
            chain.append(_core(k * 100 + i))
    ts = [threading.Thread(target=w, args=(k,)) for k in range(16)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    r = chain.verify()
    assert r.intact, r.detail
    assert r.records == 400


def test_two_chain_objects_on_one_folder_share_the_lock(tmp_path):
    a, b = OfflineAuditChain(tmp_path), OfflineAuditChain(tmp_path)
    go = threading.Barrier(2)

    def w(c):
        go.wait()
        for i in range(100):
            c.append(_core(i))
    ts = [threading.Thread(target=w, args=(c,)) for c in (a, b)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert a.verify().intact and a.verify().records == 200


def test_without_the_lock_the_race_is_real(tmp_path, monkeypatch):
    """Pins why the lock exists: two writers that read the same head fork."""
    chain = OfflineAuditChain(tmp_path)
    chain.append(_core(0))
    head = chain._tail()
    monkeypatch.setattr(chain, "_tail", lambda: head)
    chain._append_locked(_core(1))
    chain._append_locked(_core(2))
    r = chain.verify()
    assert not r.intact and "sequence jumps to 2 at record 3" in r.detail


def test_a_record_written_without_its_head_is_not_reused(tmp_path):
    chain = OfflineAuditChain(tmp_path)
    chain.append(_core(0))
    head = chain.head_path.read_text()
    chain.append(_core(1))
    chain.head_path.write_text(head)                 # stopped before the head was written
    assert chain.verify().intact                     # behind is not truncation
    chain.append(_core(2))
    r = chain.verify()
    assert r.intact and r.records == 3


def test_records_removed_from_the_end_still_fail(tmp_path):
    chain = OfflineAuditChain(tmp_path)
    for i in range(3):
        chain.append(_core(i))
    lines = chain.records_path.read_text().splitlines(keepends=True)
    chain.records_path.write_text("".join(lines[:2]))
    assert "truncated" in chain.verify().detail


# ── healing a log forked before 0.16.2 ───────────────────────────────


def _forked(tmp_path, before=3, after=2):
    """The shape the old race leaves: two records with one seq and one parent."""
    log = AuditLog(tmp_path / "audit", device_id="dev_x")
    for i in range(before):
        log.chain.append(_core(i))
    seq, prev = log.chain._tail()
    for i in (10, 11):                               # both writers read the same head
        core = _core(i)
        rh = record_hash(core, prev)
        with open(log.chain.records_path, "a") as f:
            f.write(json.dumps({"seq": seq + 1, "prev_hash": prev, "record_hash": rh, **core},
                               sort_keys=True, separators=(",", ":")) + "\n")
        log.chain.head_path.write_text(json.dumps({"seq": seq + 1, "record_hash": rh}))
    for i in range(after):
        log.chain.append(_core(20 + i))
    return log


def test_a_forked_log_is_set_aside_and_a_new_chain_names_it(tmp_path):
    log = _forked(tmp_path)
    assert "sequence jumps to 4 at record 5" in log.verify().detail
    (log.dir / "uploaded.json").write_text(json.dumps({"seq": 2}))
    old = log.chain.records_path.read_bytes()
    r = log.heal_fork()
    assert r and r["kind"] == RESTART and r["seq"] == 1
    kept = log.dir / r["archived"]
    assert kept.read_bytes() == old                                  # unchanged
    assert r["archived_sha256"] == hashlib.sha256(old).hexdigest()
    assert r["archived_records"] == 7
    assert (log.dir / (kept.stem + ".uploaded.json")).exists()
    assert not (log.dir / "uploaded.json").exists()
    v = log.verify()
    assert v.intact and "restarted" in v.detail and r["archived"] in v.detail
    assert log.heal_fork() is None                                    # once


def test_a_torn_line_is_a_break_not_a_crash_and_heals(tmp_path):
    log = AuditLog(tmp_path / "audit", device_id="dev_x")
    for i in range(3):
        log.chain.append(_core(i))
    with open(log.chain.records_path, "a") as f:
        f.write('{"seq":4,"prev_hash":"ab\n')                  # torn by another writer
    log.chain.append(_core(9))
    v = log.verify()                                            # no ValueError
    assert not v.intact and v.detail == "record 4 cannot be read"
    assert [r["seq"] for r in log.records()] == [1, 2, 3, 4]    # the torn line skipped
    r = log.heal_fork()
    assert r and r["reason"] == "record 4 cannot be read"
    assert log.verify().intact


def test_an_altered_record_is_not_healed(tmp_path):
    log = AuditLog(tmp_path / "audit", device_id="dev_x")
    for i in range(4):
        log.chain.append(_core(i))
    lines = log.chain.records_path.read_text().splitlines()
    rec = json.loads(lines[2])
    rec["verdict"] = "block"
    lines[2] = json.dumps(rec, sort_keys=True, separators=(",", ":"))
    log.chain.records_path.write_text("\n".join(lines) + "\n")
    assert log.heal_fork() is None
    assert "altered" in log.verify().detail
    assert not list(log.dir.glob("forked-*"))


def test_a_removed_middle_record_is_not_healed(tmp_path):
    log = AuditLog(tmp_path / "audit", device_id="dev_x")
    for i in range(4):
        log.chain.append(_core(i))
    lines = log.chain.records_path.read_text().splitlines(keepends=True)
    log.chain.records_path.write_text("".join(lines[:1] + lines[2:]))
    assert log.heal_fork() is None and not log.verify().intact


def test_an_intact_log_is_left_alone(tmp_path):
    log = AuditLog(tmp_path / "audit", device_id="dev_x")
    log.chain.append(_core(0))
    assert log.heal_fork() is None and not list(log.dir.glob("forked-*"))


def test_the_restart_reaches_shield_as_a_high_event():
    e = to_event({"kind": RESTART, "seq": 1, "record_hash": "h", "device_id": "dev_x",
                  "reason": "sequence jumps", "archived": "forked-x.jsonl",
                  "archived_sha256": "ab", "archived_records": 7, "at": 5.0})
    assert e["severity"] == "high" and e["decision"] == "audit"
    assert e["detail"]["kind"] == RESTART and e["detail"]["archived_sha256"] == "ab"


def test_push_sends_the_kept_log_then_the_new_chain(tmp_path):
    log = _forked(tmp_path)
    (log.dir / "uploaded.json").write_text(json.dumps({"seq": 2}))
    log.heal_fork()
    log.chain.append(_core(99))
    sent = []

    def http(method, url, headers, body):
        sent.append([e["detail"].get("seq") for e in json.loads(body)["events"]])
        return 202, {}, b""
    cfg = vsync.AgentConfig(shield_url="https://s.invalid", tenant_id="t", fleet="f",
                            pinned_public_key="00" * 32, state_dir=str(tmp_path))
    creds = vsync.Credentials("dev_x", "vdk_" + "x" * 43, "t", "f")
    n = vsync.push_audit(cfg, creds, log, http=http)
    assert sent == [[3, 4, 4, 5, 6], [1, 2]]          # both forked records, then the new chain
    assert n == 7
    assert vsync.push_audit(cfg, creds, log, http=http) == 0


def test_push_never_splits_the_two_records_of_a_fork(tmp_path):
    log = _forked(tmp_path)
    log.heal_fork()
    batches = []

    def http(method, url, headers, body):
        batches.append([e["detail"].get("seq") for e in json.loads(body)["events"]])
        return 202, {}, b""
    cfg = vsync.AgentConfig(shield_url="https://s.invalid", tenant_id="t", fleet="f",
                            pinned_public_key="00" * 32, state_dir=str(tmp_path))
    creds = vsync.Credentials("dev_x", "vdk_" + "x" * 43, "t", "f")
    vsync.push_audit(cfg, creds, log, batch=4, http=http)
    assert batches[0] == [1, 2, 3, 4, 4]


def test_the_agent_heals_before_it_starts_recording(tmp_path):
    src = (Path(ROOT) / "packages/votal-device-agent/votal_device_agent/agent.py").read_text()
    start = src.split("    def start(self", 1)[1]
    assert start.index("heal_fork()") < start.index("LocalApi(")


# ── a browser closing the page is not a traceback ────────────────────


@pytest.mark.parametrize("exc", [BrokenPipeError, ConnectionResetError, ConnectionAbortedError])
def test_a_closed_page_is_silent(exc):
    srv = _QuietServer.__new__(_QuietServer)
    err = io.StringIO()
    with redirect_stderr(err):
        try:
            raise exc(32, "Broken pipe")
        except exc:
            srv.handle_error(None, ("127.0.0.1", 1))
    assert err.getvalue() == ""


def test_other_errors_still_print():
    srv = _QuietServer.__new__(_QuietServer)
    err = io.StringIO()
    with redirect_stderr(err):
        try:
            raise ValueError("real bug")
        except ValueError:
            srv.handle_error(None, ("127.0.0.1", 1))
    assert "real bug" in err.getvalue()


def test_the_lock_module_needs_nothing_outside_the_standard_library():
    src = Path(chain_mod.__file__).read_text()
    imports = {ln.split()[1].split(".")[0] for ln in src.splitlines()
               if ln.startswith(("import ", "from ")) and "__future__" not in ln}
    assert imports <= {"hashlib", "json", "os", "threading", "contextlib", "dataclasses",
                       "pathlib", "typing"}
