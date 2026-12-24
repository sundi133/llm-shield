# Spec: the device agent's audit chain never forks, and a forked one heals (agent 0.16.2)

Status: proposed 2026-12-20. Bug fix; follows `docs/specs/device-agent-json-user-read.md`, which listed "the audit log corrupted by concurrent writers and a bad line crashing the service" as its own task.

## 1. Problem & outcome

**Reported.**
- Mac, agent 0.16.0 (2026-12-17): `verify` shows `FAIL audit chain: sequence jumps to 67 at record 68: a record was removed or inserted`, and stays that way after every restart.
- Windows, agent 0.16.0 (2026-12-18): the audit log corrupted by concurrent writers, and a bad line crashing the service.
- Mac: a `BrokenPipeError` traceback in the agent log when the person closes the exception page before the agent's reply is written. The request itself went through.

**Root cause.**
1. `OfflineAuditChain.append` (`packages/shield-mavlink/shield_mavlink/audit.py`) reads the head, then writes the record and the head, with no lock. The agent records decisions from several threads: the proxy, the threaded loopback API, hooks, downloads, clipboard. A CLI `check` or `sync` beside the service is another process. Two appends at once read the same head and both write the next seq with the same parent. "sequence jumps to 67 at record 68" is exactly that: records 67 and 68 both say seq 67.
2. On Windows, two writers appending at once can tear each other's line. `records()` then raises `ValueError` from `verify()`, and `status()` and `sync` raise with it.
3. A write stopped between the record and the head (killed, power cut) makes the next append reuse the seq, and `verify` called a head behind the records "truncated".
4. `socketserver` prints a traceback for any exception, including a client that closed the socket.

**Outcome.**
- Appends are serialized: one lock per audit folder within a process, plus a file lock (`fcntl.flock`, `msvcrt.locking` on Windows) across processes.
- The next append links to the last record when it is ahead of the head.
- `verify` never raises: an unreadable line is reported as `record N cannot be read`.
- A log already broken by the old race (a fork, or an unreadable line) is set aside on the next service start and a new chain begins. See §5. Any other break stays a failure.
- A browser that closes the page early is not logged.

**Non-goals.** The other findings from the Windows test (fail-open on a Shield timeout in enforce mode; `verify` as Administrator; MSI upgrade error 2613).

## 2. Plane & latency contract

Device agent only (laptops). No server plane changes and no guard path changes. The lock adds one `flock` per recorded decision. Recording already does an `fsync`, which costs more than the lock.

## 3. Data model

These files live in the audit folder (`state/audit/`, root or SYSTEM only):

| File | New? | What |
|---|---|---|
| `.lock` | new | empty; the file lock |
| `forked-<UTC time>.jsonl` | new | the broken log, byte for byte |
| `forked-<UTC time>.head.json`, `.uploaded.json` | new | its head and upload mark |
| `pending.jsonl` | same | the new chain. Its first record is `{"kind": "chain_restart", "reason", "archived", "archived_records", "archived_sha256", "archived_last_hash"}` |

## 4. Interface

- `AuditLog.heal_fork()` is called once at the start of `Agent.start()`, before anything records.
- `sync.push_audit` uploads unsent records from each `forked-*.jsonl` first, then the live chain. It never splits the two records of a fork across batches.
- The `chain_restart` record reaches Shield as a runtime event with `severity: high`, `decision: audit`.
- `verify` / `status` show `N records, chain intact, restarted <time> after <reason>; the earlier log is kept as forked-...jsonl`.

## 5. Security & backward compatibility

The chain exists to make tampering visible, so recovery must not become a way to hide it.
- Only the two shapes the race produces are healed: two records with the same seq and the same parent, or an unreadable line. An altered record, a record removed from the middle, or records removed from the end are still `FAIL`.
- The broken log is never changed or deleted. Its SHA-256 and last hash are the first record of the new chain, so the new chain proves what the old file held at restart time.
- The restart is reported to Shield as a high-severity event. Its unsent records are still uploaded.
- Someone with root on the laptop could already rewrite both files. This adds no new power: forging a fork to get a restart leaves the old file, its hash and a high event behind.

Behavior is otherwise unchanged. No flag is needed: this is a bug fix, and the recovery only acts on a log that already fails verification.

## 6. Packaging & deploy

Agent 0.16.2: `_version.py` and `core/dlp/kits.py` `DEFAULT_AGENT_VERSION`. `shield_mavlink/audit.py` stays standard-library only (a test pins this). Release with the usual `device-agent-v0.16.2` tag (msi + pkg).

## 7. Failure modes

- The lock file cannot be opened (read-only folder): `append` raises, as it does today for an unwritable log, and `Engine._record` counts `audit_error`.
- Recovery fails (permissions in a user-run CLI): it is only called from the service's `start()` and is wrapped, so a failure is one log line.
- An unreadable line in a kept log is skipped on upload.

## 8. Test plan

`tests/test_device_agent_audit_fork.py`:
- 16 threads × 25 appends stay intact;
- two chain objects on one folder share the lock;
- without the lock the race forks (pins why the lock exists);
- a record without its head is not reused;
- truncation still fails;
- a fork heals, keeps the file byte for byte, and binds its hash;
- a torn line is a break, not a crash, and heals;
- altered and removed records do not heal;
- an intact log is left alone;
- the restart event is high severity;
- push sends the kept log, then the new chain, and never splits a fork;
- recovery runs before the loopback API;
- closed-socket errors are silent while other errors still print;
- the chain module stays standard-library only.

`tests/test_device_agent.py`: the loopback-only check now names the new server class.
