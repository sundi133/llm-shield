# Spec: AI inventory, which user on which device

Status: APPROVED 2026-11-30. Builds on `docs/specs/ai-discovery.md` and
`docs/specs/discovery-running-mcp-graph-posture.md` (#580).

## 1. Problem & outcome

The device agent reports what is installed on a laptop and, when `running` is on,
which catalog tools ran today and as which OS users. The inventory stores those as
unrelated subjects in two hashes per entry:

- `discovery_seen:{t}:{eid}`  `device:<hostname>` (installed or seen)
- `discovery_running:{t}:{eid}`  `device:<hostname>` and `user:<login>` (ran)

So Details for "Claude Code" shows `device:mbp-17, device:win-04, user:admin,
user:jdoe` and nobody can say whether `jdoe` ran it on `mbp-17` or `win-04`. A
common login (`admin`, `user`) is ambiguous across the fleet. There is also no way
to ask "what AI is on this laptop?": the portal Devices page and the AI Inventory
page do not link.

Outcome:

1. Every running sighting also records the pair "this user on this device".
2. `GET /v1/tenant/me/discovery/inventory?device=<hostname>` lists everything
   seen or running on that laptop, paged like the other filters.
3. Inventory Details shows "jdoe on mbp-17"; Endpoint DLP > Devices has an
   "AI tools" link per device that opens the inventory filtered to that device.

Success: enroll a Mac, turn on discovery with `running`, open Devices, click "AI
tools" on the Mac, see only that Mac's tools; open Details on a running tool and
see `<login> on <hostname>`.

Non-goals:

- Which user *installed* something. The agent's installed-tool collector scans
  every home directory but does not report whose home a hit came from, so only
  running sightings carry a user. Changing the agent's installed observations is
  a separate task.
- Making device identity unique. The device subject is the hostname the agent
  reports (or the device id when it reports none), as today. Two laptops with
  the same hostname still share a subject; switching the subject to the device
  id changes every existing entry and is a separate decision.
- Any change to the agent, the heartbeat payload or `api/routes_devices.py`.
- A per-user view ("everything this user ran"). The pair data supports it later.

## 2. Plane & latency contract

- Data plane: the existing device heartbeat ingest (the device heartbeat route in
  `api/routes_devices.py` calls `inventory.record`). The new writes are a handful of Redis HSETs per
  reported observation, on a payload the agent sends only when its inventory
  changes or once a day.
- Admin plane: the existing inventory read routes (`api/routes_discovery.py`) and
  the portal (`static/tenant.html`).
- **Off the hot path**: nothing touches `/guardrails/*`, `cap/mint` or
  `tools/call`. No guarded-traffic impact.

## 3. Data model

New keys (all per tenant, 90-day TTL refreshed on write, like the existing ones):

| Key | Type | Field -> value | Cap |
|---|---|---|---|
| `discovery_pairs:{t}:{eid}` | HASH | `"<user>@<device>"` -> last running (epoch s) | 1,000 fields (`SUBJECTS_MAX`) |
| `discovery_device:{t}:{dh}` | HASH | `entry_id` -> last seen or running on that device | 5,000 fields (`ENTRIES_MAX`) |
| `discovery_device_index:{t}` | STRING | `"1"` once the one-time backfill (below) has run | none (no TTL) |

- `<user>` is the user subject id exactly as stored in `user:` subjects: the
  login, or `h:<16 hex>` when `SHIELD_DISCOVERY_HASH_USERS` is on (same
  `sha256(tenant|login)` rule). The device part is never hashed, as today.
- `<device>` is the device subject id (hostname, or device id). Neither form
  contains `@`; the pair splits on the last `@`.
- `dh` = first 16 hex of `sha256(device)`, so an odd hostname cannot shape the
  key. The device name is not stored in the key, only in the request.
- Existing `device:` and `user:` subjects in `discovery_seen` / `discovery_running`
  are unchanged and still written, so existing counts, the `running` badge and
  `running_list` behave exactly as before.

Writes (in `inventory.record`):

- Process observation with a device subject and users: one pair per user (at most
  `RUNNING_USERS_MAX` = 10), newest timestamp wins, same as `_record_running`.
- Any accepted observation with a `device:` subject: the device index gets
  `eid -> max(previous, seen_at)`, written once per entry per batch.

Backfill for data recorded before this change: the first `device=` read for a
tenant without `discovery_device_index:{t}` walks every entry's
`discovery_seen` and `discovery_running` hashes in pipelines of 200 entries
(`run_pipeline`, works on both redis-py and Upstash REST), builds every device's
index, then sets the marker. It runs once per tenant; afterwards the heartbeat
keeps the index current. Pairs cannot be backfilled (the old data never linked
user to device); they appear with the agent's next report, which it resends at
least daily.

Tenant scoping: `tenant_id` comes from `get_tenant_from_request` on the admin
routes and from the enrolled device on the heartbeat, as today.
Every new key starts with the tenant id; the `device` query value only selects a
hash inside that tenant's namespace, so naming another tenant's hostname returns
nothing.

## 4. API / interface

`GET /v1/tenant/me/discovery/inventory?device=<name>` (new optional param,
combines with `kind`, `governed`, `status`, `source`, `running`, `q`, `cursor`,
`limit`):

- Keeps only entries in that device's index seen or running within 90 days.
- Each returned row gains `device_seen` (epoch s, last seen on that device).
- `summary` stays tenant-wide, like every other filter.
- Value is trimmed and capped at 200 characters; empty means no filter.
- Response shape otherwise unchanged: `{summary, entries, total, next_cursor}`.

`GET /v1/tenant/me/discovery/inventory/{entry_id}` gains two fields:

- `pair_list`: `[{"user": "...", "device": "...", "last_running": epoch}]`, newest
  first, at most 200.
- `pair_total`: count within 90 days.

Existing fields are unchanged. Same auth as today (tenant key or portal
session); reads need no write gate.

Portal (`static/tenant.html`):

- AI Inventory: a "Device" filter box next to the existing filters. Details
  adds "Who ran it: `jdoe` on `mbp-17` (date)", with each device a link that sets
  the Device filter.
- Endpoint DLP > Devices: an "AI tools" button per row that opens AI Inventory
  with the Device filter set to that row's hostname (or device id when no
  hostname).
- All values escaped with the page's existing escaping helpers.

## 5. Security & backward compatibility

- Default: additive. No existing field, key or count changes. Older agents that
  send no `users` (or no running observations) still record `device:` subjects
  and the device index; they simply produce no pairs.
- Older inventory readers ignore the new fields.
- Hashing: with `SHIELD_DISCOVERY_HASH_USERS` on, the pair stores the same hash
  as the `user:` subject, never the login.
- Authz: the reads use the tenant from the request; a caller cannot read
  another tenant's device index or pairs (tested). Writes only through the
  enrolled device heartbeat, as today.
- No new env flag needed: nothing changes behavior for existing callers.

## 6. Packaging & deploy

- No new modules, no new pip dependencies. `core/discovery/inventory.py` and
  `api/routes_discovery.py` already ship in both images.
- No `Dockerfile.admin` change; `tests/test_admin_dockerfile_imports.py` still
  guards it.
- Deploy: both planes (heartbeat writes on the data plane, reads on the admin
  plane). Order does not matter: an old admin plane ignores the new keys; a new
  admin plane over old data backfills the device index once.

## 7. Failure modes & edge cases

- No device subject (non-device sources, `shield` sync): no pair, no index write.
- Users list missing, not a list, empty strings, more than 10: same handling as
  `_record_running` today.
- Pair hash at 1,000 fields: new pairs dropped, existing ones refreshed (same as
  subjects).
- Device index at 5,000 fields: new entries dropped (the inventory itself caps at
  5,000 entries).
- Index points at an entry that no longer exists: skipped on read.
- Unknown device in the filter: empty page, `total: 0`.
- Redis down: the heartbeat path already catches inventory errors and logs them
  (fail open for the inventory, the heartbeat still succeeds). Reads return the
  route's existing error.
- Backfill interrupted (process restart): the marker is set only after it
  finishes, so the next read repeats it; repeated writes are idempotent.
- Concurrent heartbeats: HSETs of "newest wins" values; a lost race keeps a
  slightly older timestamp, which the next report corrects.

## 8. Test plan (Definition of Done)

New `tests/test_discovery_user_device.py`:

1. Pairing: a process observation from device `mbp-17` with users `jdoe, admin`
   records pairs `jdoe@mbp-17` and `admin@mbp-17`, and the existing `device:` and
   `user:` running subjects; the same login on another device gives a distinct
   pair.
2. Hashing: with `SHIELD_DISCOVERY_HASH_USERS=1`, the pair's user is
   `h:<16 hex>` equal to the hashed `user:` subject; the device part is plain; the
   login appears nowhere in the pair hash.
3. Filter: two devices with overlapping tools; `device=mbp-17` returns only
   mbp-17's entries (installed and running), with `device_seen`, and combines
   with `kind` and `running`; paging with `limit=1` walks all of them.
4. Tenant isolation: tenant B with `device=mbp-17` sees nothing of tenant A's,
   through the HTTP route.
5. Backward compatibility: an older agent's observations (no `users`, no
   process kind) still produce entries and a device index and no pairs; the
   detail route's existing fields are unchanged and `pair_total` is 0.
6. Backfill: data written with only the pre-change keys (index keys deleted)
   is found by the first `device=` read, and the marker is set.
7. Detail route: `pair_list` newest first with `user`, `device`, `last_running`.

Plus: existing discovery tests unchanged and green; full suite
`python -m pytest tests -q` green in a clean venv; one PR.

## Tasks

1. Inventory: pairs and device index writes, `listing(device=)`, backfill,
   `pairs()` read. Tests 1, 2, 3, 5, 6.
2. Route: `device` param and `pair_list`/`pair_total` on the detail route.
   Tests 4, 7.
3. Portal: Device filter, "Who ran it" in Details, "AI tools" link on Devices.

All three in one PR (small, one feature).

## Amendment 1 (2026-11-30): device names in the list

Asked after #582 shipped: the list said "1 device" but not which one, and showed
no device ID.

- Each entry stores `devices`: up to 3 device names, most recently seen first,
  recomputed from the entry's subjects on every `record` (no new key).
  Entries written before this get the names on the listed page only, read from
  their subjects; a read never writes.
- Portal Where column: each name links to the device-filtered inventory, with
  its device ID underneath when the name matches one enrolled laptop ("N devices
  share this name" when several do), then "+N more devices" and the other
  subject counts. The Device box suggests enrolled hostnames. Both come from one
  `GET /v1/tenant/me/devices?limit=500` call, cached for a minute; an error
  there only drops the IDs and suggestions.
- Admin plane plus the existing ingest; off the guard path.
