# Spec: Version history, compare and restore for policies

Status: draft, awaiting approval (2026-12-08). Spec 7 of the NDML RFP set (ADM-07).

## 1. Problem & outcome

ADM-07 asks for policy version history and rollback. On main:
- **Guardrail policies are overwritten in place.** This covers input and
  output guardrails, custom policies, policy mode and team scopes. All of them
  live inside the tenant config document `tenant:{tenant_id}` and are replaced
  on write (`storage/tenant_store.py:383-414` `set_tenant_policies`,
  `update_tenant` at 345).
- **The device DLP policy is overwritten in place** (`core/dlp/device_store.py:38-45`).
- **Versioning exists only elsewhere:**
  - runtime profiles (`rtprofile_hist:{tenant}:{name}`,
    `core/runtime_policy/store.py:8-9`);
  - MCP gateway snapshots (`storage/policy_snapshot_store.py`);
  - data-protection policy objects (`api/routes_policy.py:381,425`).

The admin audit says that a policy changed, and which guardrails existed before
and after. It does not hold the old settings, so nobody can see exactly what
changed or put it back. The RFP answers ADM-07 as Roadmap (Jan 7, 2027).

Outcome:
- **Every save is a version.** Each save of the tenant guardrail policy or the
  device DLP policy becomes a numbered version recording who, when and why.
- **Compare.** An admin can open any version, compare two versions (or a
  version and the current one), and see a field-by-field difference.
- **Restore.** An admin can restore an old version. The restore saves through
  the normal path (validation, bundle re-signing for devices), becomes a new
  version "restored from vN", is audited, and sends `policy_changed`.
- **One History panel.** The portal shows history for guardrail policies, the
  device DLP policy and runtime profiles (existing history) in one place.

Observable success: an admin disables the PII guardrail and saves. The
History panel then shows v12 (now) and v11 (before), with the difference
"input_guardrails.pii_detection.enabled: true -> false". Restore v11 turns
PII back on, records v13 "restored from v11", and fires the `policy_changed`
webhook.

Non-goals:
- Draft and publish workflows, or approvals before a change takes effect.
  Saves still apply immediately, as today. The MCP gateway keeps its own
  draft and publish flow.
- Two-person approval for restores (ADM-06 roles are a separate item).
- Migrating the MCP snapshot and data-protection policy histories into this
  store. The panel links to them.

## 2. Plane & latency contract

- **Store.** `storage/policy_history.py` is used by both planes, because
  `routes_tenant_self` and `routes_device_dlp` are mounted on both
  (`core/app.py:43,51`; `admin_app.py:50,77`).
- **Admin plane.** History API and portal panel.

Guard path: **off the hot path, no guarded-traffic impact.** History is
written only by policy saves (admin actions): one extra `LPUSH`, `LTRIM` and
`INCR` per save. Reads of the live policy (`get_tenant`, `get_policy`) are
unchanged. `/guardrails/*`, `cap/mint` and `tools/call` never touch the
history keys.

## 3. Data model

Two kinds of document are versioned:

| kind | name | content |
|---|---|---|
| `guardrails` | `tenant` | `{input_guardrails, output_guardrails, policy_mode, policy_scopes}` from the tenant config (custom policies live inside the guardrail sections, so they are included) |
| `device_policy` | `tenant` | the stored device DLP policy |

Runtime profiles keep their existing `rtprofile_hist` keys. The API adapts
them into the same response shape (kind `runtime_profile`, name = profile name).

Redis keys (tenant-scoped):

| Key | Content |
|---|---|
| `polhist:{tenant_id}:{kind}:{name}` | list, newest first |
| `polhist_seq:{tenant_id}:{kind}:{name}` | counter, version numbers |

Each list entry is JSON:

```json
{"v": 12, "at": 1765190000, "actor": "admin@corp", "reason": "save|restore|baseline",
 "restored_from": null, "sha256": "...", "size": 18234, "doc": { ... }}
```

Rules:
- **Retention.** The newest 50 versions per document are kept
  (`SHIELD_POLICY_HISTORY_MAX`, 10-500). No TTL.
- **No duplicates.** A save whose content hash equals the newest entry's
  records nothing (same rule as runtime profiles).
- **Baseline.** The first save after this ships also records the document as
  it was before the save, as `reason: "baseline"`. This makes the very first
  change undoable.
- **Size cap.** Documents over 512 KB serialised are recorded without `doc`,
  with `too_large: true`. They are listed, but not restorable.
- **Tenant isolation.** The tenant id comes from the same resolution as the
  write (key or session), and every key includes it.

## 4. API / interface

Hook points (one place per document, so every writer is covered):
- `storage/tenant_store.py`: `set_tenant_policies`, and `update_tenant` when
  the update touches `input_guardrails`, `output_guardrails`, `policy_mode`
  or `policy_scopes`. Both take an optional `actor`; existing callers pass
  theirs where they already compute it for the audit.
- `core/dlp/device_store.py`: `save_policy` (already has `actor`).

Tenant portal routes (admin plane; viewer may read, admin may restore):
- `GET /v1/tenant/me/policy-history`: lists the documents that have history,
  each with its newest version, time and actor. Runtime profiles are
  included.
- `GET /v1/tenant/me/policy-history/{kind}/{name}?limit=50`: versions without
  `doc`.
- `GET /v1/tenant/me/policy-history/{kind}/{name}/{v}`: one version with
  `doc`. Fields whose name contains `secret`, `token`, `password` or
  `api_key` are shown as `"***"`.
- `GET /v1/tenant/me/policy-history/{kind}/{name}/diff?from=11&to=current`:
  `[{"path": "input_guardrails.pii_detection.enabled", "from": true, "to": false}]`,
  with secret fields masked the same way.
- `POST /v1/tenant/me/policy-history/{kind}/{name}/{v}/restore` with
  `{"reason": "..."}` (at least 3 characters). Admin only. The restore:
  - writes through the normal writer (`set_tenant_policies` with every
    section, or `save_policy`), so validation runs;
  - records a new version with `reason: "restore"` and `restored_from: v`;
  - audits as `policy_restored`;
  - sends `policy_changed` (PR #657).

Portal: a "History" button on the Policies page and the Device DLP policy
page, and a "Policy history" entry under Activity. It shows the version list,
a side-by-side diff against current, and Restore with a reason box and a
confirmation.

## 5. Security & backward compatibility

- **Purely additive.** Saves behave exactly as today; history is a side record.
  Nothing changes for tenants that never open the panel.
- **Escape hatch.** `SHIELD_POLICY_HISTORY=off` stops recording (the API then
  shows what was recorded before).
- **Who can do what.** Restoring needs the admin role (ADM-06's current admin
  versus viewer split). Viewers can read history, with secrets masked. The
  restore reason is mandatory and audited.
- **Secrets in history.** Stored versions hold whatever the live document
  holds, in the same Redis, so nothing new is exposed at rest. The API masks
  secret-named fields on read.
- **Failure isolation.** If the history write fails (Redis error), the save
  still succeeds. The failure is logged and counted, never raised.
- **Restoring a version that no longer validates** (for example, a guardrail
  that was removed from the product) is refused with the validation error.
  Nothing changes.

## 6. Packaging & deploy

- No new pip dependencies. The diff is a small recursive dict compare in the
  new module.
- New modules:
  - `storage/policy_history.py`, imported by `storage/tenant_store.py` and
    `core/dlp/device_store.py`;
  - `api/routes_policy_history.py`, mounted on the admin plane.

  Both must be added to `Dockerfile.admin`, which
  `tests/test_admin_dockerfile_imports.py` checks.
- Rebuild the admin and data-plane images.
- Env flags: `SHIELD_POLICY_HISTORY=off`, and `SHIELD_POLICY_HISTORY_MAX`
  (default 50).

## 7. Failure modes & edge cases

- **Redis down.** The save path is unchanged (tenant_store falls back as
  today); the history write is skipped and counted.
- **Concurrent saves.** `INCR` gives distinct version numbers. The list order
  follows push order. Each entry carries its own content, so a race cannot
  attach the wrong content to a version.
- **Writers that bypass the hook** (a new route writing `tenant:{id}` with a
  raw `r.set`). Covered by a regression test that fails if any module other
  than `tenant_store` writes the `tenant:` key directly.
- **A huge document.** Recorded without `doc`, so restore is disabled for that
  version.
- **Restoring while someone else edits.** The restore takes an optional
  `expected_current_sha`. If the current hash differs, the restore returns 409
  and the admin re-checks the diff.
- **Tenant deleted.** The history keys are removed with the tenant (added to
  `delete_tenant` hard delete).
- **Device bundle after restore.** `save_policy` re-runs invalidation, so
  laptops pick up the restored policy at the next sync (within about 5
  minutes, AG-42).

## 8. Test plan (Definition of Done)

- **Store:**
  - a save records a version;
  - the same content twice records one version;
  - the baseline on the first save;
  - retention trim;
  - the size cap;
  - a Redis error never breaks the save;
  - the kill switch;
  - tenant isolation.
- **Hooks:**
  - `set_tenant_policies`, and `update_tenant` with each policy key, record a
    version;
  - an unrelated `update_tenant` field does not;
  - `save_policy` records a version.
- **API:**
  - list, get with masking, the diff paths;
  - restore for admin; viewer gets 403;
  - restore needs a reason;
  - 409 on a stale `expected_current_sha`;
  - a restore that fails validation changes nothing;
  - restore audits `policy_restored` and sends `policy_changed`;
  - runtime profile history appears through the adapter.
- **Regression guards:**
  - no direct writes to the `tenant:` key outside `tenant_store`;
  - `Dockerfile.admin` imports.
- Full suite green in a clean venv; CI `pytest` gate passes.

## Tasks (one PR each, in order)

1. **Store and hooks.** `storage/policy_history.py`, the tenant_store and
   device_store hooks, baseline, kill switch, the `Dockerfile.admin` entry
   and the no-direct-write guard. Tests.
2. **API.** List, get, diff and restore routes; the runtime-profile adapter;
   audit and `policy_changed`. Tests.
3. **Portal.** History panel (list, diff, restore with reason and
   confirmation).
4. **Docs.** Admin guide section and the RFP answer for ADM-07 (no em dashes).

## RFP items this closes

| Item | After this spec |
|---|---|
| ADM-07 | Supported: version history, compare and restore for guardrail, custom, scope and device policies (runtime profiles already versioned) |
| AG-49 | Strengthened: the audit can show the exact old and new settings |
