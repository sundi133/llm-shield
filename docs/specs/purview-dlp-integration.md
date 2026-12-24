# Spec: Microsoft Purview DLP integration (labels + rule import)

Status: **APPROVED 2026-12-20 as written.** Branch `feat/purview-dlp-v2` (task 1 replayed from `feat/purview-dlp` onto main).
Task 0 is owed: there is no Purview test tenant yet, so tasks 1 to 6 are built from Microsoft's documented formats with synthetic fixtures. Run task 0 as soon as a tenant is available, and revise the importer if the real export differs.

A customer who already runs Microsoft Purview DLP should get the same
deterministic DLP on AI traffic without rewriting a rule: run one export
script, upload one file in the portal, review what maps, apply. On top of the
imported rules, Shield acts on the Purview **sensitivity label** inside a
document ("Highly Restricted") and on documents it cannot read because they are
encrypted.

Builds on `core/dlp/floor.py` (deterministic rule engine), `core/dlp/detectors.py`
(Luhn, IBAN, ABA, SSN validators), `api/routes_data_policies.py` (tenant DLP
storage and portal API), the `/guardrails/file` extractor in
`api/routes_classify.py`, and the three-tier early-exit pipeline in
`core/pipeline.py`.

---

## 1. Problem & outcome

**Problem.**
- `/guardrails/file` extracts body text only (pypdf, python-docx, openpyxl, a zip
  read of slide XML). Document properties are never read, so a file Purview
  labeled "Highly Restricted" is judged only on its words. A labeled file whose
  text looks harmless passes.
- An encrypted (Purview-protected) Office file is an OLE container, not a zip.
  Shield can read neither its text nor its label.
- A Purview customer's DLP rules (regexes, keyword lists, minimum counts,
  checksum functions, exceptions) live in Purview. To get them on AI traffic
  today, someone retypes them into Shield data policies by hand.
- The tenant's deterministic rules (`data_policies:{tenant}`) run on tool
  results, classify-output, agent chat and the edge bundle, but **no input
  guardrail runs them on `/guardrails/input` or `/guardrails/file`.** The only
  deterministic input check is `sensitive_identifiers` (fixed detector list,
  off by default).
- `docs/spec-runtime-dlp-gaps.md` lists "Sensitivity-label ingestion from
  Purview" as a non-goal. This spec is that follow-up.

**Outcome.**
1. **Label check on files.** `/guardrails/file` reads the Purview label from
   `.docx`, `.xlsx`, `.pptx` and `.pdf` before extracting text and acts on it by
   label GUID (block, warn, monitor, allow). A label that blocks skips
   extraction and every model call.
2. **Encrypted-file verdict.** A protected Office file or an encrypted PDF gets
   its own verdict, `encrypted_unreadable`, with a configurable action (default
   `monitor`; customers set `block`).
3. **One-file import.** A shipped PowerShell script exports labels, DLP rules and
   sensitive information types (SITs) into one JSON file. The portal uploads it,
   shows a preview (mapped / approximated / skipped, each with a reason), and
   applies it in `monitor` mode. `enforce` is a separate switch.
4. **Deterministic floor gains what Purview rules need:** named validators
   (checksums) and a proximity condition (supporting evidence within N
   characters). Existing rules behave exactly as today.
5. **Enforcement on the guard path.** A new fast-tier guardrail, `purview_dlp`,
   runs the imported rules on `/guardrails/input` and on text extracted by
   `/guardrails/file`, before any model guardrail. A block exits the pipeline
   early.
6. **Visible.** Every verdict names the Purview rule or label that fired in
   `details`, so it shows in Telemetry, SIEM and ASIM `AdditionalFields` with no
   telemetry change. Matched values are never recorded.

**Success condition.** With a real export from a test Purview tenant: the import
preview accounts for every rule (none silently dropped); a labeled
"Highly Restricted" `.docx` uploaded through the extension is blocked by label;
a prompt with 5 valid card numbers trips the imported "5 or more" rule; the same
prompt with 4 does not; a Luhn-invalid 16-digit number does not.

**Non-goals.**
- Calling Microsoft at request time (Purview `processContent` API, Graph). Later
  spec; it needs per-user Entra identity and a latency budget of its own.
- Reading labels or text from **encrypted** files (needs the MIP SDK and an app
  registration in the customer's tenant). v1 only detects them.
- Trainable classifiers, document fingerprints and Purview Exact Data Match
  (EDM). Not exportable. The preview lists them as skipped; EDM customers
  re-upload values to Shield's existing `exact_match` lists.
- Scheduled re-sync from Purview. v1 is a snapshot; re-import to update.
- The edge bundle (ICAP, device agent offline engine). Old agents would ignore
  `validator` and `near` and over-block. Follow-up with its own bundle key.
- Legacy binary `.doc` / `.xls` / `.ppt`, `.msg`, `.eml`. Not extracted today.
- Location conditions (Exchange, SharePoint, OneDrive, Teams). Shield applies an
  imported rule to AI traffic; location scoping is dropped and noted in the
  preview.
- Writing anything back to Purview.

---

## 2. Plane & latency contract

| Piece | Plane | Guard path? | Budget |
|---|---|---|---|
| Import, preview, apply, rollback, test, portal tab | **Admin** (CPU portal, `admin_app.py`); the router is also mounted on the data plane like the rest of `/v1/data-policies/*` | No. Off hot path, no guarded-traffic impact | n/a |
| Label read in `/guardrails/file` | **Data** | Yes, `/guardrails/file` only | Reads at most 2 zip members capped at 64 KB each, or the PDF trailer and XMP. Target p95 under 2 ms. Replaces extraction plus the model when it blocks |
| `purview_dlp` fast-tier guardrail | **Data** | Yes, `/guardrails/input`, `/guardrails/file` (extracted text) and chat proxies that run the input pipeline | Target p95 at most 5 ms at 4 KB and 25 ms at 64 KB with 200 imported rules. Hard per-scan deadline (`SHIELD_PURVIEW_SCAN_DEADLINE_MS`, default 25 ms) |
| Config read | **Data** | Yes | In-process cache per tenant, TTL 30 s, **negative cache for tenants with no config**, so a tenant that never imported pays no Redis read per request |

Justification for being on the guard path: this is the enforcement the customer
is buying, and it is cheaper than what it short-circuits. Fast tier runs before
the medium and slow (model) tiers and a block returns early
(`core/pipeline.py:run_pipeline`).

`cap/mint` and `tools/call` are not touched.

---

## 3. Data model

New Redis keys, all tenant-scoped by the **server-resolved** tenant
(`get_tenant_from_request` on the API, `request_tenant_id()` in the guardrail;
never `context["tenant_id"]`, which is caller-supplied on `/guardrails/input`).
Kept out of `data_policies:{tenant}` on purpose: the guard path already reads
that whole blob uncached for tool calls, and imported rule packs are large.

| Key | Value | TTL |
|---|---|---|
| `purview_dlp:{tenant_id}` | Active config (below) | none |
| `purview_dlp:prev:{tenant_id}` | The config it replaced, for one-step rollback | none |
| `purview_dlp:draft:{tenant_id}:{draft_id}` | Import result awaiting apply | 24 h |

Active config shape:

```json
{
  "schema": 1,
  "version": 3,
  "enabled": true,
  "mode": "monitor",                 // monitor | enforce
  "fail_closed": false,              // deadline hit -> block instead of pass
  "applied_at": "2026-12-01T10:00:00Z",
  "applied_by": "principal id",
  "source": {"file_sha256": "...", "exported_at": "...", "entra_tenant_ids": ["GUID"]},

  "labels": [
    {"id": "GUID", "name": "Highly Restricted", "parent_id": "GUID|null",
     "encrypts": true, "action": "block"}      // block | warn | monitor | allow
  ],
  "label_defaults": {
    "unknown_label": "monitor",        // a GUID not in the list
    "foreign_tenant_label": "monitor", // siteId not in entra_tenant_ids
    "encrypted_unreadable": "monitor"
  },

  "patterns": [                        // floor rules, one per SIT pattern kept
    {"pattern_id": "sit:<GUID>:85", "regex": "...", "validator": "luhn",
     "near": {"terms": ["visa", "card"], "window": 300, "min": 1},
     "description": "Credit Card Number (85)", "severity": "high",
     "action": "detect", "enabled": true}
  ],
  "allowlist": [ {"value": "4111111111111111", "reason": "Purview exception"} ],

  "rules": [                           // Purview DLP rules, evaluated over pattern counts
    {"id": "rule:<Purview rule GUID>", "name": "Block PCI to AI",
     "any_of": [ {"all_of": [ {"pattern_id": "sit:<GUID>:85", "min_count": 5, "max_count": null} ]} ],
     "except_any_of": [],
     "action": "block",                // block | warn | monitor
     "purview_mode": "Enable"}         // Enable | TestWithNotifications | TestWithoutNotifications
  ],

  "report": {"mapped": 41, "approximated": 3, "skipped": 6,
             "items": [ {"kind": "sit", "name": "...", "status": "skipped",
                         "reason": "trainable classifier, not exportable"} ]}
}
```

Caps (rejected at import with a reason per item): 500 patterns, 200 rules,
regex at most 4 KB, 2,000 keyword terms per pattern, upload at most
`SHIELD_PURVIEW_IMPORT_MAX_BYTES` (default 20 MB).

**Floor rule additions** (`core/dlp/floor.py`, also accepted by
`DataSanitizationRule` in `api/routes_data_policies.py`; both optional, absent
means today's behavior):
- `validator: str`: a match counts only if the validator passes on its digits or
  characters. Registry in a new `core/dlp/validators.py`: `luhn`, `iban_mod97`,
  `aba`, `us_ssn` (reusing `core/dlp/detectors.py`, which stays byte-identical
  with `icap/detectors.py`), plus `verhoeff` (Aadhaar), `weighted_mod` (Purview
  custom `Checksum` validators: weights, modulus, check digit position). Unknown
  name: write rejected with 400.
- `near: {terms, window, min}`: a match counts only if at least `min` of
  `terms` (case-insensitive, word-bounded) occur within `window` characters
  before or after it. `window` is clamped to 1 to 2,000.

Rule evaluation (`any_of` / `all_of` / counts / exceptions) lives in a new
`core/dlp/purview_eval.py` on top of floor counts. The floor stays a matcher.

---

## 4. API / interface

All under the existing router `api/routes_data_policies.py`
(`/v1/data-policies`), so no new router file and no new admin include. Auth is
the tenant API key or a portal session, as for the rest of the router. Every
write calls `require_config_write(request, tenant_id, ...)`.

| Method & path | Body | Returns | Notes |
|---|---|---|---|
| `POST /purview/import` | multipart `file`: the JSON from the export script, **or** the three raw exports (`labels.json`, `dlp_rules.json`, `sit_rulepack.xml`) | `200 {draft_id, summary, report, labels, rules}` | Parses and maps only; nothing active changes. `413` over size, `400` unparseable with the reason |
| `GET /purview/drafts/{draft_id}` | | the draft | `404` after 24 h |
| `POST /purview/drafts/{draft_id}/apply` | `{mode, label_actions: {GUID: action}, label_defaults, exclude: [ids]}` | `200 {version}` | Writes `purview_dlp:{tenant}`, moves the old one to `:prev`. Default `mode` is `monitor` |
| `GET /purview` | | active config and report, or `{exists: false}` | |
| `PATCH /purview` | any of `enabled`, `mode`, `fail_closed`, `label_actions`, `label_defaults` | `200 {version}` | The enforce switch lives here |
| `POST /purview/rollback` | | `200 {version}` | Swaps active and `:prev` |
| `DELETE /purview` | | `200` | Keeps `:prev` |
| `POST /purview/test` | `{text}` or multipart `file`, optional `draft_id` | the verdict `purview_dlp` would return | Dry run on the admin plane, never on the guard path |

**Guard-path responses** (no new endpoints): `/guardrails/input` and
`/guardrails/file` results gain a `purview_dlp` entry when it fires:

```json
{"guardrail_name": "purview_dlp", "passed": false, "action": "block",
 "message": "Blocked by Purview rule 'Block PCI to AI'",
 "details": {"source": "rule", "rule_id": "rule:...", "rule_name": "Block PCI to AI",
             "patterns": [{"pattern_id": "sit:...:85", "name": "Credit Card Number", "count": 5}],
             "mode": "enforce"}}
```

or for a label: `{"source": "label", "label_id": "GUID", "label_name": "Highly Restricted", "site_match": true}`,
or `{"source": "encrypted_unreadable", "format": "ooxml"}`.

**Export script.** `scripts/purview/Export-ShieldPurview.ps1` (shipped, linked
from the portal tab and the guide). Read-only cmdlets only: `Connect-IPPSSession`,
`Get-Label`, `Get-DlpCompliancePolicy`, `Get-DlpComplianceRule`,
`Get-DlpSensitiveInformationTypeRulePackage`. Writes one
`shield-purview-export.json` that contains no document content and no EDM data.

**Portal.** `static/tenant.html` → Data Policies gains a "Microsoft Purview"
sub-tab: download script, upload, preview table (filter mapped / approximated /
skipped, reason per row), label action picker, apply, mode switch, rollback,
and a "test a file or text" box.

---

## 5. Security & backward compatibility

**Default behavior: unchanged.** Nothing runs for a tenant until it imports.
The first apply defaults to `monitor` (findings in Telemetry, no block).
`enforce` is an explicit `PATCH`. Tenant-wide shadow mode
(`docs/shadow-mode.md`) still wins over `enforce`.

**Escape hatches.** `SHIELD_PURVIEW_DLP=off` disables the guardrail and the
label read for every tenant (the import API still works). Per tenant:
`enabled: false`, or rollback.

**Authz.** Tenant-scoped like every data policy. A tenant key can import for its
own tenant only. Writes go through `require_config_write`, so
`SHIELD_CONFIG_WRITE_SCOPE` applies as it does to other config writes. The guard
path reads config by the server-resolved tenant, so a caller cannot point
another tenant's Purview rules at its traffic.

**Untrusted input on two paths.**
- *Uploaded export (admin plane).* XML parsed with `defusedxml` (no external
  entities, no entity expansion bombs). JSON parsed with size caps. Every
  imported regex is compiled with the `regex` module and run under the floor's
  per-pattern timeout. .NET-only syntax that does not compile is skipped with
  the reason, never "fixed up".
- *User's document (data plane).* The label reader opens the zip and reads only
  `docMetadata/LabelInfo.xml` and `docProps/custom.xml`. It checks
  `ZipInfo.file_size` (at most 64 KB) before reading, parses with `defusedxml`,
  and never decompresses other members. PDF: pypdf's info dict and XMP only.

**Label trust.** Decisions use the label GUID and `siteId` (the issuing Entra
tenant), never the display name. Adding a fake label can only make Shield
stricter. Stripping a label removes the label signal, but the imported content
rules still run on the text. Labels are an extra signal, not the only one.

**Privacy.** Verdict details carry rule and label ids and counts. Never matched
values, never document text.

---

## 6. Packaging & deploy

- **New modules**, all under `core/dlp/` (`purview_labels.py`,
  `purview_import.py`, `purview_eval.py`, `validators.py`). `Dockerfile.admin`
  already copies `core/dlp/` whole (`COPY core/dlp/ core/dlp/`), so no new COPY
  line. Task 4 asserts this with `tests/test_admin_dockerfile_imports.py`.
- **New guardrail** `guardrails/input/purview_dlp.py`: data plane only, plus a
  `config/default.yaml` entry (`enabled: true`; a no-op without tenant config).
- **New dependency `defusedxml`** in `requirements.txt`, `requirements-test.txt`
  and `requirements-admin.txt`, in the same PR as its first import (task 1).
  Verified in a clean venv.
- **Env flags:** `SHIELD_PURVIEW_DLP` (on/off, default on),
  `SHIELD_PURVIEW_IMPORT_MAX_BYTES` (20 MB), `SHIELD_PURVIEW_SCAN_DEADLINE_MS`
  (25), `SHIELD_PURVIEW_CACHE_TTL_S` (30).
- **Images:** rebuild the data plane and the admin plane. On-prem bundle picks
  both up from `requirements.txt` / `requirements-admin.txt`.
- **Rollout:** deploy with no tenant config (no-op) → import a test tenant in
  `monitor` → compare Telemetry against Purview's own activity explorer for a
  week → customer flips `enforce`.

---

## 7. Failure modes & edge cases

| Case | Behavior |
|---|---|
| No config for tenant | Negative-cached; guardrail returns pass in under 0.1 ms |
| Redis down on the guard path | Last cached config is used until TTL. With no cache: pass, logged once (fail open, as the floor does) |
| Redis down on import or apply | `503`; nothing partially written (single `SET` per key) |
| Scan deadline hit | `fail_closed: false` passes with `timeout: true` in details. `fail_closed: true` blocks |
| One imported regex times out | Skipped for that payload, others still run (floor behavior), counted in details |
| Empty text, empty file | Pass |
| Text over 256 KB | Scan the first 256 KB, `truncated: true` in details (matches `detectors.MAX_SCAN_CHARS`) |
| Zip member over 64 KB or zip bomb | Label read skipped for that member, `label_unreadable: true`. Content checks still run |
| `.docx` / `.xlsx` / `.pptx` that is an OLE container (magic `D0 CF 11 E0`) | `encrypted_unreadable`, action from `label_defaults`. Extraction is not attempted |
| PDF with `is_encrypted` | Same `encrypted_unreadable` verdict |
| Label present but `enabled="0"` or removed | Treated as unlabeled |
| Sublabel | Matched by its own GUID first, then its `parent_id`'s action |
| Label from another organization (`siteId` not listed) | `foreign_tenant_label` action |
| Both legacy `custom.xml` and `LabelInfo.xml` present, disagreeing | `LabelInfo.xml` wins (newer format). Both are recorded |
| Export references a SIT missing from the rule pack | Rule `skipped`, reason names the SIT |
| Purview `Func_*` with no Shield validator | Pattern `skipped` (or `approximated` without the validator if the customer ticks "import without checksum"; default off) |
| Rule with an AND across SITs | Supported (`all_of`) |
| Purview rule in `TestWithNotifications` / `TestWithoutNotifications` | Imported as `monitor` regardless of tenant mode |
| Two applies at once | Last write wins; `version` increments; `:prev` holds the other |
| Draft expired | `404` with "re-upload" |
| `.NET` regex syntax the `regex` module rejects | `skipped` with the compile error |

---

## 8. Test plan (Definition of Done)

Fixtures in `tests/fixtures/purview/`: sanitized exports and labeled sample
files from task 0 (no customer data), plus synthetic ones built in tests.

- **Label reader (task 1):** LabelInfo-only, custom.xml-only, both disagreeing,
  sublabel, foreign siteId, `enabled="0"`, PDF info-dict and XMP, encrypted OOXML
  magic, encrypted PDF, oversized member, zip bomb (never decompressed), XXE and
  entity-bomb payloads rejected by `defusedxml`, non-zip garbage.
- **Floor (task 2):** each validator against known-valid and known-invalid
  values; `near` inside, outside and at the window edge; **regression: every
  existing floor test passes unchanged and a rule without the new fields gives
  byte-identical results**; schema rejects an unknown validator.
- **Importer (task 3):** every row of the §7 mapping cases; `all_of` / `any_of`
  / min and max counts / exceptions; Purview test modes → monitor; caps; the
  report accounts for every input item (sum of mapped, approximated and skipped
  equals the input count).
- **API (task 4):** import → draft → apply → get → patch → rollback → delete;
  `require_config_write` enforced on every write; tenant A cannot read or apply
  tenant B's draft; draft TTL; `413` and `400` paths.
- **Guard path (task 5):** monitor vs enforce; shadow mode wins over enforce;
  label block skips extraction (assert the extractor is not called); fast-tier
  block skips model tiers (assert medium and slow guardrails are not called);
  server-resolved tenant used, not `context["tenant_id"]`; negative cache;
  `SHIELD_PURVIEW_DLP=off`; details never contain matched values.
- **Latency guard:** p95 benchmark test for 200 patterns at 4 KB under budget
  (marked so CI can run it on the standard runner).
- **Couplings:** `tests/test_admin_dockerfile_imports.py` passes;
  `core/dlp/detectors.py` stays byte-identical with `icap/detectors.py`;
  `defusedxml` present in all three requirements files.
- Full suite green in a clean venv (`python -m venv /tmp/x &&
  /tmp/x/bin/pip install -r requirements-test.txt && python -m pytest tests -q`);
  CI `pytest` gate passes.

---

## 9. Tasks (one PR each, in order)

0. **Live check, no code (needs a Purview test tenant).** Run the export
   cmdlets. Save labeled `.docx` / `.xlsx` / `.pptx` / `.pdf` samples (plain,
   encrypted, sublabel). Confirm where labels live in each format, the
   `Get-DlpComplianceRule` field names, and the SIT XML structure. Commit
   sanitized fixtures. **Gate:** if anything differs from this spec, revise
   §3 and §7 before task 1.
1. **Label reader.** `core/dlp/purview_labels.py` (pure: bytes + filename in,
   labels and encrypted flag out) + `defusedxml` in all three requirements
   files. No wiring.
2. **Floor validators and proximity.** `core/dlp/validators.py`, `validator` /
   `near` in `floor.py` and `DataSanitizationRule`. Backward-compatible.
3. **Importer and export script.** `core/dlp/purview_import.py` (pure: export
   in, draft config and report out), `core/dlp/purview_eval.py`,
   `scripts/purview/Export-ShieldPurview.ps1`.
4. **Admin API and portal tab.** The §4 endpoints in `routes_data_policies.py`,
   Redis keys, the "Microsoft Purview" sub-tab in `static/tenant.html`.
5. **Guard path.** `guardrails/input/purview_dlp.py` (fast tier) + label check
   in `/guardrails/file` before extraction, cache, env flags, latency benchmark.
6. **Customer guide.** `docs/purview-dlp.md` (no em dashes; step by step: run
   script, upload, review, monitor, enforce), `docs/api-reference.md` rows.

Tasks 1 and 2 are independent. Task 3 needs 2. Task 4 needs 3. Task 5 needs 1,
2 and 3.

## Progress (2026-12-20)

- Tasks 1 to 6 built on `feat/purview-dlp-v2` from Microsoft's documented
  formats, with synthetic fixtures in `tests/fixtures/purview/`.
- Built beyond the letter of section 4: `GET /purview/export-script` (the
  portal's download link) with its one-file COPY in `Dockerfile.admin`, and an
  optional overall `deadline` on `floor.evaluate` (backward compatible).
- `purview_dlp` joins a tenant's input pipeline automatically when the tenant
  has an active import (`core/tenant_pipeline.py`), since `/guardrails/input`
  runs only the tenant's own guardrail list.
- **Owed: task 0.** Run the export script against a real Purview test tenant,
  add the sanitized export and labeled samples to the fixtures, and adjust the
  importer where field names differ. Until then the importer's field names are
  as documented by Microsoft, not as observed.

## Follow-ups (not in this spec)

- Edge bundle key `purview` so ICAP and the device agent enforce offline.
- MIP SDK path to read labels on encrypted files (customer app registration).
- Scheduled re-sync with a certificate-based app login in the customer tenant.
- Purview `processContent` (Purview as a live verdict source and audit sink).
- Check that the Sentinel SIEM target still delivers: it uses the HTTP Data
  Collector API, which Microsoft announced for retirement. Unverified here.

## Open questions for the customer (do not block tasks 1 to 3)

1. Does "Highly Restricted" apply encryption? If yes, v1 can only block it as
   `encrypted_unreadable`, not by label.
2. Can they run the export script against a test tenant for task 0?
3. Which entry points matter first: extension uploads (covered by v1), ICAP or
   device agent offline (follow-up)?
