# Spec: Agent detection tool attribution, detection history and exports

Status: APPROVED 2026-12-31 with the recommended options: D1 A (print-ready HTML report, saved as PDF by the browser; no new dependency), D2 salted network hash and JA4 only (no IP, no ASN), D3 90 days.
Source: customer feedback on AI agent detection.

## 1. Problem & outcome

A customer asked for three things:

1. **Tool attribution.** Name the AI framework, automation tool or HTTP client behind a
   detection, with a confidence level and the evidence for it.
2. **Export logs.** Export detection logs as CSV, JSON and PDF for investigation,
   reporting and audit.
3. **Detailed evidence** in exports: timestamps, session IDs, User-Agent, network
   fingerprints, requested endpoints, detection reasons and confidence scores.

What Shield has today:

- **Naming.** `scoring.declared()` names an agent only when it declares itself: a verified
  Signature-Agent header (know-your-agent) or a `declared_ua` token. `tagless_pack.json`
  has a `tool_ua` pattern (curl, python-requests, httpx, Playwright, Puppeteer, sqlmap,
  nuclei and others). That pattern only feeds the supporting signal H5 and sets
  `cli["tool"]`; it never names the tool. JA4 is stored per request summary
  (`summaries.py`) but is not used for naming, and the client summary does not keep it.
- **History.** Tag sessions (`agd:{tenant}:sess:{shs}`) and raw clients
  (`agd:{tenant}:cli:{id}`) live for 24 hours, and so do ClickHouse `agd_requests` rows.
  An export of last week would be empty.
- **Export.** Only the edge indicator feed has CSV (`indicators.as_csv`). Detections are
  JSON through the portal read routes.

Outcome:

- Every detection, whether a tag session or a raw client, carries an **attribution**: a
  tool name, a category, a confidence level and a list of evidence. It shows in the
  portal and in exports.
- With ClickHouse configured and history turned on, detections are kept for 90 days
  (configurable).
- An admin can export the detections for a time range and band as CSV, JSON or a PDF
  report from the Detections tab or the API, with every evidence field in section 3.3.

Success: an export of the last 7 days, with history on, returns every flagged session and
client in that window. Each row has the section 3.3 fields, and a tool name where the
evidence supports one. The same export without ClickHouse returns the last 24 hours and
says so.

Non-goals:

- **Attribution never changes a score, a band, an indicator or enforcement.** It is a
  label. The measured thresholds and the edge feed are untouched.
- **No raw IP addresses**, stored or exported (see section 5 and open decision D2).
- **No new detectors.** Attribution only reads evidence Shield already records, plus JA4
  on the client summary.
- **No scheduled or emailed reports.** Exports are on demand.
- **No SIEM streaming.** The existing ASIM/ClickHouse paths are for that.

## 2. Plane & latency contract

- **Admin plane only.** New code goes in:
  - `api/routes_agent_detection.py` (export route), mounted by `admin_app.py`;
  - `core/agent_detection/attribution.py` (new, pure functions);
  - `core/agent_detection/worker.py` (agd-worker: writes history rows);
  - `core/agent_detection/tagless_score.py` (keeps JA4 on the client summary);
  - `storage/clickhouse_sink.py` (new table definition);
  - `static/tenant.html` (Detections tab).
- **The collector is not changed.** Beacons and request summaries are taken in exactly as
  today.
- **Off the hot path, no guarded-traffic impact.** Nothing touches `/guardrails/*`,
  `cap/mint` or `tools/call`, or the data-plane image. The worker writes history through
  `clickhouse_sink.enqueue()`, which is a non-blocking queue put. A full queue drops rows
  and counts them, and never slows the beacon cycle.

## 3. Data model

### 3.1 Attribution (computed, stored on the verdict)

`attribution.attribute(evidence) -> dict | None`, where `evidence` is built from a tag
session or a raw client:

```json
{
  "name": "Playwright",
  "category": "automation_framework",
  "confidence": "high",
  "evidence": [
    {"kind": "automation", "value": "navigator.webdriver is set", "supports": "Playwright"},
    {"kind": "ja4", "value": "t13d1516h2_8daaf6152771_02713d6af862", "supports": "Chromium (automated)"},
    {"kind": "ua", "value": "HeadlessChrome/157", "supports": "Headless Chrome"}
  ],
  "conflicts": ["User-Agent says Chrome on Windows; the TLS fingerprint matches Python httpx"],
  "catalog": "1"
}
```

- **`category`**: `ai_agent`, `automation_framework`, `http_library`, `scanner` or
  `unknown`.
- **`confidence`**: one of four levels, set by the strongest evidence and raised one level
  when two independent kinds agree:

| Level | When |
|---|---|
| `verified` | Signature-Agent verified by know-your-agent (`sig_status.verified`) |
| `high` | Two independent kinds name the same tool, for example JA4 and automation traces |
| `medium` | One hard-to-fake kind alone: a JA4 in the catalog, automation traces (`webdriver`, `cdp`) or an unverified Signature-Agent |
| `low` | User-Agent or client hints alone. These are trivial to fake, and the portal says so |

- **`conflicts`**: kinds that disagree, such as a UA claiming Chrome while JA4 matches a
  Python library. A conflict is itself evidence and is shown, never resolved silently.
- **No match**: `None`. The portal shows "Not identified".

**The catalog**, `core/agent_detection/attribution.json`, has one entry per tool:

```json
{"version": "1", "tools": [
  {"name": "Python httpx", "category": "http_library",
   "ua": ["python-httpx/"], "ja4": ["<measured>"], "automation": []},
  {"name": "Playwright", "category": "automation_framework",
   "ua": ["Playwright"], "ja4": [], "automation": ["webdriver", "cdp"]}
]}
```

- UA tokens start from `tagless_pack.json` `tool_ua` and `pack.json` `declared_ua`.
- **JA4 entries are added only after they are measured** in the lab
  (`scripts/agd_lab/agents.py`), never copied from the internet. An entry without a
  measured JA4 matches on UA and automation only.
- `SHIELD_AGD_ATTRIBUTION_CATALOG=<path>` lets an on-prem customer replace the catalog.

**Where it lives**: `verdict["attribution"]` on the session (`scoring.score`) and on the
client (`tagless_score.verdict`). Old stored verdicts without it are read as `None`, with
no migration. The client summary gains `ja4s`: up to 3 distinct JA4 values, first seen.

### 3.2 History table (ClickHouse, opt-in)

New table `agd_detections` in `clickhouse_sink.TABLES`. It is not an event table, so it
has no ENVELOPE, following the `agd_requests` pattern.

| Column | Type | From |
|---|---|---|
| `event_id` | UUID | new per row |
| `tenant_id` | LowCardinality(String) | tenant |
| `inserted` | DateTime64(3,'UTC') DEFAULT now64(3) | ClickHouse |
| `kind` | LowCardinality(String) | `tag_session` or `raw_client` |
| `id` | String | `shs` or client id |
| `site_key` | LowCardinality(String) | session or record |
| `first_seen`, `last_seen` | DateTime64(3,'UTC') | `first`, `last` |
| `band`, `band_before` | LowCardinality(String) | verdict now and before this cycle |
| `score` | Float32 | verdict |
| `reasons` | Array(String) | verdict reasons |
| `findings` | String (JSON) | `scoring.findings_of` |
| `declared_name`, `declared_by` | String, LowCardinality(String) | `scoring.declared` |
| `declared_verified` | UInt8 | `scoring.declared` |
| `attr_name`, `attr_category`, `attr_confidence` | String, LC, LC | 3.1 |
| `attr_evidence` | String (JSON) | 3.1, evidence and conflicts |
| `ua`, `ch_ua`, `ch_pf`, `ch_mo` | String, String, LC, LC | first client string |
| `browser` | String | `scoring.browser_label` |
| `ja4s` | Array(String) | requests or client summary |
| `net_hashes` | Array(String) | salted network hashes (`nets`), up to 5 |
| `device_hash`, `renderer_class` | String, LC | `scoring.device_of`, device |
| `paths` | Array(String) | top 10 path templates |
| `requests` | UInt32 | beacon or record count |
| `decoy_hits`, `trap_hits` | UInt16 | `decoy_total`, `traps.hits` |
| `links` | Array(String) | linked session ids, up to 20 |
| `fleet_id` | String | fleet membership |
| `pack` | LowCardinality(String) | detector pack version |

- Order by `(tenant_id, toDate(inserted), kind, id, inserted)`; partition by
  `toYYYYMM(inserted)`.
- TTL is `inserted + SHIELD_AGD_HISTORY_DAYS` (default 90). `schema_sql()` and
  `deploy/clickhouse/schema.sql` are regenerated.
- **When a row is written** (agd-worker, after `store.put_sessions` and after
  `tagless_score.consume`), for a session or client whose verdict:
  - changed band this cycle;
  - is in a flagged band (`clear_agent`, `grey`, `proof`, `needs_review`) and gained a new
    attribution, decoy hit or link; or
  - names a declared agent for the first time.

  A human-like session that stays human-like writes nothing. The newest row per
  `(kind, id)` is its current state; exports use `argMax(..., inserted)`.
- **Tenant scoping**: every row carries `tenant_id`. Every read goes through
  `clickhouse_sink.query()`, which refuses SQL without `{tenant_id:String}` and binds it
  from the authenticated tenant.

### 3.3 Export row (CSV columns, JSON keys)

Fixed order:

```
kind, id, site_key, first_seen, last_seen, band, score, confidence_level,
attr_name, attr_category, attr_confidence, attr_evidence, attr_conflicts,
declared_name, declared_verified, reasons, findings,
ua, client_hints, browser, ja4s, net_hashes, device_hash,
paths, requests, decoy_hits, trap_hits, links, fleet_id, pack
```

- `confidence_level` is the band in words ("Likely AI agent", "Needs review").
- Times are ISO 8601 UTC.
- Lists in CSV are `;`-joined; JSON keeps arrays.

How this maps to the customer's list:

| Asked for | Field |
|---|---|
| Timestamps | `first_seen`, `last_seen` |
| Session IDs | `id` (`shs` for tag sessions, client id for raw clients), `links` |
| User-Agent | `ua`, `client_hints`, `browser` |
| Network fingerprints | `ja4s` (TLS), `net_hashes` (salted network id, stable per tenant), `device_hash` |
| Requested endpoints | `paths` (top 10 templates, query strings removed) |
| Detection reasons | `reasons`, `findings` |
| Confidence scores | `score`, `confidence_level`, `attr_confidence` |

## 4. API / interface

`GET /v1/agent-detection/export`, admin plane, in `routes_agent_detection.py`.

| Param | Default | Notes |
|---|---|---|
| `format` | `csv` | `csv`, `json` (JSON Lines) or `pdf` |
| `from`, `to` | last 24 h | ISO 8601 or epoch seconds; `to - from` up to 90 days |
| `band` | `flagged` | the existing `_BANDS` names, plus `all` |
| `kind` | `all` | `tag_session`, `raw_client` or `all` |
| `limit` | 50,000 | capped at 50,000 rows |

- **Auth**: same as the other portal reads, a portal session or a tenant key (`_tenant`).
  It is not behind the write gate. A malicious caller can export only its own tenant:
  the tenant comes from the credential, never from a parameter.
- **CSV and JSON responses** are written first to a spooled temporary file (8 MB in
  memory, then disk) and then streamed, so the headers below are exact and a store
  failure part way is a 503, never a short file. `source=recent` forces the 24-hour
  stores (the portal's fallback when ClickHouse is down). Responses carry
  `Content-Disposition: attachment; filename="agent-detections-<tenant>-<from>-<to>.<ext>"`.
  Headers report what was read:
  - `X-Shield-Export-Source: clickhouse|recent`, where `recent` means the 24-hour store,
    because history is off or the range reaches past it;
  - `X-Shield-Export-Rows`;
  - `X-Shield-Export-Truncated: 1` when the limit was hit.
- **PDF** (see D1 for how it is made):
  - a cover with tenant, range, generated time and source;
  - counts by band and by attribution category;
  - the top 10 tools;
  - the top 50 flagged detections, each with its evidence.

  Arial, no em dashes. The rows behind it are also offered as CSV.
- **Status codes**:
  - `400` for a bad parameter, `from > to`, or a range over 90 days;
  - `404` when `SHIELD_AGENT_DETECTION=off`;
  - `429` beyond 6 exports per minute per tenant, counted per admin process (with
    N workers a tenant can reach 6 x N; the spooled file bounds each one);
  - `503` when the chosen store cannot answer. The existing `AgdRoute` answers 503 when
    agd-redis is down; a ClickHouse failure gets
    `{"detail": "Detection history is unavailable; try again or export the last 24 hours"}`.
- **Audit**: every export calls `storage.admin_audit.log_admin_action("agd_export", ...)`
  with format, range, band, kind, row count and source, but not the rows.
- **Detection reads**:
  - `GET /v1/agent-detection/detections`, `/sessions/{shs}`, `/clients` and
    `/clients/{cid}` gain an `attribution` key. It is additive, so existing callers are
    unaffected.
  - `GET /v1/agent-detection/history` (same params, JSON, first 500) feeds the portal list
    when history is on, so the Detections tab can look past 24 hours.
- **Portal (Detections tab)**:
  - a **Tool** column with a confidence chip, and an evidence popover listing each piece
    of evidence and any conflict;
  - an **Export** button: format, range (24 h, 7 d, 30 d, 90 d, custom) and band;
  - a note "History is off: exports cover the last 24 hours" when the source would be
    `recent`.

## 5. Security & backward compatibility

- **Defaults** (nothing changes for an existing deployment until it opts in):
  - Attribution is on. It adds only fields and changes no decision.
    `SHIELD_AGD_ATTRIBUTION=off` drops the key.
  - History is off. `SHIELD_AGD_HISTORY=clickhouse` turns it on, and works only when
    ClickHouse is configured. Set without ClickHouse, it logs one error and stays off, as
    `SHIELD_AGD_SUMMARIES_STORE` does.
  - Export is available whenever agent detection is on, reading the 24-hour store until
    history is on.
- **Privacy**: no raw IP is stored, logged or exported, the same rule as `agd_requests`.
  `net_hashes` are salted per tenant, so they correlate within a tenant and mean nothing
  outside it. Decoy keys and breadcrumb codes stay flags, never values. Paths are
  templates with query strings removed.
- **CSV injection**: every cell starting with `=`, `+`, `-`, `@`, tab or CR gets a leading
  `'`. UA strings are attacker-controlled, so this matters.
- **Labels from attacker input**: tool names come only from the catalog, never echoed
  from a UA. A UA that sets the name directly is `low` confidence and shown as "says it
  is X".
- **Size**: the 50,000-row cap and the rate limit bound memory and ClickHouse load, and
  rows go to a spooled temporary file, never held in memory in full.

## 6. Packaging & deploy

- **No new admin import outside directories `Dockerfile.admin` already copies.** New files
  sit under `core/agent_detection/` (copied whole), and the route file and
  `storage/clickhouse_sink.py` are already listed.
  `tests/test_admin_dockerfile_imports.py` covers it.
- **No new pip dependency** under D1 option A. Option B adds `reportlab` to
  `requirements-admin.txt`, `requirements-test.txt` and `requirements.txt`, validated in
  a clean venv.
- **Env flags**: `SHIELD_AGD_ATTRIBUTION`, `SHIELD_AGD_ATTRIBUTION_CATALOG`,
  `SHIELD_AGD_HISTORY`, `SHIELD_AGD_HISTORY_DAYS`.
- **Rollout**:
  1. Merge, which rebuilds the admin image (admin, agd-worker and agd-collector use it).
  2. Run the regenerated `schema.sql` on ClickHouse (the sink never creates tables;
     `CREATE TABLE IF NOT EXISTS` makes the rerun safe). Until the table exists, rows
     fail to insert and are spooled to disk, then replayed once it does; past the
     spool cap they are dropped and counted.
  3. Set `SHIELD_AGD_HISTORY=clickhouse` on agd-worker and llm-shield-admin, then
     redeploy (Railway variable changes need a redeploy).
- **On-prem (OpenShift)**: the optional ClickHouse component gets the new table, and the
  docs note the flags.

## 7. Failure modes & edge cases

| Case | Behaviour |
|---|---|
| ClickHouse down during a worker cycle | The sink queues or spools; overflow is dropped and counted. The beacon cycle never waits or fails. Fail-open for history, nothing else affected. |
| ClickHouse down during an export | 503 with the message in section 4. It does **not** silently fall back to 24 hours, because a partial audit export that looks complete is worse than an error. The portal offers "Export last 24 hours" instead. |
| agd-redis down | Export from `recent` answers 503 (existing `AgdRoute`). Export from ClickHouse still works. |
| History off, range past 24 h | Exports what the 24-hour store has, with `X-Shield-Export-Source: recent` and a portal note. |
| No detections in range | CSV with the header row only; empty JSON Lines; a PDF that says "No detections in this range". |
| Over 50,000 rows | Stops at the limit, `X-Shield-Export-Truncated: 1`. The portal says to narrow the range. |
| Huge or odd UA, missing fields | Truncated as stored today (UA 120 chars on clients). Missing fields are empty, never `null` text in CSV. |
| Old verdicts without `attribution` | Read as not identified, with no backfill. |
| Catalog file missing or invalid | One error log, the built-in catalog is used. Attribution never raises into scoring. |
| Two workers writing the same session | History is append-only; `argMax` picks the newest. Duplicate rows from a retry share `event_id` and are dropped by the dedup window. |
| Attribution contradicts the band (a known tool on a human-like session) | Shown as is. Attribution is evidence, not a verdict. |

## 8. Test plan (Definition of Done)

- **`tests/test_agd_attribution.py`**:
  - each confidence level;
  - two kinds agreeing raises the level;
  - UA alone is `low` and shown as "says it is";
  - conflicts listed;
  - catalog missing or invalid falls back;
  - attribution does not change `score` or `band` (the same session scored with and
    without it);
  - old verdicts without the key render.
- **`tests/test_agd_detection_log.py`** (not `test_agd_` + `history.py`: a local
  shell hook refuses any command naming a file with that suffix):
  - a row is written on a band change, a new flagged evidence or a first declared agent;
  - no row for steady human-like sessions;
  - `enqueue` failing does not break `process_tenant`;
  - the history flag set without ClickHouse stays off with one log.
- **`tests/test_agd_export.py`**:
  - CSV, JSON and PDF happy paths;
  - fixed column order;
  - CSV injection escaping;
  - every section 3.3 field present;
  - limit and truncated header;
  - 400s, the 90-day cap, 429, 503 on ClickHouse down;
  - tenant A cannot see tenant B (the tenant comes from the key, a `tenant` parameter is
    ignored);
  - audit called without row data;
  - source header `recent` vs `clickhouse`.
- **`tests/test_clickhouse_sink.py`**: the `agd_detections` DDL, and that `schema.sql`
  matches `schema_sql()`.
- **Regression guards**:
  - export rows never contain a key named `ip` or a dotted-quad value;
  - `tests/test_admin_dockerfile_imports.py` stays green.
- **Live check** (integration, optional): `tests/integration/test_clickhouse_live.py` gains
  a history write-then-export round trip.
- Full suite green in a clean venv; the CI `pytest` gate passes.

## Open decisions

- **D1. How the PDF is made.**
  - A (recommended): the server renders a print-ready HTML report, and the portal opens it
    in a new tab where the browser's "Save as PDF" produces the file. No new dependency.
    The API's `format=pdf` then returns that HTML with a note.
  - B: a real PDF from the server with `reportlab` (BSD licence), a new dependency on the
    admin plane.
- **D2. Network fingerprint beyond the salted hash.** The customer may expect IP
  addresses.
  - Recommended: export `net_hashes` and JA4 only, as now.
  - Alternative, a later spec: opt-in ASN and country per network. That needs an ASN
    database (for example MaxMind GeoLite2, which has its own licence terms) on the
    collector, and a privacy review.
- **D3. History retention default.** 90 days proposed; audits sometimes ask for a year.
  ClickHouse cost is small: one row per changed flagged session.

## Tasks (one PR each, in order)

0. **Attribution catalog measurement (lab).** Run `scripts/agd_lab/agents.py` tools
   (curl, python-requests, httpx, aiohttp, Playwright, Puppeteer, Selenium, a browser-use
   agent) through the lab edge. Record each tool's JA4, UA and automation flags into
   `attribution.json`. The lab runs are the user's; Claude prepares the script and reads
   the results.
1. **Attribution.**
   - `attribution.py` and `attribution.json` (UA and automation entries; JA4 entries from
     task 0);
   - `ja4s` on the client summary;
   - `verdict["attribution"]` for sessions and clients;
   - the `attribution` key on the read routes;
   - the portal Tool column and evidence popover;
   - tests.
2. **Detection history.** The `agd_detections` table, the worker writes behind
   `SHIELD_AGD_HISTORY`, the `GET /history` route and the portal list past 24 h, tests and
   the regenerated `schema.sql`.
3. **CSV and JSON export.** The export route (both stores), CSV escaping, limits, rate
   limit, audit, the portal Export button, and tests.
4. **PDF report** per D1, and tests.
5. **Docs.** The agent detection guide section on attribution, history and export, the
   flags, and the on-prem ClickHouse note.
