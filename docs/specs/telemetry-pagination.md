---
title: "Spec: Telemetry pagination"
layout: default
nav_exclude: true
permalink: /specs/telemetry-pagination/
description: "The Telemetry tab counts every request in the range but lists only the newest 200. Page through all of them, say which rows are shown, and keep pages stable while new traffic arrives."
---

# Spec: Telemetry pagination

Status: approved 2026-12-15 ("write the spec and build it").

## 1. Problem & outcome

On shield.votal.ai (bankco, 2026-12-15) the Telemetry tiles count 4,836
requests for 30 days, but the table lists the newest 200 and says nothing
about the rest. The other 4,636 rows cannot be reached from the portal, and
the page reads as if they were missing.

Outcome:

- Under the table: "Showing 1 to 200 of 4,836".
- **Newer** and **Older** buttons step 200 rows at a time through every row
  matching the filters.
- A page does not shift while new traffic arrives: the first page fixes the
  end of the window, and later pages read up to that moment. Refresh, Apply or
  a filter change starts again from the newest row.

Non-goals: loading every row into the browser at once (a few MB of JSON and a
slow table, growing with traffic); streaming; a CSV export of the whole range
(each 200-row page re-reads the window on the server, so an export by pages
would cost about 25 full reads for bankco's 30 days; it needs its own one-read
endpoint and spec); changing the Overview.

## 2. Plane & latency contract

Admin plane, `static/tenant.html` only. Off hot path, no guarded-traffic
impact: the tab reads `GET /v1/tenant/me/telemetry`, which already accepts
`offset` and `until`. One request per page, as today per load.

## 3. Data model

None.

## 4. API / interface

No endpoint change. Each page reads:

`GET /v1/tenant/me/telemetry?limit=200&offset=<n>&since=<range start>&until=<pinned end>&<filters>`

- `offset` is 0, 200, 400, and so on.
- `until` is the time the first page was asked for, kept for later pages.
- `total` in the response (the count of rows matching the filters) drives
  the "of N" text and whether **Older** is offered.

Page state (offset, pinned end) lives in the tab. It is reset by Refresh,
Apply, opening the tab, and any call that reloads the teams.

## 5. Security & backward compatibility

- No new data is exposed: the same rows, reachable a page at a time with the
  same key and filters.
- The tiles still count the whole range; only the table pages.
- Counts render through `Number(...).toLocaleString()`, so a hostile `total`
  cannot inject markup.
- An older server that ignores `offset` returns the newest rows on every page.
  The pager then hides **Older** once a page repeats the previous page's first
  row, so it can never loop.

## 6. Packaging & deploy

Ships with the next admin image. No dependency, no Dockerfile change.

## 7. Failure modes & edge cases

| Case | Behaviour |
|---|---|
| 0 rows | "No telemetry matched the current filters", no pager |
| Fewer than 200 rows | "Showing 1 to N of N", no buttons |
| Last page short | "Showing 4,801 to 4,836 of 4,836", Newer only |
| A page fails | The error toast, as today; the pager keeps the previous page's position |
| New traffic between pages | Not shown until Refresh (the pinned end); no row repeats or is skipped |
| `total` missing from an old server | Show "Showing 1 to N", offer Older only when a full page came back |
| Filter changed on page 5 | Back to page 1 with the new filter |

## 8. Test plan (Definition of Done)

`tests/test_telemetry_pagination.py`:

- `loadTelemetry` sends `offset` and, after the first page, the pinned `until`.
- Refresh, Apply and opening the tab reset to page 1 (the pin is cleared).
- Pager text and buttons, run under node: first, middle and last pages,
  exactly one page, empty, no `total`, and a hostile `total`.
- Newer and Older step by the page size and never go below 0.
- The old-server guard: a repeated first row hides Older.

Plus `tests/test_telemetry_team_filter.py` and `tests/test_portal_theme.py`
stay green, and the full suite passes in a clean venv.
