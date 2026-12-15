---
title: "Spec: Overview load order"
layout: default
nav_exclude: true
permalink: /specs/overview-load-order/
description: "The admin server answers portal requests one at a time, so the Overview asks for the top of the page first, fills each number as its read answers, and stops sending duplicate reads at sign-in."
---

# Spec: Overview load order

Status: approved 2026-12-15 ("do fix 2 now"). Portal-only. The server-side
fix is `docs/specs/admin-event-loop.md` (draft).

## 1. Problem & outcome

On shield.votal.ai the admin server answers requests one at a time (14
concurrent `GET /v1/tenant/me` take 4 s; one takes 0.3 s). The Overview sends
its reads at sign-in alongside the portal's others, so every card waits for
the whole queue: 4 to 5 s on a quiet server, up to 29 s with other requests
queued.

Since the server answers in arrival order, what the page asks for first is
shown first. Outcome, measured with a stub server that answers one request at
a time (300 ms each, devices 1.4 s, exception counts 1 s):

| Milestone | Before | After |
|---|---|---|
| Needs attention grid | 7.2 s | 3.6 s |
| Numbers row | 4.3 s | 3.9 s |
| All seven attention tiles | 7.2 s | 7.5 s |
| Blocks chart (lower on the page) | 4.3 s | 7.9 s |
| Last request answered | 9.7 s (24 requests) | 8.4 s (22 requests) |

The lower cards arrive later by design; the top of the page arrives in half
the time.

Non-goals: making the server faster (the companion spec), fewer reads on other
pages.

## 2. Plane & latency contract

Admin plane, `static/tenant.html` only. Off hot path, no guarded-traffic
impact.

## 3. Data model

None.

## 4. API / interface

No endpoint changes. The page reads the same endpoints in a different order:

1. **Findings first** (`renderOverview` calls `loadOverviewFindings` before
   `loadOverviewAnalytics`): posture, governance agents, unowned agents, drift.
   The grid renders when these four answer, with "checking AI inventory and
   devices" in its header.
2. **Numbers:** all-traffic telemetry, usage, then exception counts (the slow
   one, asked last). Each number fills in when its own read answers.
3. **Then** AI inventory and devices (their two tiles and the AI in use and
   Endpoints cards), and blocked rows (chart, What blocked, Recent blocks).

Duplicate reads at sign-in are shared: `apiGetShared(path)` returns the
in-flight promise to a second caller of the same GET. The Overview, the Usage
page loader and the Exceptions badge each read `/usage` or
`/exceptions/counts` at sign-in; now one request each. Only in-flight
requests are shared: a later call asks again, so nothing is served stale.

## 5. Security & backward compatibility

No behaviour change beyond order and timing. "Nothing needs attention" is
never shown while the inventory and device checks are still out.

## 6. Packaging & deploy

Ships with the next admin image. No dependency, no Dockerfile change.

## 7. Failure modes & edge cases

| Case | Behaviour |
|---|---|
| A phase 1 read fails | Its tile or number shows `--`, as before; phase 2 still runs |
| Range changed while a phase is out | The load counter drops the stale phase (both loaders check after each phase) |
| Refresh while loading | Same counter; the newest load wins |
| Shared GET fails | Every caller gets the same error, as each would have alone |

## 8. Test plan

`tests/test_tenant_overview.py`: findings asked before analytics; core checks
before inventory and devices; numbers before blocked rows, exception counts
asked last, partial numbers render (node); no all-clear while checks are out;
two stale-load guards per loader; the shared GET dedupes concurrent calls and
not later ones (node); sign-in callers use it. Full suite in a clean venv.
