# Spec: tell people when an AI agent is detected (email, Slack, webhook)

Status: APPROVED 2026-12-18 with the recommended defaults (watch mode too; proof,
Likely AI agent and fleet on, Needs review off; 5 minute digest; email through
Resend, SMTP later). Task 1 built.
Builds on: `docs/specs/agent-impersonation-defense.md` (5.3, webhook events),
`docs/specs/agent-detection-proof-enforcement.md` (proof, `agent_detection.indicator`).

## 1. Problem & outcome

**Problem.** Today a security team learns that an AI agent hit their site only
by opening the Agent detection page. The events Shield does send
(`agent_fleet.indicators`, `agent_fleet.ended`, `agent_detection.indicator`)
are enforcement events:

- they go out only when an indicator type is in **enforce** mode and nothing is
  paused (`worker._webhook`), so a tenant in watch mode, which is every tenant
  starting out, hears nothing;
- they describe published indicators, not detections: a Likely AI agent
  session with no tag cookie, or a Needs review session, never raises one;
- there is no Slack or email path. The Webhooks page suggests
  `https://hooks.slack.com/...`, but `dispatch_event` posts Shield's envelope
  (`event_type`, `payload`) and Slack incoming webhooks reject a body without
  `text` or `blocks`, so that delivery fails today.

**Outcome.** A tenant admin turns on notifications on the Agent detection page,
picks what to be told about, and where:

| Trigger | Default when turned on |
|---|---|
| Caught by proof: a planted decoy code or key, or a hidden trap code (`worker.proven`) | on |
| A session became **Likely AI agent** (`band` entered `clear_agent`) | on |
| A new **fleet** was found (several sessions, one controller) | on |
| A session became **Needs review** (`grey`) | off |
| Self-declared agents (GPTBot, ClaudeBot and so on: `verdict.declared`) | off, and never on its own: only as a filter on the triggers above |

| Channel | How |
|---|---|
| **Web API** | The existing tenant webhooks, subscribed to a new event `agent_detection.detected`: signed with HMAC (`X-Shield-Signature`) and fanned out to the tenant's SIEM, like every other event |
| **Slack** | A Slack incoming webhook URL, posted as Slack `text` + `blocks` |
| **Email** | Up to 10 addresses, sent through the existing Resend helper (`core/email_resend.py`) |

Notifications fire in **watch mode too**: they are about detection, not
enforcement, and they never change what is published or enforced.

Many detections in a short time become **one digest** per channel, never one
message per session: the first detection after a quiet spell goes out within
one worker cycle (30 s); later ones inside the digest window (default 5 min)
are folded into the next message, which lists up to 10 and counts the rest.

**Non-goals.**
- Changing the enforcement events above, their gating, or the feed.
- Fixing Slack for the *other* webhook events (generic webhooks keep Shield's
  envelope). Follow-up, see the end.
- Per-user notification preferences, PagerDuty/Teams formats, SMS.
- A notification for every beacon or page view; one session notifies once.

## 2. Plane & latency contract

- **agd-worker** (CPU, `python -m core.agent_detection.worker`, its own Railway
  service): decides what to notify and delivers it. It already scores sessions
  in batches every 30 s; the notifier runs after a batch is saved and
  published.
- **Admin plane** (`admin_app.py` via `api/routes_agent_detection.py`): settings
  read/write, a "send a test" button, the portal card.
- **Collector and data plane: untouched.** Nothing is added to `/guardrails/*`,
  `cap/mint`, `tools/call`, or the collector's beacon path. **Off the hot path.**
- Worker budget: delivery runs once per tenant per cycle, all channels at
  once. Slack and email are each capped at 10 s (Slack's request itself at
  5 s), with **no in-cycle retry sleep**: a failed channel is retried on the
  next cycle, at most 3 attempts. Webhooks are handed to the existing
  dispatcher (signing, SIEM fan-out, its own retries) on a background thread,
  so a failing endpoint never holds the cycle. A tenant's delivery adds at
  most ~10 s to its cycle and never blocks scoring: the cursor is saved
  before the notifier runs.

## 3. Data model (Redis, tenant-scoped, via `indicators.get_json/set_json` naming)

| Key | Shape | TTL | Purpose |
|---|---|---|---|
| `agd:{t}:notify` | JSON settings (below) | none | What and where |
| `agd:{t}:ntf:{shs}` | rank of the strongest trigger sent (grey 1, Likely AI agent 2, proof 3) | 24 h | A session notifies once a day, again only if the news gets stronger (Likely AI agent, then caught by proof) |
| `agd:{t}:ntf:fleet:{fleet_id}` | `"1"` SET NX | 24 h | A fleet notifies once |
| `agd:{t}:notify_queue` | LIST of item JSON, LTRIM to 200 | 1 day | Detections waiting for the next digest |
| `agd:{t}:notify_count` | counter (INCR), reset on send | 1 day | Exact number of detections in the window, even past the queue cap |
| `agd:{t}:notify_state` | JSON `{"last_sent": ts, "channels": {name: {"ok_at", "error", "error_at", "attempts"}}}` | none | Digest timing and the status the portal shows |

Settings (`agd:{t}:notify`):

```json
{
  "enabled": false,
  "triggers": {"proven": true, "clear_agent": true, "fleet": true, "grey": false},
  "include_declared": false,
  "digest_s": 300,
  "channels": {
    "webhook": true,
    "slack": {"url": "<secret>", "enabled": true},
    "email": {"to": ["secops@example.com"], "enabled": true}
  },
  "updated_by": "...", "updated_at": 0
}
```

- `digest_s` 60 to 3600.
- `email.to`: at most 10, each a syntactically valid address, lowercased, deduplicated.
- `slack.url` must be `https://hooks.slack.com/services/...` exactly (host
  match, no other host, no redirects followed). It is a secret: the API never
  returns it, only `"slack": {"set": true, "hint": "...XYZ1"}`.

Queue item (what any channel can say; **never an IP address, a cookie, a
signature or the raw User-Agent**):

```json
{"kind": "session|fleet", "id": "<shs or fleet id>", "short": "f30895d343",
 "trigger": "proven|clear_agent|grey|fleet", "label": "Likely AI agent",
 "score": 0.9, "why": ["Used a planted decoy code", "..."], "pages": ["/login", "..."],
 "first": 0, "last": 0, "fleet_id": "...", "size": 3, "declared": null}
```

`why` is the plain-language findings the Detections page already shows
(`scoring.findings_of` / `reasons`, top 3); `pages` is up to 3 paths.

## 4. API / interface

Admin plane, mounted in `api/routes_agent_detection.py`, same tenant auth and
`_audit` as `/v1/agent-detection/enforcement`:

- `GET /v1/agent-detection/notifications` returns settings (Slack URL masked),
  `notify_state` channel status, and `email_ready`: whether the deployment has
  `RESEND_API_KEY` and a sender, so the portal can say "email is not set up on
  this server" instead of failing quietly.
- `PUT /v1/agent-detection/notifications` partial update. A missing
  `slack.url` keeps the stored one; `"url": ""` removes it. 400 with a plain
  message for a bad URL, more than 10 addresses, or `digest_s` out of range.
  Audited as `agent_detection.notifications.update` (fields changed, never the
  URL).
- `POST /v1/agent-detection/notifications/test` with `{"channel": "slack|email|webhook"}`:
  sends one sample message marked "Test" right away from the admin plane, and
  returns `{"ok": bool, "error": "..."}`. Rate limit: 5 per tenant per minute.

Webhook event `agent_detection.detected` (added to `VALID_EVENTS` in
`api/routes_webhooks.py`), envelope as today:

```json
{"event_type": "agent_detection.detected", "tenant_id": "...", "timestamp": 0,
 "payload": {"count": 14, "shown": 10, "window_s": 300,
             "items": [ <queue items> ],
             "portal": "<portal base>/tenant#page/agent-detection"}}
```

Slack: a header line ("3 AI agents detected on your sites, 1 caught by
proof"), one section per item (label, why, pages, short id), "and 4 more",
and a button to the Detections page.

Email: subject `AI agent detected: 3 sessions (1 caught by proof)`; plain text
and simple HTML, the same lines, a link to the portal. No tracking pixels or
tracked links (as `email_resend.py` already does).

Portal (`static/tenant.html`, Agent detection page): a "Notifications" card
with the on/off switch, trigger checkboxes, digest window, the three channels,
"Send test" per channel, and the last delivery status or error per channel.

## 5. Security & backward compatibility

- **Off by default** (`enabled: false`). Nothing changes for any tenant until
  an admin turns it on. A new event type is opt-in by webhook subscription.
- **Kill switch:** `SHIELD_AGD_NOTIFY=off` on agd-worker stops all delivery
  (queue still fills and expires); on the admin plane it hides the card and
  returns 404 from the routes.
- **No new egress to arbitrary hosts:** Slack is pinned to `hooks.slack.com`;
  email only goes to Resend; webhooks reuse `validate_outbound_url` (SSRF
  guard, DNS checked at send time).
- **Privacy:** no addresses, cookies, signatures or UA in any message, even
  when `events_include_ip` is on (that setting stays scoped to
  `agent_detection.indicator`). Session ids are the 24-hex `_shs` hash (shown
  truncated to 10).
- **Email abuse:** recipients are set only by a tenant admin, capped at 10,
  and the digest caps volume at one email per `digest_s` per tenant.
- Existing enforcement events, feed and modes: unchanged.

## 6. Packaging & deploy

- New module `core/agent_detection/notify.py`. `Dockerfile.admin` already
  copies `core/agent_detection/` as a directory, plus `core/email_resend.py`,
  `core/webhook_dispatcher.py` and `core/url_safety.py`, so **no Dockerfile
  change**. `tests/test_admin_dockerfile_imports.py` guards it.
- **No new dependencies** (httpx is already required).
- Env (agd-worker): `RESEND_API_KEY` and a sender. Sender is
  `SHIELD_ALERTS_FROM`, falling back to `SHIELD_SIGNUP_FROM`. To be set on the
  Railway agd-worker service (secret piped from the admin service, never
  printed). `SHIELD_PORTAL_BASE_URL`, else `SHIELD_PUBLIC_URL`, for the portal
  link (omitted when neither is set). `core/email_resend.send` gains an
  optional `sender` argument (existing callers unchanged).
  `SHIELD_AGD_NOTIFY` kill switch on both.
- Images: admin and agd-worker auto-deploy from main on Railway. On-prem
  bundle: works with webhook/Slack; email needs a Resend key or is reported as
  not set up (follow-up for SMTP).

## 7. Failure modes & edge cases

| Case | Behaviour |
|---|---|
| Redis down | Worker already fails the tenant cycle; nothing queued, nothing sent. Fail open (no notification), never blocks scoring |
| Burst (a scan with 500 sessions) | One digest per channel per window, 10 listed, rest counted; queue capped at 200; `notify_count` keeps the total exact |
| Session flips grey -> agent -> grey | Notifies once per 24 h per strength (`ntf:{shs}`); two entries for one session in one window become one, at its strongest |
| Same session proven and Likely AI agent | One item, trigger `proven` |
| Proven session that is also in a new fleet | Session item plus the fleet item, in the same digest |
| Slack returns 4xx (URL revoked) | Status shows the error; after 3 attempts the items are dropped from that channel and the error stays until a successful send or a new URL |
| Resend not configured | Email channel is skipped, status "email is not set up on this server"; other channels still send |
| One channel slow | 10 s cap; others unaffected (gathered concurrently) |
| Tenant paused enforcement | Notifications still go (they are not enforcement) |
| Self-declared agent | Skipped unless `include_declared` |
| Two worker replicas | The worker already holds the per-tenant lock (`store.lock`); the notifier runs inside it, so one digest |
| Settings changed mid-window | Read once per cycle; turning off clears the queue |
| Huge `why`/pages | Truncated (3 reasons x 200 chars, 3 paths x 120 chars) |
| Memory store (no Redis, tests) | Same code over `indicators._mem` |

## 8. Test plan (Definition of Done)

Unit (`tests/test_agd_notify.py`), with a fake clock and fake senders:
- off by default: detections queue nothing and send nothing;
- each trigger on/off; declared filter; proven beats clear_agent for one session;
- once per session per 24 h unless stronger; once per fleet;
- digest: first goes out on the next flush, the rest wait `digest_s`, 10 shown + count;
- queue cap 200; turning off clears the queue;
- payloads never contain an IP, cookie, signature or UA (assert on all three
  channel bodies, with `events_include_ip` on);
- Slack URL validation (host, scheme, path), masked on GET, kept on partial PUT, removed with `""`;
- email list validation (10 max, dedupe, lowercase);
- a failing channel does not stop the others; 3 attempts then drop; status recorded;
- `SHIELD_AGD_NOTIFY=off` stops delivery and hides routes;
- fires in monitor mode and while paused.

Routes: GET/PUT/test with tenant auth, audit entry without the URL, test rate limit.
Regression: `agent_detection.detected` in `VALID_EVENTS`;
`test_admin_dockerfile_imports.py` green. Full suite green in a clean venv;
CI `pytest` passes.

Live check (task 4): on sast (tenant bankco) in watch mode, one proof run with
the existing lab script; a digest arrives on a test Slack channel, a test
inbox, and a webhook.site-style receiver the user picks; nothing in them
names an address.

## 9. Tasks (one PR each, in order)

1. **Notifier core, inert** : `core/agent_detection/notify.py`: settings
   load/validate, queue, once-per-session, digest, the three formatters, the
   senders (webhook via `dispatch_event`, Slack via httpx, email via
   `email_resend.send`), status. Unit tests. Not called by anything yet.
2. **Worker wiring** : `process_tenant` collects band changes, proof and new
   fleets into the queue; flush at the end of the tenant cycle. Add
   `agent_detection.detected` to `VALID_EVENTS`. Tests.
3. **Admin routes + portal card** : GET/PUT/test routes, audit, the
   Notifications card on the Agent detection page with test buttons and
   status. Docs section in `docs/agent-detection-integration.md`.
4. **Rollout + live check** : set `RESEND_API_KEY`/sender and
   `SHIELD_PUBLIC_URL` on agd-worker (piped, unseen); bankco turns it on with
   the channels the user picks; one proof run; confirm all three arrive.

## Decisions (approved 2026-12-18: all four as recommended)

1. Fire in watch mode too (recommended), or only when something is enforced?
2. Default triggers above (proof, Likely AI agent, fleet on; Needs review off)?
3. Digest window default 5 minutes?
4. Email through Resend only for now (SMTP for on-prem as a follow-up)?

## Follow-ups (not in this spec)

- A Slack format for all webhook events (detect `hooks.slack.com` in the
  generic webhook and send `text`), since the Webhooks page already suggests it.
- SMTP sender for on-prem installs without Resend.
- Microsoft Teams and PagerDuty formats.
