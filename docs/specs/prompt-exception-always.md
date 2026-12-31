# Spec: "Approve always" for exception requests, and exception requests from desktop apps

Status: APPROVED 2026-12-05. Clarified by the user the same day: an approved
prompt must pass every time in future, not once, so the portal defaults to
Approve always, this prompt, until revoked.
Builds on: `docs/specs/prompt-exception-requests.md` (one-time exceptions),
`docs/specs/device-remote-model.md` (the agent asks Shield about prompts).

## 1. Problem & outcome

Two gaps, both reported by Siddhesh:

1. **Desktop apps cannot ask for an exception.** A prompt that the device agent
   blocks (ChatGPT desktop, Claude desktop, Copilot, Codex) shows a block
   message or a notification and nothing else. The browser extension has a
   "Request exception" form; the agent has none. It also could not have one:
   a device key may not call `/v1/shield/exceptions` (`core/dlp/devices.py`
   `DEVICE_PATHS`).
2. **An approval is for one prompt, once.** The portal offers "Approve once"
   and a "policy was wrong" checkbox. When a person needs to send the same kind
   of content every day (a finance analyst summarising account statements in
   ChatGPT Enterprise), the admin must approve every request, or turn the
   policy off for everyone.

Outcome:

- In the portal, next to **Approve once**, an approver can choose **Approve
  always**, which creates a *standing exception* scoped to:
  - **this prompt**: the same text, from this person, to this AI app; or
  - **this policy**: anything the same policy blocks, from this person, to this
    AI app.
  It lasts 30, 90 or 365 days or until revoked (default: until revoked;
  default scope: this prompt), and is listed on
  the Exception Requests page with its use count and a **Revoke** button.
- A person using a desktop app behind the device agent can open a local page,
  see their recent blocked prompts, and ask for an exception with a reason.
  When it is approved (once or always), they send the prompt again and it goes
  through.

Success: Siddhesh approves a request "always, this policy", and the same person
sends different prompts that the policy blocks to the same AI app; each passes,
and each response names the standing exception that allowed it. Another person,
another AI app, or another policy still blocks.

**Non-goals**

- Exceptions for a whole team, fleet or the tenant. The way to do that is to
  change the policy or use policy scopes.
- A "Request exception" form for uploads in the browser extension (needs an
  extension release; a follow-up). Its uploads are still covered by a standing
  exception once one exists, and any client can call the file request API.
- Blocks the agent decides locally from its bundle (keyword lists, detectors).
  Those never reach Shield; the agent's "justify" action covers them. Only
  blocks that Shield decided on `/guardrails/input` can be appealed.
- Clickable notifications. macOS `osascript` notifications and the Windows
  `WTSSendMessage` dialog cannot open a link; the notification names the
  address instead.
- A second-opinion model (task 6 of the earlier spec). Unchanged.

## 1a. File uploads (added 2026-12-05 at the user's request)

"Same for file uploads": a blocked upload can be requested, and once approved
every time, the same file passes every time for that person and AI app.

- A file's identity is the SHA-256 of its bytes (what `/guardrails/file`
  already records for device uploads). Scope "prompt" means "this file" for a
  file request; scope "policy" means anything that policy blocks, in prompts or
  files, for that person and AI app.
- `/guardrails/file` gets the same three steps as `/guardrails/input`, blocks
  only: remember what blocked the file (keyed by the file hash), honour a
  one-time grant in `X-Shield-Exception-Grant`, and apply a standing exception.
- `POST /v1/shield/exceptions/file` (data plane, multipart: `file`, `reason`,
  `destination`) creates a request for a blocked upload. Shield hashes the
  bytes, uses the remembered block (or screens the file again), and stores the
  file name, size and the first 4,000 characters of the extracted text for the
  reviewer. The bytes are not kept. Same limits, settings and identity rules as
  prompt requests; a device key may call it.
- Request records gain `kind: "prompt" | "file"`, and for files `file_name`
  and `file_size`; `prompt` holds the extracted text, `prompt_sha256` the file
  hash. The portal shows "File: name (size)" for these.
- The device agent keeps the bytes of an upload Shield blocked (in memory, one
  hour, at most 5 files and 20 MB) so the person can request it from the same
  local pages.
- Guard path cost is the same as for prompts: nothing on a pass; on a block,
  the cached settings and rules.

## 2. Plane & latency contract

| Part | Plane |
|---|---|
| Standing exception store, approve-always, list and revoke routes | both (`api/routes_exception_review.py` is mounted on both) |
| Applying a standing exception on `/guardrails/input` | data |
| Device keys asking and polling (`/v1/shield/exceptions`) | data |
| Portal | admin (`static/tenant.html`) |
| Desktop request page, grant on resend | device agent package |

**Touches the guard path: yes, `/guardrails/input`, blocked verdicts only.**

- A verdict that is not a block does no new work. That is nearly every request.
- A block for a tenant with exception requests off: one settings read, cached
  per process for 15 s, so at most one store read per tenant per worker every
  15 s.
- A block for a tenant with requests on: only the blocked person's standing
  exceptions, read once (one `HGETALL` of that person's hash, at most 500
  entries) and cached per process for 15 s, then matched in memory (AI app,
  guardrails). Budget: under 1 ms on a cache hit; one store round trip on a
  miss, at most once per person per worker every 15 s. The tenant's total does
  not change what a block reads.
- The use counter is written in the background; the response does not wait.
- `cap/mint` and `tools/call` are untouched.

Revoking takes effect at once on the worker that served the revoke, and within
15 s everywhere else. This is stated on the portal's Revoke button.

## 3. Data model

New keys (tenant always from the authenticated key):

```
prompt_exc_allow:{tenant}       HASH rule_id -> rule JSON
prompt_exc_allow_use:{tenant}   HASH "{rule_id}|n" -> uses, "{rule_id}|at" -> last use (epoch s)
```

Rule:

```json
{
  "rule_id": "pxa_<20 hex>",
  "scope": "prompt" | "policy",
  "user_id": "alice@corp.com" | "device:dev_9f...",
  "destination": "chatgpt.com",
  "prompt_sha256": "<hex>",          // scope "prompt" only
  "guardrails": ["custom_policy_input"],
  "policy_ids": ["pol_123"],         // the blocking results' policy ids, may be empty
  "policy_names": ["Customer account data"],
  "created_at": 1765000000, "expires_at": 1772776000 | null,
  "approver": "user:siddhesh@corp.com", "reason": "Finance needs statement summaries",
  "request_id": "pex_..."
}
```

- At most 500 live rules per person (`409 too_many_rules`); no cap per tenant
  (decided 2026-12-05). Each rule is stored twice: in the tenant hash
  `prompt_exc_allow:{tenant}` (list and revoke) and in the person's hash
  `prompt_exc_allow_u:{tenant}:{user_hash}` (the guard path). The portal list is
  paged (100 a page). Expired rules are ignored when matching and removed when
  the list is read.
- No Redis TTL on the hash: each rule's own `expires_at` decides.
- With no Redis configured (dev and tests), the module's in-memory fallback is
  used, as `prompt_exceptions` does now.

Match (on a block, tenant setting `enabled` true): a rule matches when
`user_id` and `destination` are equal, it has not expired, and **every**
blocking result is covered by it: its guardrail is in `guardrails` and, when
the result names a `policy_id`, that id is in `policy_ids`. For scope "prompt",
the prompt's hash must also be equal. A blocking guardrail in the tenant's
`non_appealable` list is never covered. A violation the rule does not name still
blocks, the same as for one-time grants.

Existing request records gain `decision.always: {rule_id, scope, expires_at}`
when approved always.

## 4. API / interface

Tenant side (both planes, `X-API-Key` tenant key or portal session, same
permission as approving today: `require_registry_write`):

- `POST /v1/tenant/me/exceptions/{request_id}/approve` body gains an optional
  `"always": {"scope": "prompt"|"policy", "days": 30|90|365|null}`. With
  `always`, `reason` is required (at least 3 characters). The request becomes
  `approved` (the requester still gets a grant, so the browser extension needs
  no change) and the rule is created. `400` for a bad scope or days, `409
  too_many_rules`, `403 self_approval` as today.
- `GET /v1/tenant/me/exceptions/allow-rules?user=&destination=` returns
  `{"rules": [... with uses, last_used_at], "total": n}`, newest first.
- `DELETE /v1/tenant/me/exceptions/allow-rules/{rule_id}` returns `204`; `404`
  when there is no such rule. Audit action `prompt_exception_rule_revoked`.
- Creating one writes audit action `prompt_exception_rule_created`.

Data plane:

- `/guardrails/input`: a block released by a rule is returned like a granted
  one (`core/prompt_exceptions.release`), with
  `"exception": {"rule_id", "scope", "waived", "approver"}`. The failed results
  stay in the response, marked `exception_granted: true`, so Telemetry records
  what was waived.
- `POST /v1/shield/exceptions` and `GET /v1/shield/exceptions/{id}` accept a
  device key. For a device key the person asking is `device:{device_id}` taken
  from the verified key (`caller_device`), never from a header, and the
  device's enrolled hostname is stored on the request for the reviewer. A
  revoked key gets `401`. The same identity is used when `/guardrails/input`
  remembers a block and matches rules for a device-key call.
- The policy a device syncs (`core/dlp/device_policy.py`) gains
  `exception_requests: true|false`, the tenant's setting, so the agent offers
  the form only where the request can be made.

Device agent (`127.0.0.1:47823`, the loopback API that already serves
`/justify/{token}`):

- `GET /blocked`: the prompts Shield blocked on this laptop in the last hour
  (at most 20): time, AI app, policy name, request status, and a link to each.
  No prompt text on this page.
- `GET /exception/{token}`: one block: AI app, policy, the first 300
  characters of the prompt, and a reason box. Says the prompt is sent to the
  person's administrator for review. `POST` sends the request to Shield and
  shows its status. Same protections as the justify page: one-time token in the
  path, Host check, no framing, POST only from its own origin.
- The block message the agent returns for a Shield-decided prompt block adds
  "Ask for an exception at http://127.0.0.1:47823/exception/{token}", for apps
  that show it. The notification adds "To ask for an exception, open
  127.0.0.1:47823/blocked".
- While the laptop has pending requests, the agent asks Shield for their status
  every 30 s. When one is approved it keeps the grant (in memory, until the
  grant expires), and the next time that prompt goes to that AI app it skips its
  10-minute verdict cache and sends `X-Shield-Exception-Grant`. On any approval
  it clears its Shield verdict cache, so an "always" rule applies at once
  rather than after the cached block expires.

## 5. Security & backward compatibility

- Opt-in: nothing changes until an admin chooses **Approve always**, or for
  desktop apps until the tenant's existing "Let users request exceptions"
  setting is on. Turning that setting off suspends every standing exception
  (they are kept, not applied).
- No new env flag: the feature is off unless the tenant setting is on and an
  admin creates a rule. Existing one-time behavior is unchanged.
- A standing exception is bound to one person and one AI app. It never covers a
  guardrail that did not block the original request (scope "prompt"), or a
  policy other than the original one (scope "policy"), or a non-appealable
  guardrail.
- An exception, standing or one-time, is applied only to a verdict that holds
  every check. The checks stop at the first block, so when an exception would
  release it the remaining checks run first. This costs model calls only for
  messages an exception covers.
- Identity: for the browser extension the person is the `X-Agent-Key` value
  sent with the tenant key, as for one-time requests today. Anyone holding the
  tenant key could send another person's id; that is the same trust as today's
  requests and is stated on the portal page. For the device agent the identity
  comes from the device key, which a header cannot change.
- The person who asked cannot approve their own request (existing check).
- The desktop request page shows prompt text only behind its one-time link and
  only to the laptop it was typed on. The prompt goes to Shield only when the
  person submits the form, whatever the fleet's capture setting.
- Revocation is effective within 15 s (section 2).

## 6. Packaging & deploy

- Standing exceptions live in a new module, `core/prompt_exception_rules.py`.
  `api/routes_exception_review.py` imports it and admin_app mounts that router,
  so it is added to `Dockerfile.admin` (checked by
  `tests/test_admin_dockerfile_imports.py`).
- No new pip dependencies.
- Rollout: deploy both planes (Railway auto-deploys `main`), then release device
  agent 0.8.0 (`DEFAULT_AGENT_VERSION` pin, installer table, runbook section).
  The browser extension needs no change.

## 7. Failure modes & edge cases

- Store down while matching on the guard path: the block stands (fail closed),
  and the result carries `exception_error: "rule_check_failed"`.
- A rule whose user or destination no longer matches anything: harmless, shown
  with 0 uses; it expires on its date.
- Two admins approve the same request, one once and one always: the first
  decision stands (existing `decide`), the second gets `409 not_pending` and
  creates no rule.
- A policy renamed or edited after the rule: matching is by guardrail name and
  policy id, not name, so the rule keeps applying until revoked.
- A policy deleted and recreated: new id, the rule no longer matches.
- A model-judged policy that blocks, then passes: nothing to release; the rule
  is not counted.
- Agent: Shield unreachable when submitting: the page says so and keeps the
  form. Agent restarted: pending requests and grants held in memory are lost;
  an "always" rule still applies because Shield matches it. A one-time
  approval can be collected again by asking again (Shield returns the existing
  request).
- Agent on a tenant with requests off: no link, no notification text, `/blocked`
  says exception requests are not enabled.
- Prompt longer than Shield accepts (200,000 characters): the page says it is
  too long to request.

## 8. Test plan (Definition of Done)

- Rules: create from an approval (both scopes, each duration), list, revoke,
  500-per-person cap (none per tenant), paged list, expiry ignored and pruned, self-approval refused, `409` on a second
  decision with no rule created.
- Guard path: a block released by a "policy" rule for a different prompt; a
  "prompt" rule does not release a different prompt; another person, another AI
  app, another policy id, an extra guardrail, a non-appealable guardrail, the
  tenant setting off: each still blocks. A pass verdict reads nothing (the store
  is not called). The rules cache is read once in 15 s; a revoke on the same
  worker applies at once. Store error: block stands with `rule_check_failed`.
- Device keys: may ask and poll; the user is `device:{id}` from the key even
  with a different `X-Device-Id`; revoked key gets `401`; still refused on every
  other tenant route.
- Policy sync carries `exception_requests`.
- Agent: block message link and notification text only when Shield decided and
  requests are on; `/blocked` has no prompt text; the request page's Host,
  framing and Origin checks; the submit, poll, grant-on-resend loop against an
  in-process Shield; verdict cache cleared on approval; an "always" approval
  releases a second, different prompt (policy scope).
- Portal: Approve always controls send the right body; the Standing exceptions
  list renders and revokes (checked in the browser).
- `tests/test_admin_dockerfile_imports.py` passes with the new module.
- Full suite green in a clean venv; CI `pytest` gate passes.

## 9. Tasks (one commit each, one PR)

1. **Server: standing exceptions.** `core/prompt_exception_rules.py`, approve
   with `always`, list and revoke routes, matching on `/guardrails/input` with
   the 15 s caches, Telemetry marking, Dockerfile.admin, tests.
2. **Portal.** Approve always (scope, duration, required reason) beside
   Approve once; Standing exceptions list with uses, last used and Revoke.
3. **Server: device keys may ask.** `DEVICE_PATHS` for the two exception
   routes, identity from the key, hostname on the request, `exception_requests`
   in the synced policy, tests.
5. **Server: file uploads.** Remember, grant and standing exception on
   `/guardrails/file`; `POST /v1/shield/exceptions/file`; request `kind`, file
   name and size; portal shows files; tests.
4. **Device agent 0.8.0.** Remember Shield blocks, `/blocked` and
   `/exception/{token}` pages, block message and notification text, submit and
   poll, grant on resend, cache clearing; version, kits pin, installer table,
   runbook. Includes blocked uploads (task 5 lands before this one).
