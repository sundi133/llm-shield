# Spec: Exception requests for redacted values

Status: APPROVED 2026-12-15. Defaults as recommended in §9: portal default
"these values, every time"; no self-service keep.
Builds on: `docs/specs/prompt-exception-requests.md` (requests, review, grants),
`docs/specs/prompt-exception-always.md` (standing exceptions, device requests),
`docs/specs/device-agent-sign-in.md` (agent redaction).

## 1. Problem & outcome

**Reported 2026-12-15.** A user saved a Claude routine on a Mac running the
device agent. The routine's prompt listed the team's email addresses. The
agent's email redact rule replaced each address with
`<email redacted by Shield>`, so Claude stored the masked text and every run
since emails only the user. The user saw nothing at save time, and there was no
way to ask for the addresses to be kept.

Exception requests exist only for **blocks**:

- **The device agent redacts locally.** It uses its bundle's redact rules and
  built-in detectors (`icap/rules.py:237` `redact`, called from
  `engine.py:431`). Shield only ever receives the already-masked text, so the
  server has nothing to remember or re-check.
- **Redactions can't be appealed, on the agent or on the server:**
  - `exceptions.note_block` runs only when Shield's answer is block
    (`engine.py:543, 596`), and `notify.wants()` returns False for anything
    but block (`notify.py:65`). A desktop app user gets no notice at all.
  - `blocking_results()` (`core/prompt_exceptions.py:118`) keeps only block
    and pending_confirmation. So `POST /v1/shield/exceptions` answers 409
    `not_blocked`, and standing rules never match
    (`core/prompt_exception_rules.py:291`).
- **The extension only shows a banner.** With the agent, it shows "Sensitive
  values were replaced" (`content.js` `guard()`, 464-470), with no Request
  exception button.

**Outcome:** when the agent masks values in a prompt, the person can ask to
keep specific values. An admin approves in Policy Exceptions:

- **once**, for the next send of the prompt;
- **this value, every time**, for this person and this AI app;
- **this rule, every time**, for this person and this AI app.

The agent then sends approved values unmasked and keeps masking everything
else.

**Observable success:**

1. With the feature on, the user from the report saves the routine. A desktop
   notification names the rule and the address
   `127.0.0.1:47823/redacted`.
2. That page lists the masked values. The user ticks the team addresses,
   gives a reason, and submits.
3. The admin sees the request with the rule, the AI app, the prompt as Shield
   received it (still masked), and the requested values. The admin approves
   "these values, every time".
4. Within 30 seconds the user saves the routine again, and Claude stores the
   real addresses. Any other email in a later prompt is still masked.

**Non-goals:**
- **Tenant-wide or team-wide carve-outs** (such as "never mask @votal.ai").
  That is a policy change: edit the redact rule's pattern. Standing exceptions
  stay per person, as in prompt-exception-always.
- **Server-side redaction.** `sensitive_identifiers` returns `redacted_text`,
  but no client applies it today: the agent ignores a server "redact", and the
  extension's Shield-direct path treats it as a pass. Fixing that is separate.
- **Uploaded files.** The agent never rewrites files; a match there blocks, and
  the file exception flow already covers that.
- **URL redaction.** That already becomes a block (`capture.py:233-253`), which
  the existing flow covers.
- **Self-service keep without an admin.** This is a later option (see §9
  decision 2), not built here.

## 2. Plane & latency contract

| Part | Plane | Guard path? |
|---|---|---|
| Create request (`POST /v1/shield/exceptions/redaction`) | data | No: `/v1/shield/exceptions/*`, not `/guardrails/*` |
| Poll own request (existing `GET /v1/shield/exceptions/{id}`) | data | No |
| Fetch own allows (`GET /v1/shield/exceptions/redaction-allows`) | data | No |
| Review, approve, deny, revoke (existing review routes, extended) | both | No |
| Portal (Policy Exceptions page) | admin | No |
| Keeping allowed values | device agent, on the laptop | No server call |

**Off the hot path, no guarded-traffic impact.**

- `/guardrails/input`, `/guardrails/file`, `cap/mint` and `tools/call` are not
  changed.
- On the laptop, the check is a set lookup inside the existing `redact()`
  loop, on matches only (rule matches and detector matches). There is a
  per-match cost and no network call. It stays inside the existing 0.25 s
  scan deadline.
- **Server load:** each agent fetches its allows every 15 minutes, and every
  30 seconds only while one of its redaction requests is pending. That is one
  small Redis read per fetch, answered with 304 when unchanged. At 10,000
  laptops it is about 11 requests per second on the data plane, off the guard
  path.

## 3. Data model

All keys are tenant-scoped. The tenant comes from the verified device key (or
the tenant key, for portal routes) and never from the request body.

- **Request record:** reuses `prompt_exc:{tenant}:{request_id}` and every
  existing index (`prompt_exc_st:*`, `prompt_exc_pol:*`, `prompt_exc_user:*`).
  The same `request_ttl_s` applies, and `max_pending_per_user` counts
  redaction and block requests together. New fields:
  - `kind`: `"redaction"`. An existing record without `kind` reads as
    `"block"`.
  - `redaction`:
    ```json
    {"rules": [{"rule_id": "email-mask", "kind": "rule|detector", "name": "Email addresses"}],
     "values": [{"rule_id": "email-mask", "value": "a@votal.ai", "preview": "a***@votal.ai",
                 "h": "<hex sha256>"}],
     "masked_prompt": "<first 2,000 chars of the text Shield received>"}
    ```
  - **Plaintext is removed after a decision.** When the request is approved,
    denied or expires, `value` is deleted, and `preview` and `h` stay. The
    admin needs the plaintext only to decide.
- **Salt:** `redact_allow_salt:{tenant}` holds 32 random bytes, hex. It is
  created with SETNX on first use, with no TTL.
  - `h = sha256(salt || rule_id || "\x00" || NFC(value).strip())`, as hex.
  - Without the salt, a hash of a guessable value (such as an email address)
    could be reversed by dictionary.
- **Standing allows, per person:** `redact_allow_u:{tenant}:{user_hash}`, a
  hash of allow_id to JSON:
  ```json
  {"id": "rxa_<16 hex>", "scope": "value|rule", "rule_ids": ["email-mask"],
   "destination": "claude.ai", "hashes": ["<hex>", "..."], "request_id": "pex_...",
   "approver": "...", "created_at": 0, "expires_at": 0}
  ```
  - `user_hash` is the same person key block exceptions use (from
    `pe.requester()`).
  - Hashes only, never plaintext. `hashes` is empty when the scope is `rule`.
  - Capped at 500 live allows per person, separate from the 500 standing
    prompt exceptions. Expired entries are pruned on write.
- **Tenant list for the portal:** `redact_allow:{tenant}`, a hash of allow_id
  to the same JSON, like `prompt_exc_allow:{tenant}`. It is listed and revoked
  from here, and merged into the paged Standing exceptions list.
- **Version per person:** `redact_allow_v:{tenant}:{user_hash}`, an integer
  that is incremented on every approve and revoke. It is the ETag for the
  device fetch.
- **Approve once:** no server state beyond the request. The approved request
  carries the value hashes. The agent keeps a once-allow in memory for
  `grant_ttl_s` and drops it after the first send to that destination that
  contains all its values.
- **Request identity:** `prompt_sha256` of a redaction request is
  `sha256(destination, sorted value hashes)`, so "the same request is already
  pending" reuses `find_pending`. `blocked_by` names guardrail `device_redact`
  with each rule as the policy, so the queue's per-policy index, counters and
  webhooks work unchanged.
- **Settings:** a new block in the existing `prompt_exc_settings:{tenant}`:
  ```json
  "redactions": {"enabled": false, "notify": true, "non_appealable_rules": []}
  ```
  A settings PUT without `redactions` keeps the stored block, so a portal that
  predates it cannot switch the feature off by saving. The DLP bundle gains
  `redaction_requests: {enabled, notify, non_appealable_rules}` only when on,
  next to the existing `exception_requests`.

## 4. API / interface

Data plane, device key. Both routes are added to `DEVICE_PATHS`
(`core/dlp/devices.py:56`).

**`POST /v1/shield/exceptions/redaction`** (also accepts a tenant key, for
symmetry with `/v1/shield/exceptions`):

```json
{"destination": "claude.ai",
 "masked_prompt": "...",
 "values": [{"rule_id": "email-mask", "value": "a@votal.ai"}],
 "reason": "team list for my briefing routine"}
```
- **201** `{"id": "pex_...", "status": "pending"}`.
- **404** `disabled`: `redactions.enabled` is off.
- **422:**
  - 0 values, or more than 20;
  - a value longer than 512 characters;
  - a `rule_id` that is not a redact rule or redact detector in the tenant's
    current bundle;
  - a reason longer than 500 characters.
- **403** `not_appealable`: a rule is in `non_appealable_rules`.
- **429:** over `max_pending_per_user`.
- **200** with the existing id: an identical pending request (same person,
  destination and value hashes) is reused instead of creating a second.
- **What the server can't check, and why that's acceptable:** Shield never saw
  the unmasked text, so it can't prove the value was in a prompt. The agent is
  trusted to report what it masked, which is the same trust it already has to
  redact at all. An admin approves the values they can see.

**`GET /v1/shield/exceptions/redaction-allows`**, with `If-None-Match: <version>`:

```json
{"version": 7, "salt": "<hex>",
 "allows": [{"id": "rxa_...", "scope": "value", "rule_id": "email-mask",
             "destination": "claude.ai", "hashes": ["..."], "expires_at": 0}]}
```
- Returns 304 when the version matches.
- Returns only this person's live allows.

**Existing routes, extended:**
- **`GET /v1/shield/exceptions/{id}`** (the device polls its own request):
  - adds `kind`;
  - for an approved redaction request, adds `{"scope": "once|value|rule",
    "hashes": [...]}` so the agent can apply a once-allow or refetch.
- **`POST /v1/tenant/me/exceptions/{id}/approve`** (both planes): for a
  redaction request, `always.scope` accepts `once`, `value` or `rule`, plus
  the existing `days`. The response has the allow id. Approving writes the
  allow, increments the version, and removes the plaintext values.
- **`GET /v1/tenant/me/exceptions`** and the counts route:
  - accept `kind=redaction|block`;
  - list rows carry `kind` and the value previews, never the values;
  - the detail route returns the values while the request is pending.
- **Standing exceptions list and revoke:**
  - `GET /v1/tenant/me/exceptions/allow-rules` adds the redaction allows,
    marked `kind: "redaction"`, merged in paged order;
  - `DELETE /v1/tenant/me/exceptions/allow-rules/{id}` with an `rxa_` id
    revokes that allow and increments the version.

**Agent, loopback** (`local_api.py`):
- `GET /redacted`: the person's recent redactions. It is kept for 1 hour, up
  to 20 entries, in memory only, like `/blocked`.
- `GET /redacted/{token}`: one redaction's masked values, as checkboxes, plus
  a reason box.
- `POST /redacted/{token}`: the page's form (ticked values and a reason),
  accepted only from the page's own origin, like `/exception/{token}`.
- The page shows the person their own values. They never leave the laptop
  unless the person submits the form.

**Extension** (`examples/browser-extension`): the "Sensitive values were
replaced" banner on the agent path gains **Request exception**. It opens the
agent's `/redacted/{token}`; the token arrives in `Decision.public()` as
`exception_token`.

## 5. Security & backward compatibility

**Off by default.**
- When `redactions.enabled` is false (the default), the agent behaves exactly
  as it does today: no notification, no page, no allows fetch.
- Turning it on is a per-tenant setting in Policy Exceptions > Settings.
- No escape-hatch env flag is needed because nothing changes by default.

**Authz:**
- A device key can create and poll only its own requests, and fetch only its
  own allows. The person comes from the verified key (`pe.requester()`), never
  from the body.
- Approve, deny and revoke need the tenant's portal session or tenant key,
  with the same checks as block exceptions. Self-approval stays blocked by the
  existing rule.

**What a malicious person could do:**
- Request any string as a value. An admin sees it and decides. Approving a
  value only unmasks that exact string for that person at that AI app.
- Not unmask other people's values. Allows are per person, and the hashes are
  salted per tenant.
- Not widen a `value` allow: it matches exact strings after NFC normalisation
  and stripping.

**Privacy:**
- The values (for example, colleagues' email addresses) go to the company's
  own Shield only when the person submits a request.
- They are deleted from the record at decision or expiry. Allows hold salted
  hashes only.
- Telemetry records that values were kept, how many, and which allow kept
  them, never the values.

**Backward compatibility:**
- Old agents ignore `redaction_requests` in the bundle.
- New agents with the setting off behave as before.
- Old portal builds list redaction requests as unknown rows. The portal and
  server ship in the same PR series, and the portal is task 3.

## 6. Packaging & deploy

**New modules:**
- `core/redaction_exceptions.py` (requests, allows, salt, hashing).
- Routes go into the existing `api/routes_exceptions.py` (data plane) and
  `api/routes_exception_review.py` (both planes).
- `admin_app.py` reaches the new core module through
  `routes_exception_review`, so `core/redaction_exceptions.py` **must be added
  to `Dockerfile.admin`**. `tests/test_admin_dockerfile_imports.py` enforces
  it.

**No new pip dependencies.** It uses `hashlib`, `secrets` and `unicodedata`.

**Agent 0.14.0:**
- `icap/rules.py` `redact()` takes an optional `keep(rule_id, value) -> bool`.
- New `votal_device_agent/redaction_allows.py`: fetch, cache and match.
- Changes to `exceptions.py` (`note_redaction`), `local_api.py` (pages),
  `notify.py` (redact notification, throttled) and `audit.py` (event detail).
- Release: tag `device-agent-v0.14.0`, then download new rollout kits.

**Extension:** a minor version bump for the banner button.

**Rollout:**
1. Deploy both planes.
2. Release agent 0.14.0.
3. Turn on Policy Exceptions > Settings > "Redaction requests" for a pilot
   tenant.

**Images to rebuild:** admin and data plane.

## 7. Failure modes & edge cases

**Allows fetch fails:**
- If the fetch fails (network or 5xx), the agent keeps the last list until
  each allow's `expires_at`.
- If it has never fetched, it masks everything. This **fails closed**, which
  is today's behaviour.

**Redis down:**
- Creating a request returns 503, and the agent page shows "Try again later".
- The allows fetch returns 503, and the agent keeps its cached list.

**Revoke latency:** up to 15 minutes, which is the agent's refresh period. It
is stated in the portal next to Revoke. An expired allow stops on the agent at
`expires_at` without a fetch.

**Agent restart:**
- Once-allows and the `/redacted` history are lost, because they are kept in
  memory only. The person can ask again.
- Standing allows are refetched at start, and masking applies until then.

**Overlapping and nested matches:**
- Rules run in bundle order. A kept value is left in place, and a later rule
  may still match inside it. That's correct: the allow is for one rule. Asking
  for both rules is one request with two values.

**Case and whitespace variants:**
- `A@votal.ai` and `a@votal.ai` are different values. The page groups exact
  repeats only.
- A case-insensitive scope is out of scope here. The rule scope covers that
  need.

**Huge prompts or many matches:**
- At most 20 values can be offered per redaction. The page shows "and N more".
- `masked_prompt` is capped at 2,000 characters.

**Notification noise:** at most one redaction notification per rule and
destination every 10 minutes. The `notify` setting can turn them off while
requests stay available on the page and in the extension.

**Rule changed after approval:**
- A `value` allow keeps working while the `rule_id` exists. A hash computed
  for a deleted rule never matches again.
- The portal shows such allows as "rule removed".

**Detector matches:** handled like rules. `rule_id` is
`detector_rule_id(detector)`. `_det.redact` gets the filtered match list.

**Concurrency:**
- Two approvals of the same request: the existing status transition is
  atomic, so the second gets 409.
- Version increments use INCR.

**Body that can't be rewritten:** unchanged. The request is still blocked as
"redaction not applicable". This feature only affects bodies the agent can
already rewrite.

## 8. Test plan (Definition of Done)

**Server** (`tests/test_redaction_exceptions.py`):
- **Creating requests:**
  - create, then poll, then approve once, value or rule;
  - deny;
  - expiry removes plaintext values;
  - an identical pending request is reused;
  - over the per-person cap returns 429;
  - a rule not in the bundle returns 422;
  - a non-appealable rule returns 403;
  - the feature off returns 404;
  - a device key can't read another device's request.
- **Hashing:**
  - the salt is stable across calls;
  - the hash matches a reference vector;
  - NFC and strip normalisation;
  - plaintext never appears in list rows or in allows.
- **Allows fetch:**
  - 304 on an unchanged version;
  - a revoke increments the version and removes the allow;
  - expired allows are not returned;
  - the 500 cap.
- **Regressions:**
  - block exceptions are unchanged (the existing suites pass untouched);
  - an existing record without `kind` reads as block;
  - `DEVICE_PATHS` contains the two new routes and nothing else new;
  - Dockerfile.admin imports (`tests/test_admin_dockerfile_imports.py`).

**Agent** (`packages/votal-device-agent/tests`):
- `redact()` with `keep`: kept values stay, other matches of the same rule
  are masked, detectors are filtered, and the deadline still applies.
- Rule scope keeps every match of that rule at that destination only.
- A once-allow is consumed after one send and expires after `grant_ttl_s`.
- Setting off: no notification, no fetch, and output byte-identical to 0.13.0
  for a fixed corpus.
- Notification throttle (once per rule and destination per 10 minutes).
- Fetch failure keeps the cached list; never fetched masks everything.
- The loopback page lists the values, and submit posts the right body.

**Extension:** a node test that the redact banner shows Request exception only
when `exception_token` is present.

**Portal:** checked in the browser with seeded data. A redaction request
shows its rule, AI app, masked prompt and values, and offers the three scope
choices. The standing list shows both kinds, and Revoke works.

**End to end:**
- On a test Mac with agent 0.14.0 against a local data plane, reproduce the
  report: save a prompt with two addresses, request, approve "value, every
  time", and resend.
- Expected result: the addresses are kept, and a third address is masked.

**Release gates:** the full suite is green in a clean venv, and the CI pytest
gate passes.

## 9. Decisions for you

1. **Default approval scope in the portal.** Recommended: **this value, every
   time, until revoked**. That matches prompt-exception-always, where
   "every time" was the requested default. "Once" stays available.
2. **Self-service keep (no admin).** Should a tenant be able to let people
   keep a value themselves with a reason, logged, like "justify" for local
   blocks? Recommended: **not in this spec.** Build the admin flow first, and
   add self-service as a per-rule setting once there is data on what people
   ask for.

## 10. Tasks (one PR, one commit per task)

1. **Server.**
   - `core/redaction_exceptions.py`.
   - The create, poll and allows routes (data plane); approve, list and
     revoke extended (both planes).
   - Settings block and the bundle flag.
   - `DEVICE_PATHS` and `Dockerfile.admin`.
   - Tests.
2. **Device agent 0.14.0.**
   - `redact()` keep hook and `redaction_allows.py`.
   - Remember redactions, the `/redacted` pages and the request form.
   - Throttled notification and the event detail.
   - Tests.
3. **Portal.**
   - Policy Exceptions: the kind filter, the redaction request detail with
     scope choices, and redaction allows in Standing exceptions.
   - The "Redaction requests" setting.
   - The page description no longer says only "When Shield blocks".
4. **Extension.** Request exception on the agent redact banner, a version
   bump and a node test.
5. **Docs.**
   - `docs/device-dlp-agent.md` (a redactions section).
   - The Policy Exceptions admin guide.
   - Release notes.
