# Spec: one check, one request, one approval on laptops with both the agent and the extension

Status: APPROVED (2026-12-05); section 9 (prompts) added at the user's request the same day
Follows: docs/specs/extension-upload-exception.md, docs/specs/prompt-exception-always.md,
docs/specs/device-agent-file-screening.md.

## 1. Problem & outcome

On a laptop with the device agent (0.8.0) and the browser extension (1.6.4),
an upload to ChatGPT is checked twice, by two clients with two identities:

| | Extension | Agent (proxy) |
|---|---|---|
| Identity sent to Shield | `X-Agent-Key` = MDM userId, else install id | `device:<device_id>` from the device key |
| Destination | the site (`chatgpt.com`) | the storage host (`sdmntprcentralus.oaiusercontent.com`) |

Seen on the user's Mac 2026-12-05 18:44: the user asked for an exception in
the extension, it was approved, the extension passed the file, and the agent
then blocked the upload (PII policy + Aadhaar image check). ChatGPT shows a
blocked upload as "Upload failed because of a network issue". One upload
needs two requests and two approvals, and costs two image checks (about 10 s
each).

Second defect: the agent binds a ChatGPT upload's exception to the regional
storage host. An "every time" approval stops matching when ChatGPT stores a
later upload in another region.

Outcome:

- **One check.** When the agent is present and screens uploads for that site,
  the extension does not screen the upload; the agent does. One identity
  (`device:...`), one request flow (the agent's notification and
  `127.0.0.1:47823/blocked`), one approval.
- **Stable destination.** The agent records a ChatGPT upload as `chatgpt.com`
  (block list, request, grant, standing exception), whatever storage host the
  bytes go to.
- The extension keeps screening uploads itself where the agent does not:
  no agent, agent unreachable, agent upload screening off, or a site the
  agent cannot screen uploads for (today the agent reads uploads only for
  ChatGPT and Claude; Gemini, Copilot, Perplexity, Grok, DeepSeek stay with
  the extension).

Success: on a laptop with both, block a file on chatgpt.com: one block (the
agent's), the notification names `/blocked`, the request is under the
laptop's name, approve "every time", attach again: it uploads, also when
ChatGPT picks another storage region. The extension's banner says the upload
is handed to the agent, or says nothing (see section 4).

**Non-goals**

- Merging the two identities in Shield (mapping a device to an MDM user).
- (Prompts were a non-goal in the first draft; the user asked for them too:
  see section 9.)
- Upload screening for more sites in the agent.
- The developer case of an unpacked extension whose id is not in the native
  host's `allowed_origins`: it cannot reach the agent, so it keeps screening
  itself (and both checks still happen). Documented, not changed.

## 2. Plane & latency contract

- Device agent and extension only. No server change.
- Guard path: the extension gains one loopback call per upload when the agent
  is present (`127.0.0.1`, cached per site for 60 s, under 5 ms), and skips
  the Shield file call in that case, so upload latency drops by one full
  `/guardrails/file` round trip (seconds for images). The agent's own check is
  unchanged except the destination label.

## 3. Data model

No Shield data change. Agent:

- New constant `UPLOAD_DESTINATIONS = {"oaiusercontent.com": "chatgpt.com"}`
  (suffix match). `check_file` uses the mapped name for `Decision.destination`,
  the grant lookup, `X-Shield-Destination` on `/guardrails/file`, the kept
  block (`/blocked`) and the request.
- Requests and standing exceptions already stored for a `*.oaiusercontent.com`
  destination stop matching after the upgrade (one more approval; no
  migration: they exist only since 0.8.0, released today).

Extension: an in-memory cache `{site: {screens, until}}` in the service
worker, 60 s.

## 4. API / interface

Agent loopback (secret-protected like `/v1/local/check`):

```
POST /v1/local/uploads  {destination: "chatgpt.com"}
-> 200 {screens: true|false}
```

`screens` is true when file screening is on (bundle + `VOTAL_FILE_SCREENING`
switch), the agent has a trusted policy that uses Shield, the destination is
an AI host the agent intercepts, and the agent can read that site's uploads
(`uploads.match_upload` families: ChatGPT, Claude).

Extension:

- `agent_client.js`: `agentScreensUploads(destination)` -> true / false / null
  (no agent).
- `background.js` `screenFile`: if `agentScreensUploads(origin)` is true,
  return `{block: false, deferred: "agent"}` without calling Shield.
- `content.js` `guardFiles`: a deferred upload is let through with no banner
  (the agent's block notification explains a block; adding an extension
  banner for every upload would be noise).
- Version 1.6.5.

Agent version 0.8.1 (`_version.py`, `kits.DEFAULT_AGENT_VERSION`, installers
test row, runbook note).

## 5. Security & backward compatibility

- Fail-safe order: the extension skips its own check only on a positive
  answer from the agent. No agent, an error, a timeout, `screens: false` or an
  old agent without the route (404): the extension screens as today. A
  laptop is never left with neither check.
- If the proxy is bypassed after the extension deferred (agent stopped mid
  upload, PAC not applied in that browser), the upload is unchecked. Same
  exposure as prompts deferred to the agent today; the agent's fail mode and
  PAC fail mode apply.
- The loopback route is behind the per-install secret and Host check like
  the others, and returns one boolean.
- Escape hatch: managed extension policy `deferUploadsToAgent: false` keeps
  the extension screening uploads even with the agent present (default true).
  The agent's destination mapping has no flag: it only renames a label to the
  site the user chose.

## 6. Packaging & deploy

- No Python server change; no `Dockerfile.admin`, requirements or image change.
- Agent 0.8.1: tag `device-agent-v0.8.1` after merge (release workflow builds
  pkg and msi).
- Extension 1.6.5: signed crx, GCS, `update.xml`, tag `extension-v1.6.5`.
  `managed_schema.json` gains `deferUploadsToAgent`.
- Order does not matter: either side alone is safe (old agent answers 404, old
  extension never asks).

## 7. Failure modes & edge cases

- Agent present but upload screening off in the bundle: `screens: false`,
  the extension screens.
- Agent in monitor mode: it still screens (and records); `screens: true`. The
  extension's monitor banner for uploads is not shown; the agent records the
  flag.
- Agent up, Shield down: the agent applies its fail mode (as today).
- Claude: the agent posts `claude.ai` already, so only the deferral applies.
- Several tabs: the cache is per site in the service worker, shared.
- The user's unpacked dev extension (id not in `allowed_origins`): no agent
  found, screens itself. Noted in the runbook.

## 8. Test plan (Definition of Done)

- Agent: `check_file` for host `sdmntprcentralus.oaiusercontent.com` records
  `chatgpt.com` in the decision, the grant lookup, the request header and the
  kept block; another region maps the same; claude.ai unchanged.
- Agent: `/v1/local/uploads` true for chatgpt.com and claude.ai with screening
  on; false for gemini.google.com, with screening off, with no trusted policy,
  without the secret (401).
- Extension node tests: `agentScreensUploads` true / false / 404 / no agent /
  timeout; `screenFile` skips Shield only on true; cache expiry; managed
  `deferUploadsToAgent: false` keeps screening.
- Content: a deferred upload passes with no banner.
- Python contract test: the route name and body field match between
  `agent_client.js` and `local_api.py`.
- Full suite in a clean venv; CI (pytest, Firefox e2e, agent installers) green.
- Manual on the user's Mac with the signed extension: one block, one request,
  one approval, upload passes.

## 9. Prompts (added 2026-12-05)

The extension already asks the agent about a prompt first (`agentScreen` ->
`POST /v1/local/check`) and shows the agent's verdict. Three gaps:

1. **Wrong identity on the request.** For a block the agent decided, the
   extension's Request exception goes to Shield under the extension's identity
   (`X-Agent-Key`). The agent checks as `device:...`, so the approval never
   matches and the prompt stays blocked.
2. **"Once" approvals block on the second check.** The agent takes its
   one-time grant on the extension's check (`/v1/local/check`); Shield
   releases the prompt; the proxy then checks the same turn in the request to
   ChatGPT, has no grant left, asks Shield again and blocks it.
3. No agent reachable (unpacked dev copy, native host not installed): both
   check under two identities, as for uploads. Not changed here.

Fix:

- `Decision.public()` (loopback only, behind the per-install secret) carries
  `exception_token` for a block the person may ask about. The same token is
  already listed on `127.0.0.1:47823/blocked`.
- New loopback route, secret-protected:
  ```
  POST /v1/local/exception  {token, reason?}
  -> 200 {status, always, answer}   status: blocked | pending | approved | denied | expired | used | error
  -> 409 {status, message}          reason too short, block no longer kept, not enrolled
  -> 404                            unknown token
  ```
  With `reason` it submits the request (`Exceptions.submit`); without, it only
  reports the status.
- Extension: for a block with `source: "agent"` and an `exception_token`,
  Request exception goes to that route (message
  `shield-exception-request-agent`), and the record is kept under
  `agentexc:<site>:<token>` in local storage. `pollExceptions` also asks the
  agent about those tokens (status only) and shows the same approved / denied /
  expired banners. Blocks decided by the extension itself keep the Shield
  route.
- Agent: when a grant releases a turn (Shield passes it with the grant), the
  agent remembers `(normalised turn hash, site)` for 60 s, single use. The next
  check of that turn on the other path (proxy after extension, or the
  reverse) passes without asking Shield, recorded as "sent with an approved
  exception". "Every time" approvals need nothing: the standing exception
  matches on both checks.

Tests: public() has the token only on such blocks; the route submits, reports,
refuses without the secret, 404 on an unknown token; a grant used on the
extension's check lets the proxy's check of the same turn pass once, not
twice, not after 60 s, not for another site; extension node tests for the
agent request, storage and poll.

## Tasks (one PR, one commit each)

1. Agent: ChatGPT upload destination mapped to `chatgpt.com`; tests.
2. Agent: `POST /v1/local/uploads`; tests.
3. Agent: prompts (section 9): `exception_token` on the loopback,
   `POST /v1/local/exception`, released turn honoured once on the other path;
   version 0.8.1, runbook; tests.
4. Extension: `agentScreensUploads` and deferral in `screenFile`/`guardFiles`,
   managed `deferUploadsToAgent`; agent-decided prompt blocks request through
   the agent; version 1.6.5; tests.
5. After merge: tag `device-agent-v0.8.1`, release extension 1.6.5.
