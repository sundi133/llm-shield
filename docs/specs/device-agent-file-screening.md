---
title: "Spec: file and image uploads on the device agent"
layout: default
nav_exclude: true
permalink: /specs/device-agent-file-screening/
description: The laptop agent screens files and images uploaded to ChatGPT and Claude (web and desktop apps) through Shield's /guardrails/file, so an ID document or a file with personal data can be blocked outside the browser. Opt-in per tenant.
---

# Spec: file and image uploads on the device agent

> Status: **APPROVED** (2026-12-02, "approved, build task 0"). Tasks 0 to 5
> built (section 10 has task 0's findings; sections 4, 5 and 9 amended from
> it). Agent 0.6.0. Left after merge: the `device-agent-v0.6.0` tag on the
> merge commit, a data-plane deploy, and the manual Mac test (section 9,
> task 5).
> Asked for: "the pii image upload is not blocking in chatgpt.com" and in
> ChatGPT Desktop.
> Planes:
> - **device agent** (laptop): the proxy recognises an upload, sends the file
>   to Shield and holds or answers the upload;
> - **data**: `/guardrails/file` keeps no more of a laptop's file than the
>   tenant's capture setting allows (today it stores 400 characters of
>   extracted text for every caller);
> - **admin**: one Device DLP policy switch.

## 1. Problem & outcome

Today a file or image uploaded from a laptop is screened only by the browser
extension, and only in the browser. The device agent sees the upload request
but does not judge it:

- `capture.py` screens JSON or `text/plain` bodies of 1 MB or less
  (`MAX_BODY`). An image, a PDF or a multipart form is passed with the note
  "no readable text" or "request body over 1048576 bytes was not screened".
- ChatGPT (web and Desktop) uploads to `files.oaiusercontent.com`, which is
  an AI host only once PR #589 merges (on a Mac, after the tenant root is
  reissued).
- ChatGPT Desktop and Claude Desktop are native apps: no extension runs
  there. The agent is the only control.

Shield already judges files: `POST /guardrails/file` extracts text from
PDF, Word, Excel, PowerPoint and text files, and for images runs the
Identity Document Images check and Read Text in Images (OCR) when the tenant
turned them on. The extension uses it. The agent will too.

**Outcome.** With the switch on and the tenant in enforce mode, uploading an
Aadhaar card image (or a PDF with a PAN number) to ChatGPT or Claude, from
the browser or the desktop app, fails: the file never reaches the AI
service, the app shows its upload error, and Telemetry has a row for the
device, the app, the file name and the guardrail that stopped it. In monitor
mode the upload goes and the row says what would have happened.

**Non-goals.**
- Redacting inside a file. A file is passed or blocked, never rewritten.
- Other AI sites' uploads (Gemini, Copilot, Perplexity). Each upload flow is
  a matcher (section 4); more can be added once measured.
- Local rules (blocklists, regex) on file bytes. The agent cannot read an
  image; Shield runs the tenant's policies, which include the same rules.
- A desktop notification explaining the block. The app's own upload error is
  what the user sees; the Telemetry row and `agent.log` say why. (Later work.)
- Chunked or resumable uploads beyond the first measured shape (task 0
  decides; see section 7).

## 2. Plane & latency contract

- **Device agent.** Only requests that match a known upload shape (section
  4) wait. Every other request is handled exactly as today. An upload waits
  for Shield: at most the policy's `model.wait_ms` for documents and at
  least 15 s for images (the extension's `IMAGE_MIN_TIMEOUT_MS`), because
  the image check is a vision-model call. The user sees the app's upload
  spinner for that long. This is why the switch is off by default.
- **Data plane.** The call is the existing `POST /guardrails/file` with the
  device key. Server changes (task 1), all limited to device-key calls on
  that route: the route joins `DEVICE_PATHS` (a set member, no cost), a
  per-device-key minute cap (two Redis round trips on those calls only),
  and the audit row keeps only what `X-Shield-Capture` allows (a header
  read). Every other caller and guard route: no change, no added latency.
- **Admin plane.** One switch in Device DLP > Policy. No new admin imports.

## 3. Data model

- **Policy:** one new field, `file_screening` (bool, default `false`), in the
  Device DLP policy (`core/dlp/device_policy.py`), carried in the signed
  bundle like `google_ai_mode`. Validation: true or false; `false` is
  dropped so turning it off restores the policy's original hash (as
  `google_ai_mode`).
- **Redis:** the rate limiter's own counters,
  `ratelimit:device-file:{tenant_id}:{key_sha256[:16]}:minute:{n}` (120 s
  TTL) and `:day:{n}` (2 days), written by `check_and_increment`. Day cap
  set high (100,000) so only the minute cap binds.
- **Agent memory:** a verdict cache keyed by SHA-256 of the file bytes and
  the destination, 10 minutes, at most 256 entries (the same file re-uploaded
  is not sent twice), and a separate per-minute budget of 20 file calls so
  uploads never use up the prompt budget (`SHIELD_PER_MINUTE = 60`).
- **Telemetry:** the existing `/guardrails/file` audit row. For a device-key
  call it now follows `X-Shield-Capture`: `hash` keeps the file name, size,
  kind, verdict and the SHA-256 of the bytes, no extracted text; `excerpt`
  adds 200 characters; `full` keeps the 400 it keeps today. The agent's own
  Decision is recorded with `source="proxy-file"`, `prompt_sha256` = SHA-256
  of the file, `prompt_len` = bytes.

## 4. API / interface

**Upload matchers** (new `votal_device_agent/uploads.py`, pure functions):

| App | Request (measured in task 0, section 10) | File bytes |
|---|---|---|
| ChatGPT web and Desktop | `PUT https://<region>.oaiusercontent.com/files/<id>/raw?<Azure SAS>` with `x-ms-blob-type: BlockBlob`; the URL comes from the answer to `POST https://chatgpt.com/backend-api/files` | the raw body; type from `Content-Type`; name from the earlier `POST /backend-api/files` (`file_name`), matched by the `<id>` in its `upload_url` |
| Claude web and Desktop | `POST https://claude.ai/api/<org>/upload`, `multipart/form-data` | the `file` part (name and type in the part headers) |

**ChatGPT's file name.** The PUT carries no name. The proxy already sees
`POST /backend-api/files` and its answer: when the answer has an
`upload_url` on `oaiusercontent.com`, the agent remembers `<id> -> file_name`
for 10 minutes (at most 256 entries). A PUT with no remembered name is
screened as `attachment` plus its type. This reads a response body, which
the agent does not do today; it is limited to that one path, JSON, under
64 KB.

`match_upload(method, host, path, headers) -> Optional[UploadKind]` and
`extract_upload(kind, headers, body) -> Optional[UploadFile(name, mime, data)]`.
A request that matches no row is handled as today. A matcher that finds no
file part passes the request and notes it.

**Shield call** (`model.py`, new `judge_file`): `POST {shield_url}/guardrails/file`,
multipart with `file` and `device_id`, headers as `judge` (`X-API-Key` device
key, `X-Device-Id`, `X-Shield-Source: device-agent`,
`X-Shield-Destination`, `X-Shield-Capture`). Answer read as `judge` reads
`/guardrails/input` (`action`, `guardrail_results`), plus `file.kind` and
`file.note`.

**Proxy** (`proxy.py`, `request`): before the existing body screen, when the
policy has `file_screening` and the request matches an upload, call
`screen_upload` (new, in `capture.py`) off the event loop:

- Shield `block` and mode enforce: answer `403` with the host's block shape
  (`blocks.block_response`; for the blob host a plain JSON error), never
  forward. Count `file_block`.
- Shield `warn`/`pass`, or mode monitor: forward unchanged. Count
  `file_pass` / `file_warn`.
- Shield unavailable (timeout, unreachable, refused, rate budget): follow
  `fail_mode`: `allow` forwards and notes, `block` answers 403. Same as a
  prompt.
- Over 10 MB (`FILE_MAX_BYTES`, Shield's `SHIELD_FILE_MAX_BYTES` default):
  forward and note "file over 10 MB was not screened", under every
  `fail_mode`, as the extension does.

**Status / heartbeat:** counters `file_checked`, `file_block`, `file_pass`,
`file_warn`, `file_unscreened`; no new heartbeat field.

**Portal:** Device DLP > Policy, a checkbox "Screen files and images
uploaded to ChatGPT and Claude" with one line: "Uploads wait for Shield (up
to 15 s for images). Turn on Identity Document Images or Read Text in Images
under Guardrails to check images."

## 5. Security & backward compatibility

- **Opt-in.** `file_screening` defaults to false: no tenant's uploads change
  until an admin turns it on. Older agents ignore the field.
- **Escape hatch.** Turning the switch off in the portal; on one laptop,
  `VOTAL_FILE_SCREENING=off` in the agent's environment disables it
  regardless of the bundle (for a fleet with a broken upload flow before a
  release).
- **Privacy.** The file goes to the tenant's own Shield with the device key,
  as prompts do. Task 1 makes Shield keep no file text for a `hash` tenant;
  without it a device upload would store 400 characters, which breaks the
  promise in docs/device-dlp-agent.md. Task 1 ships before the agent change.
- **Authz.** A device key is refused on `/guardrails/file` today: it may
  reach only `DEVICE_PATHS` (`core/dlp/devices.py`), which lists
  `/guardrails/input` but not the file route (prod answers 403
  `device_key_scope`, checked in task 0). Task 1 adds `("POST",
  "/guardrails/file")`. That is one member of a frozenset read by a prefix
  test already on every request: no latency change. What it allows: a
  laptop's key can send Shield files up to `SHIELD_FILE_MAX_BYTES` (10 MB)
  for its own tenant, as the extension already can with a tenant key. A
  stolen device key could spend the tenant's model budget on files; the
  agent's 20 a minute is client side only, so task 1 adds a server cap of
  30 file calls a minute per device key with the existing
  `storage/rate_limiter.check_and_increment` (Redis, in-memory fallback).
  Only device-key calls to `/guardrails/file` pay its two Redis round
  trips, which are small against the seconds of a vision-model call; every
  other caller and route is unchanged. Over the cap: 429, which the agent
  treats as Shield unavailable (`fail_mode` decides).
- **Mac certificate.** `files.oaiusercontent.com` is intercepted only after
  PR #589 and a root reissue; until then ChatGPT uploads are tunnelled and
  noted (`uncovered_hosts`). The portal's existing root warning covers it.
- **A hostile app** can split a file or rename it; this is DLP, not a
  sandbox. The file name alone is screened too (Shield prepends it).

## 6. Packaging & deploy

- No new pip dependency on either plane. Multipart parsing uses the
  standard library (`email.parser.BytesParser` with a policy), not
  `python-multipart`, so the agent's frozen build does not grow.
- No new module imported by `admin_app.py`; `Dockerfile.admin` unchanged.
- Agent release: version bump, `device-agent-v0.6.0` tag (new capability).
- Data-plane change (task 1) is in `api/routes_classify.py`; rebuild the
  guardrail image. Admin change (task 2) rebuilds the admin image.
- Env flags: `VOTAL_FILE_SCREENING` (agent, default follows bundle);
  `SHIELD_DEVICE_FILE_PER_MIN` (data plane, default 30, at least 1).

## 7. Failure modes & edge cases

| Case | Behaviour |
|---|---|
| Body empty, or matcher finds no file part | Forward, note "upload had no file part" |
| File over 10 MB | Forward and note under every `fail_mode` (as the extension) |
| Chunked/resumable upload (block blob `comp=block`) | Task 0 measures. If ChatGPT chunks above some size, each chunk below the first is noted, not screened; a chunk is never judged as a whole file |
| Shield slow (over the wait) | `fail_mode` decides; a late verdict is recorded as for prompts (`_shield_after_send`) |
| Shield 401/403 | `shield_refused` back-off, as prompts; `fail_mode` decides |
| Shield 413 | Treated as over the cap: forward and note |
| Model does not accept images | Shield returns pass with `file.note`; recorded as unscreened, forwarded |
| Image check or OCR not enabled for the tenant | Shield judges the file name only; forwarded unless the name trips a policy. Portal line says to enable them |
| Same file uploaded twice in 10 min | Cached verdict, no second call |
| Corrupt multipart | Forward and note; never crash the proxy |
| Many uploads at once | Each waits in its own thread (`asyncio.to_thread`, as prompts); the 20/min budget caps Shield calls, over it `fail_mode` decides |
| Agent on fallback (no trusted bundle) | `file_screening` is off (fallback policy has no switch) |

Fail-open vs fail-closed is the tenant's existing `fail_mode`, except over
the size cap, which is always open (it cannot be screened at all; blocking
would make large uploads impossible under `fail_mode: block`). Stated in the
portal help.

## 8. Test plan (Definition of Done)

- `uploads.py`: each matcher on the request shapes recorded in task 0
  (fixtures saved as files with no real personal data); non-matching paths
  and hosts; multipart with and without a file part, boundary edge cases,
  a corrupt body.
- `model.judge_file`: multipart shape and headers; cache by SHA-256; the
  separate budget; 401/403/413/timeout mapping.
- `screen_upload`: enforce block answers 403 and does not forward; monitor
  forwards and records; each `fail_mode` on each Shield failure; over-cap
  forwards under `fail_mode: block`; switch off and `VOTAL_FILE_SCREENING=off`
  leave behaviour identical to today (regression guard).
- Proxy test with mitmproxy (skipped in CI as the other proxy tests):
  a PUT to `files.oaiusercontent.com` is held and answered.
- Data plane: `/guardrails/file` with a device key and `X-Shield-Capture:
  hash` stores no extracted text; `excerpt` 200; non-device callers unchanged
  (regression guard).
- Policy: `file_screening` validated, dropped when false, carried in the
  bundle; old bundles hash the same.
- Full suite green in a clean venv; CI `pytest` gate passes.
- Manual on a Mac (after release): ChatGPT web, ChatGPT Desktop, claude.ai
  and Claude Desktop, each with a test ID-card image and a PDF holding a test
  PAN: blocked in enforce, recorded in monitor, Telemetry rows correct.

## 9. Tasks (one PR each, in order)

0. **Measure (no code merged).** On a Mac with the agent and PR #589's hosts
   (root reissued): record each app's upload request (method, host, path,
   headers, body shape, single PUT or chunked, at what size) for an image and
   a PDF; confirm the device key is accepted on `/guardrails/file`; time
   `/guardrails/file` on prod for a 1 MB JPEG with the image check and OCR on
   (p50/p95 over 20 calls, same day). Write the findings into this spec.
   Gate: if an app's upload cannot be recognised or is always chunked, that
   app's row is dropped from task 3.
1. **Data plane:** device keys may call `/guardrails/file` (`DEVICE_PATHS`,
   per-device-key cap); it honours `X-Shield-Capture` for device-key calls
   (reuse `_device_telemetry`) and records `source`. Tests, including the
   403 for every other non-device path still holding.
2. **Admin plane:** `file_screening` in the Device DLP policy and bundle,
   portal checkbox and help line. Tests.
3. **Agent:** `uploads.py` matchers and extraction, `model.judge_file`.
   Tests.
4. **Agent:** `screen_upload` wired into `proxy.request`, counters, the
   `VOTAL_FILE_SCREENING` flag, `agent.log` lines. Tests.
5. **Docs and release:** docs/device-dlp-agent.md section on file uploads (no em
   dashes), agent version bump and tag, manual Mac test. Built: the admin
   guide's "Files and images uploaded to AI apps", the runbook's "Screening
   uploads", agent and `DEFAULT_AGENT_VERSION` 0.6.0, and an end-to-end test
   from the portal switch through the signed bundle to a blocked upload. The
   tag and the manual Mac test wait for the merge and a data-plane deploy
   (until then prod refuses device keys on `/guardrails/file`). Mac test:
   Claude web and Desktop, then ChatGPT web and desktop app (after a
   reissued root), each with a synthetic `PAN ABCDE1234F` image and a clean
   image, in enforce and monitor mode; `VOTAL_FILE_SCREENING=off`.

Depends on PR #589 (ChatGPT's upload host in the default AI hosts) only for
tenants without the switch. With `file_screening` on, `effective_ai_hosts`
adds `oaiusercontent.com`, and a reissued root covers it, so ChatGPT
screening needs only the reissued root.

## 10. Task 0 findings (2026-12-02)

Measured in Chrome on macOS with synthetic files only (a generated noise PNG
with the words "shield probe", a one-line PDF, random-letter text files of
6 MB and 12 MB). No personal data was uploaded and no message was sent.

**ChatGPT web (chatgpt.com).**
1. `POST https://chatgpt.com/backend-api/files`, JSON: `file_name`,
   `file_size`, `mime_type`, `use_case`, and flags including
   `supports_direct_azure_multipart`. Answer: `status`, `file_id`,
   `upload_url` = `https://<region>.oaiusercontent.com/files/<id>/raw` plus
   an Azure SAS query (`se, sp, sv, sr, ..., sig`). Regions seen:
   `sdmntprnortheu`, `sdmntprwestus3`, `sdmntprdenmarkeast`.
2. `PUT <upload_url>` (XHR from the page), headers `Content-Type: <mime>`,
   `x-ms-blob-type: BlockBlob`, `x-ms-version: 2020-04-08`,
   `x-ms-blob-content-type`; body is the file as is. Answer 201.
3. `POST https://chatgpt.com/backend-api/files/<id>` (processing / done).

One PUT per file at every size tried, 12 MB included: no block-list
chunking seen. The 12 MB file is over the 10 MB screen cap and would pass
noted. Images are re-encoded to WebP in the browser before upload (a 3.4 MB
PNG became `shield-probe.webp`, 325 KB); Shield's image check reads WebP
(`core/image_normalize.py`). The file name in the PUT is gone, hence the
`<id> -> file_name` map (section 4).

**ChatGPT Desktop 26.1120.50957 (macOS).** An Electron app (`app.asar`); the
agent log calls it `Codex Desktop/26.1120.50`. Its bundle has the same flow:
`POST /files` with `file_name`, `file_size`, `mime_type`, `use_case`, then
`uploadChatGptFileBytes` (a `PUT` to `upload_url` with
`x-ms-blob-type: BlockBlob`), then `POST /files/{file_id}/uploaded`. Read
from the code, not watched on the wire: `oaiusercontent.com` is tunnelled on
this Mac until PR #589 merges and the root is reissued. Confirm in task 5.

**Claude web (claude.ai).** `POST https://claude.ai/api/<org uuid>/upload`
(XHR), `multipart/form-data` with parts `file` (original name, type and
bytes: the PNG was not converted), `client_upload_id`,
`reuse_first_upload`, and for images `announce_upload`. One request per
file.

**Claude Desktop.** Electron, loads claude.ai: the agent log shows its
requests as `claude.ai` with a browser user agent. Same request as the web;
confirm in task 5.

**Device key on `/guardrails/file`.** Refused: not in `DEVICE_PATHS`. Prod,
with a made-up `vdk_` key: `/guardrails/file` answers 403
`device_key_scope`; `/guardrails/input` goes on to the key check (401
`invalid_tenant_key`). Task 1 now adds the route.

**Also seen (for PR #589).** chatgpt.com now loads its scripts from
`chatgpt.com/cdn/assets/...`, not `cdn.oaistatic.com`. `oaistatic.com` in
the default list costs proxy work for little; `oaiusercontent.com` is the
host that matters.

**Prod timing, bankco (2026-12-02, tenant key, 20 calls, synthetic 1.1 MB
JPEG).** p50 1.44 s, p95 3.06 s, max 3.69 s, all 200. bankco has neither
Identity Document Images nor Read Text in Images on, so this is the path
without the vision model: the file name alone goes through bankco's input
guardrails (`file.note`: "content not screenable (unsupported type)",
Shield's own `inference_time_ms` about 307 ms; the rest is upload and
network). Timing with the image checks on needs them turned on for bankco
(a tenant config change, not made here). Until then section 2's 15 s image
wait stays the extension's figure (`IMAGE_MIN_TIMEOUT_MS`).
