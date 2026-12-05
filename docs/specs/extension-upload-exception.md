# Spec: "Request exception" for blocked uploads in the browser extension

Status: DRAFT, awaiting approval (2026-12-05)
Follows: docs/specs/prompt-exception-always.md (its non-goal "A Request exception
form for uploads in the browser extension ... a follow-up").

## 1. Problem & outcome

When the browser extension blocks an attachment on an AI site, the banner says
"Blocked by Shield. Attachment 'x.docx': ..." and offers nothing else
(`guardFiles` in `examples/browser-extension/content.js`). A blocked prompt in
the same banner has a **Request exception** button. The user reported this on
2026-12-05 after testing 0.8.0: file blocks have no request option.

The server side already exists: `POST /v1/shield/exceptions/file` (multipart:
`file`, `reason`, `destination`) and `/guardrails/file`, which honours a signed
grant and standing exceptions keyed by the SHA-256 of the file's bytes.

Outcome: a blocked upload's banner has **Request exception**. The user types a
reason; the request appears in the portal under Exception requests with the
file's name, size and extracted text (already built). After approval:

- "this file, every time" (the portal default): attaching the same file to the
  same AI site passes from then on, with no change on the extension's side (the
  standing exception is matched on `/guardrails/file`).
- "this file, once": the next attach of that exact file carries the signed grant
  and passes once.
- Denied: the next block of that file says the request was denied, with the
  reviewer's note, and offers **Ask again**.

Success: on chatgpt.com, attach a .docx a policy blocks, request an exception,
approve it "every time" in the portal, attach the same file again: it uploads,
and keeps uploading. A different file, or the same file on another site, is
still blocked.

**Non-goals**

- Changing what the server stores or decides (no server change is planned).
- Requests for files the extension never screened: too large to screen (over
  10 MB, sent unscreened already), or screening unavailable.
- Multi-file batches as one request. A batch is blocked by its first blocked
  file (today's behaviour); the request is for that file. Others in the batch
  are screened again on the next attach.
- The device agent's desktop-app uploads (already done in agent 0.8.0).
- Firefox-specific UI. The same content script runs there; it is tested by the
  existing Firefox CI job, nothing Firefox-only is added.

## 2. Plane & latency contract

- Extension only (Chrome, Edge, Firefox builds of `examples/browser-extension`).
  Server: data plane routes already shipped; no server code change.
- Guard path: the extension's call to `/guardrails/file` gains, only when a
  request for that file's hash is stored locally, one header
  (`X-Shield-Exception-Grant`) and possibly one `GET
  /v1/shield/exceptions/{id}` first (when the stored request is still pending
  or its grant is near expiry), the same as text does today. With no stored
  request (the normal case) the extra cost is one SHA-256 of the file in the
  service worker (`crypto.subtle.digest`, about 10 ms for 10 MB) and one
  `chrome.storage.local` read. No server-side latency is added.

## 3. Data model

No server-side data change. Extension local storage (`chrome.storage.local`)
reuses the text records under the existing prefix and key function:

```
key:   EXC_PREFIX + destination + ":" + <sha256 of the file bytes, hex>
value: { request_id, status, destination, hash, expires_at, kind: "file",
         file_name, decision?, grant?, grant_expires_at? }
```

A prompt hash and a file hash cannot collide in practice (both SHA-256), and the
server binds grants to `prompt:<sha>@<destination>` for both, so one lookup
path serves both. `kind`/`file_name` only change banner wording. Records expire
as text ones do (`expires_at`, pruned by `poll`).

## 4. API / interface

Server endpoints used (unchanged):

- `POST /v1/shield/exceptions/file`, multipart `file`, `reason`, `destination`;
  headers as `/guardrails/file` sends them (`X-API-Key`, `X-Agent-Key`,
  `X-Device-Id`, `X-Shield-Destination`). Returns `{request_id, status,
  expires_at, ...}`; 400 / 403 / 404 / 409 / 413 / 429 / 503 as today, shown
  with the existing `explainError` wording.
- `GET /v1/shield/exceptions/{request_id}`: status and, once approved, the grant.
- `POST /guardrails/file` with `X-Shield-Exception-Grant` when holding a grant.

Extension changes:

- `exception_client.js`: split the hash out so prompts and files share the
  logic. `requestFileException(deps, {dataB64, name, mime, destination,
  reason})`, `fileHash(bytes)`, and `grantFor`/`afterSend` variants that take a
  hash instead of text (`grantForHash`, `afterSendHash`). The text functions
  keep their names and behaviour.
- `background.js`: new message `shield-exception-request-file`; `screenFile`
  hashes the bytes, attaches a held grant, calls `afterSendHash` on the
  response, and returns `exception` state as `screen` does.
- `content.js`: `guardFiles` shows the block through a `blockBanner`-style
  function for files (Request exception / pending / denied + Ask again /
  approved exception no longer covers it). The reason form re-reads the blocked
  `File` (the `File` object outlives the event; only the `DataTransfer` is
  neutered) and sends it base64 to the background, like screening does. The
  poll that tells the user a text request was approved also covers file
  requests ("Your exception for 'x.docx' was approved. Attach it again.").
- Version bump (1.6.4), `extension-v1.6.4` tag, update.xml, per the release
  notes in memory (bump per change to avoid stale-load confusion).

## 5. Security & backward compatibility

- Default: the button shows on every enforce-mode upload block, exactly as it
  does for text today (the extension does not know the tenant's setting; a
  tenant with requests off answers 404/`exceptions_disabled`, and the form shows
  "Your organisation has not turned on exception requests."). Same behaviour as
  text, so nothing new for those tenants beyond the button.
- The file's bytes are sent to Shield a second time on request (they were
  already sent for screening). The server keeps only name, size, hash and the
  first `PROMPT_STORE_MAX` characters of extracted text (as built).
- Identity is the same `X-Agent-Key` / device identity the screening call used,
  so the grant and the standing exception bind to the same person.
- A grant only releases the exact bytes it was issued for at that destination;
  a modified file has a new hash and is blocked.
- No escape hatch needed: additive UI on an opt-in tenant feature.

## 6. Packaging & deploy

- No Python change, so no `Dockerfile.admin`, requirements or image change.
- Extension: manifest version 1.6.4; build the crx, upload to GCS, update
  `update.xml`, tag `extension-v1.6.4` (no CI builds extension tags; manual
  steps as for 1.6.3).
- Docs: `examples/browser-extension/README.md` exception section mentions
  uploads.

## 7. Failure modes & edge cases

- File larger than the request route's limit: server 413, banner says the file
  is too large to ask for. (Screening above 10 MB is skipped anyway.)
- Shield unreachable when asking: "Shield could not be reached. Try again."
  Nothing stored.
- Service worker restarted between block and click: the content script holds
  the `File`, so the request still has the bytes.
- User removed or re-picked a different file: the request is for the bytes
  that were blocked, read from the held `File`; if reading fails the form says
  so and nothing is sent.
- Same file already pending: the server returns the existing request (409-free
  `find_pending`); the banner says it is waiting for review.
- Grant expired or already used: handled by `afterSendHash` like text
  (`grant_expired` drops the grant, `grant_used` forgets the record).
- Hashing fails (no `crypto.subtle`): screening goes on without a grant, exactly
  as today. Fail-closed stays as configured for the block itself.
- Monitor mode: uploads are not blocked, so there is no button.

## 8. Test plan (Definition of Done)

- `examples/browser-extension/test` (node):
  - `fileHash` equals the server's `hashlib.sha256(bytes).hexdigest()` on a
    fixture (fixed vector checked in a Python test too).
  - `requestFileException` posts multipart with file, reason, destination and the
    identity headers; stores the record under the file hash; error mapping
    reuses `explainError`.
  - `grantForHash` / `afterSendHash`: pending refreshed, approved grant attached,
    grant_expired / grant_used / released handled; the text functions are
    unchanged (existing tests stay green).
  - content: a blocked attachment banner has Request exception; pending, denied
    (Ask again) and new_violation states; monitor mode has no button.
- Python contract test: the multipart field names and header names the
  extension sends match `request_file_exception`'s parameters, and the grant
  header name matches `pe.GRANT_HEADER`.
- Existing Chrome + Firefox extension CI jobs green; full `python -m pytest
  tests -q` green in a clean venv; CI pytest gate passes.
- Manual: chatgpt.com with a blocked .docx, request, approve "every time",
  re-attach passes; repeat with "once": passes once, then blocked again.

## Tasks (one PR, one commit each)

1. `exception_client.js`: hash-based `grantForHash`/`afterSendHash`,
   `fileHash`, `requestFileException`, with node tests.
2. `background.js`: `shield-exception-request-file` message; `screenFile`
   attaches the grant and reports `exception` state; contract test.
3. `content.js`: file block banner with Request exception / states, reason
   form, approval notice from poll; tests.
4. Version 1.6.4, README, then release (crx, GCS, update.xml, tag) after merge.
