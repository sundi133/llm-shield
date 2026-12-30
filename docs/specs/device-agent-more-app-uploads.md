---
title: "Spec: file uploads from more AI apps on the device agent"
layout: default
nav_exclude: true
permalink: /specs/device-agent-more-app-uploads/
description: The laptop agent screens files uploaded from AI apps beyond ChatGPT and Claude (Perplexity, Microsoft Copilot, Gemini, Grok, DeepSeek, desktop and web) through Shield's /guardrails/file. Opt-in per app.
---

# Spec: file uploads from more AI apps on the device agent

> Status: **APPROVED** (2026-12-08, "approved, start with task 1").
> Task 1 built before task 0: it is behaviour-neutral, because only ChatGPT
> and Claude can be turned on (`READY_FILE_SCREENING_APPS`). The other apps
> show greyed out in the portal and are refused by validation ("not
> available yet") until their agent task ships after task 0 measures them.
> Task 4 (generic) built 2026-12-29 ahead of tasks 2 and 3, because it needs
> no measurement: agent 0.21.0 also honours the per-app ticks,
> `VOTAL_FILE_SCREENING_APPS` and the `file_unmatched_ai_upload` counter
> (from task 2). `generic` joins `READY_FILE_SCREENING_APPS`. Grok and
> DeepSeek and Gemini (task 3, web) and Perplexity (task 2, web only) built
> the same day from the section 10 findings. Copilot and the desktop apps
> remain. Added in build: a host routed only for an app's uploads (not in
> `ai_hosts`) passes every request that is not a screened upload untouched,
> never read as a prompt, because `push.clients6.google.com` serves all of
> Google.
> Changed in review: an unticked named app's multipart upload is still taken
> by generic when generic is ticked, so shipping a named matcher never drops
> an app a generic tenant already screened. "When the matched app is not
> ticked, the request is handled exactly as today" holds with generic off.
> Asked for: "write the spec for desktop app uploads", after testing
> source code protection showed that uploads from desktop AI apps other than
> ChatGPT and Claude reach the AI service without a check.
> Builds on `docs/specs/device-agent-file-screening.md` (agent 0.6.0, the
> ChatGPT and Claude upload matchers).
> Planes:
> - **device agent** (laptop): new upload matchers, a per-app switch;
> - **admin**: the Device DLP policy field and portal checkboxes;
> - **data**: no change (the existing `POST /guardrails/file`).

## 1. Problem & outcome

**Today.**

- The agent screens an upload only when it matches one of two measured
  request shapes (`votal_device_agent/uploads.py` `match_upload`):
  - ChatGPT: `PUT <region>.oaiusercontent.com/files/<id>/raw`;
  - Claude: `POST claude.ai/api/<org>/upload`, multipart.
- Any other upload on an AI host falls through to the prompt screen
  (`capture.screen_http`). That screen reads JSON or text bodies of 1 MB or
  less, so a file is passed with a note ("no readable text" or "request body
  over 1048576 bytes was not screened").
- Some apps upload to a storage host that is not in `ai_hosts` at all (as
  ChatGPT does with `oaiusercontent.com`). The agent tunnels those requests
  without looking at them.
- In the browser, the extension covers these sites by reading the file from
  the page before it is sent. Desktop apps have no extension, so **the agent
  is the only control**. The same gap applies to a browser where the
  extension is not installed.

Desktop AI apps in the Discovery catalog today (`core/discovery/catalog.py`):
ChatGPT, Claude, Perplexity, Cursor, Windsurf, Warp, Grammarly, DeepL, and
the AI browsers Comet, ChatGPT Atlas and Dia. Microsoft Copilot also ships
desktop apps for Windows and macOS.

**Outcome.**

- With the tenant's file screening on and an app ticked, a file uploaded from
  that app is screened by Shield before it leaves the laptop:
  - in the desktop app and in the browser;
  - with the same verdicts, Telemetry rows, notifications and exception
    requests as ChatGPT and Claude today.
- Example: with Source code protection on, uploading `repo.zip` from the
  Perplexity desktop app is blocked as it is from ChatGPT.
- Apps in scope, in order:
  1. **Perplexity** (desktop and web);
  2. **Microsoft Copilot** (desktop and web, `copilot.com` and
     `copilot.microsoft.com`);
  3. **Gemini** (web; no desktop app found);
  4. **Grok** and **DeepSeek** (web).
- An optional **generic** matcher: any `multipart/form-data` request with a
  file part, on any AI host. It catches apps nobody has measured yet, at the
  cost of a wait on every such request. Off unless ticked.

**Non-goals.**

- **IDE and coding agents** (Cursor, Windsurf, Copilot in VS Code, Claude
  Code). They send code as model context, not as file uploads, often in
  binary protocols (Cursor uses gRPC to `api2.cursor.sh`). Those are covered
  by the agent hooks work (`docs/specs/agent-hooks-prompt-check.md`,
  `docs/specs/agent-hooks-tool-policies.md`, and the VS Code Copilot hooks
  spec on branch `spec/vscode-agent-hooks`), not here.
- **AI browsers** (Comet, ChatGPT Atlas, Dia): their built-in assistant reads
  the page, not an uploaded file. Separate spec if needed.
- **Grammarly and DeepL**: they send typed text, not files. The prompt screen
  is what applies.
- Redacting inside a file (unchanged: a file is passed or blocked).
- Apps that pin certificates or bypass the system proxy. If task 0 finds one,
  it is listed as not covered, not worked around.
- Any change to `/guardrails/file` or to the extension.

## 2. Plane & latency contract

- **Device agent.** Only a request that matches an upload shape waits for
  Shield, as today. The added work for every other request is the same as
  for ChatGPT and Claude today: one host check and a few string checks,
  with no body read. An upload waits up to the policy's `model_timeout_ms`
  for documents and at least 15 s for images, unchanged.
  - The **generic** matcher makes every multipart request with a file part on
    an AI host wait. That is why it is a separate opt-in.
- **Data plane.** Unchanged. It is the existing `POST /guardrails/file` with
  the device key, the existing per-device-key minute cap
  (`SHIELD_DEVICE_FILE_PER_MIN`), and the existing audit row.
  `X-Shield-Destination` is the app's own host (section 4), so source code
  protection and sanctioned AI hosts work as they do now.
- **Admin plane.** One new optional field in the Device DLP policy and its
  checkboxes. No new admin imports.
- **Guard path** (`/guardrails/*`, `cap/mint`, `tools/call`): no server
  change. Each upload is one more `/guardrails/file` call, as a ChatGPT
  upload is today.

## 3. Data model

**Policy** (`dlp_policy:{tenant_id}`, `core/dlp/device_policy.py`), a new
optional field, carried in the signed bundle:

```json
"file_screening_apps": ["chatgpt", "claude", "perplexity", "copilot"]
```

- The allowed values are `chatgpt`, `claude`, `perplexity`, `copilot`,
  `gemini`, `grok`, `deepseek` and `generic`. Duplicates are removed and
  unknown values are a validation error.
- **Absent means `["chatgpt", "claude"]`**, which is today's behaviour. It
  is stored only when it differs from that, so a saved policy keeps its hash
  (the same rule as `file_screening` and `google_ai_mode`).
- It applies only when `file_screening` is true.
- Per tenant, not per fleet, like `file_screening`.

**Upload hosts.** `FILE_UPLOAD_HOSTS` becomes a table from app to storage
hosts:

```python
FILE_UPLOAD_HOSTS = {"chatgpt": ("oaiusercontent.com",), "perplexity": (...), ...}
```

- The hosts are filled in from task 0's measurements, never guessed.
- `effective_ai_hosts(policy)` adds the hosts of **ticked apps only**.
- A host is added only when it names that app's own storage (an exact bucket
  host such as `<bucket>.s3.amazonaws.com`), never a shared parent such as
  `s3.amazonaws.com` or `googleapis.com`. Intercepting a whole cloud
  provider is out of the question (section 5).

**Agent.** `uploads.py` gets one matcher per app (method, host, path,
headers) and one extractor per app (where the file and its name are).

- The name cache (`NameBook`) is generalised: an app whose upload carries no
  file name gets its name from the request that announced it, as ChatGPT
  does, keyed by that app's upload ID.
- The cache limits are unchanged: 10 minutes, at most 256 names.

**Redis:** nothing new. **Telemetry:** the existing `/guardrails/file` row.
The agent's Decision has `source="proxy-file"` and `app` set to the matched
app key, so Telemetry can tell a Perplexity upload from a ChatGPT upload.

## 4. API / interface

**Matchers.** The table below lists what is known before task 0. Task 0
replaces each "to measure" cell with the measured request, as section 10 of
the file-screening spec did for ChatGPT and Claude.

| App | Upload request | File, name, type | Destination sent to Shield |
|---|---|---|---|
| ChatGPT | unchanged | unchanged | `chatgpt.com` |
| Claude | unchanged | unchanged | `claude.ai` |
| Perplexity | to measure (web and the macOS and Windows apps) | to measure | `perplexity.ai` |
| Copilot | to measure (`copilot.com`, the Windows and macOS apps) | to measure | `copilot.com` |
| Gemini | to measure (`gemini.google.com`) | to measure | `gemini.google.com` |
| Grok | to measure (`grok.com`) | to measure | `grok.com` |
| DeepSeek | to measure (`chat.deepseek.com`) | to measure | `chat.deepseek.com` |
| generic | `POST` or `PUT` on an AI host, `multipart/form-data`, with a part that has a `filename` | that part | the request host |

- `upload_destination(host)` (engine.py) maps each storage host to its app's
  host. Without that mapping, a Perplexity file going to a storage bucket
  would reach Shield as that bucket, and the AI Inventory sanction would
  never match it.
- An app whose upload is split into chunks is screened only if task 0 finds
  that the whole file is in one request up to 10 MB, as with ChatGPT. If it
  is chunked, that app is dropped from this spec and listed as not covered.
  Screening one chunk would be screening part of a file.
- When the matched app is not ticked, the request is handled exactly as
  today.

**Proxy** (`proxy.py`): no change in shape. `screen_upload` is called for a
matched upload as now. The `response()` hook that learns ChatGPT's file
names learns names for any app that needs it, on that app's exact path,
JSON, under 64 KB.

**Agent outputs:** the same block shape (`blocks.block_response`), the desktop
notification, exception requests, the oversize archive probe from 0.8.7, the
counters and the `agent.log` lines. The log line gains the app key.

**Portal** (Device DLP > Policy, under "Screen files and images"): one
checkbox per app, with ChatGPT and Claude ticked. "Any other upload
(generic)" comes last, with the line "Every upload to an AI site waits for
Shield." Ticking an app with a storage host shows: "Macs need the reissued
tenant root and the new MDM profile before uploads to this app are
screened."

**Status:** `votal-device-agent status` lists the apps whose uploads are
screened on this laptop. An app whose storage host the laptop's CA does not
cover yet shows as `not_covered`.

## 5. Security & backward compatibility

- **Opt-in, non-breaking.**
  - Absent `file_screening_apps` means ChatGPT and Claude, exactly as today.
  - No tenant's laptops change until an admin ticks another app.
  - Older agents ignore the field and keep screening ChatGPT and Claude.
- **Escape hatches.**
  - Untick the app in the portal: the laptops stop at their next policy sync,
    and the storage host leaves the PAC file.
  - On one laptop, `VOTAL_FILE_SCREENING=off` (existing) turns off every
    upload screen. A new `VOTAL_FILE_SCREENING_APPS=chatgpt,claude` limits
    one laptop to the apps it lists. It can only narrow the policy, never
    widen it, like the existing switch.
- **Tenant root (a past incident).** A storage host joins
  `effective_ai_hosts` only when its app is ticked. On Macs in tenant CA
  mode, that host is outside the current tenant root until the root is
  reissued and the new MDM profile is installed.
  - Agent 0.7.6 (PR #631) no longer loops on such a host. It passes the host
    through uninspected and reports it.
  - So ticking an app before the profile is updated fails open for that app,
    never into a restart loop.
  - The portal says this when the box is ticked.
  - Windows (device CA) picks up the host at the next sync.
- **No broad interception.** Only exact app-owned storage hosts are added.
  This rule is enforced by validation, which rejects a bare cloud provider
  parent, and by a test.
- **What leaves the laptop.** Unchanged:
  - the file goes only to the tenant's Shield;
  - capture follows `X-Shield-Capture`;
  - an archive over 10 MB sends only its name and size;
  - other files over 10 MB are sent on and noted.
- **Response bodies.** The agent already reads one response (ChatGPT's file
  answer). Each new one is limited the same way: the exact path, JSON, under
  64 KB, and only the upload ID and name are kept.

## 6. Packaging & deploy

- **No new dependencies.** Standard library only, as `uploads.py` is today.
- **Agent:** the next free version at merge time. 0.9.0 to 0.12.0 are claimed
  by open PRs #642 to #645, so expect 0.8.8 or later. Release with the
  `device-agent-v*` tag. Kits default to it (`core/dlp/kits.py`).
- **Admin plane:** `core/dlp/device_policy.py` and `static/tenant.html`,
  which `admin_app.py` already imports or serves. `Dockerfile.admin` needs no
  change, and `tests/test_admin_dockerfile_imports.py` guards that.
- **Data plane:** no change and no deploy needed for this spec.
- **Runbook:** `docs/device-dlp-runbook.md` "Screening uploads" lists the
  apps, the root reissue step and the new laptop switch.
- **Tenant root:** reissue and push the profile for tenants that tick an app
  with a storage host. The existing flow applies.

## 7. Failure modes & edge cases

| Case | Behaviour |
|---|---|
| App ticked, storage host outside the Mac's tenant root | Passed uninspected (agent 0.7.6 behaviour); `status` shows the app `not_covered`; posture counts it. |
| App changes its upload request after release | The matcher stops matching; the request falls back to today's handling (passed with a note). A counter, `file_unmatched_ai_upload`, counts multipart and binary bodies over 64 KB on AI hosts that no matcher took, so a silent break shows in the heartbeat. |
| Upload sent in chunks | App not covered (section 4). Never screen one chunk. |
| App pins certificates or ignores the system proxy | Not covered; task 0 records it. Traffic is not broken: pinned apps fail on their own when intercepted, so a pinned app's storage host is never added. |
| Upload with no recoverable name | Screened as `attachment` plus its type, as ChatGPT is today. |
| Shield slow or down | `fail_mode`, as today. |
| Over 10 MB | Archive: name and size only (0.8.7). Anything else: sent and noted. |
| Generic matcher on a request that is not really an upload (a form with a file field the app uses for something else) | Screened like any file. That is why generic is opt-in and last. |
| A desktop app and the extension both see a browser upload | Unchanged: one check, one request (agent 0.8.1 and extension 1.6.5 rule). The extension asks the agent first. |
| A laptop's per-minute file budget (20) or the data plane cap | Unchanged; `fail_mode` decides past it. |

## 8. Test plan (Definition of Done)

- **Policy:**
  - absent field means `["chatgpt", "claude"]`;
  - stored only when it differs, so the hash is unchanged for old policies;
  - unknown and duplicate values;
  - `effective_ai_hosts` adds storage hosts only for ticked apps and only
    when `file_screening` is on;
  - a bare cloud parent host is rejected.
- **Matchers:** for each app, a recorded request from task 0 (headers and a
  synthetic body) matches, and near misses do not:
  - wrong method, path or host;
  - a JSON prompt on the same host.
- **Extractors:** for each app:
  - name, type and bytes extracted;
  - the name recovered through the name cache when the upload has none;
  - a malformed body yields "no file", and the request is passed and noted.
- **Destination:** each storage host maps to its app's host, so a sanctioned
  `perplexity.ai` passes a Perplexity upload.
- **Agent end to end** (fake Shield, as `tests/test_device_agent_file_screening.py`):
  - a ticked app's upload is blocked in enforce and passed in monitor;
  - an unticked app's upload is handled as today;
  - the oversize archive probe works for the new apps;
  - `VOTAL_FILE_SCREENING_APPS` narrows and never widens;
  - `file_unmatched_ai_upload` counts.
- **Regression guards:**
  - the ChatGPT and Claude tests stay unchanged and pass;
  - the matcher table, the storage-host table and the portal checkbox list
    hold the same app keys (one test).
- **Live check (task 5):** on one Mac and one Windows laptop, with
  synthetic files, the POC files from
  `docs/poc-source-code-protection.md` are blocked from each ticked desktop
  app, and from the browser without the extension.
- Full suite green in a clean venv; node extension tests unchanged; CI
  `pytest` gate.

## 9. Tasks (one PR each, in order)

0. **Measure (no code).** For each app, on macOS and Windows, with synthetic
   files only:
   - the upload request (method, host, path, headers, where the bytes and
     name are);
   - any storage host and whether the upload is chunked;
   - whether the desktop app uses the system proxy and accepts the agent's
     CA.

   Record the results in a "Task 0 findings" section of this spec, and drop
   any app that is chunked, pinned or proxy-blind. Needs the Perplexity and
   Copilot desktop apps installed on the test Mac and Windows laptop (only
   ChatGPT and Claude are installed on the Mac today).
1. **Admin plane:** `file_screening_apps` (validation, default, hash rule),
   the `FILE_UPLOAD_HOSTS` table, `effective_ai_hosts`, the portal checkboxes
   and the root warning. Built: `FILE_UPLOAD_HOSTS_BY_APP`,
   `READY_FILE_SCREENING_APPS` (an app joins it in its agent task),
   `CLOUD_PARENT_HOSTS` (no upload host may be one, held by a test).
   Unticking ChatGPT or Claude takes effect on agents from task 2 on; agents
   0.8.7 and earlier screen both whatever is ticked.
2. **Agent, Perplexity and Copilot:**
   - matchers, extractors, name cache, destination mapping;
   - the per-app switch and `VOTAL_FILE_SCREENING_APPS`;
   - the unmatched counter;
   - agent release.
3. **Agent, Gemini, Grok and DeepSeek:** the same, for the web flows.
4. **Agent, generic matcher** (opt-in).
5. **Runbook and live check** on Mac and Windows; update the POC page's
   desktop section.

## 10. Task 0 findings (web, 2026-12-29)

Measured in Chrome on macOS, signed in, uploading one made-up 97-byte text
file to each app's composer (not sent in a chat). Request shapes only; no
values were recorded. Desktop apps are not measured yet.

| App | Upload request | File, name, type | Storage host | Generic catches it |
|---|---|---|---|---|
| Perplexity | 1. `POST www.perplexity.ai/rest/uploads/batch_create_upload_urls` (JSON `files`) returns a presigned S3 form. 2. `POST https://ppl-ai-file-upload.s3.amazonaws.com/`, `multipart/form-data`, S3 policy fields then `file` last | part `file`, its filename and Content-Type | `ppl-ai-file-upload.s3.amazonaws.com` (a bucket host, not `s3.amazonaws.com`) | yes, once the bucket host is routed (ticking Perplexity) |
| Copilot | not measured: `copilot.com` sent the test browser to a Microsoft 365 sign-in | | | |
| Gemini | 1. `POST push.clients6.google.com/upload/` with `x-goog-upload-protocol: resumable`, `x-goog-upload-command: start`, body `File name: <name>`; the answer's `x-goog-upload-url` is the same host and path with `upload_id`. 2. `POST` that URL with `x-goog-upload-command: upload, finalize`, `x-goog-upload-offset: 0`, the raw file as the body | the whole body; the name from step 1 (NameBook by `upload_id`); type from the extension | `push.clients6.google.com` (Google's shared upload host: match only `Origin: https://gemini.google.com`) | no (not multipart) |
| Grok | `POST grok.com/http/upload-file-v2/direct`, `multipart/form-data` | part `file` | none | yes |
| DeepSeek | `POST chat.deepseek.com/api/v0/file/upload_file`, `multipart/form-data` (plus a proof-of-work header) | part `file` | none | yes |

None of the measured web uploads is chunked for a small file. Gemini's
protocol allows chunks (`upload` without `finalize`): a request that does not
finalize at offset 0 is not one whole file, so it is sent and noted, never
screened in part.

## Invariant checklist

- **Off the hot path:** no server change; only matched uploads wait on the
  laptop; generic is a separate opt-in.
- **Two planes:** agent and admin; data plane unchanged.
- **`Dockerfile.admin`:** no new admin imports.
- **Dependencies:** none new.
- **Secure by default, non-breaking:**
  - absent field means today's two apps;
  - every new app is opt-in;
  - laptop switch to narrow;
  - the root-reissue failure mode fails open by design (agent 0.7.6).
- **Self-contained PRs:** each task carries its tests and runbook lines.
