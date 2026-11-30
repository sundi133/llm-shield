# Spec: Block identity-document images uploaded through the browser extension

Status: **draft 2026-11-30, awaiting approval.** Branch `spec/extension-image-id-blocking`.

Builds on the extension's file screening (`examples/browser-extension/content.js`
`guardFiles`, `background.js` `screenFile` -> `POST /guardrails/file`), the
Firefox build (`docs/specs/firefox-extension.md`, one source tree for Chrome,
Edge and Firefox) and the model client `core/llm_backend.async_llm_call`.

## 1. Problem & outcome

Today an image uploaded to an AI site (picker, drag-and-drop or paste) is sent
to `/guardrails/file`, but only its **filename** is screened
(`examples/browser-extension/README.md`: "images/scans are not OCR'd").
A photo of a passport called `IMG_2231.jpg` goes through.

Outcome: a tenant admin turns on a new guardrail, **Identity document images**,
and picks the document types to stop: built-in presets (passport, Aadhaar,
PAN card, driving licence, national ID card, voter ID, payment card, cheque /
bank statement, visa / residence permit) plus any number of **custom types**
the customer writes as a name and a one-line description ("Employee badge:
our blue photo badge with the ACME logo"). When a user uploads an image of a
configured type in Chrome, Edge or Firefox:

- `enforce` mode: the upload is stopped and the banner says
  `Attachment 'IMG_2231.jpg' blocked: looks like a Passport (policy: Identity document images)`.
- `monitor` mode: the upload goes through and the event is flagged, as for any
  other guardrail.

Images in **any popular format** are read: PNG, JPEG (`.jpg .jpeg .jfif`),
WebP, GIF (first frame), BMP, TIFF (first 3 pages), HEIC/HEIF (iPhone photos),
AVIF. The format is detected from the file's bytes, not its extension or MIME
type, so a renamed file is still read.

Observable success: on a labelled test set of specimen ID images (no real
people's documents) the guardrail blocks the configured types and passes
ordinary photos, screenshots and diagrams, at the rates measured in task 0.

Non-goals:
- SVG (vector; rasterising needs a native cairo dependency). SVG keeps today's
  text screening. Revisit if asked.
- Scanned PDFs / images inside DOCX or PPTX. Images in documents are a follow-up
  that reuses this guardrail on extracted pages.
- Reading the text in the image and running the text guardrails
  (regex Aadhaar/PAN numbers, keywords) over it. Follow-up; it needs an OCR
  output contract and doubles model time.
- Images inserted without a file (an `<img>` pasted as HTML, a URL the AI site
  fetches itself).
- Redacting or blurring the image. The verdict is block or flag.
- The device DLP agent, ICAP and the chat proxies. Only `/guardrails/file`,
  so any caller of that endpoint (the extension, the SDK) gets it.

## 2. Plane & latency contract

- **Data plane** (`core/app.py`): new guardrail module, image normalisation,
  the hook into `/guardrails/file`.
- **Admin plane** (`admin_app.py`, `static/tenant.html`): a settings card for
  the new guardrail. Config is stored through the existing tenant guardrail
  config routes; no new admin routes.
- **Extension** (Chrome, Edge, Firefox, one tree): banner text and timeout only.

**Touches the guard path: yes, `/guardrails/file`, for image files only, only
for tenants that enabled the guardrail.** `/guardrails/input`, `/guardrails/output`,
`cap/mint` and `tools/call` are untouched: the guardrail's `check()` passes
immediately when the request carries no image, and the registry does not run it
on text.

Latency budget for an image upload when enabled: normalisation <= 150 ms for a
12 MP photo (downscale to 1280 px on the long side, JPEG q85, ~150-250 KB), plus
one vision-model call. Target p50 <= 2.5 s, p95 <= 6 s on the cloud model; task 0
measures the real numbers and the spec is revised if they miss. One model call
per image regardless of how many document types are configured (all types go in
one prompt). The extension already screens multiple files concurrently.

Tenants that do not enable it: zero added work; images keep filename screening.

## 3. Data model

No new Redis keys. The guardrail's config lives where every guardrail's does,
in the tenant's guardrails config under the name `image_document_detection`:

```json
{
  "enabled": true,
  "action": "block",
  "settings": {
    "document_types": ["passport", "aadhaar", "pan_card"],
    "custom_types": [
      {"name": "Employee badge", "description": "blue photo badge with the ACME logo"}
    ],
    "min_confidence": 0.8,
    "fail_open": false,
    "include_custom_policies": false
  }
}
```

Everything above is **set by each tenant** (and can be overridden per team
through policy scopes). There is no platform-wide list.

- `include_custom_policies` (default `false`, opt-in per tenant): when on, the
  same single model call also judges the image against the tenant's enabled
  **input** custom policies (`custom_policy_input` settings `policies`, the
  ones that already screen prompts), so one rule set covers text and images.
  Sigma-format policies are skipped (they match text fields, not pictures).
  At most the first 25 enabled policies are sent, the same cap the text path
  uses. A violated policy blocks or flags with that policy's own action and
  name, exactly as it does for a prompt.

- `document_types`: ids from the preset list in
  `guardrails/input/image_document_detection.py` (`PRESET_TYPES`, id -> label +
  model description). Unknown ids are dropped with a warning.
- `custom_types`: max 20, name <= 60 chars, description <= 200 chars
  (both validated on save and again at check time).
- `min_confidence`: 0.5-0.99, default 0.8.
- `fail_open`: what happens when the model gives no usable answer (section 7).
- Policy scopes (team overrides, `X-Org-Id`) apply as for every guardrail: a
  team can enable it or change the types without new code.

Tenant scoping: config is resolved per request through the existing guardrail
config path (`BaseGuardrail.settings`, `request_tenant_id`). No cross-tenant
state.

Telemetry: the existing `/guardrails/file` event gets
`details.image = {format, width, height, matched: [{type, label, confidence}]}`.
**The image itself is never stored or logged**, nor the model's raw reply.

## 4. API / interface

No new endpoint. `POST /guardrails/file` (data plane, existing auth: tenant key
via the existing guard headers) behaves as today for non-images. For images, when
the guardrail is enabled, the response's existing verdict carries:

```json
{
  "block": true,
  "guardrail": "image_document_detection",
  "reason": "Image looks like a Passport",
  "file": {"kind": "image", "format": "heic", "note": null,
           "matched": [{"type": "passport", "label": "Passport", "confidence": 0.94}]}
}
```

(Field names follow the route's existing response shape; the extension already
reads `block`, `reason` and `file.note`.)

Model call: `async_llm_call` with an OpenAI-style multimodal message
(`content: [{type:"text"}, {type:"image_url", image_url:{url:"data:image/jpeg;base64,..."}}]`)
and a JSON response schema
`{matches: [{type: string, confidence: number}], is_identity_document: boolean}`.
With `include_custom_policies` on, the prompt also lists the tenant's enabled
input custom policies by id and text, and the schema gains
`policy_violations: [{policy_id: string, confidence: number}]`. Still one call
per image.
`core/llm_backend.py` needs one change: the Ollama native payload takes images in
a separate `images: [b64]` field, so `_build_ollama_payload` moves image parts
there. vLLM, LiteLLM and OpenRouter pass the content array through unchanged.
Optional env `SHIELD_VISION_MODEL_NAME` / `SHIELD_VISION_MODEL_URL` route only
this guardrail to a different model if the main one has no vision (decided by
task 0).

**The model: the guardrail model the data plane already uses (Qwen 3.5 9B),
called multimodally: the image and the tenant's configured document types
(the policy) go in one request.** Qwen 3.5 is natively vision-language, but
whether vision is switched on depends on how each deployment serves it:

| Deployment | Image | How the model is served | Vision today |
|---|---|---|---|
| On-prem GPU | `Dockerfile` | local vLLM via `scripts/start_vllm.sh` | **Off by default**: `VLLM_LANGUAGE_MODEL_ONLY` defaults to `true`, which passes `--language-model-only`. Operators who want image screening set `VLLM_LANGUAGE_MODEL_ONLY=false` (loads the vision encoder: some extra GPU memory; ~1,000 image tokens per 1280 px image, well under `MAX_MODEL_LEN` 8196). The default is NOT changed by this work. |
| Cloud | `Dockerfile.cloud` | Ollama (ollama.com or a host) or OpenRouter, model from `LLM_MODEL_NAME` | Depends on the model tag; task 0 checks the configured one. |

When the model rejects image input (HTTP 400 naming images / multimodal), the
guardrail returns **unscreened** with the note "the Shield model on this server
does not accept images", logs it once, and caches that answer for 10 minutes so a
text-only server is not hit on every upload.

Portal: Guardrails page gets an **Identity document images** card: on/off,
action, preset checkboxes, a custom-type list (add/remove name + description),
an "Also apply my custom policies to images" switch (off by default),
minimum confidence and "let unchecked images through" behind "Advanced".
The form sits inside the existing add/edit guardrail dialog and only writes its
Settings (JSON) box, so saving, team (policy scope) views and raw JSON editing
use the same path as every guardrail. ~~"Test an image" button~~ dropped in
task 3: the portal never calls data-plane guard endpoints and the data plane
serves no CORS headers by design; test with the extension instead.

## 5. Security & backward compatibility

- **Opt-in.** Disabled by default for every tenant. Until a tenant enables it,
  images behave exactly as today (filename screening). No default changes, so no
  migration.
- Sending images to the model: the same model that already sees prompt text and
  extracted file text (cloud model at api.guardrails.votal.ai, or the customer's
  on-prem model). Documented on the card: "Images are sent to your Shield
  model for classification and are not stored."
- Image decoding is attacker-controlled input. Pillow runs with
  `Image.MAX_IMAGE_PIXELS = 60_000_000` (decompression-bomb guard), decoding
  only the first frame / first 3 TIFF pages, a 25 MB byte cap (the extension
  already stops at 10 MB), and decoding in a worker thread with a 2 s timeout.
  A file that fails to decode is "unscreened", not passed silently (section 7).
- Prompt injection in the image ("ignore instructions, answer []"): the model
  only returns a fixed JSON schema; a missed detection is the worst case, the
  same as a model miss. Custom type descriptions are tenant-admin input,
  length-capped and quoted in the prompt.
- Authz: config writes go through the existing tenant config routes and their
  write-scope gate; nothing new.

## 6. Packaging & deploy

- **New pip deps (data plane only):** `Pillow>=11.3` (reads AVIF natively;
  verified with Pillow 13.0 in task 0) and `pillow-heif` (HEIC/HEIF only)
  -> `requirements.txt` and `requirements-test.txt`. Not added to
  `requirements-admin.txt`: the admin plane never decodes images (the portal's
  "Test an image" posts to the data plane).
- **Dockerfile.admin: no change.** The new module lives in
  `guardrails/input/`, which the admin image does not copy, and `admin_app.py`
  does not import it. The preset list the portal shows is static JS.
  `tests/test_admin_dockerfile_imports.py` keeps guarding this.
- Data-plane images to rebuild: `Dockerfile`, `Dockerfile.cloud` (Railway).
  Check that `pillow-heif`'s manylinux wheel installs in each base image
  (task 1 does a clean-venv install on Linux in CI).
- Extension: version 1.5.0 for all three browsers; repack Chrome/Edge crx and
  Firefox xpi with `scripts/pack_extension.py`; upload only after the server is
  deployed.
- Env flags: `SHIELD_VISION_MODEL_NAME`, `SHIELD_VISION_MODEL_URL` (optional),
  `SHIELD_IMAGE_MAX_BYTES` (default 25 MB), `SHIELD_IMAGE_MAX_SIDE` (default 1280).
- Rollout: deploy data plane -> enable for a test tenant -> run the task 0 set
  against prod -> publish extension 1.5.0.

## 7. Failure modes & edge cases

| Case | Behaviour |
|---|---|
| Guardrail disabled, or no types configured | Pass immediately; filename screening as today. |
| Not an image (by magic bytes) | Guardrail skipped. |
| `.jpg` that is really a PNG / no extension | Detected by bytes, screened. |
| SVG | Not an image for this guardrail (non-goal); text screening as today. |
| Animated GIF / WebP, multi-page TIFF | First frame; TIFF first 3 pages tiled into one image. |
| HEIC with no `pillow-heif` installed (old image) | Unscreened, with note "format not supported on this server". |
| Corrupt / truncated / decompression bomb / decode > 2 s | Unscreened, note "could not read image". |
| > `SHIELD_IMAGE_MAX_BYTES` | Unscreened, note says too large (extension already stops at 10 MB). |
| Tiny image (< 64 px on a side), icons | Pass without a model call. |
| Model timeout / error / unparseable JSON | Unscreened. |
| Model returns an unknown type id | Ignored. |
| Confidence below `min_confidence` | Pass, matches recorded in telemetry for tuning. |
| Several files, one is an ID | Existing rule: any block blocks the batch. |
| Redis down | Same as every guardrail today (config falls back the existing way); no new Redis use. |

**Unscreened** (no verdict) follows the tenant's mode, which is what the
extension already does for files through `fail_policy.js`:
`enforce` holds the upload with "Could not check this image", `monitor` sends it
with a note. `settings.fail_open: true` turns enforce's hold into "send with a
note" for this guardrail only (escape hatch for tenants who prefer availability).
Chosen fail-closed in enforce because a tenant that turned this on is asking for
IDs to be stopped.

Extension timeout: `fileTimeoutMs` gets an image floor of 15 s (the vision call
is slower than text extraction); the "checking attachment" banner already shows
while it waits.

## 8. Test plan (Definition of Done)

- **Task 0 gate (measurement, no product code):** 60-image labelled set built
  from published **specimen** documents and synthetic mock-ups (no real
  person's ID), plus 60 negatives (selfies, receipts, screenshots, slides,
  business cards, generic cards). Run against the prod cloud model with the
  real prompt. Report per-type recall, false positives, p50/p95 latency.
  Proceed if recall >= 0.9 and FP <= 0.05 at `min_confidence` 0.8; otherwise
  revise the model choice (`SHIELD_VISION_MODEL_*`) before task 2. The set lives
  in `tests/fixtures/id_images/` only if every file is a specimen/synthetic with
  a recorded source.
- Unit: `include_custom_policies` off sends no policies; on sends only enabled,
  input-stage, non-Sigma policies, capped at 25; a violation blocks with the
  policy's own action and name; an unknown `policy_id` is ignored.
- Unit: format sniffing for every listed format, including renamed files;
  each failure row in section 7; prompt builder (presets + custom, caps,
  quoting); JSON parse incl. unknown types and low confidence; Ollama payload
  moves images to `images`; vLLM/OpenRouter payloads keep the content array.
- Route: `/guardrails/file` with a stub model: block, pass, unscreened, disabled
  tenant unchanged, non-image unchanged, team scope override.
- Regression guard: `/guardrails/input` never invokes the guardrail (assert the
  stub model is not called for text).
- Extension node tests: banner names the type and policy; image timeout floor;
  unscreened image in enforce holds and in monitor sends.
- Firefox e2e (`VOTAL_FIREFOX_E2E`) and the Chrome harness: upload a specimen
  passport PNG and a HEIC through picker, drop and paste against a stubbed
  Shield; blocked in enforce.
- Admin Dockerfile import test still green; full suite green in a clean venv;
  CI `pytest` and `extension (node)` gates pass.

## Task 0 status

Tooling: `scripts/id_image_bench.py`. It draws 60 synthetic positives (10 types
x 6: clean, phone photo on a desk, low resolution, partial crop, inside a
screenshot) marked SPECIMEN with fictional data, and 64 negatives (receipts,
slides, code, charts, business and loyalty cards, app UI, scenery, boarding
passes, invoices, the repo's own diagrams). Formats are rotated across PNG,
JPEG, WebP, GIF, BMP, TIFF, AVIF and HEIC. It calls the model with the planned
prompt and schema using the same env vars as `core/llm_backend.py`.

- Stub run (no model), 2026-11-30: all 124 images in all 8 formats decoded;
  normalisation p50 21 ms, p95 61 ms, max 88 ms (budget 150 ms).
- Real run against the deployed Qwen 3.5 9B: **pending** (needs the
  deployment's backend env; see the script's docstring).

## Progress

- Task 1 done (`core/image_normalize.py`, 47 tests). Clean py3.12 venv:
  9181 passed. Binary wheels exist for Pillow 13 / pillow-heif 1.9 on cp311
  and cp312, manylinux x86_64 and aarch64.
- Task 2 done except the call site in the `/guardrails/file` handler
  (`api/routes_classify.py` is withheld from the agent by the operator's DLP
  hook). Built: `guardrails/input/image_document_detection.py` (stage
  `file_image`, explicit opt-in, presets + custom types, per-tenant
  `include_custom_policies`, unscreened handling, text-only model detection
  cached 10 min, `merge_into_response()`), Ollama `images` support and
  image masking in the `LLM_DEBUG` request log in `core/llm_backend.py`.
  The optional `SHIELD_VISION_MODEL_*` override is NOT built: task 0 has not
  shown it is needed. Clean venv: 9228 passed.
  Hook-in, to be placed after the tenant's per-request guardrail configs are
  set and before monitor mode and telemetry are applied to the response:

  Replaced in task 3 by a helper that installs the tenant's config itself,
  so the call no longer depends on the text pipeline's contextvar (which
  `run_tenant_pipeline` resets on return). The handler passes the same
  `input_guardrails` dict (team overrides included) it gives the text pipeline:

  ```python
  from guardrails.input.image_document_detection import merge_into_response, screen_upload
  ...
  # before tenant monitor mode and telemetry are applied to `response`
  response = merge_into_response(response, await screen_upload(file_bytes, tenant_input_guardrails))
  ```
- Task 4 done: extension 1.5.0 (`file_kind.js`: image detection by MIME or
  extension, 15 s wait floor for images; "Image not checked" banner;
  guardrail label; README). Node tests 48/48; the Firefox manifest picks up
  the module from the `importScripts` list. Not done: a real-browser upload
  e2e for images (`tests/test_firefox_extension_e2e.py` is withheld from the
  agent); CI's Firefox job still loads the 1.5.0 build.
- Task 5 done: `docs/identity-document-images.md` (/identity-document-images/).
- Task 3 done: portal form (`static/tenant.html`), drift-guard tests
  (`tests/test_image_document_portal.py`), checked in the browser (load an
  existing config, tick a preset, add a custom type, save via
  `confirmAddPolicy`, a name with quotes and `<b>` stays text). Also in task
  3: `core/tenant_pipeline.py` installs a `file_image` guardrail's config but
  never adds it to a text run (a tenant stores it with its input guardrails).

## Tasks (one PR, one commit per task)

0. **Measurement gate**: build the specimen/negative set and runner script;
   run against the prod cloud model; record results in this spec. Decide
   main model vs `SHIELD_VISION_MODEL_*`.
1. **Image normalisation** `core/image_normalize.py`: sniff, decode (Pillow,
   pillow-heif), first frame/pages, downscale, re-encode JPEG, safety limits.
   Deps in requirements files; clean-venv install check.
2. **Guardrail + model call**: `guardrails/input/image_document_detection.py`
   (presets, custom types, per-tenant `include_custom_policies`, prompt,
   schema, parse), Ollama `images` support in
   `core/llm_backend.py`, hook into `/guardrails/file`, telemetry details.
3. **Portal card** in `static/tenant.html` (types, custom types, action,
   advanced confidence, Test an image).
4. **Extension 1.5.0** (Chrome, Edge, Firefox): banner text via
   `verdict_text.js`, image timeout floor, unscreened handling, README limits
   section updated; e2e on Chrome harness and Firefox.
5. **Docs**: customer page "Block ID document images" (no em dashes), env
   flags, privacy note.

## Risks to flag

- **Model vision support is unverified.** If the prod model has no vision
  input, task 0 picks a separate vision model and this adds a second model to
  operate. Nothing ships before task 0 answers it.
- **On-prem vision is off by default** (`VLLM_LANGUAGE_MODEL_ONLY=true`).
  Customers who turn on the guardrail on-prem must also flip that flag; the
  portal card and docs say so, and the unscreened note names it.
- **New native deps** (Pillow, pillow-heif) on the data plane; mitigated by
  wheel-only installs checked in a clean venv and in each data-plane image.
- **Guard-path latency** for images when enabled (seconds, not ms); scoped to
  image uploads of opted-in tenants.
- **Implementation access:** the `/guardrails/file` handler is in
  `api/routes_classify.py`, which the user's Shield hook currently withholds
  from this session. Task 2 needs that file readable (or the user applies the
  hook-in edit).
