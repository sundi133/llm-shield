---
title: "Spec: Gemini as the guardrail model, and Shield on Google Kubernetes in India"
layout: default
nav_exclude: true
permalink: /specs/gemini-data-plane-backend/
description: "Run the guardrail data plane on Google Gemini, directly with an API key or through Google Cloud with a workload identity and a fixed region, set by environment variables. Includes a Google Kubernetes Engine install for the portal and the data plane in Mumbai."
---

# Spec: Gemini as the guardrail model, and Shield on Google Kubernetes in India

Status: **approved**, with no fallback outside the chosen provider or region.
Task 1 (both providers and the guide `docs/data-plane-gemini.md`) built in #781, tested
with mocked replies only. Task 2 (GKE overlay, India section) built, rendered but not
run on a cluster. Task 3 is open.

Adds two providers to `docs/specs/data-plane-cloud-model-backends.md` (Azure and
Bedrock are built). It is deployment configuration, not a customer setting.

## 1. Problem & outcome

The data plane can use vLLM, OpenRouter, Ollama, Azure or Bedrock. It cannot call
Google directly. The Kubernetes files are written for OpenShift.

**Outcome**

- `LLM_BACKEND_TYPE=gemini` runs every model-backed check on the Gemini API with
  an API key.
- `LLM_BACKEND_TYPE=vertex_ai` runs them on Google Cloud, in a region the
  operator names, signed in with the pod's identity.
- The operator switches from OpenRouter by changing environment variables. One
  model provider is used at a time. **There is no automatic fallback to another
  provider or region.**
- Installs that change nothing behave exactly as today.
- The portal and the data plane install on Google Kubernetes Engine (GKE) with
  `kubectl apply -k`.

**Non-goals**

- A model per customer (a later spec).
- Gemini through Google's OpenAI-compatible endpoint. The native API is needed
  to control thinking and safety filters.
- Buying or sizing Google capacity.
- A Terraform or Helm install.

## 2. Plane & latency contract

- **Data plane**, on the guard path: the same call functions, client and timeouts
  as today, with a different address, headers and body.
- Google sign-in tokens are cached. A refresh runs in a thread, before expiry,
  never on the event loop.
- **Admin plane:** `core/llm_backend.py` already ships in the admin image, and
  some portal helpers (discovery, policy drafting) call it. The guide sets the
  same variables on both, so those helpers use the same model.
- Not touched: `cap/mint`, `tools/call`.

## 3. Data model

None. No Redis keys.

## 4. Interface

| Variable | `gemini` | `vertex_ai` |
|---|---|---|
| `LLM_BACKEND_TYPE` | `gemini` | `vertex_ai` |
| `LLM_MODEL_NAME` | model id, required | model id, required |
| `LLM_BACKEND_API_KEY` | required | not used |
| `GOOGLE_CLOUD_PROJECT` | not used | required |
| `GOOGLE_CLOUD_LOCATION` | refused if set, because this API is treated as having no region choice | **required**, for example `asia-south1`. `global` must be written out |
| `LLM_BACKEND_URL` | optional | optional, for a private endpoint |
| `LLM_BACKEND_URL_TRUSTED` | `on` marks a private endpoint with a host name that is not Google's | same |
| `LLM_GEMINI_THINKING` | default `minimal` | default `minimal` |

Switching from OpenRouter to Google Cloud in Mumbai:

```bash
LLM_BACKEND_TYPE=vertex_ai
LLM_MODEL_NAME=<model id>
GOOGLE_CLOUD_PROJECT=<project>
GOOGLE_CLOUD_LOCATION=asia-south1
```

`OPENROUTER_API_KEY` can then be removed. If it stays, it is never sent to
Google. An old OpenRouter `LLM_BACKEND_URL` must be removed: startup refuses a
URL that is not a Google host unless it is a private endpoint the operator
marked as such.

**Request.** One module, `core/model_providers/google.py`, builds the
`generateContent` body for both:

- System messages go to the system instruction. Turns of one role in a row are merged.
- Images are sent inline. Links are refused with a clear error, as for Bedrock.
- A check that needs structured output sends its JSON schema.
- **Thinking.** Most checks allow 5 to 20 output tokens. A model that thinks
  first can use them all and answer nothing. So thinking is set to the lowest
  level the model accepts, and the output limit gets extra room for it. The
  answer itself is still read with today's limits. Task 3 measures the room needed.
- **Safety filters.** Shield sends attacks and harmful text on purpose, to be
  judged. The adjustable filters are turned off. Google keeps some that cannot
  be turned off. A refusal by those raises the same error as an Azure or Bedrock
  refusal, so each check follows its own fail open or closed setting.

**Reply.** Adapted to the shape the checks already read. Thinking text is never
passed on. An answer cut off before any text is an error, not a pass.

**Health.** `/health` says `gemini` or `vertex_ai` and how it signs in. Not the
model, project or region, because it is public. The startup log has the model
and region, never a credential.

## 5. Security & backward compatibility

- Opt-in: only the two new type names reach the new code. Golden tests hold the
  other backends' requests unchanged.
- `vertex_ai` signs in with Application Default Credentials: Workload Identity
  on GKE, or a mounted service account file elsewhere. The role is
  `roles/aiplatform.user`.
- **Region safety.** The server refuses to start without a region. It never
  changes region on an error: a full or missing Mumbai endpoint returns an error,
  and does not send text elsewhere.
- The API key travels in a header, never in the URL, so it cannot reach a log.
- HTTPS only.

## 6. Packaging & deploy

- Rebuild both images. Add `core/model_providers/google.py` to `Dockerfile.admin`,
  because `core/llm_backend.py` imports from that package.
- New dependency `google-auth`, imported only for `vertex_ai`: in
  `requirements.txt`, `requirements-admin.txt` and `requirements-test.txt`.
- New overlay `openshift/overlays/gke`:
  - reuses the base (portal, data plane, Redis) and removes the OpenShift-only
    `Route` objects, the one kind plain Kubernetes does not have;
  - adds one internal Ingress with two hosts, for the data plane and the portal;
  - adds a Kubernetes service account for Workload Identity;
  - sets `LLM_BACKEND_TYPE=vertex_ai` on both planes, with placeholders that fail
    at startup until filled in.
- The OpenShift overlays render exactly as before.
- Guide `docs/data-plane-gemini.md`: both providers, GKE in Mumbai, and the
  residency checklist below.

### 6.1 India

Google's documentation was read through search results on 2026-12-30, because
its site is not reachable from the build machine. **The operator must confirm
these with Google before relying on them.**

| Question | What the search results say |
|---|---|
| Is there a Google Cloud region in India? | Yes, `asia-south1` (Mumbai) |
| Gemini processed in Mumbai? | Gemini 3.5 Flash and 3.5 Flash-Lite list `asia-south1` for processing |
| Pay as you go in Mumbai? | Listed for `global`, `us` and `eu` only. **But live calls to 3.5 Flash-Lite in `asia-south1` on 2026-12-30 answered with traffic type `ON_DEMAND`** |
| So what is needed? | Pay as you go works for testing. For production, Google's confirmation that it is supported there, or **Provisioned Throughput** (capacity reserved for a term; for 3.5 Flash the single zone kind) |
| The `global` endpoint? | No residency guarantee |
| The Gemini API with a key? | No region choice found, so not for data that must stay in India |

**A second way to stay in India, with no Gemini:** the existing `split` layout
runs Votal's own model on a GPU node in Mumbai. It needs the same `Route` change
for GKE.

**Residency checklist for the guide:** cluster, disks, backups and logs in
`asia-south1`; Redis in the cluster or a managed one in the same region;
telemetry export and webhooks pointing to Indian endpoints or off; images
mirrored to a registry in the region if required.

## 7. Failure modes & edge cases

| Case | Behavior |
|---|---|
| Region, project, model or key missing | Does not start, and names what is missing |
| Model not offered in the region | Error that names the model and region. No other region is tried |
| Reserved capacity used up, or quota (429) | Existing error path, then the check's fail open or closed setting |
| Sign-in fails at start | Starts, and logs it. Every model check errors until it works |
| Token refresh fails | The current token is used until it expires |
| Thinking used the whole budget | An error that says so |
| Prompt blocked by Google | An error that says so, never the prompt |
| Model retired by Google | The provider's error is logged with the model name |
| Schema feature Gemini does not take | Reduced to the supported subset. A test runs every schema the checks use |

## 8. Test plan (Definition of Done)

- Request and reply tests for both providers: text, merged turns, images, every
  schema used by a check, thinking, safety refusal, empty answer, errors.
- No key in URLs, logs or `/health`.
- Region: required, never changed, `global` only when written out.
- Token refresh is not on the event loop, and a burst refreshes once.
- Golden requests unchanged for the five existing backends.
- `kubectl kustomize` renders `gke` with no `route.openshift.io` object, and the
  OpenShift overlays unchanged. This needs no cluster.
- **Live run** with a real key and project before the guide calls it supported:
  latency, attack block rate, false positives and custom policy results, compared
  with today's model. Until then the guide says "Configurable, not validated".
- Full suite green in a clean venv; CI passes.

## 9. Tasks (one PR each, in order)

1. **Gemini and Vertex providers**, both planes, with the guide.
2. **GKE overlay** and the India section of the guide.
3. **Live evaluation** and results. Needs a Google Cloud project and a key.

## 10. Decisions for approval

1. **No fallback out of the chosen region or provider.** Recommended: yes.
2. **First model to evaluate.** Recommended: Gemini 3.5 Flash-Lite, because it is
   a small model listed for Mumbai.
