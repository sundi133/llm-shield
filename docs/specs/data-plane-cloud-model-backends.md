---
title: "Spec: data plane on Azure AI Foundry and AWS models"
layout: default
nav_exclude: true
permalink: /specs/data-plane-cloud-model-backends/
description: "Let the guardrail data plane call any model on Azure AI Foundry or AWS (Bedrock, SageMaker) natively from core/llm_backend.py, chosen by configuration, with key or keyless auth, and list a model as validated only after Votal runs the quality evaluation."
---

# Spec: data plane on any Azure AI Foundry or AWS model

Status: approved. Task 1 (Azure, API key) merged in #724. Task 3 (Bedrock)
built 2026-12-29: Converse, SigV4 with the AWS credential chain and optional
assume-role, plus a Bedrock API key as the `key` option; customer guide
`docs/data-plane-bedrock.md`. Tasks 2, 4, 5 and 6 are open. Revised: native
providers in `core/llm_backend.py`, **no LiteLLM sidecar**.

## 1. Problem & outcome

The guardrail data plane (`core/app.py`) asks an LLM for every model-backed
check. `core/llm_backend.py` picks the backend from `LLM_BACKEND_TYPE`:

| `LLM_BACKEND_TYPE` | Where | Auth | Wire format |
|---|---|---|---|
| `vllm` (default) | Votal's fine-tuned model on a GPU (`Dockerfile`, `scripts/start_vllm.sh`), or any OpenAI-compatible server at `LLM_BACKEND_URL` | optional Bearer `LLM_BACKEND_API_KEY` | OpenAI chat completions |
| `openrouter` | Hosted model (`Dockerfile.cloud`, the CPU data plane behind `api.guardrails.votal.ai`) | Bearer `OPENROUTER_API_KEY` | OpenAI chat completions + provider routing |
| `ollama` | Ollama / ollama.com | Bearer `OLLAMA_API_KEY` | native `/api/chat`, adapted to the OpenAI shape by `_adapt_ollama_response` |
| `litellm` | `Dockerfile.litellm` sidecar | proxy | not used by this spec |

Enterprise customers want the guardrail model inside **their own cloud
tenancy**, on the model service they already run: **Azure AI Foundry** or
**AWS**. None of the backends above can reach those services with the auth
those customers use (Entra ID, IAM roles, SigV4).

**Outcome.** One data-plane image (`Dockerfile.cloud`, and the GPU
`Dockerfile`, both install `requirements.txt`) can call, by configuration only:

| New `LLM_BACKEND_TYPE` | Covers | Auth |
|---|---|---|
| `azure_openai` | Azure OpenAI deployments in Foundry (GPT-4.1, GPT-4o, o-series...) | API key or Entra ID |
| `azure_ai` | Foundry serverless and model inference models (DeepSeek, Llama, Mistral, Phi, Grok, Qwen where offered...) | API key or Entra ID |
| `bedrock` | **Any** Bedrock text model through the Converse API: model id, cross-region inference profile id, provisioned throughput or custom model ARN | IAM role / default credential chain, or access keys |
| `sagemaker` | A SageMaker real-time endpoint serving an OpenAI-style chat schema (vLLM / LMI containers), for example Votal's own model | IAM role / default chain |
| `vllm` (existing) | Any OpenAI-compatible endpoint, now also with Entra ID for a Foundry managed online endpoint | Bearer key, or Entra ID (new) |

Success:
- `api.guardrails.votal.ai` keeps running unchanged on `openrouter`.
- A data plane on AKS calls a Foundry model with a managed identity, and one
  on EKS calls a Bedrock model with an IAM role. Both answer
  `/guardrails/input` correctly, with no keys in the pod spec.
- A published supported-models table says, per model, whether Votal has run
  the quality evaluation (section 8).

**Non-goals**
- A LiteLLM sidecar or proxy process. Rejected: an extra process on the guard
  path, a large unpinned dependency, and auth we can't see into.
- Hosting Votal's fine-tuned model on Bedrock Custom Model Import or SageMaker
  for the customer. This spec makes Shield able to *call* such a model.
- A different model per guardrail. One model serves every text check, as
  today.
- Tuning guardrail prompts for a given model. A model that fails the
  evaluation is listed as not validated.
- Portal UI to choose the model (admin plane). This is deployment config.
- Changing `api.guardrails.votal.ai`'s model. It can opt in later like any
  customer.

## 2. Plane & latency contract

- **Plane: data plane only.** Files: `core/llm_backend.py`, a new package
  `core/model_providers/` (one module per provider), `core/app.py` (`/health`
  field). No `admin_app.py` imports.
- **On the guard path: yes.** Every model-backed check calls the configured
  model, through the same functions as today (`llm_call`, `async_llm_call`),
  the same shared `httpx.AsyncClient` / `requests` session, and the same
  timeouts. What changes is the URL, headers and body for the new types, and a
  response adapter.
- **Latency rules for auth on the request path:**
  - **SigV4 signing** (Bedrock, SageMaker) is a local HMAC per request (well
    under 1 ms). Credentials come from botocore's credential provider, which
    caches them and refreshes before expiry.
  - **Entra ID tokens** (about 1 hour) are fetched once at startup, cached,
    and refreshed in the background at 80% of their lifetime. A request never
    waits for a token fetch, except the first one after a refresh failure.
    The async path never blocks the event loop on a token fetch (fetch runs
    in a thread with a lock; one fetch at a time).
  - Test: a 200-request burst performs exactly one token fetch / credential
    resolution.
- The cloud model round trip dominates latency and varies by model and region.
  The evaluation records p50/p95 per model; no single number is quoted for
  "Bedrock" or "Foundry".
- `vllm`, `openrouter` and `ollama` request paths are unchanged (tests pin
  their payloads and headers).

## 3. Data model

None. No Redis keys. Configuration is environment variables only, read at
startup.

| Variable | Used by | Meaning |
|---|---|---|
| `LLM_BACKEND_TYPE` | all | Existing. New values: `azure_openai`, `azure_ai`, `bedrock`, `sagemaker` |
| `LLM_MODEL_NAME` | all | Existing. Azure deployment name; Foundry model name; Bedrock model id / inference profile id / ARN; SageMaker endpoint name |
| `LLM_BACKEND_URL` | `azure_openai`, `azure_ai`, `vllm` | Existing. Resource endpoint, e.g. `https://<res>.openai.azure.com` or `https://<res>.services.ai.azure.com` |
| `LLM_BACKEND_API_KEY` | `azure_openai`, `azure_ai`, `vllm` | Existing. Sent only to the model endpoint (Azure: `api-key` header) |
| `LLM_BACKEND_AUTH` | new | `key` (default when `LLM_BACKEND_API_KEY` is set) or `identity` (Entra ID / AWS default chain) |
| `LLM_BACKEND_API_VERSION` | `azure_openai`, `azure_ai` | New. Azure `api-version`; a tested default is pinned in code |
| `LLM_BACKEND_TOKEN_SCOPE` | Entra ID | New, optional. Default `https://cognitiveservices.azure.com/.default`; `https://ml.azure.com/.default` for a managed online endpoint |
| `AWS_REGION` | `bedrock`, `sagemaker` | Standard AWS variable |
| `AWS_ROLE_ARN`, `AWS_WEB_IDENTITY_TOKEN_FILE`, `AWS_ACCESS_KEY_ID`... | AWS | Standard; read by botocore's default chain (EKS IRSA / pod identity, EC2 role, keys). Optional `SHIELD_AWS_ASSUME_ROLE_ARN` for cross-account |
| `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_FEDERATED_TOKEN_FILE` | Entra ID | Standard; read by `azure-identity` (AKS workload identity, managed identity, service principal) |

Exact endpoint paths, `api-version` defaults and token scopes per Azure
endpoint type are verified against live endpoints in tasks 1 and 2 and pinned
by tests, not assumed.

## 4. API / interface

No new HTTP endpoints. Internally:

- `core/model_providers/<name>.py` each expose
  `build(messages, max_tokens, temperature, response_format) -> (url, headers, body)`
  and `adapt(reply_json) -> OpenAI-shaped dict`, the same contract
  `_adapt_ollama_response` follows today. Callers of `llm_call` /
  `async_llm_call` see the usual `choices[0].message.content` and are not
  changed.
- **Bedrock (Converse):** `POST https://bedrock-runtime.{region}.amazonaws.com/model/{id}/converse`,
  SigV4 service `bedrock`. Messages map to Converse `system` + `messages`
  (text and image blocks). `response_format` (strict JSON schema, used by
  custom policies) maps to a single forced tool whose `inputSchema` is the
  schema; the adapter returns the tool input as the JSON content. Usage and
  stop reason map to the OpenAI fields.
- **SageMaker:** `POST https://runtime.sagemaker.{region}.amazonaws.com/endpoints/{name}/invocations`,
  SigV4 service `sagemaker`, OpenAI-style body; the reply must already be
  OpenAI-shaped (vLLM / LMI). Other container schemas are out of scope.
- **Azure OpenAI:** `POST {endpoint}/openai/deployments/{deployment}/chat/completions?api-version=...`,
  `api-key` header or `Authorization: Bearer <Entra token>`.
- **Azure AI model inference:** `POST {endpoint}/models/chat/completions?api-version=...`,
  `model` in the body, same auth options.
- **Observable changes:**
  - Startup log line: `model backend: type=bedrock model=... auth=identity region=eu-west-1` (no keys, tokens or full URLs with secrets).
  - `GET /health` gains `"model_backend": {"type": ..., "auth": ...}` (auth only for the cloud types). `/health` is public, so it names the backend type but never the model, the endpoint or a credential; the startup log line carries the model and host.
- **Config errors fail at startup** with one message (unknown type, missing
  `LLM_MODEL_NAME`, missing region, `identity` with no resolvable
  credentials). A one-token probe call before serving is deferred to task 2:
  a probe that fails on a transient Azure error would crash-loop the pod, so
  it needs its own retry and timeout design.

## 5. Security & backward compatibility

- **Opt-in only.** Existing `LLM_BACKEND_TYPE` values behave exactly as today;
  default stays `vllm`. No escape-hatch flag needed: new behavior requires a
  new value.
- **Key isolation** keeps the existing rule (`_vllm_api_key`): only
  `LLM_BACKEND_API_KEY` is ever sent to the model endpoint; AWS credentials
  only sign AWS requests; Entra tokens go only to the configured Azure host.
- **Keyless preferred.** Docs lead with managed identity and IAM roles.
- **Never logged:** keys, tokens, signed headers. `LLM_DEBUG` request logging
  redacts `Authorization`, `api-key`, `X-Amz-Security-Token`.
- **Egress:** the data plane reaches only the configured model host plus
  `login.microsoftonline.com` (Entra) or `sts.*.amazonaws.com` (AWS). Docs list
  them for customers' allowlists.
- **Residency:** with a customer's own Foundry or Bedrock model, prompts stay
  in their tenancy. Docs say so, and say the opposite for `openrouter`.

## 6. Packaging & deploy

- **New runtime dependencies** (data plane):
  - `botocore` (SigV4 signing and the AWS credential chain; not all of boto3).
  - `azure-identity` (Entra ID credential chain).
  - Added, pinned, to `requirements.txt` and `requirements-test.txt`. **Not**
    to `requirements-admin.txt`: the admin plane does not import them.
  - Both are **imported lazily**, only when their backend type is selected,
    so `vllm` / `openrouter` startup and memory are unchanged.
  - Validate in a clean venv (`python -m venv /tmp/x && /tmp/x/bin/pip install -r requirements-test.txt`).
- **Images:** `Dockerfile.cloud` (CPU, recommended for cloud models) and
  `Dockerfile` (GPU) pick the dependencies up through `requirements.txt` and
  copy `core/` whole. `Dockerfile.admin` must COPY `core/model_providers/`:
  the admin plane loads `core/llm_backend.py`, whose backend checks import it
  (`tests/test_admin_image_transitive_imports.py` enforces this).
- **Docs:** `docs/data-plane-cloud-models.md`: a recipe each for AKS (workload
  identity) and EKS (IRSA / pod identity), the variables, egress hosts,
  residency note, and the supported-models table.

## 7. Failure modes & edge cases

| Case | Behavior |
|---|---|
| Missing or invalid config | Container fails at startup with one message naming the variable |
| `identity` but no credentials resolvable | Fails at startup (probe) |
| Token / credential refresh fails mid-run | Keep using the cached token until it expires; then model calls fail and the existing error path applies; one warning per minute, not per request |
| 429 / throttling (Bedrock `ThrottlingException`, Azure 429) | Mapped to the existing retry and `LLMResponseError` path inside the existing timeout; the tenant's `fail_mode` decides (open or closed). Honor `Retry-After` within the timeout |
| Model replies without content (filtered, refusal, empty) | Adapter raises `LLMResponseError` with the provider's reason, as `_require_choices` does today; Azure content-filter results are named in the message |
| Model can't do forced tool use / JSON schema | Custom-policy calls fail clearly; the model is listed "not validated for custom policies". No silent prompt-only fallback |
| Verdict format differs from Votal's model | Caught by the evaluation; parsing is not loosened per model |
| Image checks on a text-only model | The probe records image support; if absent, image guardrails log one startup warning and are skipped, as when no vision backend is set today |
| Huge prompt beyond the model's context | Unchanged truncation; provider's error mapped to `LLMResponseError` |
| Concurrent first requests during token fetch | One fetch, others wait on the lock (startup prefetch makes this rare) |

## 8. Test plan (Definition of Done)

**Unit tests** (no network; providers stubbed at the HTTP layer):
- Per provider: URL, headers, body for text, multi-turn, system prompt, image
  input, and `response_format`; adapter turns a recorded reply into the
  OpenAI shape, including tool-use JSON, usage, and error replies.
- SigV4: signed request matches a fixed-clock reference signature (botocore's
  own signer, fixed credentials).
- Entra: token cached, refreshed in the background at 80%, one fetch across a
  200-request burst, never on the event loop.
- Back compat: payloads and headers for `vllm`, `openrouter`, `ollama`
  unchanged (golden tests).
- Key isolation: AWS and Azure secrets never appear in logs, `/health`, or
  requests to other hosts.
- Each section 7 error case.

**Regression guards**
- `botocore` / `azure-identity` absent from `requirements-admin.txt` and not
  imported at module load (import-time test).
- Docs provider list equals the code's list of backend types.

**Integration (manual, logged in this spec)**
- AKS + Foundry model + workload identity; EKS + Bedrock + IRSA:
  `/guardrails/input` block and pass cases, custom policy case, no key in the
  pod spec.

**Quality bar: "Validated" only after Votal runs it**
- Run `scripts/eval_adversarial_fp.py`, `scripts/eval_agentic_fp_holdout.py`,
  the custom-policy cases and `scripts/benchmark_latency.py` against the model.
- Record: attack block rate, benign false-positive rate, custom-policy pass
  rate, p50/p95 latency, image support, date.
- Table statuses: **Validated** (numbers, dated) or **Configurable, not
  validated**. Votal's model via OpenRouter (today's `api.guardrails.votal.ai`)
  is the baseline row.

**Suite:** full `python -m pytest tests -q` green in a clean venv; CI
`pytest` gate passes.

## Tasks (one PR each, in order)

1. **Provider seam + Azure.** `core/model_providers/` contract; move the
   Ollama adapter behind it with no behavior change (golden tests);
   `azure_openai` and `azure_ai` with API keys; `/health` `model_backend`;
   startup probe.
2. **Entra ID.** `LLM_BACKEND_AUTH=identity` for both Azure types and for
   `vllm` (managed online endpoint); token cache and background refresh;
   `azure-identity` dependency.
3. **Bedrock.** Converse request and adapter, forced-tool JSON for custom
   policies, image blocks, SigV4 with the default chain and optional
   assume-role; `botocore` dependency.
4. **SageMaker.** SigV4 `invocations` for OpenAI-style containers.
5. **Docs.** `docs/data-plane-cloud-models.md` with AKS and EKS recipes and the
   empty supported-models table.
6. **Evaluations.** Run the quality bar for the first models and fill the
   table. Needs an Azure and an AWS account.

## Open decisions for approval

1. **First models to evaluate** (proposed: Azure OpenAI GPT-4.1-mini, one
   Foundry DeepSeek or Llama model, Bedrock Claude Haiku, Bedrock Qwen if
   offered in the region) and **which Azure and AWS accounts** to use.
2. **Task order:** Azure first (tasks 1-2) or Bedrock first (task 3), based on
   which customer needs it sooner.
