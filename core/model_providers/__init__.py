"""Model providers for the guardrail data plane beyond vLLM / OpenRouter / Ollama
(docs/specs/data-plane-cloud-model-backends.md).

Each provider builds the request for its service and, where its reply is not
OpenAI-shaped, adapts the reply, so callers of core.llm_backend.llm_call /
async_llm_call keep reading ``choices[0].message.content``.

This module stays import-light: /health reads ``summary()`` on every call.
"""
from __future__ import annotations

import os

#: LLM_BACKEND_TYPE values this package serves.
AZURE_TYPES = ("azure_openai", "azure_ai")
BEDROCK_TYPES = ("bedrock",)
GOOGLE_TYPES = ("gemini", "vertex_ai")
CLOUD_TYPES = AZURE_TYPES + BEDROCK_TYPES + GOOGLE_TYPES


def backend_type() -> str:
    return os.getenv("LLM_BACKEND_TYPE", "vllm").strip().lower()


def auth_mode() -> str:
    """``identity`` (Entra ID / cloud credential chain) or ``key``. Explicit
    LLM_BACKEND_AUTH wins. Otherwise ``key``, except Bedrock with no
    LLM_BACKEND_API_KEY, which signs in with the AWS credential chain (the
    spec's default: ``key`` only when a key is set), and Google Cloud
    (``vertex_ai``), which always signs in with a Google identity."""
    v = os.getenv("LLM_BACKEND_AUTH", "").strip().lower()
    if v in ("identity", "key"):
        return v
    if backend_type() in BEDROCK_TYPES and not (os.getenv("LLM_BACKEND_API_KEY") or "").strip():
        return "identity"
    if backend_type() == "vertex_ai":
        return "identity"
    return "key"


def summary() -> dict:
    """What /health says about the model backend: its type and how it signs
    in. Never the model, the endpoint or any credential: /health is public."""
    t = backend_type()
    if os.getenv("ENABLE_LITELLM") == "true":
        return {"type": "litellm"}
    out = {"type": t}
    if t in CLOUD_TYPES:
        out["auth"] = auth_mode()
    return out
