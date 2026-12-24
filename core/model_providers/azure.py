"""Azure AI Foundry as the guardrail model backend
(docs/specs/data-plane-cloud-model-backends.md, task 1).

Two endpoint kinds, both OpenAI-shaped, so replies need no adapter:

``azure_openai``  an Azure OpenAI deployment (GPT-4.1, GPT-4o...):
    POST {LLM_BACKEND_URL}/openai/deployments/{LLM_MODEL_NAME}/chat/completions?api-version=...
    The deployment is in the path; the body has no ``model``.

``azure_ai``      a Foundry model inference endpoint (DeepSeek, Llama, Mistral, Phi...):
    POST {LLM_BACKEND_URL}/models/chat/completions?api-version=...
    The model is named in the body.

``/openai/v1``    Azure's v1 API (the curl the Foundry portal shows), for either type:
    POST https://<resource>.openai.azure.com/openai/v1/chat/completions
    LLM_BACKEND_URL may be the full URL or end at /openai/v1. The model or
    deployment is named in the body, and no ``api-version`` is sent: v1
    rejects one with HTTP 400 "API version not supported".

Any other full URL ending in /chat/completions is used as given
(``api-version`` added when absent), for endpoint shapes not listed here.

Sign-in: ``api-key: LLM_BACKEND_API_KEY``. Only that variable is ever sent to
the Azure endpoint; other services' keys never are. Entra ID is task 2.
"""
from __future__ import annotations

import os
from typing import Callable, Optional
from urllib.parse import quote, urlsplit

from core.model_providers import AZURE_TYPES, auth_mode

#: Tested ``api-version`` defaults; LLM_BACKEND_API_VERSION overrides.
#: 2024-10-21 is the Azure OpenAI GA version with strict JSON schema output.
DEFAULT_API_VERSION = {"azure_openai": "2024-10-21", "azure_ai": "2024-05-01-preview"}

CONTENT_FILTER_HINT = (
    "Azure's content filter refused the guardrail model's request or answer. "
    "Guardrail prompts quote the text being checked, attacks included, so the "
    "deployment needs a content filter that annotates instead of blocking "
    "(docs/data-plane-cloud-models.md)")


def api_version(backend: str) -> str:
    return os.getenv("LLM_BACKEND_API_VERSION", "").strip() or DEFAULT_API_VERSION[backend]


def model_name() -> str:
    return (os.getenv("LLM_MODEL_NAME") or "").strip()


def api_key() -> Optional[str]:
    return (os.getenv("LLM_BACKEND_API_KEY") or "").strip() or None


def is_v1(base: Optional[str] = None) -> bool:
    """True for Azure's v1 API (``.../openai/v1``), which takes no api-version
    and names the model in the body."""
    if base is None:
        base = os.getenv("LLM_BACKEND_URL") or ""
    path = urlsplit(base.strip()).path.rstrip("/")
    return path.endswith("/openai/v1") or "/openai/v1/" in path


def chat_url(base: str, backend: str) -> str:
    base = (base or "").strip().rstrip("/")
    if is_v1(base):
        return base if "/chat/completions" in base else f"{base}/chat/completions"
    if "/chat/completions" in base:
        if "api-version=" in base:
            return base
        return f"{base}{'&' if '?' in base else '?'}api-version={quote(api_version(backend), safe='')}"
    if backend == "azure_openai":
        path = f"/openai/deployments/{quote(model_name(), safe='')}/chat/completions"
    else:
        path = "/models/chat/completions"
    return f"{base}{path}?api-version={quote(api_version(backend), safe='')}"


def build_payload(messages: list, max_tokens: int, temperature: float,
                  response_format: Optional[dict], backend: str,
                  strictify: Callable[[dict], dict]) -> dict:
    """OpenAI chat body. No Qwen /no_think suffix and no vLLM
    chat_template_kwargs: those are for Votal's model on vLLM only. Images in
    OpenAI content parts pass through as is."""
    payload = {"messages": messages, "max_tokens": max_tokens, "temperature": temperature}
    if backend == "azure_ai" or is_v1():
        payload["model"] = model_name()
    if response_format:
        payload["response_format"] = {"type": "json_schema", "json_schema": {
            "name": "response", "strict": True, "schema": strictify(response_format)}}
    return payload


def auth_headers() -> dict:
    key = api_key()
    return {"api-key": key} if key else {}


def filter_error(result) -> Optional[str]:
    """The reason when Azure's content filter stopped the call: an error with
    code ``content_filter`` (prompt refused, HTTP 400) or a choice with
    ``finish_reason: content_filter`` and no content (answer withheld)."""
    if not isinstance(result, dict):
        return None
    err = result.get("error")
    if isinstance(err, dict) and str(err.get("code") or "").lower() == "content_filter":
        return f"{CONTENT_FILTER_HINT}: {str(err.get('message') or '')[:160]}"
    choices = result.get("choices")
    if isinstance(choices, list) and choices and isinstance(choices[0], dict):
        c = choices[0]
        content = (c.get("message") or {}).get("content")
        if c.get("finish_reason") == "content_filter" and not content:
            # v1 names the filter, e.g. "Response content blocked by label
            # 'JailbreakBlockList'" (Prompt Shields refusing a quoted attack).
            cfr = c.get("content_filter_results") or {}
            detail = (cfr.get("error") or {}).get("message") if isinstance(cfr, dict) else None
            return f"{CONTENT_FILTER_HINT}: {str(detail)[:160]}" if detail else \
                f"{CONTENT_FILTER_HINT} (finish_reason=content_filter)"
    return None


def config_errors(backend: str) -> list[str]:
    """Problems that make every call fail, found before serving."""
    errors = []
    base = (os.getenv("LLM_BACKEND_URL") or "").strip()
    if not base:
        errors.append("LLM_BACKEND_URL: the Azure resource endpoint, e.g. "
                      "https://<resource>.openai.azure.com or https://<resource>.services.ai.azure.com")
    else:
        u = urlsplit(base)
        local = u.hostname in ("localhost", "127.0.0.1", "::1")
        if u.scheme != "https" and not (u.scheme == "http" and local):
            errors.append("LLM_BACKEND_URL: must be an https:// URL")
    if backend == "azure_ai" and not model_name():
        errors.append("LLM_MODEL_NAME: the Foundry model name (sent in the request body)")
    elif backend == "azure_openai" and not model_name() and (
            is_v1(base) or "/chat/completions" not in base):
        errors.append("LLM_MODEL_NAME: the Azure OpenAI deployment name")
    if auth_mode() == "key" and not api_key():
        errors.append("LLM_BACKEND_API_KEY: the Azure API key "
                      "(or LLM_BACKEND_AUTH=identity for Entra ID)")
    if auth_mode() == "identity":
        errors.append("LLM_BACKEND_AUTH=identity: Entra ID sign-in is not available yet; "
                      "use an API key")
    return errors


def describe(backend: str) -> str:
    """Startup log line: type, model, auth and endpoint host. No key, no path."""
    host = urlsplit((os.getenv("LLM_BACKEND_URL") or "").strip()).hostname or "?"
    version = "v1" if is_v1() else api_version(backend)
    return (f"model backend: type={backend} model={model_name() or '?'} "
            f"auth={auth_mode()} host={host} api-version={version}")


__all__ = ["AZURE_TYPES", "DEFAULT_API_VERSION", "api_version", "auth_headers",
           "build_payload", "chat_url", "config_errors", "describe", "filter_error", "is_v1"]
