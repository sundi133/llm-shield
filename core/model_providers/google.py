"""Google Gemini as the guardrail model backend
(docs/specs/gemini-data-plane-backend.md, task 1).

Two ways in, one request body (``generateContent``):

``gemini``     the Gemini API, with an API key:
    POST https://generativelanguage.googleapis.com/v1beta/models/{LLM_MODEL_NAME}:generateContent
    Sign-in: ``LLM_BACKEND_API_KEY`` in the ``x-goog-api-key`` header, never in
    the URL. This API is treated as having no region choice, so a
    ``GOOGLE_CLOUD_LOCATION`` beside it is refused instead of ignored.

``vertex_ai``  Google Cloud, in the location the operator names:
    POST https://{location}-aiplatform.googleapis.com/v1/projects/{GOOGLE_CLOUD_PROJECT}
         /locations/{GOOGLE_CLOUD_LOCATION}/publishers/google/models/{LLM_MODEL_NAME}:generateContent
    Sign-in: Application Default Credentials (Workload Identity on GKE, or a
    service account file). The location is required and never changes on an
    error: text is not sent to a region nobody chose.

The native API is used, not Google's OpenAI-compatible one, because two things
have to be set for guardrail checks:

* **Thinking.** It counts against ``maxOutputTokens``, and most checks ask for
  5 to 20 tokens, so a model that thinks first can answer nothing. Thinking is
  set to the lowest level and the limit gets room for it (``THINKING_ROOM``).
* **Safety filters.** The text being judged is often an attack. The adjustable
  filters are turned off; a refusal by the others is an error, not a verdict.

google-auth is imported only here, and only when ``vertex_ai`` signs in.
"""
from __future__ import annotations

import asyncio
import base64
import binascii
import logging
import os
import re
import threading
from typing import Optional
from urllib.parse import quote, urlsplit

from core.model_providers import GOOGLE_TYPES, auth_mode, backend_type

logger = logging.getLogger("votal.model_providers.google")

GEMINI_HOST = "generativelanguage.googleapis.com"
SCOPE = "https://www.googleapis.com/auth/cloud-platform"
MULTI_REGIONS = ("us", "eu")
SIGN_IN_TIMEOUT_S = 10

_LOCATION_RE = re.compile(r"global|us|eu|[a-z]+(?:-[a-z]+)+[0-9]+")
_PROJECT_RE = re.compile(r"[a-z0-9][a-z0-9.:-]*")
_TRUTHY = ("1", "true", "yes", "on")

IMAGE_TYPES = {"png": "image/png", "jpeg": "image/jpeg", "jpg": "image/jpeg",
               "webp": "image/webp", "heic": "image/heic", "heif": "image/heif"}

SAFETY_CATEGORIES = ("HARM_CATEGORY_HARASSMENT", "HARM_CATEGORY_HATE_SPEECH",
                     "HARM_CATEGORY_SEXUALLY_EXPLICIT", "HARM_CATEGORY_DANGEROUS_CONTENT")

#: Output tokens added for thinking, by LLM_GEMINI_THINKING. Not measured yet:
#: task 3 of the spec replaces these with numbers from a live run.
THINKING_ROOM = {"minimal": 256, "low": 1024, "medium": 4096, "high": 8192, "default": 8192}

#: JSON Schema keywords Gemini reads. Anything else is dropped from a schema.
_SCHEMA_KEYS = frozenset((
    "$ref", "$defs", "$id", "$anchor", "type", "format", "title", "description", "enum",
    "items", "prefixItems", "minItems", "maxItems", "minimum", "maximum", "anyOf", "oneOf",
    "properties", "additionalProperties", "required"))

_FILTERED = ("SAFETY", "PROHIBITED_CONTENT", "BLOCKLIST", "SPII", "RECITATION", "MODEL_ARMOR")
FILTER_HINT = (
    "Google refused the guardrail model's request or answer ({reason}). Guardrail prompts "
    "quote the text being checked, attacks included, and some of Google's filters cannot be "
    "turned off (docs/data-plane-gemini.md)")


class GoogleRequestError(ValueError):
    """A request Gemini cannot take (e.g. an image given by URL)."""


# ── settings ──────────────────────────────────────────────────────────────

def _env(name: str) -> str:
    return (os.getenv(name) or "").strip()


def model_name() -> str:
    return _env("LLM_MODEL_NAME")


def location() -> str:
    return _env("GOOGLE_CLOUD_LOCATION")


def project() -> str:
    return _env("GOOGLE_CLOUD_PROJECT")


def api_key() -> Optional[str]:
    """Only this variable is ever sent to Google; other services' keys never are."""
    return _env("LLM_BACKEND_API_KEY") or None


def thinking() -> str:
    return _env("LLM_GEMINI_THINKING").lower() or "minimal"


def default_host() -> str:
    """The public Google host for this backend and location."""
    if backend_type() == "gemini":
        return GEMINI_HOST
    loc = location()
    if loc == "global":
        return "aiplatform.googleapis.com"
    if loc in MULTI_REGIONS:
        return f"aiplatform.{loc}.rep.googleapis.com"
    return f"{loc}-aiplatform.googleapis.com"


def base_url() -> str:
    return _env("LLM_BACKEND_URL").rstrip("/") or f"https://{default_host()}"


def generate_url() -> str:
    model = quote(model_name(), safe="-._~")
    if backend_type() == "gemini":
        return f"{base_url()}/v1beta/models/{model}:generateContent"
    return (f"{base_url()}/v1/projects/{quote(project(), safe='-._~:')}/locations/"
            f"{quote(location(), safe='-')}/publishers/google/models/{model}:generateContent")


# ── request body ──────────────────────────────────────────────────────────

def _image_part(url: str) -> dict:
    if not url.startswith("data:") or ";base64," not in url:
        raise GoogleRequestError("Gemini takes images as base64 data: URLs only, not links")
    head, data = url[5:].split(";base64,", 1)
    mime = IMAGE_TYPES.get(head.split("/")[-1].lower())
    if not mime:
        raise GoogleRequestError(f"Gemini does not take {head or 'this'} images "
                                 "(png, jpeg, webp, heic or heif only)")
    try:
        base64.b64decode(data, validate=True)
    except (binascii.Error, ValueError):
        raise GoogleRequestError("image data is not valid base64") from None
    return {"inlineData": {"mimeType": mime, "data": data}}


def _parts(content) -> list:
    """OpenAI message content (a string or content parts) as Gemini parts.
    Blank text is dropped."""
    if content is None:
        return []
    if isinstance(content, str):
        return [{"text": content}] if content.strip() else []
    out = []
    for part in content if isinstance(content, list) else [content]:
        if isinstance(part, str):
            if part.strip():
                out.append({"text": part})
        elif isinstance(part, dict) and part.get("type") == "text":
            if str(part.get("text") or "").strip():
                out.append({"text": str(part["text"])})
        elif isinstance(part, dict) and part.get("type") == "image_url":
            img = part.get("image_url")
            out.append(_image_part(img.get("url", "") if isinstance(img, dict) else str(img or "")))
    return out


def clean_schema(schema):
    """``schema`` with only the keywords Gemini reads. Names under
    ``properties`` and ``$defs`` are field names, not keywords, and are kept."""
    if not isinstance(schema, dict):
        return schema
    out = {}
    for k, v in schema.items():
        if k not in _SCHEMA_KEYS:
            continue
        if k in ("properties", "$defs") and isinstance(v, dict):
            out[k] = {name: clean_schema(sub) for name, sub in v.items()}
        elif k in ("anyOf", "oneOf", "prefixItems") and isinstance(v, list):
            out[k] = [clean_schema(sub) for sub in v]
        elif k in ("items", "additionalProperties"):
            out[k] = clean_schema(v)
        else:
            out[k] = v
    return out


def _thinking_config(model: str, level: str) -> tuple[Optional[dict], int]:
    """(thinkingConfig, output tokens to add). The 2.x models take a token
    budget and can turn thinking off; later ones take a level, and the Pro
    models start at ``low``."""
    if level == "default":
        return None, THINKING_ROOM["default"]
    if model.startswith("gemini-2"):
        if level == "minimal" and "pro" not in model:
            return {"thinkingBudget": 0}, 0
        budget = THINKING_ROOM[level]
        return {"thinkingBudget": budget}, budget
    if level == "minimal" and "pro" in model:
        level = "low"
    return {"thinkingLevel": level.upper()}, THINKING_ROOM[level]


def build_payload(messages: list, max_tokens: int, temperature: float,
                  response_format: Optional[dict], strictify) -> dict:
    """``generateContent`` body. System messages go to ``systemInstruction``;
    turns of one role in a row are merged. No Qwen /no_think suffix and no
    vLLM kwargs."""
    system, turns = [], []
    for m in messages or []:
        role = m.get("role")
        parts = _parts(m.get("content"))
        if role == "system":
            system.extend(p for p in parts if "text" in p)
            continue
        if not parts:
            continue
        role = "model" if role == "assistant" else "user"
        if turns and turns[-1]["role"] == role:
            turns[-1]["parts"].extend(parts)
        else:
            turns.append({"role": role, "parts": parts})
    if not turns and system:         # Gemini needs at least one turn
        turns, system = [{"role": "user", "parts": system}], []

    config, room = _thinking_config(model_name(), thinking())
    gen = {"maxOutputTokens": int(max_tokens) + room, "temperature": temperature}
    if config:
        gen["thinkingConfig"] = config
    if response_format:
        gen["responseMimeType"] = "application/json"
        kind = response_format.get("type")
        if kind == "json_schema":    # the OpenAI wrapper, from a chat client
            response_format = (response_format.get("json_schema") or {}).get("schema")
        if kind != "json_object" and response_format:
            gen["responseJsonSchema"] = clean_schema(strictify(response_format))
    body = {"contents": turns, "generationConfig": gen,
            "safetySettings": [{"category": c, "threshold": "OFF"} for c in SAFETY_CATEGORIES]}
    if system:
        body["systemInstruction"] = {"parts": system}
    return body


def loggable(payload: dict) -> dict:
    """Copy of a body with image data replaced by its size (LLM_DEBUG)."""
    def part(p):
        if isinstance(p, dict) and "inlineData" in p:
            return {"inlineData": f"<image {len(str(p['inlineData'].get('data') or ''))} b64 chars>"}
        return p
    turns = [{**t, "parts": [part(p) for p in t.get("parts") or []]}
             for t in payload.get("contents") or []]
    return {**payload, "contents": turns}


# ── reply ─────────────────────────────────────────────────────────────────

def _error(code, message: str) -> dict:
    # The error text can reach the caller of the check; the project id must not.
    message = re.sub(r"projects/[^/\s'\"]+", "projects/...", message)
    if project():
        message = message.replace(project(), "...")
    return {"error": {"code": code, "message": message[:260]}}


def adapt(data, status_code: int = 200):
    """A ``generateContent`` reply in the OpenAI shape, or ``{"error": ...}``
    that the caller turns into LLMResponseError with the reason."""
    if isinstance(data, list) and data:
        data = data[0]
    if not isinstance(data, dict):
        return data
    if data.get("error") or status_code >= 400:
        err = data.get("error") if isinstance(data.get("error"), dict) else {}
        if status_code == 404:
            logger.warning("Google does not offer model %s in %s, or the name is wrong",
                           model_name(), location() or "the Gemini API")
            return _error("NOT_FOUND", "the guardrail model is not available in the configured "
                                       "location, or its name is wrong (named in the server log)")
        return _error(err.get("status") or f"HTTP {status_code}",
                      str(err.get("message") or "no message"))
    blocked = (data.get("promptFeedback") or {}).get("blockReason")
    if blocked:
        return _error("content_filter", FILTER_HINT.format(reason=f"blockReason={blocked}"))
    candidates = data.get("candidates")
    if not isinstance(candidates, list) or not candidates or not isinstance(candidates[0], dict):
        return _error("NO_ANSWER", "Google returned no candidates")
    reason = str(candidates[0].get("finishReason") or "STOP")
    if reason in _FILTERED:
        return _error("content_filter", FILTER_HINT.format(reason=f"finishReason={reason}"))
    text = "".join(
        p["text"] for p in (candidates[0].get("content") or {}).get("parts") or []
        if isinstance(p, dict) and isinstance(p.get("text"), str) and not p.get("thought"))
    if not text.strip():
        if reason == "MAX_TOKENS":
            return _error("NO_ANSWER", "the model used its whole output limit before answering "
                                       "(thinking counts against it: see LLM_GEMINI_THINKING)")
        return _error("NO_ANSWER", f"empty answer (finishReason={reason})")
    usage = data.get("usageMetadata") or {}
    return {
        "model": model_name(),
        "choices": [{"index": 0, "message": {"role": "assistant", "content": text},
                     "finish_reason": "length" if reason == "MAX_TOKENS" else "stop"}],
        "usage": {"prompt_tokens": usage.get("promptTokenCount"),
                  "completion_tokens": (usage.get("candidatesTokenCount") or 0)
                  + (usage.get("thoughtsTokenCount") or 0),
                  "total_tokens": usage.get("totalTokenCount")},
    }


# ── sign-in ───────────────────────────────────────────────────────────────

_creds = None
_lock = threading.Lock()
_refreshing = threading.Event()


def _load_credentials():
    import google.auth
    creds, _ = google.auth.default(scopes=[SCOPE])
    return creds


def _fetch(creds) -> None:
    import requests
    from google.auth.transport.requests import Request
    request = Request(session=requests.Session())
    creds.refresh(lambda *a, **k: request(*a, **{**k, "timeout": SIGN_IN_TIMEOUT_S}))


def _state() -> str:
    """``fresh``, ``stale`` (works, expires within minutes) or ``none``."""
    creds = _creds
    if creds is None or not getattr(creds, "token", None):
        return "none"
    from google.auth.credentials import TokenState
    return {TokenState.FRESH: "fresh", TokenState.STALE: "stale"}.get(creds.token_state, "none")


def _refresh() -> str:
    """The token, fetched if needed. One fetch at a time: the callers that
    waited find a fresh token. A failed refresh keeps a token that still works."""
    global _creds
    with _lock:
        if _state() == "fresh":
            return _creds.token
        try:
            if _creds is None:
                _creds = _load_credentials()
            _fetch(_creds)
        except Exception as e:
            if _state() != "stale":
                raise
            logger.warning("Google sign-in refresh failed, using the current token: %s",
                           type(e).__name__)
        return _creds.token


def _refresh_in_background() -> None:
    if _refreshing.is_set():
        return
    _refreshing.set()

    def run():
        try:
            _refresh()
        except Exception as e:  # noqa: BLE001 - the next call retries and reports
            logger.warning("Google sign-in refresh failed: %s", type(e).__name__)
        finally:
            _refreshing.clear()
    threading.Thread(target=run, daemon=True, name="google-sign-in").start()


def _headers(token: str) -> dict:
    return {"Content-Type": "application/json", "Authorization": f"Bearer {token}"}


def auth_headers() -> dict:
    """Headers for one request (sync callers and key mode)."""
    if backend_type() == "gemini":
        key = api_key()
        return {"x-goog-api-key": key} if key else {}
    state = _state()
    if state == "stale":
        _refresh_in_background()
    return _headers(_creds.token if state != "none" else _refresh())


async def auth_headers_async() -> dict:
    """``auth_headers`` for the event loop: a token fetch runs in a thread."""
    if backend_type() == "vertex_ai" and _state() == "none":
        return _headers(await asyncio.to_thread(_refresh))
    return auth_headers()


def reset_credentials() -> None:
    """Forget cached credentials (tests, and a settings reload)."""
    global _creds
    with _lock:
        _creds = None


# ── startup ───────────────────────────────────────────────────────────────

def _url_errors() -> list[str]:
    custom = _env("LLM_BACKEND_URL")
    if not custom:
        return []
    u = urlsplit(custom)
    host = (u.hostname or "").lower()
    if u.scheme != "https" or not host:
        return ["LLM_BACKEND_URL: must be an https:// URL"]
    if host == default_host():
        return []
    if host.endswith(".p.googleapis.com"):       # Private Service Connect
        return []
    if host.endswith("googleapis.com"):
        return [f"LLM_BACKEND_URL: {host} is not the Google host for these settings "
                f"({default_host()}); unset it"]
    if _env("LLM_BACKEND_URL_TRUSTED").lower() in _TRUTHY:
        return []
    return [f"LLM_BACKEND_URL: {host} is not a Google host. Unset it (an old OpenRouter or "
            "vLLM address?), or set LLM_BACKEND_URL_TRUSTED=on if it is your own private "
            "endpoint for Google"]


def config_errors() -> list[str]:
    """Problems that make every call fail or go to the wrong place, found
    before serving. A sign-in that fails is logged, not returned: the metadata
    server of a new pod can take a few seconds to answer."""
    errors = []
    kind, model = backend_type(), model_name()
    if not model:
        errors.append("LLM_MODEL_NAME: the Gemini model id")
    elif "/" in model:
        errors.append("LLM_MODEL_NAME: Google's own model id, without a prefix "
                      "(gemini-..., not google/gemini-...)")
    if thinking() not in THINKING_ROOM:
        errors.append(f"LLM_GEMINI_THINKING: one of {', '.join(THINKING_ROOM)}")
    if kind == "gemini":
        if auth_mode() != "key":
            errors.append("LLM_BACKEND_AUTH=identity: the Gemini API takes an API key; "
                          "use LLM_BACKEND_TYPE=vertex_ai to sign in with an identity")
        elif not api_key():
            errors.append("LLM_BACKEND_API_KEY: the Gemini API key")
        if location():
            errors.append("GOOGLE_CLOUD_LOCATION: the Gemini API does not process text in a "
                          "region you choose; use LLM_BACKEND_TYPE=vertex_ai, or unset it")
        return errors + _url_errors()
    if auth_mode() != "identity":
        errors.append("LLM_BACKEND_AUTH=key: vertex_ai signs in with a Google identity; unset it")
    if not _PROJECT_RE.fullmatch(project()):
        errors.append("GOOGLE_CLOUD_PROJECT: the Google Cloud project id")
    if not _LOCATION_RE.fullmatch(location()):
        errors.append("GOOGLE_CLOUD_LOCATION: where text is processed, e.g. asia-south1 "
                      "(write global to let Google choose)")
    else:
        errors += _url_errors()
    if errors:
        return errors
    try:
        import google.auth  # noqa: F401
    except ImportError:
        return ["google-auth is not installed: it is needed to sign in to Google Cloud "
                "(it is in requirements.txt)"]
    try:
        _refresh()
    except Exception as e:  # noqa: BLE001 - name the failure, never a secret
        logger.error("Google sign-in failed, so every model-backed check will fail until it "
                     "works: %s: %s", type(e).__name__, str(e)[:200])
    return []


def describe() -> str:
    """Startup log line: type, model, auth, location and host. Never a key."""
    where = f" location={location()}" if backend_type() == "vertex_ai" else ""
    return (f"model backend: type={backend_type()} model={model_name() or '?'} "
            f"auth={auth_mode()}{where} host={urlsplit(base_url()).hostname or '?'} "
            f"thinking={thinking()}")


__all__ = ["GOOGLE_TYPES", "GoogleRequestError", "adapt", "auth_headers", "auth_headers_async",
           "build_payload", "clean_schema", "config_errors", "describe", "generate_url",
           "loggable", "reset_credentials"]
