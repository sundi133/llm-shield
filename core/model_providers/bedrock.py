"""Amazon Bedrock as the guardrail model backend
(docs/specs/data-plane-cloud-model-backends.md, task 3).

``LLM_BACKEND_TYPE=bedrock`` calls any Bedrock text model through the Converse
API, which is the same request for every model family:

    POST https://bedrock-runtime.{AWS_REGION}.amazonaws.com/model/{LLM_MODEL_NAME}/converse

``LLM_MODEL_NAME`` is a model id (``anthropic.claude-haiku-...``), a
cross-region inference profile id (``apac.anthropic...``), or an ARN
(provisioned throughput, imported or custom model, application inference
profile). ``LLM_BACKEND_URL``, when set, replaces the regional host, for a VPC
interface endpoint (PrivateLink).

Sign-in (``LLM_BACKEND_AUTH``):

``identity`` (the default when ``LLM_BACKEND_API_KEY`` is unset)
    SigV4 with botocore's default credential chain: EKS pod identity or IRSA,
    an EC2 / ECS role, ``AWS_ACCESS_KEY_ID``... Optional
    ``SHIELD_AWS_ASSUME_ROLE_ARN`` assumes a role in another account first.
    Signing is a local HMAC per request; botocore caches the credentials and
    refreshes them before they expire. The async path never refreshes on the
    event loop (``signed_async``).
``key``
    A Bedrock API key in ``LLM_BACKEND_API_KEY``, sent as
    ``Authorization: Bearer``. No botocore needed.

Replies are Converse-shaped; ``adapt`` turns them into the OpenAI shape the
guardrails read. ``response_format`` (custom policies) becomes one forced tool
whose input schema is the schema; the tool input comes back as the JSON
content.

botocore is imported only here, and only when this backend signs: vllm,
openrouter and Azure start without it.
"""
from __future__ import annotations

import asyncio
import base64
import binascii
import json
import os
import threading
from typing import Optional
from urllib.parse import quote, urlsplit

from core.model_providers import BEDROCK_TYPES, auth_mode

SIGNING_SERVICE = "bedrock"
TOOL_NAME = "response"
ROLE_SESSION_NAME = "votal-shield"
IMAGE_FORMATS = {"png": "png", "jpeg": "jpeg", "jpg": "jpeg", "gif": "gif", "webp": "webp"}

FILTER_HINT = (
    "Bedrock stopped the guardrail model's answer (stopReason={reason}). Guardrail "
    "prompts quote the text being checked, attacks included; a model or guardrail "
    "that filters them cannot be used for checks (docs/data-plane-bedrock.md)")


class BedrockRequestError(ValueError):
    """A request Bedrock cannot take (e.g. an image given by URL)."""


# ── settings ──────────────────────────────────────────────────────────────

def model_name() -> str:
    return (os.getenv("LLM_MODEL_NAME") or "").strip()


def region() -> str:
    return (os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION") or "").strip()


def api_key() -> Optional[str]:
    return (os.getenv("LLM_BACKEND_API_KEY") or "").strip() or None


def base_url() -> str:
    custom = (os.getenv("LLM_BACKEND_URL") or "").strip().rstrip("/")
    return custom or f"https://bedrock-runtime.{region()}.amazonaws.com"


def converse_url() -> str:
    # Percent-encode the id as botocore does (an ARN's ':' and '/'); SigV4
    # then encodes the path again for the canonical request.
    return f"{base_url()}/model/{quote(model_name(), safe='-._~')}/converse"


# ── request body ──────────────────────────────────────────────────────────

def _image_block(url: str) -> dict:
    if not url.startswith("data:") or ";base64," not in url:
        raise BedrockRequestError("Bedrock takes images as base64 data: URLs only, not links")
    head, data = url[5:].split(";base64,", 1)
    fmt = IMAGE_FORMATS.get(head.split("/")[-1].lower())
    if not fmt:
        raise BedrockRequestError(f"Bedrock does not take {head or 'this'} images "
                                  "(png, jpeg, gif or webp only)")
    try:
        base64.b64decode(data, validate=True)
    except (binascii.Error, ValueError):
        raise BedrockRequestError("image data is not valid base64") from None
    # The JSON wire form of a Converse blob is its base64 text.
    return {"image": {"format": fmt, "source": {"bytes": data}}}


def _blocks(content) -> list:
    """OpenAI message content (a string or content parts) as Converse blocks.
    Empty text is dropped: Converse rejects blank text blocks."""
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
            out.append(_image_block(img.get("url", "") if isinstance(img, dict) else str(img or "")))
    return out


def build_payload(messages: list, max_tokens: int, temperature: float,
                  response_format: Optional[dict]) -> dict:
    """Converse body. System messages go to ``system``; turns of the same role
    in a row are merged, because Converse needs user and assistant to
    alternate. No Qwen /no_think suffix and no vLLM kwargs."""
    system, turns = [], []
    for m in messages or []:
        role = m.get("role")
        blocks = _blocks(m.get("content"))
        if role == "system":
            system.extend({"text": b["text"]} for b in blocks if "text" in b)
            continue
        if not blocks:
            continue
        role = "assistant" if role == "assistant" else "user"
        if turns and turns[-1]["role"] == role:
            turns[-1]["content"].extend(blocks)
        else:
            turns.append({"role": role, "content": blocks})
    body = {"messages": turns,
            "inferenceConfig": {"maxTokens": int(max_tokens), "temperature": temperature}}
    if system:
        body["system"] = system
    if response_format:
        body["toolConfig"] = {
            "tools": [{"toolSpec": {
                "name": TOOL_NAME,
                "description": "Return the answer as this JSON object.",
                "inputSchema": {"json": response_format}}}],
            "toolChoice": {"tool": {"name": TOOL_NAME}},
        }
    return body


def encode(body: dict) -> bytes:
    """The exact bytes that are signed and sent."""
    return json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


# ── reply ─────────────────────────────────────────────────────────────────

_FINISH = {"end_turn": "stop", "stop_sequence": "stop", "tool_use": "stop",
           "max_tokens": "length", "model_context_window_exceeded": "length"}
_FILTERED = ("guardrail_intervened", "content_filtered")


def adapt(data, status_code: int = 200, error_type: Optional[str] = None):
    """A Converse reply in the OpenAI shape, or ``{"error": ...}`` that the
    caller's no-answer path turns into LLMResponseError with the reason."""
    if not isinstance(data, dict):
        return data
    if "output" not in data:
        msg = data.get("message") or data.get("Message")
        if msg is not None or status_code >= 400:
            code = (error_type or str(data.get("__type") or "")).split(":", 1)[0].split("#")[-1]
            return {"error": {"code": code or f"HTTP {status_code}",
                              "message": str(msg or "no message")[:200]}}
        return data
    reason = str(data.get("stopReason") or "")
    if reason in _FILTERED:
        return {"error": {"code": "content_filter", "message": FILTER_HINT.format(reason=reason)}}
    msg = (data.get("output") or {}).get("message") or {}
    texts, tool_input = [], None
    for block in msg.get("content") or []:
        if not isinstance(block, dict):
            continue
        if "toolUse" in block and tool_input is None:
            tool_input = (block["toolUse"] or {}).get("input")
        elif isinstance(block.get("text"), str):
            texts.append(block["text"])
        # reasoningContent (DeepSeek R1 and other thinking models) is skipped:
        # guardrails read the answer only.
    content = json.dumps(tool_input, ensure_ascii=False) if tool_input is not None else "".join(texts)
    usage = data.get("usage") or {}
    return {
        "model": model_name(),
        "choices": [{"index": 0,
                     "message": {"role": "assistant", "content": content},
                     "finish_reason": _FINISH.get(reason, reason or "stop")}],
        "usage": {"prompt_tokens": usage.get("inputTokens"),
                  "completion_tokens": usage.get("outputTokens"),
                  "total_tokens": usage.get("totalTokens")},
    }


# ── sign-in ───────────────────────────────────────────────────────────────

_creds = None
_creds_lock = threading.Lock()


def _resolve_credentials():
    """botocore credentials, built once: the default chain, then the optional
    cross-account role. Refreshable credentials refresh themselves."""
    global _creds
    with _creds_lock:
        if _creds is not None:
            return _creds
        import botocore.session
        session = botocore.session.get_session()
        if region():
            session.set_config_variable("region", region())
        creds = session.get_credentials()
        if creds is None:
            raise RuntimeError("no AWS credentials found (pod identity / IRSA, instance role, "
                               "or AWS_ACCESS_KEY_ID)")
        role = (os.getenv("SHIELD_AWS_ASSUME_ROLE_ARN") or "").strip()
        if role:
            from botocore.credentials import (AssumeRoleCredentialFetcher,
                                              DeferredRefreshableCredentials)
            fetcher = AssumeRoleCredentialFetcher(
                client_creator=session.create_client, source_credentials=creds,
                role_arn=role, extra_args={"RoleSessionName": ROLE_SESSION_NAME})
            creds = DeferredRefreshableCredentials(method="assume-role",
                                                   refresh_using=fetcher.fetch_credentials)
        _creds = creds
        return creds


def _needs_blocking_fetch() -> bool:
    """True when getting credentials may wait on the network: not resolved
    yet, or a refreshable credential due for refresh."""
    creds = _creds
    if creds is None:
        return True
    check = getattr(creds, "refresh_needed", None)
    return bool(check()) if callable(check) else False


def _sign(url: str, body: bytes, frozen) -> dict:
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    req = AWSRequest(method="POST", url=url, data=body,
                     headers={"Content-Type": "application/json"})
    SigV4Auth(frozen, SIGNING_SERVICE, region()).add_auth(req)
    return dict(req.headers.items())


def signed(url: str, body: bytes) -> dict:
    """Headers for one request: SigV4 in identity mode, Bearer in key mode."""
    if auth_mode() == "key":
        return {"Content-Type": "application/json", "Authorization": f"Bearer {api_key()}"}
    return _sign(url, body, _resolve_credentials().get_frozen_credentials())


async def signed_async(url: str, body: bytes) -> dict:
    """``signed`` for the event loop: a credential fetch or refresh (STS,
    instance metadata) runs in a thread; the common case signs inline."""
    if auth_mode() == "key":
        return signed(url, body)
    if _needs_blocking_fetch():
        frozen = await asyncio.to_thread(lambda: _resolve_credentials().get_frozen_credentials())
    else:
        frozen = _creds.get_frozen_credentials()
    return _sign(url, body, frozen)


def auth_headers() -> dict:
    """Static headers (key mode only); identity mode signs each request."""
    return {"Authorization": f"Bearer {api_key()}"} if auth_mode() == "key" and api_key() else {}


def reset_credentials() -> None:
    """Forget cached credentials (tests, and a settings reload)."""
    global _creds
    with _creds_lock:
        _creds = None


# ── startup ───────────────────────────────────────────────────────────────

def config_errors() -> list[str]:
    """Problems that make every call fail, found before serving. In identity
    mode this resolves and fetches the credentials once, so a pod without a
    role fails now and the first guardrail call does not wait on STS."""
    errors = []
    if not model_name():
        errors.append("LLM_MODEL_NAME: the Bedrock model id, inference profile id or ARN")
    if not region():
        errors.append("AWS_REGION: the Bedrock region, e.g. ap-south-1")
    custom = (os.getenv("LLM_BACKEND_URL") or "").strip()
    if custom and urlsplit(custom).scheme != "https":
        errors.append("LLM_BACKEND_URL: must be an https:// URL (a Bedrock VPC endpoint)")
    if auth_mode() == "key":
        if not api_key():
            errors.append("LLM_BACKEND_API_KEY: the Bedrock API key "
                          "(or unset LLM_BACKEND_AUTH to sign in with the IAM role)")
        return errors
    if errors:
        return errors
    try:
        import botocore  # noqa: F401
    except ImportError:
        return ["botocore is not installed: it is needed to sign Bedrock requests "
                "with the IAM role (it is in requirements.txt)"]
    try:
        frozen = _resolve_credentials().get_frozen_credentials()
        if not frozen.access_key:
            errors.append("AWS credentials resolved to an empty access key")
    except Exception as e:  # noqa: BLE001 - name the failure, never a secret
        reset_credentials()
        errors.append(f"AWS credentials could not be loaded: {type(e).__name__}: {str(e)[:160]}")
    return errors


def describe() -> str:
    """Startup log line: type, model, auth, region and host. Never a key."""
    host = urlsplit(base_url()).hostname or "?"
    role = " assume-role=on" if (os.getenv("SHIELD_AWS_ASSUME_ROLE_ARN") or "").strip() else ""
    return (f"model backend: type=bedrock model={model_name() or '?'} auth={auth_mode()} "
            f"region={region() or '?'} host={host}{role}")


__all__ = ["BEDROCK_TYPES", "BedrockRequestError", "adapt", "auth_headers", "build_payload",
           "config_errors", "converse_url", "describe", "encode", "reset_credentials",
           "signed", "signed_async"]
