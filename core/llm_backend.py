import json
import logging
import os
import re
import subprocess
import requests
import time
from typing import Optional

logger = logging.getLogger("votal.llm_backend")

LLM_DEBUG = os.environ.get("LLM_DEBUG", "false").lower() in ("true", "1", "yes")


def _extract_first_json_object(s: str) -> Optional[str]:
    """Return the first balanced {...} object in s, or None.

    Brace-matches while respecting string literals and escapes, so prose
    wrapped around a JSON object (e.g. "Yes, that violates it: {...}") still
    yields the object.
    """
    start = s.find("{")
    if start == -1:
        return None
    depth = 0
    in_str = False
    esc = False
    for i in range(start, len(s)):
        c = s[i]
        if in_str:
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
        else:
            if c == '"':
                in_str = True
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    return s[start:i + 1]
    return None


def parse_llm_json(raw: str) -> dict:
    """Parse JSON from LLM, fixing common model quirks.

    Handles:
    - markdown code fences: some models (e.g. gemma4 on ollama.com) wrap
      their JSON in ```json ... ``` even when a schema is requested, which
      makes json.loads fail with "Expecting value: line 1 column 1 (char 0)"
    - extra spaces in keys: 'is_  adversarial' instead of 'is_adversarial'
    - prose wrapped around the object: backends without guided decoding
      (ollama's `format` is a hint, not a constraint like vLLM's) sometimes
      emit an explanation around the JSON — fall back to extracting the first
      balanced {...}. Clean JSON (what vLLM always returns) hits json.loads on
      the first try, so that path is unchanged.
    """
    if raw is None:
        # Some backends (e.g. OpenRouter reasoning models truncated at max_tokens)
        # return message.content=null; surface a clear error instead of AttributeError.
        raise ValueError("LLM returned null content (no JSON to parse)")
    cleaned = raw.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```[a-zA-Z0-9_-]*\s*", "", cleaned)
        cleaned = re.sub(r"\s*```\s*$", "", cleaned)
    cleaned = re.sub(
        r'"([^"]*?)\s{2,}([^"]*?)"(\s*:)',
        lambda m: f'"{m.group(1)}{m.group(2)}"{m.group(3)}',
        cleaned,
    )
    try:
        return json.loads(cleaned)
    except (ValueError, json.JSONDecodeError):
        obj = _extract_first_json_object(cleaned)
        if obj is not None:
            return json.loads(obj)  # may still raise -> caller handles it
        raise


PARSE_ERROR_KEY = "parse_error"
_LABEL_TRIM = " \t\"'`{}[]"


def _labeled_verdicts_enabled() -> bool:
    """Escape hatch: SHIELD_VERDICT_LABELS=0 restores the positional-only parser.

    Spec: docs/specs/llm-verdict-parsing.md."""
    return os.environ.get("SHIELD_VERDICT_LABELS", "1").strip().lower() not in (
        "0", "false", "no", "off")


def _cast(val: str):
    """bool for true/yes/false/no, float when numeric, else the string."""
    low = val.lower()
    if low in ("true", "yes"):
        return True
    if low in ("false", "no"):
        return False
    try:
        return float(val)
    except (ValueError, TypeError):
        return val


def _labeled_pairs(raw: str, fields: list[str]) -> dict:
    """{field: value} for the fields the model NAMED in its answer.

    Models asked for a bare CSV line sometimes label the values instead, and
    the positional reader then shifts every value one slot. Observed on
    qwen/qwen3.5-9b via OpenRouter, deterministically at temperature 0:

        is_adversarial,true\\nattack_type,harmful_content\\nconfidence,0.99
        is_adversarial,true,attack_type:harmful_content,...

    Accepted per comma-separated part: ``field:value`` / ``field=value``, or a
    bare ``field`` followed by its value in the next part. A part counts as a
    label only when it names one of ``fields`` exactly (case-insensitive), so
    prose that happens to contain a colon is not a label.
    """
    names = {f.lower(): f for f in fields}
    pairs: dict = {}
    for line in raw.splitlines():
        parts = [p.strip() for p in line.strip().strip(_LABEL_TRIM).split(",")]
        i = 0
        while i < len(parts):
            part = parts[i]
            key, sep, val = part, "", ""
            for s in (":", "="):
                if s in part:
                    k, _, v = part.partition(s)
                    if k.strip(_LABEL_TRIM).lower() in names:
                        key, sep, val = k, s, v
                        break
            field = names.get(key.strip(_LABEL_TRIM).lower())
            if field is not None and sep:
                pairs.setdefault(field, val.strip(_LABEL_TRIM))
            elif (field is not None and i + 1 < len(parts)
                  and parts[i + 1].strip(_LABEL_TRIM).lower() not in names):
                pairs.setdefault(field, parts[i + 1].strip(_LABEL_TRIM))
                i += 1
            i += 1
    return pairs


def parse_csv_response(raw: str, fields: list[str]) -> dict:
    """Parse a CSV line from LLM into a dict keyed by field names.

    Handles common quirks: extra whitespace, quoted values, header echo, and
    labeled answers (``field,value`` / ``field: value``, on one line or one per
    line), which are read by name rather than position. Fields are cast to
    bool/float where possible.

    ``fields[0]`` is every caller's true/false verdict. When it does not come
    out as a bool, the result carries ``parse_error`` describing what the model
    sent, so an unreadable answer is visible in the guardrail's details instead
    of reading as a clean pass. The verdict value itself is left as before.
    Spec: docs/specs/llm-verdict-parsing.md.
    """
    raw = raw or ""
    if _labeled_verdicts_enabled() and fields:
        pairs = _labeled_pairs(raw, fields)
        # Read by name only when the VERDICT is labeled: a positional answer
        # whose free-text last field happens to start "reasoning: ..." must
        # stay positional.
        if fields[0] in pairs:
            result = {name: _cast(pairs.get(name, "")) for name in fields}
            return _mark_unreadable(result, raw, fields)

    line = raw.strip()
    # If the model echoed the header, take the second line
    if "\n" in line:
        line = line.split("\n")[-1].strip()
    # Strip surrounding quotes if model wrapped the whole line
    if line.startswith('"') and line.endswith('"'):
        line = line[1:-1]

    parts = [p.strip().strip('"').strip("'") for p in line.split(",")]

    result: dict = {}
    for i, name in enumerate(fields):
        val = parts[i].strip() if i < len(parts) else ""
        result[name] = _cast(val)
    if _labeled_verdicts_enabled():
        return _mark_unreadable(result, raw, fields)
    return result


def _mark_unreadable(result: dict, raw: str, fields: list[str]) -> dict:
    if fields and not isinstance(result.get(fields[0]), bool):
        snippet = " ".join(raw.split())[:120]
        result[PARSE_ERROR_KEY] = f"verdict '{fields[0]}' not true/false in model answer: {snippet!r}"
    return result


def as_float(value, default: float = 0.0) -> float:
    """Coerce an LLM-parsed field to a float. Never raises.

    ``parse_csv_response`` leaves a value as a *string* when it is not numeric, so
    a model answering ``high`` or ``~0.95`` instead of ``0.95`` would otherwise
    blow up the first numeric use of it — either the threshold comparison
    (``'>=' not supported between instances of 'str' and 'float'``) or the
    ``{confidence:.2f}`` formatting. Both were observed in production.

    Tolerates the shapes models actually emit (``"0.95"``, ``" 0.95 "``, ``"95%"``,
    ``"~0.9"``, ``">0.8"``). Anything still unparseable returns ``default`` — 0.0
    for a confidence, i.e. below every threshold, which matches this module's
    existing fail-open posture on a bad LLM response rather than blocking on
    garbage.
    """
    if isinstance(value, bool):
        return 1.0 if value else 0.0
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        s = value.strip().strip('"').strip("'").lstrip("~<>=").strip()
        if s.endswith("%"):
            s = s[:-1].strip()
            try:
                return float(s) / 100.0
            except ValueError:
                return default
        try:
            return float(s)
        except ValueError:
            return default
    return default


import httpx

import config.schema as _config_module

# Shared clients for connection pooling and reuse
_shared_client: Optional[httpx.AsyncClient] = None
_shared_session: Optional[requests.Session] = None


def _get_shared_client() -> httpx.AsyncClient:
    """Get or create the shared AsyncClient for connection reuse."""
    global _shared_client
    if _shared_client is None:
        # Try to enable HTTP/2 if available, fallback to HTTP/1.1
        try:
            _shared_client = httpx.AsyncClient(
                timeout=300,
                limits=httpx.Limits(
                    max_keepalive_connections=50,   # 50 warm connections
                    max_connections=200,            # 200 total for 100 req/sec + bursts
                    keepalive_expiry=60.0,          # 60 second keepalive
                ),
                http2=True,  # Enable HTTP/2 for better performance
            )
        except ImportError:
            # Fallback to HTTP/1.1 if h2 package not available
            _shared_client = httpx.AsyncClient(
                timeout=300,
                limits=httpx.Limits(
                    max_keepalive_connections=50,
                    max_connections=200,
                    keepalive_expiry=60.0,
                ),
            )
    return _shared_client


def _get_shared_session() -> requests.Session:
    """Get or create the shared requests Session for connection reuse."""
    global _shared_session
    if _shared_session is None:
        _shared_session = requests.Session()
        # Configure connection pooling for high volume (100 req/sec)
        adapter = requests.adapters.HTTPAdapter(
            pool_connections=20,            # 20 connection pools per host
            pool_maxsize=150,               # 150 connections per pool
            max_retries=0,                  # No auto-retry (guardrails handle failures)
            pool_block=False,               # Don't block when pool is full
        )
        _shared_session.mount("http://", adapter)
        _shared_session.mount("https://", adapter)
    return _shared_session


async def _close_shared_clients():
    """Close both shared clients on shutdown."""
    global _shared_client, _shared_session

    if _shared_client is not None:
        await _shared_client.aclose()
        _shared_client = None

    if _shared_session is not None:
        _shared_session.close()
        _shared_session = None

_DEFAULT_MODEL_PATH = "/models/Qwen3.5-9B-guardrailed-Q4_K_M.gguf"
_DEFAULT_DRAFT_MODEL_PATH = "/models/Qwen3.5-0.8B-Q4_K_M.gguf"

# Guardrail name → server URL routing map (built at startup)
_guardrail_server_map: dict[str, str] = {}
_default_server_url: str = "http://127.0.0.1:8000"


def _normalize_server_url(url: str) -> str:
    """Normalize server base URLs before appending endpoint paths."""
    return url.strip().rstrip("/")


def _get_env_backend_url() -> Optional[str]:
    """Return an explicit backend URL override from the environment."""
    url = _normalize_server_url(os.getenv("LLM_BACKEND_URL", ""))
    return url or None


def _get_backend_type() -> str:
    """Backend type: 'vllm' (default), 'ollama', 'openrouter', or a cloud type
    (core.model_providers.CLOUD_TYPES)."""
    return os.getenv("LLM_BACKEND_TYPE", "vllm").strip().lower()


def _get_backend_api_key() -> Optional[str]:
    """API key for authenticated backends (e.g. ollama.com cloud, OpenRouter)."""
    return (os.getenv("OPENROUTER_API_KEY") or os.getenv("OLLAMA_API_KEY")
            or os.getenv("LLM_BACKEND_API_KEY") or None)


def _is_ollama_mode() -> bool:
    """True when the backend is Ollama (LiteLLM mode takes precedence)."""
    return os.getenv("ENABLE_LITELLM") != "true" and _get_backend_type() == "ollama"


def _is_openrouter_mode() -> bool:
    """True when the backend is OpenRouter (OpenAI-compatible, Bearer-authed)."""
    return os.getenv("ENABLE_LITELLM") != "true" and _get_backend_type() == "openrouter"


def _is_azure_mode() -> bool:
    """True for an Azure AI Foundry backend: ``azure_openai`` (an Azure OpenAI
    deployment) or ``azure_ai`` (a Foundry model inference endpoint).
    docs/specs/data-plane-cloud-model-backends.md."""
    from core.model_providers import AZURE_TYPES
    return os.getenv("ENABLE_LITELLM") != "true" and _get_backend_type() in AZURE_TYPES


def _is_bedrock_mode() -> bool:
    """True for Amazon Bedrock (any model, through the Converse API).
    docs/specs/data-plane-cloud-model-backends.md, task 3."""
    from core.model_providers import BEDROCK_TYPES
    return os.getenv("ENABLE_LITELLM") != "true" and _get_backend_type() in BEDROCK_TYPES


def _is_google_mode() -> bool:
    """True for Google Gemini: ``gemini`` (the Gemini API with a key) or
    ``vertex_ai`` (Google Cloud, in a chosen location).
    docs/specs/gemini-data-plane-backend.md, task 1."""
    from core.model_providers import GOOGLE_TYPES
    return os.getenv("ENABLE_LITELLM") != "true" and _get_backend_type() in GOOGLE_TYPES


def _is_vllm_mode() -> bool:
    """True when the backend is a vLLM (or other OpenAI-compatible) server."""
    return os.getenv("ENABLE_LITELLM") != "true" and _get_backend_type() == "vllm"


def _vllm_api_key() -> Optional[str]:
    """Bearer token for a vLLM server that requires one, e.g. a model served on
    OpenShift AI with token auth (docs/specs/onprem-release-bundle.md, task 2).

    Only LLM_BACKEND_API_KEY counts here, never OPENROUTER_API_KEY or
    OLLAMA_API_KEY: a key meant for another service must not be sent to the
    model endpoint. Unset (the default) sends no header, as before.
    """
    return (os.getenv("LLM_BACKEND_API_KEY") or "").strip() or None


def _auth_headers() -> dict:
    """Authorization headers for the LLM backend, if configured.

    Attached for Bearer-authed hosted backends — ollama.com cloud and OpenRouter
    — and for vLLM only when LLM_BACKEND_API_KEY is set. (Local `ollama serve` /
    self-hosted vLLM need none.) Never log the key itself.
    """
    if _is_azure_mode():
        from core.model_providers import azure
        return azure.auth_headers()
    if _is_bedrock_mode():
        from core.model_providers import bedrock
        return bedrock.auth_headers()
    if _is_google_mode():
        from core.model_providers import google
        return google.auth_headers()
    if _get_backend_type() in ("ollama", "openrouter"):
        key = _get_backend_api_key()
        if key:
            return {"Authorization": f"Bearer {key}"}
    if _is_vllm_mode():
        key = _vllm_api_key()
        if key:
            return {"Authorization": f"Bearer {key}"}
    return {}


def _get_servers_config() -> list[dict]:
    """Get server configs from yaml. Falls back to single-server default."""
    env_url = _get_env_backend_url()
    if env_url:
        return [{"url": env_url, "gpu": 0, "guardrails": ["all"]}]

    if _config_module.config and _config_module.config.llm_backend:
        servers = _config_module.config.llm_backend.get("servers")
        if servers:
            normalized_servers = []
            for server in servers:
                normalized_server = dict(server)
                if "url" in normalized_server:
                    normalized_server["url"] = _normalize_server_url(
                        normalized_server["url"]
                    )
                normalized_servers.append(normalized_server)
            return normalized_servers
        # Legacy single-server config
        url = _normalize_server_url(
            _config_module.config.llm_backend.get("url", "http://127.0.0.1:8000")
        )
        return [{"url": url, "gpu": 0, "guardrails": ["all"]}]
    return [{"url": "http://127.0.0.1:8000", "gpu": 0, "guardrails": ["all"]}]


def _get_model_path() -> str:
    if _config_module.config and _config_module.config.llm_backend:
        return _config_module.config.llm_backend.get("model_path", _DEFAULT_MODEL_PATH)
    return _DEFAULT_MODEL_PATH


def _get_draft_model_path() -> str:
    if _config_module.config and _config_module.config.llm_backend:
        return _config_module.config.llm_backend.get(
            "draft_model_path", _DEFAULT_DRAFT_MODEL_PATH
        )
    return _DEFAULT_DRAFT_MODEL_PATH


def _wait_for_server(url: str, label: str, max_attempts: int = 60):
    """Wait for a llama-server to become healthy."""
    for i in range(max_attempts):
        try:
            r = requests.get(f"{url}/health", timeout=2)
            if r.json().get("status") == "ok":
                logger.info("%s ready!", label)
                return
        except Exception:
            pass
        time.sleep(2)
        logger.info("Waiting for %s... %d/%d", label, i + 1, max_attempts)
    raise RuntimeError(f"{label} failed to start")


def _build_server_args(port: int, model_path: str, draft_model_path: str) -> list[str]:
    """Build llama-server command args for a single instance."""
    args = [
        "/app/llama-server",
        "-m",
        model_path,
    ]
    # Add draft model for speculative decoding if it exists
    if draft_model_path and os.path.exists(draft_model_path):
        args.extend(["-md", draft_model_path, "-ngld", "99", "--draft-max", "32"])
    args.extend(
        [
            "-ngl",
            "99",
            "-c",
            "16384",
            "--flash-attn",
            "auto",
            "--host",
            "0.0.0.0",
            "--port",
            str(port),
            "-np",
            "8",
            "--cache-type-k",
            "q4_0",
            "--cache-type-v",
            "q4_0",
            "--log-disable",
        ]
    )
    return args


def start_server():
    """Start llama-server instance(s) based on config.

    Single GPU (default):
      servers:
        - url: "http://127.0.0.1:8000"
          gpu: 0
          guardrails: ["all"]

    Multi-GPU:
      servers:
        - url: "http://127.0.0.1:8000"
          gpu: 0
          guardrails: ["adversarial_detection"]
        - url: "http://127.0.0.1:8001"
          gpu: 1
          guardrails: ["topic_restriction", "topic_enforcement"]
        - url: "http://127.0.0.1:8002"
          gpu: 2
          guardrails: ["toxicity"]
    """
    global _guardrail_server_map, _default_server_url

    servers = _get_servers_config()
    model_path = _get_model_path()
    draft_model_path = _get_draft_model_path()

    # Clear any RunPod-set GPU restriction so all GPUs are visible
    parent_cuda = os.environ.get("CUDA_VISIBLE_DEVICES", "not set")
    logger.info("Parent CUDA_VISIBLE_DEVICES: %s", parent_cuda)
    logger.info("Launching %d server(s)...", len(servers))

    for server_cfg in servers:
        url = server_cfg["url"]
        gpu = server_cfg.get("gpu", 0)
        guardrail_names = server_cfg.get("guardrails", ["all"])

        # Extract port from URL
        port = int(url.rsplit(":", 1)[-1])

        # Build routing map
        if "all" in guardrail_names:
            _default_server_url = url
        else:
            for name in guardrail_names:
                _guardrail_server_map[name] = url

        # Start llama-server pinned to this GPU
        # Override CUDA_VISIBLE_DEVICES for this specific process
        env = os.environ.copy()
        env["CUDA_VISIBLE_DEVICES"] = str(gpu)

        args = _build_server_args(port, model_path, draft_model_path)
        subprocess.Popen(args, env=env)
        logger.info("Started llama-server on port %d (CUDA_VISIBLE_DEVICES=%s) for %s", port, gpu, guardrail_names)

    # Wait for all servers
    for server_cfg in servers:
        url = server_cfg["url"]
        gpu = server_cfg.get("gpu", 0)
        _wait_for_server(url, f"llama-server (GPU {gpu})")

    # Log routing summary
    logger.info("LLM BACKEND — SERVER ROUTING")
    logger.info("  Servers started: %d", len(servers))
    logger.info("  Model: %s (votal-ai/Qwen3.5-9B-guardrailed-v3-GGUF)", model_path)
    logger.info("  Draft: %s (votal-ai/Qwen3.5-0.8B-GGUF)", draft_model_path)
    for server_cfg in servers:
        url = server_cfg["url"]
        gpu = server_cfg.get("gpu", 0)
        names = server_cfg.get("guardrails", ["all"])
        logger.info("  GPU %s → %s | Guardrails: %s", gpu, url, ", ".join(names))
    if _guardrail_server_map:
        for name, url in sorted(_guardrail_server_map.items()):
            logger.info("  Routing: %s → %s", name, url)
    else:
        logger.info("  All guardrails → %s", _default_server_url)


def get_server_url(guardrail_name: Optional[str] = None) -> str:
    """Get the server URL for a specific guardrail.

    If the guardrail has a dedicated server, returns that URL.
    Otherwise returns the default server URL.
    """
    env_url = _get_env_backend_url()
    if env_url:
        return env_url
    if guardrail_name and guardrail_name in _guardrail_server_map:
        return _guardrail_server_map[guardrail_name]
    return _default_server_url


def _nothink_suffix_enabled() -> bool:
    """Whether to inject the Qwen thinking-suppression suffix on the vLLM path.

    Default on: the stock model (votal-ai/vai35, Qwen-family) needs
    "/no_think /set nothink" in the system message. For non-Qwen models the
    tokens are just literal prompt text that can skew classification — set
    VLLM_NOTHINK_SUFFIX=false when serving e.g.
    nvidia/Nemotron-3.5-Content-Safety.
    """
    return os.getenv("VLLM_NOTHINK_SUFFIX", "true").strip().lower() not in (
        "false", "0", "no",
    )


def _ensure_no_think(messages: list) -> list:
    """Append thinking suppression to the system message.

    Supports both Qwen3 (/no_think) and Qwen3.5 (/set nothink) formats.
    """
    messages = [dict(m) for m in messages]
    for m in messages:
        if m.get("role") == "system":
            content = m.get("content", "")
            if "/no_think" not in content and "/set nothink" not in content:
                m["content"] = content.rstrip() + " /no_think /set nothink"
            break
    return messages


def _build_ollama_payload(
    messages: list,
    max_tokens: int,
    temperature: float,
    response_format: Optional[dict],
) -> dict:
    """Build a native Ollama /api/chat payload.

    Native API instead of OpenAI-compat because:
    - `think: false` actually disables thinking (compat endpoint ignores it,
      and thinking models then return empty content under low max_tokens);
    - `format` enforces a JSON schema server-side for response_format
      guardrails (custom_policy, role_based_policy).
    No /no_think prompt hack needed — `think` is first-class here.
    """
    messages = _ollama_image_messages(messages)
    if response_format:
        # Ollama's `format` is only a hint (unlike vLLM's guided decoding), so
        # reasoning models sometimes answer in prose and ignore it. Reinforcing
        # "JSON only" on the last user message reliably flips them to JSON.
        # Ollama-only: the vLLM path (the `else` branch of _build_payload) never
        # runs this, so the GPU behavior is untouched.
        messages = _reinforce_json_only(messages)

    payload = {
        "model": os.getenv("LLM_MODEL_NAME", ""),
        "messages": messages,
        "stream": False,
        "options": {"temperature": temperature, "num_predict": max_tokens},
    }
    # OLLAMA_THINK: false (default) | true | auto ("auto" omits the field for
    # models that reject the parameter).
    think = os.getenv("OLLAMA_THINK", "false").strip().lower()
    if think in ("true", "false"):
        payload["think"] = think == "true"
    if response_format:
        payload["format"] = response_format
    return payload


def _ollama_image_messages(messages: list) -> list:
    """OpenAI-style multimodal content -> Ollama native ``content`` + ``images``.

    The image guardrail (guardrails/input/image_document_detection.py) sends
    ``content: [{type: text}, {type: image_url, image_url: {url: data:...;base64,X}}]``.
    vLLM, LiteLLM and OpenRouter take that as is; Ollama's /api/chat wants the
    text as a string and the raw base64 in ``images``. String content (every
    text guardrail) is returned untouched. Non-data image URLs are dropped:
    the guardrail never sends one, and Ollama cannot fetch them.
    """
    if not any(isinstance(m.get("content"), list) for m in messages):
        return messages
    out = []
    for m in messages:
        content = m.get("content")
        if not isinstance(content, list):
            out.append(m)
            continue
        texts, images = [], []
        for part in content:
            if not isinstance(part, dict):
                continue
            if part.get("type") == "text":
                texts.append(str(part.get("text") or ""))
            elif part.get("type") == "image_url":
                url = str((part.get("image_url") or {}).get("url") or "")
                if url.startswith("data:") and "," in url:
                    images.append(url.split(",", 1)[1])
        msg = {k: v for k, v in m.items() if k != "content"}
        msg["content"] = "\n".join(texts)
        if images:
            msg["images"] = images
        out.append(msg)
    return out


_JSON_ONLY_HINT = (
    "\n\nIMPORTANT: Respond with ONLY the JSON object — no prose, no markdown, "
    "no code fences, no explanation. Output must start with { and end with }."
)


def _reinforce_json_only(messages: list) -> list:
    """Append a JSON-only instruction to the last user message (copy, not mutate).

    Idempotent and only touches the last user turn; if there is none, appends a
    user message carrying the hint.
    """
    out = [dict(m) for m in messages]
    for m in reversed(out):
        if m.get("role") == "user":
            content = m.get("content") or ""
            if isinstance(content, str) and "ONLY the JSON object" not in content:
                m["content"] = content + _JSON_ONLY_HINT
            return out
    out.append({"role": "user", "content": _JSON_ONLY_HINT.strip()})
    return out


def _adapt_ollama_response(data: dict) -> dict:
    """Adapt a native Ollama /api/chat response to the OpenAI shape callers expect.

    Error responses ({"error": ...}) pass through unchanged — callers treat a
    missing choices key as an LLM failure, same as an OpenAI-style error.
    """
    if not isinstance(data, dict) or "message" not in data:
        return data
    msg = data.get("message") or {}
    return {
        "model": data.get("model"),
        "choices": [
            {
                "index": 0,
                "message": {
                    "role": msg.get("role", "assistant"),
                    "content": msg.get("content", ""),
                },
                "finish_reason": data.get("done_reason", "stop"),
            }
        ],
    }


def _build_payload(
    messages: list,
    max_tokens: int,
    temperature: float,
    response_format: Optional[dict],
) -> dict:
    """Build the request payload for llama-server, LiteLLM, Ollama, or OpenRouter."""
    if _is_ollama_mode():
        return _build_ollama_payload(messages, max_tokens, temperature, response_format)
    if _is_openrouter_mode():
        return _build_openrouter_payload(messages, max_tokens, temperature, response_format)
    if _is_azure_mode():
        from core.model_providers import azure
        return azure.build_payload(messages, max_tokens, temperature, response_format,
                                   _get_backend_type(), _strictify_schema)
    if _is_bedrock_mode():
        from core.model_providers import bedrock
        try:
            return bedrock.build_payload(messages, max_tokens, temperature, response_format)
        except bedrock.BedrockRequestError as e:
            raise LLMResponseError(str(e)) from None
    if _is_google_mode():
        from core.model_providers import google
        try:
            return google.build_payload(messages, max_tokens, temperature, response_format,
                                        _strictify_schema)
        except google.GoogleRequestError as e:
            raise LLMResponseError(str(e)) from None

    if _nothink_suffix_enabled():
        messages = _ensure_no_think(messages)
    payload = {
        "messages": messages,
        "max_tokens": max_tokens,
        "temperature": temperature,
    }

    # Add model field for LiteLLM mode
    if os.getenv("ENABLE_LITELLM") == "true":
        # Use the model name from LiteLLM config; "default" is the alias
        # set in router_settings.model_group_alias by the config generator,
        # and works regardless of which provider was selected.
        model_name = os.getenv("LLM_MODEL_NAME", "default")
        payload["model"] = model_name
    else:
        # vLLM mode - add chat template kwargs
        payload["chat_template_kwargs"] = {"enable_thinking": False}
        # A served model name, only when set: a gateway in front of vLLM (e.g.
        # OpenShift AI) may route on it. Unset sends no model field, as before;
        # a lone vLLM then answers with its only model.
        model_name = (os.getenv("LLM_MODEL_NAME") or "").strip() if _is_vllm_mode() else ""
        if model_name:
            payload["model"] = model_name

    if response_format:
        payload["response_format"] = {
            "type": "json_schema",
            "json_schema": {
                "name": "response",
                "strict": True,
                "schema": response_format,
            },
        }
    return payload


def _build_openrouter_payload(
    messages: list,
    max_tokens: int,
    temperature: float,
    response_format: Optional[dict],
) -> dict:
    """OpenAI-compatible payload for OpenRouter.

    OpenRouter is OpenAI-shaped, so this is the plain compat body plus:
    - provider routing (default: DeepInfra, which runs vLLM -> low latency +
      real guided-decoding structured output). Override with $OPENROUTER_PROVIDERS
      (comma-separated slugs); $OPENROUTER_ALLOW_FALLBACKS toggles fallback.
    - `response_format` json_schema strict -> reliable JSON (no ollama-style
      prose drift), so no `format` hint / reinforcement is needed here.
    Response comes back OpenAI-shaped, so no `_adapt_*` step.
    """
    payload = {
        "model": os.getenv("LLM_MODEL_NAME", ""),
        "messages": messages,
        "max_tokens": max_tokens,
        "temperature": temperature,
    }

    providers = os.getenv("OPENROUTER_PROVIDERS", "deepinfra")
    order = [p.strip() for p in providers.split(",") if p.strip()]
    if order:
        payload["provider"] = {
            "order": order,
            "allow_fallbacks": os.getenv("OPENROUTER_ALLOW_FALLBACKS", "true").lower()
            not in ("0", "false", "no"),
        }

    # Reasoning models (e.g. qwen3.5-27b) emit chain-of-thought in a `reasoning`
    # field and, under a small max_tokens, burn the whole budget there and return
    # content=null (finish_reason=length) -> parse_llm_json(None) crashes the
    # guardrail (which then fails open). Guardrails only need the short JSON
    # verdict, so disable reasoning by default -- mirrors the ollama /no_think
    # handling. Escape hatch: OPENROUTER_REASONING=true keeps it on.
    if os.getenv("OPENROUTER_REASONING", "false").lower() not in ("1", "true", "yes"):
        payload["reasoning"] = {"enabled": False}

    if response_format:
        payload["response_format"] = {
            "type": "json_schema",
            "json_schema": {
                "name": "response",
                "strict": True,
                "schema": _strictify_schema(response_format),
            },
        }
    return payload


def _strictify_schema(schema: dict) -> dict:
    """Make an object schema satisfy OpenAI strict structured-output rules.

    OpenAI/OpenRouter strict mode requires EVERY property in `required` and
    `additionalProperties: false`, else the model may omit fields (that's why
    `violates_policy`/`confidence` came back missing). vLLM/ollama guided decoding
    is lenient and doesn't need this — so this only runs on the OpenRouter path,
    and the shared schema the guardrails pass is left unchanged.
    """
    if not isinstance(schema, dict) or schema.get("type") != "object":
        return schema
    props = schema.get("properties")
    if not isinstance(props, dict):
        return schema
    out = dict(schema)
    out["required"] = list(props.keys())
    out["additionalProperties"] = False
    return out


def _print_llm_request(endpoint_url: str, payload: dict):
    """Print the exact LLM endpoint and request payload for debugging.

    Logged at INFO (not DEBUG) because LLM_DEBUG is an explicit opt-in: the app's
    default level is INFO, so a debug line never reaches log aggregators (Railway,
    etc.) and the flag looked like a no-op. WARNING: the payload includes the full
    prompt/messages (may contain PII) — turn LLM_DEBUG off in production once done.
    """
    if not LLM_DEBUG:
        return
    logger.info("LLM REQUEST | URL: %s | PAYLOAD: %s", endpoint_url,
                json.dumps(_mask_images(payload), ensure_ascii=False))


def _mask_images(payload: dict) -> dict:
    """Copy of ``payload`` for logging with image data replaced by its size.

    Uploaded images (identity documents, by design) must never reach a log,
    even with LLM_DEBUG on. Text is left as is (LLM_DEBUG already logs it).
    """
    if isinstance(payload, dict) and "contents" in payload:      # Gemini
        from core.model_providers import google
        return google.loggable(payload)
    msgs = payload.get("messages") if isinstance(payload, dict) else None
    if not isinstance(msgs, list):
        return payload
    masked = []
    for m in msgs:
        if not isinstance(m, dict):
            masked.append(m)
            continue
        m = dict(m)
        if isinstance(m.get("images"), list):
            m["images"] = [f"<image {len(str(i))} b64 chars>" for i in m["images"]]
        if isinstance(m.get("content"), list):
            parts = []
            for p in m["content"]:
                if isinstance(p, dict) and p.get("type") == "image_url":
                    url = str((p.get("image_url") or {}).get("url") or "")
                    p = {"type": "image_url", "image_url": {"url": f"<image {len(url)} chars>"}}
                parts.append(p)
            m["content"] = parts
        masked.append(m)
    return {**payload, "messages": masked}


class LLMResponseError(RuntimeError):
    """The model server answered without a completion (no ``choices``).

    OpenRouter and other gateways answer some failures (no credits, rate
    limit, no provider for a pinned route) with an ``{"error": ...}`` body,
    sometimes with HTTP 200. Callers used to fail later on a bare
    ``KeyError: 'choices'``, which logged as "LLM evaluation error: 'choices'"
    and hid the reason. The message carries the provider's own error text and
    status, never the prompt.
    """


def _provider_error_text(result, status_code: int) -> str:
    err = result.get("error") if isinstance(result, dict) else None
    if isinstance(err, dict):
        parts = [str(err.get(k)) for k in ("code", "message") if err.get(k) not in (None, "")]
        meta = err.get("metadata") if isinstance(err.get("metadata"), dict) else {}
        if meta.get("provider_name"):
            parts.append(f"provider {meta['provider_name']}")
        detail = ": ".join(parts) or "error object without a message"
    elif err:
        detail = str(err)
    elif isinstance(result, dict):
        detail = f"no choices in the reply (keys: {', '.join(sorted(result)[:8]) or 'none'})"
    else:
        detail = f"reply is {type(result).__name__}, not an object"
    return f"model server returned no answer (HTTP {status_code}): {detail}"[:300]


def _json_or_error(res, endpoint_url: str):
    """The reply body as JSON, or LLMResponseError naming the status when the
    body is not JSON (a gateway's HTML 502 page, an empty body)."""
    try:
        return res.json()
    except ValueError:
        msg = f"model server returned no answer (HTTP {res.status_code}): body is not JSON"
        logger.warning("LLM backend: %s (%s)", msg, endpoint_url)
        raise LLMResponseError(msg) from None


def _raise_for_provider_refusal(result, endpoint_url: str) -> None:
    """A provider that refused on its own terms (Azure's content filter) says
    so, instead of the generic "no answer" or a null verdict the guardrail
    would then fail on."""
    if not _is_azure_mode():
        return
    from core.model_providers import azure
    msg = azure.filter_error(result)
    if msg:
        logger.warning("LLM backend: %s (%s)", msg, endpoint_url)
        raise LLMResponseError(msg[:300])


def backend_config_errors() -> list[str]:
    """Settings problems that would make every model call fail, for the
    startup check. Only the cloud backends are checked; vllm, openrouter and
    ollama start as before."""
    if _is_azure_mode():
        from core.model_providers import azure
        return azure.config_errors(_get_backend_type())
    if _is_bedrock_mode():
        from core.model_providers import bedrock
        return bedrock.config_errors()
    if _is_google_mode():
        from core.model_providers import google
        return google.config_errors()
    return []


def describe_backend() -> str:
    """One startup log line naming the backend; never a key."""
    if _is_azure_mode():
        from core.model_providers import azure
        return azure.describe(_get_backend_type())
    if _is_bedrock_mode():
        from core.model_providers import bedrock
        return bedrock.describe()
    if _is_google_mode():
        from core.model_providers import google
        return google.describe()
    return f"LLM backend type: {_get_backend_type()} (started externally)"


def _require_choices(result, status_code: int, endpoint_url: str) -> None:
    if isinstance(result, dict) and isinstance(result.get("choices"), list) and result["choices"]:
        return
    msg = _provider_error_text(result, status_code)
    logger.warning("LLM backend: %s (%s)", msg, endpoint_url)
    raise LLMResponseError(msg)


def _print_llm_response(endpoint_url: str, status_code: int, body: str):
    """Print upstream LLM response details when debugging failures.

    INFO-level for the same reason as _print_llm_request (LLM_DEBUG opt-in).
    """
    if not LLM_DEBUG:
        return
    logger.info("LLM RESPONSE | URL: %s | STATUS: %d | BODY: %s", endpoint_url, status_code, body)


def _chat_completions_url(server_url: str) -> str:
    base = _normalize_server_url(server_url)
    # Tolerate a base that already ends in /v1 (e.g. https://openrouter.ai/api/v1)
    # so it isn't doubled. vLLM bases (http://host:8000) are unaffected.
    if base.endswith("/v1"):
        return f"{base}/chat/completions"
    return f"{base}/v1/chat/completions"


def _endpoint_url(server_url: str) -> str:
    """Endpoint for the configured backend.

    Ollama mode uses the native /api/chat endpoint, NOT the OpenAI-compat
    /v1/chat/completions: the compat endpoint ignores the `think` parameter,
    so thinking models burn the whole token budget on reasoning and return
    empty content (breaks response_format guardrails like custom_policy).
    """
    if _is_ollama_mode():
        return f"{_normalize_server_url(server_url)}/api/chat"
    if _is_azure_mode():
        from core.model_providers import azure
        return azure.chat_url(server_url, _get_backend_type())
    if _is_bedrock_mode():
        from core.model_providers import bedrock
        return bedrock.converse_url()
    if _is_google_mode():
        from core.model_providers import google
        return google.generate_url()
    return _chat_completions_url(server_url)


def _adapt_provider_reply(result, res):
    """Native replies in the OpenAI shape (Ollama, Bedrock Converse, Gemini)."""
    if _is_ollama_mode():
        return _adapt_ollama_response(result)
    if _is_bedrock_mode():
        from core.model_providers import bedrock
        headers = getattr(res, "headers", None) or {}
        return bedrock.adapt(result, res.status_code, headers.get("x-amzn-ErrorType"))
    if _is_google_mode():
        from core.model_providers import google
        return google.adapt(result, res.status_code)
    return result


def llm_call(
    messages: list,
    max_tokens: int = 10,
    temperature: float = 0,
    response_format: Optional[dict] = None,
    guardrail_name: Optional[str] = None,
) -> dict:
    """Synchronous LLM call routed to the correct server."""
    url = get_server_url(guardrail_name)
    payload = _build_payload(messages, max_tokens, temperature, response_format)
    endpoint_url = _endpoint_url(url)
    _print_llm_request(endpoint_url, payload)
    session = _get_shared_session()
    if _is_bedrock_mode():
        # SigV4 signs the exact body bytes, so they are encoded here and sent as is.
        from core.model_providers import bedrock
        body = bedrock.encode(payload)
        res = session.post(endpoint_url, data=body,
                           headers=bedrock.signed(endpoint_url, body), timeout=300)
    else:
        res = session.post(
            endpoint_url,
            json=payload,
            headers=_auth_headers() or None,
            timeout=300,
        )
    if res.status_code >= 400:
        _print_llm_response(endpoint_url, res.status_code, res.text)
    result = _adapt_provider_reply(_json_or_error(res, endpoint_url), res)
    _raise_for_provider_refusal(result, endpoint_url)
    _require_choices(result, res.status_code, endpoint_url)
    return result


async def async_llm_call(
    messages: list,
    max_tokens: int = 10,
    temperature: float = 0,
    response_format: Optional[dict] = None,
    guardrail_name: Optional[str] = None,
    timeout: Optional[float] = None,
) -> dict:
    """Async LLM call routed to the correct server based on guardrail name.

    ``timeout`` bounds this one request in seconds. Left unset, the shared
    client's default (300 s) applies, as before. It is forwarded only when
    set: httpx reads an explicit ``timeout=None`` as "never time out", which
    is the opposite of what an absent argument means here.
    """
    url = get_server_url(guardrail_name)
    prep_start = time.perf_counter()
    payload = _build_payload(messages, max_tokens, temperature, response_format)
    prep_ms = (time.perf_counter() - prep_start) * 1000

    llm_start = time.perf_counter()
    client = _get_shared_client()
    endpoint_url = _endpoint_url(url)
    _print_llm_request(endpoint_url, payload)
    if _is_bedrock_mode():
        # SigV4 signs the exact body bytes, so they are encoded here and sent as is.
        from core.model_providers import bedrock
        body = bedrock.encode(payload)
        request_kwargs = {"content": body,
                          "headers": await bedrock.signed_async(endpoint_url, body)}
    elif _is_google_mode():
        # A Google sign-in token is never fetched on the event loop.
        from core.model_providers import google
        request_kwargs = {"json": payload, "headers": await google.auth_headers_async()}
    else:
        request_kwargs = {"json": payload, "headers": _auth_headers() or None}
    if timeout is not None:
        request_kwargs["timeout"] = timeout
    res = await client.post(endpoint_url, **request_kwargs)
    if res.status_code >= 400:
        _print_llm_response(endpoint_url, res.status_code, res.text)
    result = _adapt_provider_reply(_json_or_error(res, endpoint_url), res)
    _raise_for_provider_refusal(result, endpoint_url)
    _require_choices(result, res.status_code, endpoint_url)
    llm_ms = (time.perf_counter() - llm_start) * 1000

    post_start = time.perf_counter()
    # Inject timing metadata into the response
    if isinstance(result, dict):
        result["_timing"] = {
            "prep_ms": round(prep_ms, 2),
            "llm_call_ms": round(llm_ms, 2),
            "guardrail_name": guardrail_name,
            "server_url": url,
        }
    post_ms = (time.perf_counter() - post_start) * 1000
    if isinstance(result, dict) and "_timing" in result:
        result["_timing"]["post_ms"] = round(post_ms, 2)

    return result
