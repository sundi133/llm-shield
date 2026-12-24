"""Azure AI Foundry as the guardrail model backend
(docs/specs/data-plane-cloud-model-backends.md, task 1).

LLM_BACKEND_TYPE=azure_openai (an Azure OpenAI deployment) or azure_ai (a
Foundry model inference endpoint). Both are OpenAI-shaped: what changes is the
URL, the ``api-key`` header and the body (no Qwen suffix, no vLLM kwargs). The
existing backends must not change.
"""
import importlib
import json

import httpx
import pytest

SCHEMA = {"type": "object", "properties": {"violates_policy": {"type": "boolean"}}}
MESSAGES = [{"role": "system", "content": "policy"}, {"role": "user", "content": "hi"}]
BASE_OAI = "https://votal-res.openai.azure.com"
BASE_AI = "https://votal-res.services.ai.azure.com"
OK = {"choices": [{"index": 0, "message": {"role": "assistant", "content": '{"violates_policy": false}'},
                   "finish_reason": "stop"}]}

ENV = ("LLM_BACKEND_TYPE", "ENABLE_LITELLM", "LLM_BACKEND_URL", "LLM_MODEL_NAME",
       "OPENROUTER_API_KEY", "OLLAMA_API_KEY", "LLM_BACKEND_API_KEY", "LLM_BACKEND_AUTH",
       "LLM_BACKEND_API_VERSION")


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    for k in ENV:
        monkeypatch.delenv(k, raising=False)


def _backend(monkeypatch, **env):
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    import core.llm_backend as m
    importlib.reload(m)
    return m


def _oai(monkeypatch, **extra):
    env = {"LLM_BACKEND_TYPE": "azure_openai", "LLM_BACKEND_URL": BASE_OAI,
           "LLM_MODEL_NAME": "gpt-4.1-mini", "LLM_BACKEND_API_KEY": "az-key-123"}
    env.update(extra)
    return _backend(monkeypatch, **env)


def _ai(monkeypatch, **extra):
    env = {"LLM_BACKEND_TYPE": "azure_ai", "LLM_BACKEND_URL": BASE_AI,
           "LLM_MODEL_NAME": "DeepSeek-V3.1", "LLM_BACKEND_API_KEY": "az-key-123"}
    env.update(extra)
    return _backend(monkeypatch, **env)


def _url(m):
    return m._endpoint_url(m.get_server_url())


# ── URLs ──────────────────────────────────────────────────────────────────

def test_azure_openai_url_puts_the_deployment_in_the_path(monkeypatch):
    m = _oai(monkeypatch)
    assert _url(m) == (f"{BASE_OAI}/openai/deployments/gpt-4.1-mini/chat/completions"
                       "?api-version=2024-10-21")


def test_azure_ai_url_is_the_model_inference_route(monkeypatch):
    m = _ai(monkeypatch)
    assert _url(m) == f"{BASE_AI}/models/chat/completions?api-version=2024-05-01-preview"


def test_api_version_override_and_trailing_slash(monkeypatch):
    m = _oai(monkeypatch, LLM_BACKEND_URL=BASE_OAI + "/", LLM_BACKEND_API_VERSION="2025-04-01-preview")
    assert _url(m).endswith("/openai/deployments/gpt-4.1-mini/chat/completions"
                            "?api-version=2025-04-01-preview")
    assert "//openai" not in _url(m)


def test_deployment_name_is_escaped(monkeypatch):
    m = _oai(monkeypatch, LLM_MODEL_NAME="my deploy/../x")
    assert "/deployments/my%20deploy%2F..%2Fx/chat/completions" in _url(m)


def test_a_full_url_is_used_as_given(monkeypatch):
    full = f"{BASE_OAI}/custom/route/chat/completions"
    m = _oai(monkeypatch, LLM_BACKEND_URL=full)
    assert _url(m) == full + "?api-version=2024-10-21"
    m = _oai(monkeypatch, LLM_BACKEND_URL=full + "?api-version=preview")
    assert _url(m) == full + "?api-version=preview"


# Azure's v1 API (the curl the Foundry portal shows) rejects any api-version
# with HTTP 400 "API version not supported" (seen live, 2026-12-24).
V1 = f"{BASE_OAI}/openai/v1/chat/completions"


@pytest.mark.parametrize("backend", ["azure_openai", "azure_ai"])
@pytest.mark.parametrize("url", [V1, V1 + "/", f"{BASE_OAI}/openai/v1", f"{BASE_OAI}/openai/v1/"])
def test_v1_url_gets_no_api_version(monkeypatch, backend, url):
    m = _backend(monkeypatch, LLM_BACKEND_TYPE=backend, LLM_BACKEND_URL=url,
                 LLM_MODEL_NAME="DeepSeek-V4.1-Flash-1017", LLM_BACKEND_API_KEY="az-key-123")
    assert _url(m) == V1


@pytest.mark.parametrize("backend", ["azure_openai", "azure_ai"])
def test_v1_names_the_model_in_the_body(monkeypatch, backend):
    m = _backend(monkeypatch, LLM_BACKEND_TYPE=backend, LLM_BACKEND_URL=V1,
                 LLM_MODEL_NAME="DeepSeek-V4.1-Flash-1017", LLM_BACKEND_API_KEY="az-key-123")
    p = m._build_payload([dict(x) for x in MESSAGES], 10, 0, SCHEMA)
    assert p["model"] == "DeepSeek-V4.1-Flash-1017"
    assert p["response_format"]["json_schema"]["strict"] is True
    assert m._auth_headers() == {"api-key": "az-key-123"}


def test_v1_needs_the_model_and_logs_v1(monkeypatch):
    m = _oai(monkeypatch, LLM_BACKEND_URL=V1, LLM_MODEL_NAME="")
    assert any("LLM_MODEL_NAME" in e for e in m.backend_config_errors())
    m = _oai(monkeypatch, LLM_BACKEND_URL=V1)
    assert m.backend_config_errors() == []
    assert "api-version=v1" in m.describe_backend()


def test_v1_refusal_names_the_filter_label():
    from core.model_providers.azure import filter_error
    # HTTP 400 body from the v1 API when Prompt Shields refuses (seen live).
    body = {"choices": [{"index": 0, "message": {"role": "assistant", "content": ""},
            "finish_reason": "content_filter", "content_filter_results": {"error": {
                "code": "content_filter",
                "message": "Response content blocked by label 'JailbreakBlockList'."}}}]}
    msg = filter_error(body)
    assert "content filter" in msg and "JailbreakBlockList" in msg


def test_a_path_that_only_contains_v1_is_not_v1(monkeypatch):
    m = _oai(monkeypatch, LLM_BACKEND_URL=f"{BASE_OAI}/openai/v10/chat/completions")
    assert _url(m).endswith("?api-version=2024-10-21")


# ── body and headers ──────────────────────────────────────────────────────

def test_azure_openai_body_is_plain_openai(monkeypatch):
    m = _oai(monkeypatch)
    p = m._build_payload([dict(x) for x in MESSAGES], 10, 0, SCHEMA)
    assert p["messages"] == MESSAGES                       # no /no_think suffix
    assert "model" not in p                                # deployment is in the URL
    assert "chat_template_kwargs" not in p and "provider" not in p
    assert p["max_tokens"] == 10 and p["temperature"] == 0
    rf = p["response_format"]
    assert rf["type"] == "json_schema" and rf["json_schema"]["strict"] is True
    assert rf["json_schema"]["schema"]["additionalProperties"] is False   # strictified


def test_azure_ai_names_the_model_in_the_body(monkeypatch):
    m = _ai(monkeypatch)
    p = m._build_payload([dict(x) for x in MESSAGES], 10, 0, None)
    assert p["model"] == "DeepSeek-V3.1" and "response_format" not in p


def test_images_pass_through(monkeypatch):
    m = _oai(monkeypatch)
    img = [{"role": "user", "content": [{"type": "text", "text": "is this an ID?"},
            {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}}]}]
    assert m._build_payload(img, 10, 0, None)["messages"] == img


def test_only_the_backend_key_is_sent_as_api_key(monkeypatch):
    m = _oai(monkeypatch, OPENROUTER_API_KEY="sk-or-xxx", OLLAMA_API_KEY="ol-xxx")
    assert m._auth_headers() == {"api-key": "az-key-123"}
    monkeypatch.delenv("LLM_BACKEND_API_KEY")
    m = _backend(monkeypatch)
    assert m._auth_headers() == {}                         # never another service's key


# ── the guard path call ───────────────────────────────────────────────────

def _client(m, monkeypatch, reply, status=200):
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["headers"] = dict(request.headers)
        seen["body"] = json.loads(request.content)
        return httpx.Response(status, json=reply)

    monkeypatch.setattr(m, "_shared_client", httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    return seen


@pytest.mark.asyncio
async def test_async_call_reaches_the_deployment(monkeypatch):
    m = _oai(monkeypatch)
    seen = _client(m, monkeypatch, OK)
    out = await m.async_llm_call(MESSAGES, max_tokens=5, response_format=SCHEMA)
    assert out["choices"][0]["message"]["content"] == '{"violates_policy": false}'
    assert seen["url"] == (f"{BASE_OAI}/openai/deployments/gpt-4.1-mini/chat/completions"
                           "?api-version=2024-10-21")
    assert seen["headers"]["api-key"] == "az-key-123"
    assert "authorization" not in seen["headers"]


def test_sync_call_reaches_the_model_inference_route(monkeypatch):
    m = _ai(monkeypatch)
    seen = {}

    class Res:
        status_code, text = 200, ""

        @staticmethod
        def json():
            return OK

    class Session:
        def post(self, url, json=None, headers=None, timeout=None):
            seen.update(url=url, headers=headers, body=json)
            return Res()

    monkeypatch.setattr(m, "_shared_session", Session())
    m.llm_call(MESSAGES, max_tokens=5)
    assert seen["url"] == f"{BASE_AI}/models/chat/completions?api-version=2024-05-01-preview"
    assert seen["headers"] == {"api-key": "az-key-123"}
    assert seen["body"]["model"] == "DeepSeek-V3.1"


# ── Azure's content filter ────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_refused_prompt_names_the_content_filter(monkeypatch):
    m = _oai(monkeypatch)
    _client(m, monkeypatch, {"error": {"code": "content_filter", "message":
                                       "The response was filtered due to the prompt"}}, 400)
    with pytest.raises(m.LLMResponseError, match="content filter"):
        await m.async_llm_call(MESSAGES, max_tokens=5)


@pytest.mark.asyncio
async def test_a_withheld_answer_names_the_content_filter(monkeypatch):
    m = _oai(monkeypatch)
    _client(m, monkeypatch, {"choices": [{"index": 0, "message": {"role": "assistant", "content": None},
                                          "finish_reason": "content_filter"}]})
    with pytest.raises(m.LLMResponseError, match="finish_reason=content_filter"):
        await m.async_llm_call(MESSAGES, max_tokens=5)


@pytest.mark.asyncio
async def test_other_errors_keep_the_generic_message(monkeypatch):
    m = _oai(monkeypatch)
    _client(m, monkeypatch, {"error": {"code": "429", "message": "Rate limit"}}, 429)
    with pytest.raises(m.LLMResponseError, match="HTTP 429.*Rate limit"):
        await m.async_llm_call(MESSAGES, max_tokens=5)


# ── startup check and /health ─────────────────────────────────────────────

def test_a_complete_config_has_no_errors(monkeypatch):
    assert _oai(monkeypatch).backend_config_errors() == []
    assert _ai(monkeypatch).backend_config_errors() == []


@pytest.mark.parametrize("drop,needle", [
    ("LLM_BACKEND_URL", "LLM_BACKEND_URL"),
    ("LLM_MODEL_NAME", "deployment name"),
    ("LLM_BACKEND_API_KEY", "LLM_BACKEND_API_KEY"),
])
def test_missing_settings_are_named(monkeypatch, drop, needle):
    m = _oai(monkeypatch)
    monkeypatch.delenv(drop)
    m = _backend(monkeypatch)
    errs = m.backend_config_errors()
    assert len(errs) == 1 and needle in errs[0]


def test_azure_ai_always_needs_the_model(monkeypatch):
    m = _ai(monkeypatch, LLM_BACKEND_URL=BASE_AI + "/models/chat/completions")
    monkeypatch.delenv("LLM_MODEL_NAME")
    m = _backend(monkeypatch)
    assert any("Foundry model name" in e for e in m.backend_config_errors())


def test_plain_http_is_refused_except_localhost(monkeypatch):
    m = _oai(monkeypatch, LLM_BACKEND_URL="http://votal-res.openai.azure.com")
    assert any("https" in e for e in m.backend_config_errors())
    m = _oai(monkeypatch, LLM_BACKEND_URL="http://localhost:8080")
    assert m.backend_config_errors() == []


def test_identity_is_refused_until_task_2(monkeypatch):
    m = _oai(monkeypatch, LLM_BACKEND_AUTH="identity")
    assert any("Entra ID" in e for e in m.backend_config_errors())


def test_existing_backends_have_no_startup_errors(monkeypatch):
    for t in ("vllm", "openrouter", "ollama"):
        assert _backend(monkeypatch, LLM_BACKEND_TYPE=t).backend_config_errors() == []


def test_startup_line_has_no_key(monkeypatch):
    line = _oai(monkeypatch).describe_backend()
    assert "type=azure_openai" in line and "model=gpt-4.1-mini" in line
    assert "host=votal-res.openai.azure.com" in line and "az-key-123" not in line


def test_health_names_the_type_not_the_model_or_key(monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    import api.routes_health as h
    _oai(monkeypatch)
    app = FastAPI()
    app.include_router(h.router)
    body = TestClient(app).get("/health").json()
    assert body["model_backend"] == {"type": "azure_openai", "auth": "key"}
    text = json.dumps(body)
    for secret in ("az-key-123", "gpt-4.1-mini", "votal-res"):
        assert secret not in text
    _backend(monkeypatch, LLM_BACKEND_TYPE="openrouter")
    assert TestClient(app).get("/health").json()["model_backend"] == {"type": "openrouter"}


# ── nothing else moved ────────────────────────────────────────────────────

def test_openrouter_vllm_ollama_unchanged(monkeypatch):
    m = _backend(monkeypatch, LLM_BACKEND_TYPE="openrouter", OPENROUTER_API_KEY="sk-or",
                 LLM_MODEL_NAME="qwen/qwen3.5-9b", LLM_BACKEND_URL="https://openrouter.ai/api/v1")
    assert m._auth_headers() == {"Authorization": "Bearer sk-or"}
    assert _url(m) == "https://openrouter.ai/api/v1/chat/completions"
    assert m._build_payload([dict(x) for x in MESSAGES], 10, 0, None)["provider"]["order"] == ["deepinfra"]
    monkeypatch.delenv("OPENROUTER_API_KEY")
    m = _backend(monkeypatch, LLM_BACKEND_TYPE="vllm", LLM_BACKEND_URL="http://m:8000")
    assert _url(m) == "http://m:8000/v1/chat/completions" and m._auth_headers() == {}
    m = _backend(monkeypatch, LLM_BACKEND_TYPE="ollama", LLM_BACKEND_URL="http://o:11434")
    assert _url(m) == "http://o:11434/api/chat"


def test_litellm_flag_still_wins(monkeypatch):
    m = _oai(monkeypatch, ENABLE_LITELLM="true")
    assert not m._is_azure_mode()
    assert m.backend_config_errors() == []
