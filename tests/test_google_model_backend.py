"""Google Gemini as the guardrail model backend
(docs/specs/gemini-data-plane-backend.md, task 1).

LLM_BACKEND_TYPE=gemini calls the Gemini API with a key; vertex_ai calls Google
Cloud in a named location, signed in with a Google identity. Both send the same
``generateContent`` body, and replies are adapted to the OpenAI shape the
guardrails read. The other backends must not change.

No network is used and every credential is a placeholder.
"""
import asyncio
import base64
import http.server
import importlib
import json
import logging
import subprocess
import sys
import threading
import time
from pathlib import Path
from unittest import mock

import httpx
import pytest

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = {"type": "object", "properties": {"violates_policy": {"type": "boolean"}}}
MESSAGES = [{"role": "system", "content": "policy"}, {"role": "user", "content": "hi"}]
MODEL = "gemini-3.5-flash-lite"
PROJECT = "test-project-1"
PLACEHOLDER = "placeholder-value"
VERTEX_URL = (f"https://asia-south1-aiplatform.googleapis.com/v1/projects/{PROJECT}/locations/"
              f"asia-south1/publishers/google/models/{MODEL}:generateContent")
GEMINI_URL = f"https://generativelanguage.googleapis.com/v1beta/models/{MODEL}:generateContent"

ENV = ("LLM_BACKEND_TYPE", "ENABLE_LITELLM", "LLM_BACKEND_URL", "LLM_MODEL_NAME",
       "OPENROUTER_API_KEY", "OLLAMA_API_KEY", "LLM_BACKEND_API_KEY", "LLM_BACKEND_AUTH",
       "GOOGLE_CLOUD_PROJECT", "GOOGLE_CLOUD_LOCATION", "GOOGLE_APPLICATION_CREDENTIALS",
       "LLM_GEMINI_THINKING", "LLM_BACKEND_URL_TRUSTED")


def _reply(text="SAFE", reason="STOP", **extra):
    return {"candidates": [{"content": {"role": "model", "parts": [{"text": text}]},
                            "finishReason": reason}],
            "usageMetadata": {"promptTokenCount": 12, "candidatesTokenCount": 2,
                              "thoughtsTokenCount": 3, "totalTokenCount": 17}, **extra}


class FakeCreds:
    """Stands in for google-auth credentials: counts fetches and the thread."""

    def __init__(self, fail=False, delay=0.0):
        from google.auth.credentials import TokenState
        self.S = TokenState
        self.token, self.token_state = None, TokenState.INVALID
        self.fetches, self.threads, self.fail, self.delay = 0, [], fail, delay

    def refresh(self, request):
        self.fetches += 1
        self.threads.append(threading.current_thread())
        time.sleep(self.delay)
        if self.fail:
            raise RuntimeError("metadata server unavailable")
        self.token, self.token_state = f"token-{self.fetches}", self.S.FRESH


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    for k in ENV:
        monkeypatch.delenv(k, raising=False)
    from core.model_providers import google
    google.reset_credentials()
    google._refreshing.clear()
    yield
    google.reset_credentials()


def _backend(monkeypatch, **env):
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    import core.llm_backend as m
    importlib.reload(m)
    return m


def _gemini(monkeypatch, **extra):
    return _backend(monkeypatch, **{"LLM_BACKEND_TYPE": "gemini", "LLM_MODEL_NAME": MODEL,
                                    "LLM_BACKEND_API_KEY": PLACEHOLDER, **extra})


def _vertex(monkeypatch, creds=None, **extra):
    from core.model_providers import google
    creds = creds or FakeCreds()
    monkeypatch.setattr(google, "_load_credentials", lambda: creds)
    m = _backend(monkeypatch, **{"LLM_BACKEND_TYPE": "vertex_ai", "LLM_MODEL_NAME": MODEL,
                                 "GOOGLE_CLOUD_PROJECT": PROJECT,
                                 "GOOGLE_CLOUD_LOCATION": "asia-south1", **extra})
    m.test_creds = creds
    return m


def _url(m):
    return m._endpoint_url(m.get_server_url())


def _client(m, monkeypatch, reply, status=200):
    seen = {"calls": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["calls"] += 1
        seen["url"], seen["headers"] = str(request.url), dict(request.headers)
        seen["body"] = json.loads(request.content)
        return httpx.Response(status, json=reply)

    monkeypatch.setattr(m, "_shared_client", httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    return seen


# ── URL ───────────────────────────────────────────────────────────────────

def test_urls(monkeypatch):
    assert _url(_gemini(monkeypatch)) == GEMINI_URL
    assert _url(_vertex(monkeypatch)) == VERTEX_URL


@pytest.mark.parametrize("location,host", [
    ("asia-south1", "asia-south1-aiplatform.googleapis.com"),
    ("northamerica-northeast1", "northamerica-northeast1-aiplatform.googleapis.com"),
    ("us", "aiplatform.us.rep.googleapis.com"),
    ("eu", "aiplatform.eu.rep.googleapis.com"),
    ("global", "aiplatform.googleapis.com"),
])
def test_the_host_and_path_name_the_same_location(monkeypatch, location, host):
    url = _url(_vertex(monkeypatch, GOOGLE_CLOUD_LOCATION=location))
    assert url.startswith(f"https://{host}/v1/projects/{PROJECT}/locations/{location}/")


def test_a_private_endpoint_replaces_the_host(monkeypatch):
    m = _vertex(monkeypatch, LLM_BACKEND_URL="https://aiplatform-shield.p.googleapis.com/")
    assert _url(m).startswith("https://aiplatform-shield.p.googleapis.com/v1/projects/")
    assert m.backend_config_errors() == []


# ── request body ──────────────────────────────────────────────────────────

def test_body_has_the_system_apart_and_filters_off(monkeypatch):
    body = _gemini(monkeypatch)._build_payload(MESSAGES, 20, 0, None)
    assert body["systemInstruction"] == {"parts": [{"text": "policy"}]}
    assert body["contents"] == [{"role": "user", "parts": [{"text": "hi"}]}]
    assert body["generationConfig"]["temperature"] == 0
    assert "responseMimeType" not in body["generationConfig"]
    assert {s["threshold"] for s in body["safetySettings"]} == {"OFF"}
    assert len(body["safetySettings"]) == 4
    assert "/no_think" not in json.dumps(body) and "chat_template_kwargs" not in body


def test_turns_of_one_role_are_merged_and_blank_text_dropped(monkeypatch):
    body = _gemini(monkeypatch)._build_payload(
        [{"role": "user", "content": "a"}, {"role": "user", "content": [{"type": "text", "text": "b"}]},
         {"role": "assistant", "content": "c"}, {"role": "user", "content": " "},
         {"role": "assistant", "content": "d"}, {"role": "user", "content": "e"}], 20, 0, None)
    assert [(t["role"], [p["text"] for p in t["parts"]]) for t in body["contents"]] == [
        ("user", ["a", "b"]), ("model", ["c", "d"]), ("user", ["e"])]


def test_only_a_system_message_still_makes_a_turn(monkeypatch):
    body = _gemini(monkeypatch)._build_payload([{"role": "system", "content": "x"}], 20, 0, None)
    assert body["contents"] == [{"role": "user", "parts": [{"text": "x"}]}]
    assert "systemInstruction" not in body


@pytest.mark.parametrize("model,level,config,room", [
    (MODEL, None, {"thinkingLevel": "MINIMAL"}, 256),
    (MODEL, "low", {"thinkingLevel": "LOW"}, 1024),
    (MODEL, "default", None, 8192),
    ("gemini-3-pro", None, {"thinkingLevel": "LOW"}, 1024),
    ("gemini-2.5-flash", None, {"thinkingBudget": 0}, 0),
    ("gemini-2.5-pro", None, {"thinkingBudget": 256}, 256),
])
def test_thinking_is_lowest_and_the_limit_has_room_for_it(monkeypatch, model, level, config, room):
    extra = {"LLM_GEMINI_THINKING": level} if level else {}
    gen = _gemini(monkeypatch, LLM_MODEL_NAME=model, **extra)._build_payload(
        MESSAGES, 5, 0, None)["generationConfig"]
    assert gen.get("thinkingConfig") == config
    assert gen["maxOutputTokens"] == 5 + room


def test_a_schema_is_sent_with_every_field_required(monkeypatch):
    gen = _gemini(monkeypatch)._build_payload(MESSAGES, 200, 0, SCHEMA)["generationConfig"]
    assert gen["responseMimeType"] == "application/json"
    assert gen["responseJsonSchema"] == {**SCHEMA, "required": ["violates_policy"],
                                         "additionalProperties": False}


def test_chat_client_formats_are_understood(monkeypatch):
    m = _gemini(monkeypatch)
    gen = m._build_payload(MESSAGES, 9, 0, {"type": "json_object"})["generationConfig"]
    assert gen["responseMimeType"] == "application/json" and "responseJsonSchema" not in gen
    gen = m._build_payload(MESSAGES, 9, 0, {"type": "json_schema", "json_schema": {
        "name": "r", "schema": SCHEMA}})["generationConfig"]
    assert list(gen["responseJsonSchema"]["properties"]) == ["violates_policy"]


def _check_schemas():
    from core import image_ocr, sigma_translate
    from guardrails.input.image_document_detection import ImageDocumentDetectionGuardrail as Img
    return [image_ocr.RESPONSE_SCHEMA, sigma_translate._SCHEMA,
            Img.response_schema(True), Img.response_schema(False),
            {"type": "object", "properties": {"violation_type": {"type": ["string", "null"]}}}]


def test_every_check_schema_survives_cleaning():
    from core.model_providers import google

    def fields(s):
        if not isinstance(s, dict):
            return []
        out = sorted((s.get("properties") or {}))
        for sub in (s.get("properties") or {}).values():
            out += fields(sub) + fields(sub.get("items"))
        return out
    for schema in _check_schemas():
        assert google.clean_schema(schema) == schema and fields(schema)


def test_unknown_keywords_go_but_field_names_stay():
    from core.model_providers import google
    dirty = {"type": "object", "$schema": "x", "properties": {
        "pattern": {"type": "string", "pattern": "a+", "maxLength": 3},
        "list": {"type": "array", "items": {"type": "string", "default": ""}}}}
    assert google.clean_schema(dirty) == {"type": "object", "properties": {
        "pattern": {"type": "string"}, "list": {"type": "array", "items": {"type": "string"}}}}


def _image(url):
    return [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": url}},
                                         {"type": "text", "text": "look"}]}]


def test_images_are_inline_and_never_logged(monkeypatch, caplog):
    m = _gemini(monkeypatch)
    data = base64.b64encode(b"private image bytes").decode()
    body = m._build_payload(_image(f"data:image/jpeg;base64,{data}"), 20, 0, None)
    assert body["contents"][0]["parts"][0] == {"inlineData": {"mimeType": "image/jpeg", "data": data}}
    monkeypatch.setattr(m, "LLM_DEBUG", True)
    with caplog.at_level(logging.INFO):
        m._print_llm_request("https://x", body)
    assert "LLM REQUEST" in caplog.text and data not in caplog.text
    assert body["contents"][0]["parts"][0]["inlineData"]["data"] == data   # the sent body is intact


@pytest.mark.parametrize("url,needle", [
    ("https://example.com/a.png", "not links"),
    ("data:image/tiff;base64,aGk=", "does not take"),
    ("data:image/png;base64,***", "not valid base64"),
])
def test_images_gemini_cannot_take_fail_clearly(monkeypatch, url, needle):
    m = _gemini(monkeypatch)
    with pytest.raises(m.LLMResponseError, match=needle):
        m._build_payload(_image(url), 20, 0, None)


# ── calls ─────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_gemini_sends_the_key_in_a_header_only(monkeypatch):
    m = _gemini(monkeypatch, OPENROUTER_API_KEY="other-service-value")
    seen = _client(m, monkeypatch, _reply())
    out = await m.async_llm_call(MESSAGES, max_tokens=20)
    assert out["choices"][0]["message"]["content"] == "SAFE"
    assert out["usage"] == {"prompt_tokens": 12, "completion_tokens": 5, "total_tokens": 17}
    assert seen["url"] == GEMINI_URL and seen["headers"]["x-goog-api-key"] == PLACEHOLDER
    assert "authorization" not in seen["headers"]
    assert "other-service-value" not in json.dumps(seen)


@pytest.mark.asyncio
async def test_vertex_sends_a_token_and_no_key(monkeypatch):
    m = _vertex(monkeypatch, LLM_BACKEND_API_KEY=PLACEHOLDER)
    seen = _client(m, monkeypatch, _reply())
    await m.async_llm_call(MESSAGES)
    assert seen["url"] == VERTEX_URL and seen["headers"]["authorization"] == "Bearer token-1"
    assert PLACEHOLDER not in json.dumps(seen)


def test_sync_call(monkeypatch):
    m = _vertex(monkeypatch)
    res = mock.Mock(status_code=200, text="")
    res.json.return_value = _reply()
    session = mock.Mock()
    session.post.return_value = res
    monkeypatch.setattr(m, "_shared_session", session)
    assert m.llm_call(MESSAGES)["choices"][0]["message"]["content"] == "SAFE"
    args, kwargs = session.post.call_args
    assert args[0] == VERTEX_URL and kwargs["headers"]["Authorization"] == "Bearer token-1"


# ── sign-in ───────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_burst_fetches_one_token_off_the_event_loop(monkeypatch):
    m = _vertex(monkeypatch, FakeCreds(delay=0.05))
    _client(m, monkeypatch, _reply())
    await asyncio.gather(*(m.async_llm_call(MESSAGES) for _ in range(20)))
    assert m.test_creds.fetches == 1
    assert threading.main_thread() not in m.test_creds.threads


@pytest.mark.asyncio
async def test_an_expiring_token_is_used_while_a_new_one_is_fetched(monkeypatch):
    m = _vertex(monkeypatch)
    seen = _client(m, monkeypatch, _reply())
    await m.async_llm_call(MESSAGES)
    creds = m.test_creds
    creds.token_state, creds.delay = creds.S.STALE, 0.05
    await m.async_llm_call(MESSAGES)
    assert seen["headers"]["authorization"] == "Bearer token-1"      # did not wait
    for _ in range(100):
        if creds.token == "token-2":
            break
        await asyncio.sleep(0.01)
    await m.async_llm_call(MESSAGES)
    assert seen["headers"]["authorization"] == "Bearer token-2"
    assert threading.main_thread() not in creds.threads


def test_a_failed_refresh_keeps_a_token_that_still_works(monkeypatch):
    from core.model_providers import google
    creds = _vertex(monkeypatch).test_creds
    assert google._refresh() == "token-1"
    creds.token_state, creds.fail = creds.S.STALE, True
    assert google._refresh() == "token-1"
    creds.token_state = creds.S.INVALID
    with pytest.raises(RuntimeError):
        google._refresh()


def test_the_real_sign_in_library_fetches_and_reuses_a_token(monkeypatch, tmp_path):
    """google-auth itself, with a throwaway service account and a local token server."""
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric import rsa
    calls = []

    class TokenServer(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            calls.append(self.path)
            body = json.dumps({"access_token": "local-test", "expires_in": 3600}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), TokenServer)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    pem = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()).decode()
    account = tmp_path / "account.json"
    account.write_text(json.dumps({
        "type": "service_account", "project_id": PROJECT, "private_key_id": "k", "private_key": pem,
        "client_email": f"test@{PROJECT}.iam.gserviceaccount.com", "client_id": "1",
        "token_uri": f"http://127.0.0.1:{server.server_port}/token"}))
    try:
        m = _backend(monkeypatch, LLM_BACKEND_TYPE="vertex_ai", LLM_MODEL_NAME=MODEL,
                     GOOGLE_CLOUD_PROJECT=PROJECT, GOOGLE_CLOUD_LOCATION="asia-south1",
                     GOOGLE_APPLICATION_CREDENTIALS=str(account))
        assert m.backend_config_errors() == []
        assert m._auth_headers()["Authorization"] == "Bearer local-test"
        assert calls == ["/token"]
    finally:
        server.shutdown()
        server.server_close()


# ── replies ───────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_thinking_text_is_never_the_answer(monkeypatch):
    m = _gemini(monkeypatch)
    reply = _reply()
    reply["candidates"][0]["content"]["parts"] = [
        {"text": "This looks UNSAFE at first", "thought": True}, {"text": "SAFE"}]
    _client(m, monkeypatch, reply)
    out = await m.async_llm_call(MESSAGES)
    assert out["choices"][0]["message"]["content"] == "SAFE"


@pytest.mark.asyncio
@pytest.mark.parametrize("reply,needle", [
    ({"promptFeedback": {"blockReason": "PROHIBITED_CONTENT"}}, "blockReason=PROHIBITED_CONTENT"),
    (_reply("SAFE", "SAFETY"), "finishReason=SAFETY"),
    (_reply("", "MAX_TOKENS"), "LLM_GEMINI_THINKING"),
    ({"candidates": [{"finishReason": "MAX_TOKENS", "content": {"role": "model"}}]}, "output limit"),
    (_reply(" "), "empty answer"),
    ({"candidates": []}, "no candidates"),
    ({}, "no candidates"),
])
async def test_no_answer_is_an_error_not_a_verdict(monkeypatch, reply, needle):
    m = _gemini(monkeypatch)
    _client(m, monkeypatch, reply)
    with pytest.raises(m.LLMResponseError, match=needle) as e:
        await m.async_llm_call([{"role": "user", "content": "the private prompt"}])
    assert "private prompt" not in str(e.value)


@pytest.mark.asyncio
async def test_a_cut_answer_with_text_is_kept(monkeypatch):
    m = _gemini(monkeypatch)
    _client(m, monkeypatch, _reply("UNSAFE, 0.9", "MAX_TOKENS"))
    out = await m.async_llm_call(MESSAGES)
    assert out["choices"][0] == {"index": 0, "finish_reason": "length",
                                 "message": {"role": "assistant", "content": "UNSAFE, 0.9"}}


@pytest.mark.asyncio
@pytest.mark.parametrize("status,name", [(429, "RESOURCE_EXHAUSTED"), (403, "PERMISSION_DENIED"),
                                         (503, "UNAVAILABLE")])
async def test_an_error_is_named_once_and_goes_nowhere_else(monkeypatch, status, name):
    m = _vertex(monkeypatch, OPENROUTER_API_KEY="other-service-value")
    seen = _client(m, monkeypatch, {"error": {
        "code": status, "status": name,
        "message": f"denied on projects/{PROJECT}/locations/x (project {PROJECT})"}}, status)
    with pytest.raises(m.LLMResponseError, match=name) as e:
        await m.async_llm_call(MESSAGES)
    assert seen["calls"] == 1 and seen["url"] == VERTEX_URL
    assert PROJECT not in str(e.value)


@pytest.mark.asyncio
async def test_a_model_missing_in_the_location_is_named_in_the_log_only(monkeypatch, caplog):
    m = _vertex(monkeypatch)
    seen = _client(m, monkeypatch, {"error": {"code": 404, "message": "not found"}}, 404)
    with caplog.at_level(logging.WARNING), pytest.raises(m.LLMResponseError) as e:
        await m.async_llm_call(MESSAGES)
    assert MODEL in caplog.text and "asia-south1" in caplog.text
    assert MODEL not in str(e.value) and seen["calls"] == 1


# ── startup ───────────────────────────────────────────────────────────────

def test_complete_settings_have_no_errors(monkeypatch):
    assert _gemini(monkeypatch).backend_config_errors() == []
    m = _vertex(monkeypatch, LLM_BACKEND_API_KEY="")
    assert m.backend_config_errors() == [] and m.test_creds.fetches == 1


@pytest.mark.parametrize("kind,env,needle", [
    ("gemini", {"LLM_MODEL_NAME": ""}, "LLM_MODEL_NAME"),
    ("gemini", {"LLM_MODEL_NAME": f"google/{MODEL}"}, "without a prefix"),
    ("gemini", {"LLM_BACKEND_API_KEY": ""}, "LLM_BACKEND_API_KEY"),
    ("gemini", {"GOOGLE_CLOUD_LOCATION": "asia-south1"}, "GOOGLE_CLOUD_LOCATION"),
    ("gemini", {"LLM_BACKEND_AUTH": "identity"}, "vertex_ai"),
    ("gemini", {"LLM_GEMINI_THINKING": "off"}, "LLM_GEMINI_THINKING"),
    ("gemini", {"LLM_BACKEND_URL": "https://openrouter.ai/api/v1"}, "not a Google host"),
    ("gemini", {"LLM_BACKEND_URL": "http://generativelanguage.googleapis.com"}, "https"),
    ("vertex", {"GOOGLE_CLOUD_LOCATION": ""}, "GOOGLE_CLOUD_LOCATION"),
    ("vertex", {"GOOGLE_CLOUD_LOCATION": "x.example.com/"}, "GOOGLE_CLOUD_LOCATION"),
    ("vertex", {"GOOGLE_CLOUD_PROJECT": ""}, "GOOGLE_CLOUD_PROJECT"),
    ("vertex", {"LLM_BACKEND_AUTH": "key"}, "LLM_BACKEND_AUTH"),
    ("vertex", {"LLM_BACKEND_URL": "https://us-central1-aiplatform.googleapis.com"}, "not the Google host"),
    ("vertex", {"LLM_BACKEND_URL": "https://aiplatform.googleapis.com"}, "not the Google host"),
])
def test_wrong_settings_are_named(monkeypatch, kind, env, needle):
    m = (_gemini if kind == "gemini" else _vertex)(monkeypatch, **env)
    errors = m.backend_config_errors()
    assert len(errors) == 1 and needle in errors[0]


def test_a_private_address_needs_the_operators_word(monkeypatch):
    m = _vertex(monkeypatch, LLM_BACKEND_URL="https://google.internal.example")
    assert "LLM_BACKEND_URL_TRUSTED" in m.backend_config_errors()[0]
    m = _vertex(monkeypatch, LLM_BACKEND_URL_TRUSTED="on")
    assert m.backend_config_errors() == []


def test_a_sign_in_that_is_not_ready_is_logged_and_retried(monkeypatch, caplog):
    m = _vertex(monkeypatch, FakeCreds(fail=True))
    with caplog.at_level(logging.ERROR):
        assert m.backend_config_errors() == []
    assert "Google sign-in failed" in caplog.text
    m.test_creds.fail = False
    assert m._auth_headers()["Authorization"] == "Bearer token-2"


def test_the_startup_line_and_health(monkeypatch):
    from core.model_providers import summary
    m = _gemini(monkeypatch)
    assert PLACEHOLDER not in m.describe_backend() and MODEL in m.describe_backend()
    assert summary() == {"type": "gemini", "auth": "key"}
    m = _vertex(monkeypatch)
    assert "location=asia-south1" in m.describe_backend()
    assert summary() == {"type": "vertex_ai", "auth": "identity"}


# ── packaging and nothing else moved ──────────────────────────────────────

def test_google_auth_is_not_imported_at_module_load():
    code = ("import sys, core.llm_backend, core.model_providers.google; "
            "print('google.auth' in sys.modules)")
    out = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True,
                         env={"PATH": "", "PYTHONPATH": str(ROOT), "LLM_BACKEND_TYPE": "vertex_ai"})
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == "False"


@pytest.mark.parametrize("name", ["requirements.txt", "requirements-admin.txt", "requirements-test.txt"])
def test_google_auth_is_declared(name):
    assert any(line.startswith("google-auth") for line in (ROOT / name).read_text().splitlines())


def test_the_admin_image_ships_every_provider():
    docker = (ROOT / "Dockerfile.admin").read_text()
    for f in (ROOT / "core/model_providers").glob("*.py"):
        assert f"core/model_providers/{f.name}" in docker


# What each existing backend sent before this change: URL, headers and body.
_JSON = {"type": "json_schema", "json_schema": {"name": "response", "strict": True, "schema": SCHEMA}}
_STRICT = {"type": "json_schema", "json_schema": {"name": "response", "strict": True, "schema": {
    **SCHEMA, "required": ["violates_policy"], "additionalProperties": False}}}
_BASE = {"messages": MESSAGES, "max_tokens": 20, "temperature": 0}


@pytest.mark.parametrize("env,url,headers,body", [
    ({"LLM_BACKEND_TYPE": "openrouter", "LLM_BACKEND_URL": "https://openrouter.ai/api/v1",
      "OPENROUTER_API_KEY": PLACEHOLDER, "LLM_MODEL_NAME": "a/b"},
     "https://openrouter.ai/api/v1/chat/completions", {"Authorization": f"Bearer {PLACEHOLDER}"},
     {"model": "a/b", **_BASE, "provider": {"order": ["deepinfra"], "allow_fallbacks": True},
      "reasoning": {"enabled": False}, "response_format": _STRICT}),
    ({"LLM_BACKEND_TYPE": "azure_ai", "LLM_BACKEND_URL": "https://r.services.ai.azure.com",
      "LLM_BACKEND_API_KEY": PLACEHOLDER, "LLM_MODEL_NAME": "m"},
     "https://r.services.ai.azure.com/models/chat/completions?api-version=2024-05-01-preview",
     {"api-key": PLACEHOLDER}, {**_BASE, "model": "m", "response_format": _STRICT}),
])
def test_requests_of_other_backends_are_unchanged(monkeypatch, env, url, headers, body):
    monkeypatch.delenv("OPENROUTER_PROVIDERS", raising=False)
    monkeypatch.delenv("OPENROUTER_REASONING", raising=False)
    monkeypatch.delenv("OPENROUTER_ALLOW_FALLBACKS", raising=False)
    m = _backend(monkeypatch, GOOGLE_CLOUD_LOCATION="asia-south1", **env)
    assert not m._is_google_mode()
    assert (_url(m), m._auth_headers()) == (url, headers)
    assert m._build_payload(MESSAGES, 20, 0, SCHEMA) == body


def test_vllm_and_litellm_are_unchanged(monkeypatch):
    m = _backend(monkeypatch, LLM_BACKEND_TYPE="vllm", LLM_BACKEND_URL="http://m:8000")
    assert _url(m) == "http://m:8000/v1/chat/completions" and m._auth_headers() == {}
    body = m._build_payload(MESSAGES, 20, 0, SCHEMA)
    assert body["response_format"] == _JSON
    assert body["chat_template_kwargs"] == {"enable_thinking": False} and "contents" not in body
    m = _gemini(monkeypatch, ENABLE_LITELLM="true")
    assert not m._is_google_mode() and m.backend_config_errors() == []
