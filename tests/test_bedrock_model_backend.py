"""Amazon Bedrock as the guardrail model backend
(docs/specs/data-plane-cloud-model-backends.md, task 3).

LLM_BACKEND_TYPE=bedrock calls any Bedrock model through the Converse API,
signed with SigV4 from botocore's credential chain (or a Bedrock API key).
Converse replies are adapted to the OpenAI shape the guardrails read. The
other backends must not change.

Credentials here are neutral placeholders; no network is used (instance
metadata is disabled and no AWS config file is read).
"""
import asyncio
import datetime
import importlib
import json
import subprocess
import sys
import threading
from pathlib import Path
from unittest import mock

import httpx
import pytest

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = {"type": "object", "properties": {"violates_policy": {"type": "boolean"}}}
MESSAGES = [{"role": "system", "content": "policy"}, {"role": "user", "content": "hi"}]
MODEL = "apac.anthropic.claude-haiku-test-v1:0"
ARN = "arn:aws:bedrock:ap-south-1:000000000000:application-inference-profile/test"
HOST = "https://bedrock-runtime.ap-south-1.amazonaws.com"
FIXED = datetime.datetime(2026, 12, 29, 12, 0, 0)
ACCESS, SECRET = "test-access-id", "test-secret-value"

TEXT_REPLY = {"output": {"message": {"role": "assistant", "content": [{"text": "SAFE"}]}},
              "stopReason": "end_turn",
              "usage": {"inputTokens": 12, "outputTokens": 2, "totalTokens": 14}}
TOOL_REPLY = {"output": {"message": {"role": "assistant", "content": [
    {"toolUse": {"toolUseId": "t1", "name": "response", "input": {"violates_policy": True}}}]}},
    "stopReason": "tool_use", "usage": {"inputTokens": 30, "outputTokens": 9, "totalTokens": 39}}

ENV = ("LLM_BACKEND_TYPE", "ENABLE_LITELLM", "LLM_BACKEND_URL", "LLM_MODEL_NAME",
       "OPENROUTER_API_KEY", "OLLAMA_API_KEY", "LLM_BACKEND_API_KEY", "LLM_BACKEND_AUTH",
       "AWS_REGION", "AWS_DEFAULT_REGION", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY",
       "AWS_SESSION_TOKEN", "AWS_PROFILE", "AWS_ROLE_ARN", "AWS_WEB_IDENTITY_TOKEN_FILE",
       "AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
       "SHIELD_AWS_ASSUME_ROLE_ARN")


@pytest.fixture(autouse=True)
def _clean(monkeypatch, tmp_path):
    for k in ENV:
        monkeypatch.delenv(k, raising=False)
    # Never read the developer's ~/.aws or reach instance metadata.
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "none"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "none"))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    from core.model_providers import bedrock
    bedrock.reset_credentials()
    yield
    bedrock.reset_credentials()


def _backend(monkeypatch, **env):
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    import core.llm_backend as m
    importlib.reload(m)
    return m


def _bedrock(monkeypatch, **extra):
    env = {"LLM_BACKEND_TYPE": "bedrock", "LLM_MODEL_NAME": MODEL, "AWS_REGION": "ap-south-1",
           "AWS_ACCESS_KEY_ID": ACCESS, "AWS_SECRET_ACCESS_KEY": SECRET}
    env.update(extra)
    return _backend(monkeypatch, **env)


def _url(m):
    return m._endpoint_url(m.get_server_url())


def _client(m, monkeypatch, reply, status=200, headers=None):
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["headers"] = dict(request.headers)
        seen["raw"] = request.content
        seen["body"] = json.loads(request.content)
        return httpx.Response(status, json=reply, headers=headers or {})

    monkeypatch.setattr(m, "_shared_client", httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    return seen


# ── URL ───────────────────────────────────────────────────────────────────

def test_url_is_the_regional_converse_route(monkeypatch):
    assert _url(_bedrock(monkeypatch)) == f"{HOST}/model/{MODEL.replace(':', '%3A')}/converse"


def test_an_arn_is_encoded_as_botocore_encodes_it(monkeypatch):
    m = _bedrock(monkeypatch, LLM_MODEL_NAME=ARN)
    assert _url(m) == (f"{HOST}/model/arn%3Aaws%3Abedrock%3Aap-south-1%3A000000000000"
                       "%3Aapplication-inference-profile%2Ftest/converse")


def test_a_vpc_endpoint_replaces_the_host(monkeypatch):
    vpce = "https://vpce-0test.bedrock-runtime.ap-south-1.vpce.amazonaws.com/"
    m = _bedrock(monkeypatch, LLM_BACKEND_URL=vpce)
    assert _url(m).startswith("https://vpce-0test.bedrock-runtime.ap-south-1.vpce.amazonaws.com/model/")


def test_aws_default_region_also_works(monkeypatch):
    m = _bedrock(monkeypatch)
    monkeypatch.delenv("AWS_REGION")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "eu-west-1")
    assert _url(m).startswith("https://bedrock-runtime.eu-west-1.amazonaws.com/")


# ── body ──────────────────────────────────────────────────────────────────

def test_body_is_converse_with_system_apart(monkeypatch):
    body = _bedrock(monkeypatch)._build_payload([dict(x) for x in MESSAGES], 5, 0, None)
    assert body == {"messages": [{"role": "user", "content": [{"text": "hi"}]}],
                    "system": [{"text": "policy"}],
                    "inferenceConfig": {"maxTokens": 5, "temperature": 0}}
    text = json.dumps(body)
    assert "/no_think" not in text and "chat_template_kwargs" not in text and "model" not in body


def test_turns_of_one_role_are_merged_and_blank_text_dropped(monkeypatch):
    m = _bedrock(monkeypatch)
    msgs = [{"role": "system", "content": "a"}, {"role": "system", "content": "b"},
            {"role": "user", "content": "one"}, {"role": "user", "content": "  "},
            {"role": "user", "content": [{"type": "text", "text": "two"}]},
            {"role": "assistant", "content": "ok"}, {"role": "user", "content": "three"}]
    body = m._build_payload(msgs, 5, 0, None)
    assert body["system"] == [{"text": "a"}, {"text": "b"}]
    assert body["messages"] == [
        {"role": "user", "content": [{"text": "one"}, {"text": "two"}]},
        {"role": "assistant", "content": [{"text": "ok"}]},
        {"role": "user", "content": [{"text": "three"}]}]


def test_response_format_is_one_forced_tool(monkeypatch):
    body = _bedrock(monkeypatch)._build_payload([dict(x) for x in MESSAGES], 50, 0, SCHEMA)
    assert body["toolConfig"] == {
        "tools": [{"toolSpec": {"name": "response",
                                "description": "Return the answer as this JSON object.",
                                "inputSchema": {"json": SCHEMA}}}],
        "toolChoice": {"tool": {"name": "response"}}}


def test_images_become_image_blocks(monkeypatch):
    m = _bedrock(monkeypatch)
    msgs = [{"role": "user", "content": [
        {"type": "text", "text": "what is this"},
        {"type": "image_url", "image_url": {"url": "data:image/jpg;base64,aGVsbG8="}}]}]
    blocks = m._build_payload(msgs, 5, 0, None)["messages"][0]["content"]
    assert blocks[1] == {"image": {"format": "jpeg", "source": {"bytes": "aGVsbG8="}}}


@pytest.mark.parametrize("url, needle", [
    ("https://example.test/cat.png", "data: URLs only"),
    ("data:image/tiff;base64,aGVsbG8=", "png, jpeg, gif or webp"),
    ("data:image/png;base64,not base64!", "not valid base64"),
])
def test_images_bedrock_cannot_take_fail_clearly(monkeypatch, url, needle):
    m = _bedrock(monkeypatch)
    msgs = [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": url}}]}]
    with pytest.raises(m.LLMResponseError, match=needle):
        m._build_payload(msgs, 5, 0, None)


# ── signing ───────────────────────────────────────────────────────────────

def _botocore_reference(model_id):
    """botocore's own bedrock-runtime client request, at a fixed clock."""
    import botocore.auth
    import botocore.session
    seen = {}

    class Stop(Exception):
        pass

    def capture(request, **_):
        seen.update(url=request.url, headers=dict(request.headers), body=request.body)
        raise Stop

    client = botocore.session.get_session().create_client("bedrock-runtime", region_name="ap-south-1")
    client.meta.events.register("before-send", capture)
    with mock.patch.object(botocore.auth, "get_current_datetime", return_value=FIXED):
        with pytest.raises(Stop):
            client.converse(modelId=model_id, messages=[{"role": "user", "content": [{"text": "hi"}]}])
    return seen


@pytest.mark.parametrize("model_id", [MODEL, ARN])
def test_signature_matches_botocores_own_client(monkeypatch, model_id):
    import botocore.auth
    m = _bedrock(monkeypatch, LLM_MODEL_NAME=model_id)
    ref = _botocore_reference(model_id)
    url = _url(m)
    assert url == ref["url"]
    from core.model_providers import bedrock
    with mock.patch.object(botocore.auth, "get_current_datetime", return_value=FIXED):
        mine = bedrock.signed(url, ref["body"])
    assert mine["Authorization"] == ref["headers"]["Authorization"].decode()
    assert "SignedHeaders=content-type;host;x-amz-date" in mine["Authorization"]
    assert SECRET not in json.dumps(mine)


def test_a_session_token_is_sent_and_signed(monkeypatch):
    _bedrock(monkeypatch, AWS_SESSION_TOKEN="test-session-token")
    from core.model_providers import bedrock
    h = bedrock.signed(f"{HOST}/model/x/converse", b"{}")
    assert h["X-Amz-Security-Token"] == "test-session-token"
    assert "x-amz-security-token" in h["Authorization"]


@pytest.mark.asyncio
async def test_async_call_sends_the_signed_bytes_and_adapts(monkeypatch):
    m = _bedrock(monkeypatch)
    seen = _client(m, monkeypatch, TEXT_REPLY)
    out = await m.async_llm_call(MESSAGES, max_tokens=5)
    assert out["choices"][0]["message"]["content"] == "SAFE"
    assert out["choices"][0]["finish_reason"] == "stop"
    assert out["usage"] == {"prompt_tokens": 12, "completion_tokens": 2, "total_tokens": 14}
    assert seen["url"] == _url(m)
    auth = seen["headers"]["authorization"]
    assert auth.startswith(f"AWS4-HMAC-SHA256 Credential={ACCESS}/") and "/ap-south-1/bedrock/" in auth
    # What was signed is what was sent: re-sign the received bytes.
    import botocore.auth
    from core.model_providers import bedrock
    stamp = datetime.datetime.strptime(seen["headers"]["x-amz-date"], "%Y%m%dT%H%M%SZ")
    with mock.patch.object(botocore.auth, "get_current_datetime", return_value=stamp):
        assert bedrock.signed(seen["url"], seen["raw"])["Authorization"] == auth


def test_sync_call_sends_the_signed_bytes(monkeypatch):
    m = _bedrock(monkeypatch)
    seen = {}

    class Res:
        status_code, text, headers = 200, "", {}

        @staticmethod
        def json():
            return TOOL_REPLY

    class Session:
        def post(self, url, data=None, headers=None, timeout=None, json=None):
            seen.update(url=url, data=data, headers=headers, json=json)
            return Res()

    monkeypatch.setattr(m, "_shared_session", Session())
    out = m.llm_call(MESSAGES, max_tokens=50, response_format=SCHEMA)
    assert json.loads(out["choices"][0]["message"]["content"]) == {"violates_policy": True}
    assert seen["json"] is None and isinstance(seen["data"], bytes)
    assert json.loads(seen["data"])["toolConfig"]["toolChoice"] == {"tool": {"name": "response"}}
    assert seen["headers"]["Authorization"].startswith("AWS4-HMAC-SHA256 ")


@pytest.mark.asyncio
async def test_a_burst_resolves_credentials_once(monkeypatch):
    m = _bedrock(monkeypatch)
    _client(m, monkeypatch, TEXT_REPLY)
    import botocore.session
    real = botocore.session.get_session
    calls = []

    def counting():
        calls.append(1)
        return real()

    monkeypatch.setattr(botocore.session, "get_session", counting)
    await asyncio.gather(*(m.async_llm_call(MESSAGES, max_tokens=5) for _ in range(200)))
    assert len(calls) == 1


@pytest.mark.asyncio
async def test_a_credential_refresh_never_runs_on_the_event_loop(monkeypatch):
    _bedrock(monkeypatch)
    from core.model_providers import bedrock
    loop_thread = threading.current_thread()
    fetched_on = []

    class Frozen:
        access_key, secret_key, token = ACCESS, SECRET, None

    class Refreshable:
        def refresh_needed(self):
            return True

        def get_frozen_credentials(self):
            fetched_on.append(threading.current_thread())
            return Frozen()

    monkeypatch.setattr(bedrock, "_creds", Refreshable())
    await bedrock.signed_async(f"{HOST}/model/x/converse", b"{}")
    assert fetched_on and fetched_on[0] is not loop_thread

    class Fresh(Refreshable):
        def refresh_needed(self):
            return False

    fetched_on.clear()
    monkeypatch.setattr(bedrock, "_creds", Fresh())
    await bedrock.signed_async(f"{HOST}/model/x/converse", b"{}")
    assert fetched_on == [loop_thread]                     # the common case signs inline


def test_assume_role_signs_with_the_assumed_credentials(monkeypatch):
    _bedrock(monkeypatch, SHIELD_AWS_ASSUME_ROLE_ARN="arn:aws:iam::000000000000:role/test-guard")
    from core.model_providers import bedrock
    import botocore.session
    asked = {}

    class Sts:
        def assume_role(self, **kw):
            asked.update(kw)
            exp = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)
            return {"Credentials": {"AccessKeyId": "assumed-id", "SecretAccessKey": "assumed-secret",
                                    "SessionToken": "assumed-token", "Expiration": exp}}

    real = botocore.session.get_session

    def session():
        s = real()
        s.create_client = lambda *a, **k: Sts()
        return s

    monkeypatch.setattr(botocore.session, "get_session", session)
    h = bedrock.signed(f"{HOST}/model/x/converse", b"{}")
    assert asked["RoleArn"] == "arn:aws:iam::000000000000:role/test-guard"
    assert asked["RoleSessionName"] == "votal-shield"
    assert "Credential=assumed-id/" in h["Authorization"]
    assert h["X-Amz-Security-Token"] == "assumed-token"


# ── a Bedrock API key ─────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_an_api_key_is_sent_as_bearer_without_signing(monkeypatch):
    m = _bedrock(monkeypatch, LLM_BACKEND_API_KEY="test-bedrock-key", OPENROUTER_API_KEY="test-or-key")
    from core.model_providers import auth_mode
    assert auth_mode() == "key"
    seen = _client(m, monkeypatch, TEXT_REPLY)
    await m.async_llm_call(MESSAGES, max_tokens=5)
    assert seen["headers"]["authorization"] == "Bearer test-bedrock-key"
    assert "x-amz-date" not in seen["headers"]
    assert "test-or-key" not in json.dumps(seen["headers"])


def test_sign_in_defaults_to_the_iam_role_without_a_key(monkeypatch):
    _bedrock(monkeypatch)
    from core.model_providers import auth_mode
    assert auth_mode() == "identity"
    monkeypatch.setenv("LLM_BACKEND_AUTH", "identity")
    monkeypatch.setenv("LLM_BACKEND_API_KEY", "test-bedrock-key")
    assert auth_mode() == "identity"                       # explicit wins


# ── replies ───────────────────────────────────────────────────────────────

def test_adapter_reads_text_tool_use_and_skips_reasoning():
    from core.model_providers import bedrock
    out = bedrock.adapt({"output": {"message": {"content": [
        {"reasoningContent": {"reasoningText": {"text": "thinking..."}}},
        {"text": '{"a": '}, {"text": "1}"}]}}, "stopReason": "max_tokens", "usage": {}})
    assert out["choices"][0]["message"]["content"] == '{"a": 1}'
    assert out["choices"][0]["finish_reason"] == "length"
    out = bedrock.adapt(TOOL_REPLY)
    assert json.loads(out["choices"][0]["message"]["content"]) == {"violates_policy": True}


@pytest.mark.asyncio
@pytest.mark.parametrize("reason", ["guardrail_intervened", "content_filtered"])
async def test_a_filtered_answer_names_bedrock(monkeypatch, reason):
    m = _bedrock(monkeypatch)
    _client(m, monkeypatch, {"output": {"message": {"content": []}}, "stopReason": reason})
    with pytest.raises(m.LLMResponseError, match=f"stopReason={reason}"):
        await m.async_llm_call(MESSAGES, max_tokens=5)


@pytest.mark.asyncio
async def test_throttling_names_the_aws_error(monkeypatch):
    m = _bedrock(monkeypatch)
    _client(m, monkeypatch, {"message": "Too many requests, please wait"}, 429,
            {"x-amzn-ErrorType": "ThrottlingException:http://internal.amazon.com/coral/com.amazon.bedrock/"})
    with pytest.raises(m.LLMResponseError, match="HTTP 429.*ThrottlingException.*Too many requests"):
        await m.async_llm_call(MESSAGES, max_tokens=5)


@pytest.mark.asyncio
async def test_a_model_that_refuses_forced_tools_fails_clearly(monkeypatch):
    m = _bedrock(monkeypatch)
    _client(m, monkeypatch, {"message": "This model doesn't support the toolConfig.toolChoice.tool field."},
            400, {"x-amzn-ErrorType": "ValidationException"})
    with pytest.raises(m.LLMResponseError, match="ValidationException.*toolChoice"):
        await m.async_llm_call(MESSAGES, max_tokens=50, response_format=SCHEMA)


# ── startup ───────────────────────────────────────────────────────────────

def test_a_complete_config_has_no_errors(monkeypatch):
    assert _bedrock(monkeypatch).backend_config_errors() == []


@pytest.mark.parametrize("drop, needle", [("LLM_MODEL_NAME", "LLM_MODEL_NAME"),
                                          ("AWS_REGION", "AWS_REGION")])
def test_missing_settings_are_named(monkeypatch, drop, needle):
    m = _bedrock(monkeypatch)
    monkeypatch.delenv(drop)
    assert any(needle in e for e in m.backend_config_errors())


def test_no_credentials_fails_at_startup(monkeypatch):
    m = _bedrock(monkeypatch)
    monkeypatch.delenv("AWS_ACCESS_KEY_ID")
    monkeypatch.delenv("AWS_SECRET_ACCESS_KEY")
    errors = m.backend_config_errors()
    assert len(errors) == 1 and "AWS credentials could not be loaded" in errors[0]
    assert "no AWS credentials found" in errors[0]


def test_key_mode_without_a_key_and_plain_http_are_refused(monkeypatch):
    m = _bedrock(monkeypatch, LLM_BACKEND_AUTH="key")
    assert any("LLM_BACKEND_API_KEY" in e for e in m.backend_config_errors())
    m = _bedrock(monkeypatch, LLM_BACKEND_AUTH="identity", LLM_BACKEND_URL="http://vpce.test")
    assert any("https://" in e for e in m.backend_config_errors())


def test_startup_line_has_no_secret(monkeypatch):
    line = _bedrock(monkeypatch, SHIELD_AWS_ASSUME_ROLE_ARN="arn:aws:iam::000000000000:role/x").describe_backend()
    assert line == (f"model backend: type=bedrock model={MODEL} auth=identity region=ap-south-1 "
                    "host=bedrock-runtime.ap-south-1.amazonaws.com assume-role=on")
    assert SECRET not in line and ACCESS not in line


def test_health_names_the_type_not_the_model_or_credentials(monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    import api.routes_health as h
    _bedrock(monkeypatch)
    app = FastAPI()
    app.include_router(h.router)
    body = TestClient(app).get("/health").json()
    assert body["model_backend"] == {"type": "bedrock", "auth": "identity"}
    text = json.dumps(body)
    for secret in (SECRET, ACCESS, MODEL, "ap-south-1"):
        assert secret not in text


# ── packaging and nothing else moved ──────────────────────────────────────

def test_botocore_is_not_imported_at_module_load():
    code = ("import sys, core.llm_backend, core.model_providers, core.model_providers.bedrock; "
            "print('botocore' in sys.modules)")
    out = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True,
                         env={"PATH": "", "PYTHONPATH": str(ROOT), "LLM_BACKEND_TYPE": "bedrock"})
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == "False"


def test_botocore_is_declared_for_the_data_plane_only():
    def names(f):
        return {ln.split("#")[0].split("==")[0].split(">=")[0].strip().lower()
                for ln in (ROOT / f).read_text().splitlines() if ln.split("#")[0].strip()}
    assert "botocore" in names("requirements.txt")
    assert "botocore" in names("requirements-test.txt")
    assert "botocore" not in names("requirements-admin.txt")


def test_other_backends_unchanged(monkeypatch):
    m = _backend(monkeypatch, LLM_BACKEND_TYPE="vllm", LLM_BACKEND_URL="http://m:8000")
    assert not m._is_bedrock_mode() and m._auth_headers() == {}
    assert m.backend_config_errors() == []
    m = _bedrock(monkeypatch, ENABLE_LITELLM="true")
    assert not m._is_bedrock_mode() and m.backend_config_errors() == []
