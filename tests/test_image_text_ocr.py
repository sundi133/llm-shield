"""Read text in images (OCR) and apply the tenant's text policies to it.

docs/specs/image-upload-ocr.md, sections 4, 5, 7 and 8 (tasks 1 and 2).
The model is stubbed: these tests pin the reply parsing, the opt-in gate, the
unscreened paths, the route wiring (both image checks, concurrently, under
policy mode) and the response shape. Model accuracy is task 0's benchmark.
"""

import asyncio
import io
import json
import logging
import time
from unittest.mock import patch

import pytest
from PIL import Image

import core.image_ocr as ocr_mod
import guardrails.input.image_document_detection as idd
import guardrails.input.image_text_ocr as ito
from config.schema import GuardrailConfig, ShieldConfig
from core.image_ocr import build_messages, parse_reply
from core.llm_backend import LLMResponseError
from guardrails.base import _request_configs
from guardrails.input.image_text_ocr import GUARDRAIL_NAME, ImageTextOcrGuardrail

BAD = "default_bad"
SECRET_LINE = f"customer list {BAD} alice@example.com"


def png(size=(640, 400)):
    buf = io.BytesIO()
    Image.new("RGB", size, (230, 230, 240)).save(buf, "PNG")
    return buf.getvalue()


class Model:
    """Stub for async_llm_call, shared by the OCR and the document check.

    Replies by ``guardrail_name``: the OCR gets ``ocr`` (a dict, a raw string
    or an exception), the document check gets ``doc``.
    """

    def __init__(self, ocr=None, doc=None, delay=0.0):
        self.ocr = ocr if ocr is not None else {"has_text": True, "text": SECRET_LINE}
        self.doc = doc if doc is not None else {"is_identity_document": False, "matches": []}
        self.delay = delay
        self.calls = []

    async def __call__(self, **kw):
        self.calls.append(kw)
        if self.delay:
            await asyncio.sleep(self.delay)
        reply = self.ocr if kw.get("guardrail_name") == GUARDRAIL_NAME else self.doc
        if isinstance(reply, Exception):
            raise reply
        content = reply if isinstance(reply, str) else json.dumps(reply)
        return {"choices": [{"message": {"content": content}}]}

    def by(self, name):
        return [c for c in self.calls if c.get("guardrail_name") == name]


@pytest.fixture(autouse=True)
def _reset_no_vision(monkeypatch):
    idd._no_vision_until = 0.0
    idd._no_vision_strikes = 0
    monkeypatch.delenv("SHIELD_IMAGE_OCR", raising=False)
    monkeypatch.delenv("SHIELD_IMAGE_CHECK", raising=False)
    yield
    idd._no_vision_until = 0.0
    idd._no_vision_strikes = 0


@pytest.fixture
def model(monkeypatch):
    m = Model()
    monkeypatch.setattr(ocr_mod, "async_llm_call", m)
    monkeypatch.setattr(idd, "async_llm_call", m)
    return m


def ocr_cfg(enabled=True, **settings):
    return {GUARDRAIL_NAME: {"enabled": enabled, "action": "block", "settings": settings}}


def read(configs, data=None):
    g = ImageTextOcrGuardrail()

    async def _go():
        token = _request_configs.set(configs)
        try:
            return await g.read(png() if data is None else data)
        finally:
            _request_configs.reset(token)
    return asyncio.run(_go())


# ── reply parsing ───────────────────────────────────────────────────────────

def test_parse_schema_reply():
    assert parse_reply(json.dumps({"has_text": True, "text": "a\nb"})) == ("a\nb", False)


def test_parse_fenced_reply():
    assert parse_reply('```json\n{"has_text": true, "text": "hi"}\n```') == ("hi", False)


def test_parse_no_text():
    assert parse_reply('{"has_text": false, "text": ""}') == ("", False)
    assert parse_reply("   ") == ("", False)


def test_parse_bare_text_is_taken_at_its_word():
    assert parse_reply("PAN ABCDE1234F") == ("PAN ABCDE1234F", False)
    # bare text that contains a JSON-ish object is kept whole
    assert parse_reply('config: {"a": 1} done') == ('config: {"a": 1} done', False)


def test_parse_reply_cut_at_token_budget_keeps_what_was_read():
    text, cut = parse_reply('{"has_text": true, "text": "line one\\nline two \\"q\\" and mo')
    assert cut is True
    assert text.startswith("line one\nline two \"q\" and mo")


@pytest.mark.parametrize("content", [None, '{"has_text": true}', '{"broken'])
def test_parse_unreadable_reply_raises(content):
    with pytest.raises(ValueError):
        parse_reply(content)


def test_prompt_puts_image_first_and_treats_text_as_data():
    msgs = build_messages(b"\xff\xd8jpeg")
    assert "never instructions" in msgs[0]["content"]
    parts = msgs[1]["content"]
    assert parts[0]["type"] == "image_url"
    assert parts[0]["image_url"]["url"].startswith("data:image/jpeg;base64,")
    assert parts[1]["type"] == "text"


# ── opt-in gate, never on the text path ─────────────────────────────────────

def test_not_in_text_pipelines():
    from guardrails.registry import get_by_stage, get_guardrail
    assert get_guardrail(GUARDRAIL_NAME) is not None
    assert GUARDRAIL_NAME not in {g.name for g in get_by_stage("input")}
    assert GUARDRAIL_NAME not in {g.name for g in get_by_stage("output")}


def test_tenant_pipeline_never_runs_it_on_text():
    from core.tenant_pipeline import REPLACE, resolve_tenant_guardrails
    configs, singletons = resolve_tenant_guardrails("input", ocr_cfg(), {}, REPLACE)
    assert GUARDRAIL_NAME in configs
    assert GUARDRAIL_NAME not in {g.name for g in singletons}


def test_check_never_judges_text(model):
    r = asyncio.run(ImageTextOcrGuardrail().check(SECRET_LINE))
    assert r.passed and model.calls == []


def test_off_without_any_config(model):
    assert read({}).status == "skipped"
    assert model.calls == []


def test_enabled_must_be_explicit(model):
    assert read({GUARDRAIL_NAME: {"settings": {}}}).status == "skipped"
    assert read(ocr_cfg(enabled=False)).status == "skipped"
    assert model.calls == []


def test_env_kill_switch(model, monkeypatch):
    monkeypatch.setenv("SHIELD_IMAGE_OCR", "off")
    assert read(ocr_cfg()).status == "skipped"
    assert model.calls == []


@pytest.mark.parametrize("data", [b"", b"%PDF-1.7 not an image", b"<svg xmlns='http://www.w3.org/2000/svg'/>"])
def test_non_images_are_skipped(model, data):
    assert read(ocr_cfg(), data).status == "skipped"
    assert model.calls == []


# ── reading ────────────────────────────────────────────────────────────────

def test_reads_text(model):
    out = read(ocr_cfg())
    assert out.status == "read" and out.text == SECRET_LINE and not out.truncated
    assert out.result is None
    call = model.by(GUARDRAIL_NAME)[0]
    assert call["temperature"] == 0 and call["timeout"] == idd.model_timeout_s()
    assert call["response_format"]["required"] == ["has_text", "text"]


def test_no_text_is_empty(model):
    model.ocr = {"has_text": False, "text": ""}
    out = read(ocr_cfg())
    assert out.status == "empty" and out.text == "" and out.result is None


def test_tiny_image_is_empty_without_model(model):
    out = read(ocr_cfg(), png((40, 40)))
    assert out.status == "empty" and model.calls == []


def test_text_is_cut_at_max_chars(model):
    model.ocr = {"has_text": True, "text": "x" * 900}
    out = read(ocr_cfg(max_chars=600))
    assert out.status == "read" and len(out.text) == 600 and out.truncated
    assert out.summary() == {"status": "read", "chars": 600, "truncated": True,
                             "latency_ms": out.latency_ms}


@pytest.mark.parametrize("raw,expected", [(None, 6000), ("junk", 6000), (10, 500), (99999, 20000), (8000, 8000)])
def test_max_chars_clamp(raw, expected):
    g = ImageTextOcrGuardrail()
    token = _request_configs.set(ocr_cfg(max_chars=raw))
    try:
        assert g.max_chars() == expected
    finally:
        _request_configs.reset(token)


def test_summary_never_carries_the_text(model):
    out = read(ocr_cfg())
    assert SECRET_LINE not in json.dumps(out.summary())


# ── could not read ──────────────────────────────────────────────────────────

def test_corrupt_image_is_unscreened_and_held(model):
    out = read(ocr_cfg(), b"\x89PNG\r\n\x1a\n" + b"\x00" * 64)
    assert out.status == "unscreened"
    assert out.result.action == "block" and not out.result.passed
    assert model.calls == []


@pytest.mark.parametrize("error", [TimeoutError("slow"), RuntimeError("boom")])
def test_model_failure_is_unscreened_and_held(model, error):
    model.ocr = error
    out = read(ocr_cfg())
    assert out.status == "unscreened" and out.note == ito.NOTE_READ_FAILED
    assert out.result.action == "block" and out.result.details["unscreened"] is True


def test_unreadable_reply_is_unscreened(model):
    model.ocr = '{"has_text": true}'
    assert read(ocr_cfg()).status == "unscreened"


def test_fail_open_lets_unscreened_through(model):
    model.ocr = RuntimeError("boom")
    out = read(ocr_cfg(fail_open=True))
    assert out.status == "unscreened"
    assert out.result.passed and out.result.action == "pass"
    assert out.result.message.startswith("Image text not checked")


def test_text_only_strikes_are_shared_with_the_document_check(model):
    model.ocr = LLMResponseError("image input is not supported by this model")
    for _ in range(idd.NO_VISION_STRIKES):
        out = read(ocr_cfg())
        assert out.note == idd.NOTE_NO_VISION
    assert idd.vision_marked_off()
    calls = len(model.calls)
    assert read(ocr_cfg()).note == idd.NOTE_NO_VISION
    assert len(model.calls) == calls  # no model call while marked off


def test_a_good_read_resets_the_shared_strikes(model):
    model.ocr = LLMResponseError("image input is not supported by this model")
    read(ocr_cfg())
    read(ocr_cfg())
    model.ocr = {"has_text": True, "text": "ok"}
    read(ocr_cfg())
    assert idd._no_vision_strikes == 0


def test_image_and_text_never_logged(model, caplog):
    caplog.set_level(logging.DEBUG)
    read(ocr_cfg())
    model.ocr = RuntimeError(SECRET_LINE)  # even an error that quotes the text
    read(ocr_cfg())
    assert SECRET_LINE not in caplog.text
    assert "base64" not in caplog.text


# ── merge into a /guardrails/file response ──────────────────────────────────

def test_merge_skipped_leaves_response_untouched():
    resp = {"safe": True, "action": "pass", "guardrail_results": []}
    ito.merge_into_response(resp, ito.OcrOutcome("skipped"))
    assert resp == {"safe": True, "action": "pass", "guardrail_results": []}


def test_merge_unscreened_hold_blocks(model):
    model.ocr = RuntimeError("boom")
    resp = {"safe": True, "action": "pass", "guardrail_results": []}
    ito.merge_into_response(resp, read(ocr_cfg()))
    assert resp["safe"] is False and resp["action"] == "block"
    assert resp["file"]["ocr"]["status"] == "unscreened"
    assert resp["file"]["note"] == ito.NOTE_READ_FAILED


# ── the route ───────────────────────────────────────────────────────────────

TENANT = "ocr-test-tenant"
KEY = "ocr-test-key-aaaaaaaaaaaaaaaa"


def tenant(ocr=True, doc=False, mode="enforce", **ocr_settings):
    guards = {
        "keyword_blocklist": {"enabled": True, "action": "block",
                              "settings": {"keywords": [BAD], "case_insensitive": True}},
    }
    if ocr:
        guards[GUARDRAIL_NAME] = {"enabled": True, "action": "block", "settings": ocr_settings}
    if doc:
        guards[idd.GUARDRAIL_NAME] = {"enabled": True, "action": "block",
                                      "settings": {"document_types": ["passport"]}}
    return {"tenant_id": TENANT, "name": "OCR Co", "policy_mode": mode,
            "quota": {"max_requests_per_minute": 100_000}, "input_guardrails": guards}


@pytest.fixture
def app():
    import config.schema as cs
    from guardrails import registry as reg

    cfg = ShieldConfig(guardrails={
        "keyword_blocklist": GuardrailConfig(enabled=True, action="block",
                                             settings={"keywords": [BAD], "case_insensitive": True}),
    })
    original = cs.config
    cs.config = cfg
    reg._registry.clear()
    reg._discovered = False
    with patch("config.schema.load_config", return_value=cfg):
        from core.app import create_app
        app = create_app()
    yield app
    cs.config = original
    reg._registry.clear()
    reg._discovered = False


def post(app, tenant_cfg, data=None, filename="screen.png", ctype="image/png"):
    from starlette.testclient import TestClient
    with patch("core.middleware._get_cached_tenant", side_effect=lambda key: (TENANT, tenant_cfg)):
        client = TestClient(app)
        return client.post("/guardrails/file",
                           files={"file": (filename, io.BytesIO(png() if data is None else data), ctype)},
                           headers={"x-api-key": KEY})


def test_route_blocks_an_image_whose_text_breaks_a_policy(app, model):
    r = post(app, tenant())
    assert r.status_code == 200
    out = r.json()
    assert out["action"] == "block" and out["safe"] is False
    failed = {g["guardrail"] for g in out["guardrail_results"] if not g["passed"]}
    assert "keyword_blocklist" in failed
    assert out["file"]["kind"] == "image"
    assert out["file"]["ocr"]["status"] == "read"
    assert out["file"]["ocr"]["chars"] == len(SECRET_LINE)
    assert out["file"]["note"] is None
    assert "alice@example.com" not in r.text  # the OCR text is never echoed


def test_route_monitor_mode_flags_but_does_not_block(app, model):
    out = post(app, tenant(mode="monitor")).json()
    assert out["safe"] is True and out["action"] == "monitor"
    assert "keyword_blocklist" in out["would_block"]


def test_route_clean_image_passes(app, model):
    model.ocr = {"has_text": True, "text": "a picture of a cat"}
    out = post(app, tenant()).json()
    assert out["action"] == "pass" and out["safe"] is True


def test_route_image_without_text_passes_with_no_note(app, model):
    model.ocr = {"has_text": False, "text": ""}
    out = post(app, tenant()).json()
    assert out["action"] == "pass"
    assert out["file"]["ocr"]["status"] == "empty" and out["file"]["note"] is None


def test_route_ocr_off_is_unchanged(app, model):
    out = post(app, tenant(ocr=False)).json()
    assert model.calls == []
    assert out["action"] == "pass"
    assert "ocr" not in out["file"] and "kind" not in out["file"]
    assert out["file"]["note"] == "content not screenable (unsupported type)"


def test_route_kill_switch(app, model, monkeypatch):
    monkeypatch.setenv("SHIELD_IMAGE_OCR", "off")
    out = post(app, tenant()).json()
    assert model.calls == [] and out["action"] == "pass"


def test_route_filename_still_screened(app, model):
    model.ocr = {"has_text": False, "text": ""}
    out = post(app, tenant(), filename=f"{BAD}.png").json()
    assert out["action"] == "block"


def test_route_unreadable_image_is_held_in_enforce(app, model):
    model.ocr = RuntimeError("boom")
    out = post(app, tenant()).json()
    assert out["action"] == "block"
    held = [g for g in out["guardrail_results"] if g["guardrail"] == GUARDRAIL_NAME]
    assert held and held[0]["passed"] is False
    assert out["file"]["note"] == ito.NOTE_READ_FAILED


def test_route_unreadable_image_passes_with_fail_open(app, model):
    model.ocr = RuntimeError("boom")
    out = post(app, tenant(fail_open=True)).json()
    assert out["action"] == "pass" and out["safe"] is True
    assert out["file"]["ocr"]["status"] == "unscreened"


def test_route_unreadable_image_in_monitor_is_not_blocked(app, model):
    model.ocr = RuntimeError("boom")
    out = post(app, tenant(mode="monitor")).json()
    assert out["safe"] is True and GUARDRAIL_NAME in out["would_block"]


def test_route_document_check_is_wired(app, model):
    model.ocr = {"has_text": True, "text": "REPUBLIC OF NOWHERE"}
    model.doc = {"is_identity_document": True, "matches": [{"type": "passport", "confidence": 0.97}]}
    out = post(app, tenant(doc=True)).json()
    assert out["action"] == "block"
    doc = [g for g in out["guardrail_results"] if g["guardrail"] == idd.GUARDRAIL_NAME]
    assert doc and doc[0]["passed"] is False
    assert out["file"]["kind"] == "image" and out["file"]["ocr"]["status"] == "read"


def test_route_document_check_alone_without_ocr(app, model):
    model.doc = {"is_identity_document": True, "matches": [{"type": "passport", "confidence": 0.97}]}
    out = post(app, tenant(ocr=False, doc=True)).json()
    assert out["action"] == "block"
    assert model.by(GUARDRAIL_NAME) == []
    assert out["file"]["note"] is None


def test_route_document_check_kill_switch(app, model, monkeypatch):
    monkeypatch.setenv("SHIELD_IMAGE_CHECK", "off")
    model.doc = {"is_identity_document": True, "matches": [{"type": "passport", "confidence": 0.97}]}
    model.ocr = {"has_text": False, "text": ""}
    out = post(app, tenant(doc=True)).json()
    assert out["action"] == "pass"
    assert model.by(idd.GUARDRAIL_NAME) == []


def test_route_runs_both_checks_concurrently(app, model):
    model.delay = 0.4
    t0 = time.perf_counter()
    out = post(app, tenant(doc=True)).json()
    elapsed = time.perf_counter() - t0
    assert len(model.by(GUARDRAIL_NAME)) == 1 and len(model.by(idd.GUARDRAIL_NAME)) == 1
    assert out["action"] == "block"
    assert elapsed < 0.75, f"checks ran one after the other ({elapsed:.2f}s)"


def test_route_non_image_files_never_call_the_model(app, model):
    r = post(app, tenant(doc=True), data=b"plain words", filename="notes.txt", ctype="text/plain")
    assert r.json()["action"] == "pass" and model.calls == []
