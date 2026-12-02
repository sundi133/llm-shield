"""Read text in images: OCR an uploaded image so the tenant's text policies apply.

Spec: docs/specs/image-upload-ocr.md (task 2).

Runs on ``/guardrails/file`` for image uploads only. It is a reader, not a
judge: it turns the image into text, and the route screens that text with the
same tenant input pipeline a PDF's text goes through (PII, keywords, regex,
custom policies, prompt injection). Its stage is ``file_image``, so it never
joins a ``/guardrails/input`` or ``/guardrails/output`` run.

Opt-in per tenant (team overrides via policy scopes): on only when the tenant,
or the server config, sets ``enabled: true`` explicitly. ``SHIELD_IMAGE_OCR=off``
turns it off server-wide.

When the text cannot be read (bad image, model error, model without vision),
the upload is held in enforce (a block result) unless the tenant set
``fail_open``. The image and the text are never logged here.
"""

from __future__ import annotations

import logging
import os
import time
from dataclasses import dataclass
from typing import Optional

import config.schema as _config_module
from core.image_normalize import ImageUnreadable, is_image, normalize_image_async
from core.image_ocr import max_side as ocr_max_side
from core.image_ocr import read_image_text
from core.models import GuardrailResult
from guardrails.base import BaseGuardrail
from guardrails.input.image_document_detection import (
    NOTE_NO_VISION,
    model_timeout_s,
    note_text_only_error,
    note_vision_ok,
    vision_marked_off,
)

logger = logging.getLogger(__name__)

GUARDRAIL_NAME = "image_text_ocr"
POLICY_LABEL = "Read text in images"
STAGE = "file_image"

DEFAULT_MAX_CHARS = 6000
MIN_MAX_CHARS = 500
MAX_MAX_CHARS = 20000

NOTE_READ_FAILED = "could not read the text in this image"


def ocr_disabled_by_env() -> bool:
    return os.getenv("SHIELD_IMAGE_OCR", "").strip().lower() in ("off", "0", "false", "no")


@dataclass
class OcrOutcome:
    """What reading one upload produced.

    status: "skipped" (off, not an image), "read" (text found), "empty" (no
            text, or too small to hold any) or "unscreened" (could not read).
    ``result`` is set only when unscreened: the hold (or the fail-open pass)
    the route adds to the verdict.
    """

    status: str
    text: str = ""
    truncated: bool = False
    note: Optional[str] = None
    latency_ms: float = 0.0
    result: Optional[GuardrailResult] = None

    def summary(self) -> Optional[dict]:
        """The ``file.ocr`` block of the response, or None when OCR did not run.

        Never carries the text itself.
        """
        if self.status == "skipped":
            return None
        out = {"status": self.status, "chars": len(self.text), "truncated": self.truncated,
               "latency_ms": self.latency_ms}
        if self.note:
            out["note"] = self.note
        return out


def _ms(start: float) -> float:
    return round((time.perf_counter() - start) * 1000, 2)


class ImageTextOcrGuardrail(BaseGuardrail):
    """Reads the text in uploaded images so the text guardrails can screen it."""

    def __init__(self):
        super().__init__()
        self.name = GUARDRAIL_NAME
        self.tier = "slow"
        self.stage = STAGE

    def is_on(self) -> bool:
        """True only when explicitly enabled (never by the absent-config default)."""
        if ocr_disabled_by_env():
            return False
        req_cfg = self._get_request_config()
        if req_cfg is not None:
            return req_cfg.get("enabled") is True
        if hasattr(self, "_temp_config"):
            return self._temp_config.get("enabled") is True
        cfg = _config_module.config.guardrails.get(self.name) if _config_module.config else None
        return bool(cfg is not None and cfg.enabled)

    def max_chars(self) -> int:
        try:
            v = int(self.settings.get("max_chars") or DEFAULT_MAX_CHARS)
        except (TypeError, ValueError):
            v = DEFAULT_MAX_CHARS
        return min(MAX_MAX_CHARS, max(MIN_MAX_CHARS, v))

    def fail_open(self) -> bool:
        return self.settings.get("fail_open") is True

    async def check(self, content: str, context: Optional[dict] = None) -> GuardrailResult:
        """A reader, not a judge: it never decides on text by itself."""
        return GuardrailResult(passed=True, action="pass", guardrail_name=self.name,
                               message="Reads image text for the other guardrails", details={})

    async def read(self, data: bytes) -> OcrOutcome:
        if not data or not self.is_on() or not is_image(data):
            return OcrOutcome("skipped")
        start = time.perf_counter()
        try:
            img = await normalize_image_async(data, side=ocr_max_side())
        except ImageUnreadable as e:
            return self._unscreened(e.message, {"reason": e.reason}, start)
        if img.is_tiny:
            return OcrOutcome("empty", latency_ms=_ms(start))
        if vision_marked_off():
            return self._unscreened(NOTE_NO_VISION, {"reason": "no_vision"}, start)
        try:
            got = await read_image_text(img.jpeg, self.max_chars(), timeout=model_timeout_s(),
                                        guardrail_name=self.name)
        except Exception as e:  # noqa: BLE001 - any model failure is "unscreened"
            if note_text_only_error(e, self.name):
                return self._unscreened(NOTE_NO_VISION, {"reason": "no_vision"}, start)
            logger.warning("%s: model call failed: %s", self.name, type(e).__name__)
            return self._unscreened(NOTE_READ_FAILED, {"reason": "model_error",
                                                       "error": type(e).__name__}, start)
        note_vision_ok()
        if not got.text:
            return OcrOutcome("empty", latency_ms=_ms(start))
        return OcrOutcome("read", text=got.text, truncated=got.truncated, latency_ms=_ms(start))

    def _unscreened(self, note: str, details: dict, start: float) -> OcrOutcome:
        details = {**details, "unscreened": True, "policy_name": POLICY_LABEL}
        ms = _ms(start)
        if self.fail_open():
            result = GuardrailResult(passed=True, action="pass", guardrail_name=self.name,
                                     message=f"Image text not checked: {note}", details=details,
                                     latency_ms=ms)
        else:
            result = GuardrailResult(passed=False, action="block", guardrail_name=self.name,
                                     message=f"Could not check this image: {note}", details=details,
                                     latency_ms=ms)
        return OcrOutcome("unscreened", note=note, latency_ms=ms, result=result)


_SEVERITY = {"pass": 0, "log": 1, "warn": 2, "redact": 3, "block": 4}


def merge_into_response(response: dict, outcome: OcrOutcome) -> dict:
    """Fold an OCR outcome into a ``/guardrails/file`` response dict.

    Adds ``file.kind`` / ``file.ocr``, and when the text could not be read,
    the hold (or fail-open pass) as a guardrail result, raising the root
    action the same way ``image_document_detection.merge_into_response`` does.
    Call it before policy mode is applied so monitor mode covers the hold.
    """
    summary = outcome.summary()
    if summary is None:
        return response
    file_info = response.setdefault("file", {})
    if isinstance(file_info, dict):
        file_info["kind"] = "image"
        file_info["ocr"] = summary
        if outcome.status == "unscreened" and outcome.note and not file_info.get("note"):
            file_info["note"] = outcome.note
    r = outcome.result
    if r is None:
        return response
    response.setdefault("guardrail_results", []).append({
        "guardrail": r.guardrail_name, "passed": r.passed, "action": r.action,
        "message": r.message, "details": r.details or {}, "latency_ms": r.latency_ms,
    })
    if not r.passed and _SEVERITY.get(r.action, 0) > _SEVERITY.get(str(response.get("action") or "pass"), 0):
        response["action"] = r.action
    if r.action == "block" and not r.passed:
        response["safe"] = False
    return response


async def read_upload_text(data: bytes, tenant_input_guardrails: Optional[dict]) -> OcrOutcome:
    """Read one upload's text with the tenant's own guardrail config installed.

    Same contract as ``image_document_detection.screen_upload``: the dict is
    the tenant's resolved ``input_guardrails`` (team overrides included); with
    no tenant config only the server config can turn it on.
    """
    from core.tenant_pipeline import REPLACE, resolve_tenant_guardrails
    from guardrails.base import _request_configs
    from guardrails.registry import get_guardrail

    guard = get_guardrail(GUARDRAIL_NAME)
    if guard is None or not data:
        return OcrOutcome("skipped")
    if not tenant_input_guardrails:
        return await guard.read(data)
    configs, _ = resolve_tenant_guardrails("input", tenant_input_guardrails, {}, REPLACE)
    token = _request_configs.set(configs)
    try:
        return await guard.read(data)
    finally:
        _request_configs.reset(token)
