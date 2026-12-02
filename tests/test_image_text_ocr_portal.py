"""Portal card for "Read text in images" (docs/specs/image-upload-ocr.md, task 3).

The admin plane does not import the data-plane guardrail module, so this is
the drift guard between static/tenant.html and the guardrail's settings.
"""

import json
import re
from pathlib import Path

from guardrails.input.image_text_ocr import GUARDRAIL_NAME, MAX_MAX_CHARS, MIN_MAX_CHARS

HTML = (Path(__file__).resolve().parent.parent / "static" / "tenant.html").read_text()


def _js_block(start: str, end: str) -> str:
    i = HTML.index(start)
    return HTML[i:HTML.index(end, i)]


def test_card_is_offered_and_described():
    assert f"'{GUARDRAIL_NAME}'" in _js_block("const INPUT_GUARDRAILS = [", "];")
    meta = _js_block("const GUARDRAIL_META = {", "\n};")
    assert f"  {GUARDRAIL_NAME}:" in meta


def test_example_settings_are_valid_for_the_guardrail():
    block = _js_block(f"  {GUARDRAIL_NAME}: {{\n    _desc:", "\n  },\n")
    example = block[block.index("example: {") + len("example: "):]
    as_json = re.sub(r"(\b[a-z_]+):", r'"\1":', example.strip().rstrip(","))
    ex = json.loads(as_json + ("}" if as_json.count("{") > as_json.count("}") else ""))
    assert set(ex) == {"fail_open", "max_chars"}
    assert ex["fail_open"] is False
    assert MIN_MAX_CHARS <= ex["max_chars"] <= MAX_MAX_CHARS
    assert f"{MIN_MAX_CHARS} to {MAX_MAX_CHARS}" in block


def test_portal_copy_has_no_em_dashes():
    block = _js_block(f"  {GUARDRAIL_NAME}: {{\n    _desc:", "\n  },\n")
    assert "—" not in block
    meta_line = next(line for line in HTML.splitlines() if line.startswith(f"  {GUARDRAIL_NAME}:  ") or
                     line.startswith(f"  {GUARDRAIL_NAME}: ") and "label:" in line)
    assert "—" not in meta_line
