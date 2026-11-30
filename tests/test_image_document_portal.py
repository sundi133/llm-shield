"""Portal card for the identity-document image guardrail (spec task 3).

static/tenant.html keeps its own copy of the preset document types (the
admin plane does not import the data-plane guardrail module), so this test is
the drift guard between the two lists, and checks the card is wired in.
"""

import json
import re
from pathlib import Path

from guardrails.input.image_document_detection import (
    CUSTOM_DESC_MAX,
    CUSTOM_NAME_MAX,
    GUARDRAIL_NAME,
    MAX_CUSTOM_TYPES,
    PRESET_TYPES,
)

HTML = (Path(__file__).resolve().parent.parent / "static" / "tenant.html").read_text()


def _js_block(start: str, end: str) -> str:
    i = HTML.index(start)
    return HTML[i:HTML.index(end, i)]


def test_portal_presets_match_the_guardrail():
    block = _js_block("const IDD_PRESETS = [", "];")
    pairs = re.findall(r"\['([a-z_]+)', '([^']+)'\]", block)
    assert pairs, "IDD_PRESETS not found"
    assert [p[0] for p in pairs] == list(PRESET_TYPES)
    assert {k: v for k, v in pairs} == {k: v[0] for k, v in PRESET_TYPES.items()}


def test_limits_match_the_guardrail():
    assert f"const IDD_MAX_CUSTOM = {MAX_CUSTOM_TYPES};" in HTML
    form = _js_block("function iddRender()", "\nfunction iddSync()")
    assert f'maxlength="{CUSTOM_NAME_MAX}"' in form and f'maxlength="{CUSTOM_DESC_MAX}"' in form
    sync = _js_block("function iddSync()", "\nfunction iddTogglePreset")
    assert f"slice(0, {CUSTOM_NAME_MAX})" in sync and f"slice(0, {CUSTOM_DESC_MAX})" in sync


def test_card_is_offered_and_described():
    assert f"'{GUARDRAIL_NAME}'" in _js_block("const INPUT_GUARDRAILS = [", "];")
    assert f"const IDD_NAME = '{GUARDRAIL_NAME}';" in HTML
    meta = _js_block("const GUARDRAIL_META = {", "\n};")
    assert f"{GUARDRAIL_NAME}:" in meta


def test_example_settings_are_valid_for_the_guardrail():
    block = _js_block("  image_document_detection: {\n    _desc:", "\n  },\n")
    example = block[block.index("example: {") + len("example: "):]
    # JS object literal -> JSON: quote keys
    as_json = re.sub(r"(\b[a-z_]+):", r'"\1":', example.strip().rstrip(","))
    ex = json.loads(as_json + ("}" if as_json.count("{") > as_json.count("}") else ""))
    assert set(ex["document_types"]) <= set(PRESET_TYPES)
    assert set(ex) == {"document_types", "custom_types", "include_custom_policies", "min_confidence", "fail_open"}


def test_form_escapes_quotes_in_tenant_text():
    esc = _js_block("function iddEsc(s)", "\n}\n")
    assert "&quot;" in esc and "&#39;" in esc and "&lt;" in esc and "&amp;" in esc
    form = _js_block("function iddRender()", "\nfunction iddSync()")
    assert 'value="${iddEsc(c.name)}"' in form and 'value="${iddEsc(c.description)}"' in form


def test_form_writes_only_the_settings_box():
    # Saving goes through confirmAddPolicy like every guardrail (team views
    # included); the form must not write POLICIES or call the API itself.
    start = HTML.index("// ── Identity Document Images: form over the settings JSON")
    section = HTML[start:HTML.index("\nfunction iddRemoveCustom", start)]
    assert "POLICIES[" not in section and "apiCall(" not in section and "savePolicies(" not in section
