"""Telemetry rows open their Details on click, and Details can never be clipped.

The portal refresh made the telemetry table a little wider; its wrapper was
``overflow: hidden``, so at common window widths the last column, the only
way to open a row's Details, was cut off with no scrollbar. Operators clicked
the row and nothing happened.
"""
import re
from pathlib import Path

HTML = (Path(__file__).resolve().parent.parent / "static" / "tenant.html").read_text()


def _rule(selector):
    m = re.search(re.escape(selector) + r"\s*\{([^}]*)\}", HTML)
    assert m, selector
    return m.group(1)


def test_each_row_opens_its_details():
    render = HTML[HTML.index("function renderTelemetryEntries("):]
    render = render[:render.index("\nfunction ")]
    assert '<tr class="telemetry-row" onclick="telemetryRowClick(event, ${index})">' in render
    # The Details button stays as the explicit control.
    assert 'onclick="toggleTelemetryDetail(${index})">Details</button>' in render


def test_row_click_leaves_controls_and_selections_alone():
    fn = HTML[HTML.index("function telemetryRowClick("):]
    fn = fn[:fn.index("\n}\n")]
    assert "event.target.closest('button, a, input, select, textarea, label')" in fn
    assert "getSelection" in fn
    assert "toggleTelemetryDetail(index);" in fn


def test_table_scrolls_instead_of_clipping_details():
    wrap = _rule(".telemetry-table-wrap")
    assert "overflow-x: auto" in wrap
    assert "overflow: hidden" not in wrap


def test_message_column_takes_the_leftover_width():
    # Without this the one-line message held ~490px and pushed Details out.
    assert ".telemetry-table td:has(> .telemetry-row-message) { width: 100%; max-width: 1px; }" in HTML
    assert "max-width: 520px" not in _rule(".telemetry-row-message")
