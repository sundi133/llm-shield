"""Task 2 of docs/specs/device-remote-model.md: the DLP policy says where
prompts the laptop rules did not settle are judged (model.source), the wait
goes up to 30 s, and the portal's Device DLP page switches it."""
from __future__ import annotations

from pathlib import Path

import pytest

from core.dlp import device_policy as dp

ROOT = Path(__file__).resolve().parent.parent


def test_local_is_the_default_and_existing_bundles_are_unchanged():
    p = dp.validate_policy({})
    assert "source" not in p["model"]            # byte-identical for every existing tenant
    assert p["model"] == dp.validate_policy({"model": {**p["model"], "source": "local"}})["model"]


def test_shield_is_kept_and_reaches_the_fleet_bundle():
    p = dp.validate_policy({"model": {**dp.DEFAULT_MODEL, "source": "shield"},
                            "model_timeout_ms": 5000})
    assert p["model"]["source"] == "shield" and p["model_timeout_ms"] == 5000
    assert dp.validate_policy(p) == p              # normalizing is idempotent
    assert dp.for_fleet(p, "mac-test")["model"]["source"] == "shield"


@pytest.mark.parametrize("bad", ["cloud", "", "SHIELD", 1, None])
def test_unknown_sources_are_refused(bad):
    with pytest.raises(dp.PolicyError) as e:
        dp.validate_policy({"model": {**dp.DEFAULT_MODEL, "source": bad}})
    assert "model.source: local or shield" in str(e.value)


def test_the_wait_goes_up_to_30_seconds():
    assert dp.validate_policy({"model_timeout_ms": 30000})["model_timeout_ms"] == 30000
    with pytest.raises(dp.PolicyError):
        dp.validate_policy({"model_timeout_ms": 30001})
    with pytest.raises(dp.PolicyError):
        dp.validate_policy({"model_timeout_ms": 99})


def test_the_reserved_server_screen_flag_is_still_accepted():
    p = dp.validate_policy({"privacy": {"capture_excerpt": False, "server_screen": True}})
    assert p["privacy"]["server_screen"] is True


# ── the portal ───────────────────────────────────────────────────────


def _html() -> str:
    return (ROOT / "static" / "tenant.html").read_text()


def test_portal_has_the_model_switch_and_saves_it_in_the_policy():
    html = _html()
    assert 'id="dd-model"' in html and 'id="dd-intro"' in html
    fn = html[html.index("function ddSetModel("):html.index("function ddSetModelWait(")]
    assert "pol.model.source = 'shield'" in fn and "delete pol.model.source" in fn
    assert "5000" in fn                            # the spec's default wait
    assert "pol.model_timeout_ms = 1500" in fn     # back to the local default
    for call in ("ddRenderModel();\n    ddRenderDetectors();",):
        assert html.count(call) == 2               # after load and after save


def test_portal_intro_says_what_leaves_the_laptop():
    html = _html()
    assert "Prompts are never sent to Shield for inspection" in html   # local
    assert "is sent to your Shield for that check" in html            # shield
    assert "fail_mode is block: while Shield cannot be reached" in html
