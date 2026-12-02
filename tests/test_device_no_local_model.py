"""Shield is the only model for device policy checks
(docs/specs/device-agent-no-local-model.md): no local model on laptops."""

import copy

import pytest

from core.dlp import device_policy as dp


def _with_model(**model):
    p = dp.default_policy()
    p["model"] = {k: v for k, v in {**dp.DEFAULT_MODEL, **model}.items() if v is not None}
    return p


def test_the_default_policy_asks_shield_with_a_five_second_wait():
    p = dp.validate_policy(dp.default_policy())
    assert p["model"]["source"] == "shield"
    assert "moved_from" not in p["model"]
    assert p["model_timeout_ms"] == 5000


def test_a_policy_with_no_model_block_is_shield_and_not_marked_moved():
    raw = {k: v for k, v in dp.default_policy().items() if k != "model"}
    p = dp.validate_policy(raw)
    assert p["model"]["source"] == "shield"
    assert "moved_from" not in p["model"]


@pytest.mark.parametrize("source", [None, "local"])
def test_a_policy_saved_on_the_local_model_moves_to_shield(source):
    raw = _with_model(source=source)
    raw["model_timeout_ms"] = 1500                      # the local model's old default
    p = dp.validate_policy(raw)
    assert p["model"]["source"] == "shield"
    assert p["model"]["moved_from"] == "local"
    assert p["model_timeout_ms"] == 5000


def test_a_moved_policy_keeps_a_longer_wait():
    raw = _with_model(source=None)
    raw["model_timeout_ms"] = 9000
    assert dp.validate_policy(raw)["model_timeout_ms"] == 9000


def test_a_shield_policy_keeps_the_wait_the_admin_chose():
    raw = _with_model(source="shield")
    raw["model_timeout_ms"] = 2000
    p = dp.validate_policy(raw)
    assert p["model_timeout_ms"] == 2000
    assert "moved_from" not in p["model"]


def test_the_marker_survives_a_resave_until_the_portal_clears_it():
    once = dp.validate_policy(_with_model(source=None))
    again = dp.validate_policy(copy.deepcopy(once))
    assert again["model"]["moved_from"] == "local"
    assert again == dp.validate_policy(copy.deepcopy(again))   # stable: same hash
    cleared = copy.deepcopy(again)
    del cleared["model"]["moved_from"]
    cleared["model_timeout_ms"] = 3000                 # the admin may then shorten it
    p = dp.validate_policy(cleared)
    assert "moved_from" not in p["model"] and p["model_timeout_ms"] == 3000


@pytest.mark.parametrize("bad", ["off", "ollama", "Shield", 1])
def test_any_other_source_is_refused(bad):
    with pytest.raises(dp.PolicyError) as e:
        dp.validate_policy(_with_model(source=bad))
    assert "model.source: shield" in e.value.errors


def test_moved_from_only_names_the_local_model():
    with pytest.raises(dp.PolicyError) as e:
        dp.validate_policy(_with_model(source="shield", moved_from="cloud"))
    assert "model.moved_from: local or absent" in e.value.errors


def test_laptops_never_see_the_portal_marker():
    p = dp.validate_policy(_with_model(source=None))
    out = dp.for_fleet(p, "pilot")
    assert out["model"]["source"] == "shield"
    assert "moved_from" not in out["model"]
    assert p["model"]["moved_from"] == "local"         # for_fleet did not mutate it


# Carried over from tests/test_device_remote_model_policy.py, which tested the
# local-or-Shield switch this spec removed.

def test_the_wait_goes_up_to_30_seconds():
    raw = _with_model(source="shield")
    raw["model_timeout_ms"] = 30000
    assert dp.validate_policy(raw)["model_timeout_ms"] == 30000
    raw["model_timeout_ms"] = 30001
    with pytest.raises(dp.PolicyError):
        dp.validate_policy(raw)


def test_the_reserved_server_screen_flag_is_still_accepted():
    raw = dp.default_policy()
    raw["privacy"] = {"capture_excerpt": False, "server_screen": True}
    assert dp.validate_policy(raw)["privacy"]["server_screen"] is True


# ── portal (static/tenant.html) ─────────────────────────────────────

def _portal() -> str:
    from pathlib import Path
    return (Path(__file__).resolve().parent.parent / "static" / "tenant.html").read_text()


def test_portal_has_no_local_model_choice():
    html = _portal()
    assert "ddSetModel(" not in html and "dd-model-src" not in html
    assert "On the laptop (Tev1" not in html
    assert "Tev1 0.8B through Ollama" not in html
    assert "Prompts are never sent to Shield for inspection" not in html
    assert "Model: Shield" in html


def test_portal_says_when_a_policy_moved_and_saving_clears_the_note():
    html = _portal()
    assert "moved_from === 'local'" in html
    assert "This policy used the local model, which agents no longer include." in html
    save = html[html.index("async function ddSave()"):]
    save = save[:save.index("\n}\n")]
    assert "delete pol.model.moved_from" in save
    assert save.index("delete pol.model.moved_from") < save.index("method: 'PUT'")


# ── the agent (task 3): no local model code at all ───────────────────

def test_no_agent_module_runs_or_imports_a_local_model():
    """A scan of the package: the Ollama supervisor and the local model client
    are gone, and nothing may bring them back by import."""
    from pathlib import Path
    pkg = Path(__file__).resolve().parents[1] / "packages" / "votal-device-agent"
    files = list((pkg / "votal_device_agent").rglob("*.py")) + list((pkg / "loadtest").glob("*.py"))
    assert len(files) > 20                                         # the scan saw the package
    assert not (pkg / "votal_device_agent" / "platform" / "ollama.py").exists()
    banned = ("platform.ollama", "platform import ollama", "OllamaSupervisor", "DecisionModel",
              "LatencyGate", "/v1/systemone", "11535", "ollama_url", "model_inline")
    for f in files:
        text = f.read_text()
        for word in banned:
            assert word not in text, f"{f.name}: {word}"


def test_the_agent_is_version_0_5_3_or_later():
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "packages" / "votal-device-agent"))
    from votal_device_agent._version import __version__
    from core.dlp import rollout_kit as rk
    v = tuple(int(x) for x in __version__.split("."))
    assert v >= rk.SINGLE_SINCE == (0, 5, 3)
