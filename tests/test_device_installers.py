"""One installer per OS, without Ollama (docs/specs/device-agent-no-local-model.md).

Replaces tests/test_device_lite_installers.py, which tested the full and -lite
installers side by side."""

import pytest

from core.dlp import rollout_kit as rk


def _req(version: str, mdm: str = "rmm") -> rk.KitRequest:
    return rk.KitRequest(
        tenant_id="acme", fleet="pilot", mdm=mdm, kit_id="k" * 16,
        token="vde.acme." + "x" * 43, token_id="0" * 16,
        shield_url="https://api.guardrails.votal.ai", pinned_public_key="a" * 64,
        agent_version=version,
        release_base="https://github.com/sundi133/llm-shield/releases/download",
        ai_hosts=["chatgpt.com"])


@pytest.mark.parametrize("version, kind, suffix", [
    ("0.4.1", "full", ""),          # before 0.5.0 there was only the installer with Ollama
    ("0.5.0", "lite", "-lite"),     # 0.5.0 to 0.5.2: the installer without Ollama, whatever the policy
    ("0.5.2", "lite", "-lite"),
    ("0.5.3", "single", ""),        # one installer, no Ollama, no suffix
    ("0.5.4", "single", ""),
    ("0.5.5", "single", ""),
    ("0.5.6", "single", ""),
    ("0.5.7", "single", ""),
    ("0.6.0", "single", ""),
    ("0.6.1", "single", ""),
    ("0.7.0", "single", ""),
    ("0.7.3", "single", ""),
    ("0.7.4", "single", ""),
    ("0.7.5", "single", ""),
    ("0.7.6", "single", ""),
    ("0.8.0", "single", ""),
    ("0.8.1", "single", ""),
    ("0.8.2", "single", ""),
    ("0.8.3", "single", ""),
    ("0.8.4", "single", ""),
    ("0.8.5", "single", ""),
    ("0.8.6", "single", ""),
    ("0.8.7", "single", ""),
    ("0.8.8", "single", ""),
    ("0.8.9", "single", ""),
    ("0.9.0", "single", ""),
    ("0.9.1", "single", ""),
    ("0.9.2", "single", ""),
    ("0.9.3", "single", ""),
    ("0.9.4", "single", ""),
    ("0.9.5", "single", ""),
    ("0.10.0", "single", ""),
    ("0.11.0", "single", ""),
    ("0.12.0", "single", ""),
    ("0.13.0", "single", ""),
])
def test_kits_always_take_the_installer_without_a_local_model(version, kind, suffix):
    req = _req(version)
    assert rk.installer_kind(req) == kind
    v = rk._values(req)
    assert v["installer_suffix"] == suffix
    assert rk.manifest(req)["installer"] == kind
    mac = rk.render("macos/get-installer.sh", v)
    win = rk.render("windows/get-installer.ps1", v)
    assert f"votal-device-agent-${{VERSION}}{suffix}.pkg" in mac
    assert f"votal-device-agent-$Version{suffix}.msi" in win
    cmd = rk.render("windows/install-command.txt", v)
    assert f"votal-device-agent-{version}{suffix}.msi" in cmd


def test_kit_requests_no_longer_carry_a_model_choice():
    assert "lite" not in rk.KitRequest.__dataclass_fields__


def test_stale_note_for_kits_with_the_local_model():
    import inspect
    import re
    from core.dlp import kits
    # Join implicitly concatenated string literals so a wrapped message still matches.
    src = re.sub(r'"\s*\n\s*"', "", inspect.getsource(kits.list_kits))
    assert "includes a local model that agents no longer use" in src
    assert "keeps the model on the laptop" not in src
