"""Task 4 of docs/specs/device-remote-model.md: installers without Ollama
(-lite) for tenants whose policy uses Shield's model, chosen by the kit."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.test_device_agent import ROOT  # noqa: F401  (sets sys.path)
from tests.test_device_rollout import kit_req, root_pem  # noqa: F401  (fixture)
from core.dlp import rollout_kit as rk
from votal_device_agent import installed
from votal_device_agent.platform import Paths, managed

REPO = Path(__file__).resolve().parent.parent
NO_ROOT = {"pem": "", "fingerprint_sha256": ""}


def _win(**over):
    return rk.files(kit_req(NO_ROOT, mdm="rmm", platforms=["windows"], **over))


@pytest.mark.parametrize("lite,version,want", [
    (True, "0.5.0", "-lite"), (True, "0.6.1", "-lite"),
    (True, "0.4.1", ""),                    # no lite release before 0.5.0
    (False, "0.5.0", "")])
def test_kits_name_the_installer_their_policy_needs(root_pem, lite, version, want):
    mac = rk.files(kit_req(root_pem, lite=lite, agent_version=version))
    sh = mac["macos/get-installer.sh"].decode()
    assert sh.count(f"votal-device-agent-${{VERSION}}{want}.pkg") == 3
    if not want:
        assert "-lite" not in sh
    win = _win(lite=lite, agent_version=version)
    ps1 = win["windows/get-installer.ps1"].decode()
    assert f'"votal-device-agent-$Version{want}.msi"' in ps1
    assert f'"$Base/votal-device-agent-$Version{want}.msi"' in ps1
    assert f'"votal-device-agent-$Version{want}\\.msi"' in ps1
    cmd = win["windows/install-command.txt"].decode()
    assert f"msiexec /i votal-device-agent-{version}{want}.msi " in cmd
    manifest = json.loads(win["kit.json"])
    assert manifest["installer"] == ("lite" if want else "full")


def test_build_scripts_make_a_lite_installer_next_to_the_full_one():
    sh = (REPO / "packages/votal-device-agent/packaging/macos/build_pkg.sh").read_text()
    assert 'LITE="$OUT/votal-device-agent-$VERSION-lite.pkg"' in sh
    assert 'rm -rf "$BASE/ollama"' in sh
    assert sh.index('PKG="$OUT/votal-device-agent-$VERSION.pkg"') < sh.index('rm -rf "$BASE/ollama"')
    ps1 = (REPO / "packages/votal-device-agent/packaging/windows/build_msi.ps1").read_text()
    assert '$Lite = "$Out\\votal-device-agent-$Version-lite.msi"' in ps1
    assert ps1.index("$Msi = ") < ps1.index('Remove-Item -Recurse -Force "$Dist\\ollama"')


def test_the_release_checks_both_lite_installers():
    wf = (REPO / ".github/workflows/device-agent-release.yml").read_text()
    assert "-lite.pkg" in wf and 'test ! -e "$LBASE/ollama"' in wf
    assert "-lite.msi" in wf and 'throw "lite bundles Ollama"' in wf


# ── the laptop's health check with Shield's model ────────────────────


def _verify(tmp_path, monkeypatch, model):
    base = {"ShieldURL": "https://s.example", "TenantID": "t", "Fleet": "f",
            "PinnedPublicKey": "a" * 64}
    root = tmp_path / "DeviceAgent"
    p = Paths(root, root / "state", root / "state" / "agent.json", root / "logs", root / "models")
    managed.write_agent_json(base, p)
    (p.state_dir / "local_secret").write_text("s" * 43)
    monkeypatch.setattr(managed, "read", lambda os_name, **kw: base)
    status = {"model": model, "capture": {"proxy_port": 47824}}
    ok, checks = installed.verify(os_name="other", p=p, run=lambda *a, **k: (1, b"", b""),
                                  local=lambda *a: (200, json.dumps(status).encode()))
    return {n: (passed, d) for n, passed, d in checks}["decision model"]


@pytest.mark.parametrize("state,ok", [("unknown", True), ("ok", True), ("shield_timeout", True),
                                      ("shield_refused", False), ("shield_unreachable", False)])
def test_health_check_with_shields_model(tmp_path, monkeypatch, state, ok):
    passed, detail = _verify(tmp_path, monkeypatch,
                             {"source": "shield", "state": state, "p95_ms": 1500, "wait_ms": 5000})
    assert passed is ok and "Shield's model" in detail


def test_health_check_with_the_local_model_is_unchanged(tmp_path, monkeypatch):
    passed, _ = _verify(tmp_path, monkeypatch, {"source": "local", "state": "unknown"})
    assert passed is False
    passed, _ = _verify(tmp_path, monkeypatch, {"state": "ok"})       # agents before 0.5.0
    assert passed is True
