"""Whether Chrome and Edge treat the PC as managed
(docs/specs/windows-extension-forcelist-managed.md, task 1), with injected
probes: no Windows needed. The real APIs are exercised by
tests/test_win_managed_windows.py in the Windows CI job."""

from __future__ import annotations

from tests.test_device_agent import ROOT  # noqa: F401  (sets sys.path)
from votal_device_agent.platform import win_managed as wm


def _probes(**vals):
    def make(v):
        def fn():
            if isinstance(v, Exception):
                raise v
            return v
        return fn
    return {k: make(vals.get(k, False)) for k in wm.SIGNALS}


def test_a_workgroup_pc_is_all_false():
    assert wm.detect(_probes()) == {"domain": False, "entra": False, "mdm": False, "cbcm": False}


def test_each_signal_is_reported():
    for s in wm.SIGNALS:
        got = wm.detect(_probes(**{s: True}))
        assert got[s] is True and sum(got[k] for k in wm.SIGNALS) == 1


def test_hybrid_join_reports_both():
    got = wm.detect(_probes(domain=True, entra=True))
    assert got["domain"] and got["entra"]


def test_a_failed_probe_with_nothing_positive_means_unknown():
    assert wm.detect(_probes(mdm=OSError("no dll"))) is None


def test_a_failed_probe_with_a_positive_signal_still_answers():
    got = wm.detect(_probes(domain=True, mdm=OSError("no dll")))
    assert got["domain"] is True and got["unknown"] == ["mdm: OSError"]


def test_not_windows_is_unknown():
    assert wm.detect(os_name="macos") is None
    assert wm.detect(os_name="linux") is None


def test_the_module_imports_nothing_from_the_agent():
    import ast
    tree = ast.parse(open(wm.__file__).read())
    mods = {n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    mods |= {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    assert not any(m.startswith("votal_device_agent") for m in mods), mods


def test_hresult_success_codes():
    # S_OK and S_FALSE succeed; NetGetAadJoinInformation answers S_FALSE on a
    # PC that is not Entra-joined (seen on the GitHub Windows runner).
    assert wm.hresult_ok(0) and wm.hresult_ok(1)
    assert not wm.hresult_ok(-2147024891)            # E_ACCESSDENIED as a signed long
