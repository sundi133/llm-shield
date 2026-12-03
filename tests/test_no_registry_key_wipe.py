"""No Windows script recreates a registry key that already exists.

In PowerShell's registry provider, `New-Item -Path <key> -Force` on a key that
exists recreates it, and every value in it is lost. Found by the extension
MSI's CI test (docs/specs/extension-windows-msi.md): a script that "keeps
other forced extensions" wiped them, and the SWG script ran it on
HKLM\\SOFTWARE\\Policies\\Google\\Chrome itself, dropping a company's whole
Chrome policy. Every `New-Item` on a key must be guarded by `Test-Path`.

Scanned: the scripts we ship (.ps1), the kit templates (.tmpl), and the
PowerShell that Python code generates (string literals in .py). Directories
(`-ItemType Directory`) are not registry keys and are left out.
"""

import pathlib
import re
import subprocess

ROOT = pathlib.Path(__file__).resolve().parent.parent
NEW_ITEM = re.compile(r"\bNew-Item\b(?!Property)")


def _files():
    out = subprocess.run(["git", "ls-files", "*.ps1", "*.tmpl", "*.py"], cwd=ROOT,
                         capture_output=True, text=True, check=True).stdout.split()
    return [ROOT / f for f in out if not f.startswith("tests/")]


def _offenders(path: pathlib.Path, root: pathlib.Path = ROOT):
    for i, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
        code = line.strip()
        if not NEW_ITEM.search(code) or code.startswith("#"):
            continue
        if "-ItemType Directory" in code or "Test-Path" in code:
            continue
        # A .py file only matters where it writes PowerShell (a quoted string).
        if path.suffix == ".py" and not re.search(r"""['"][^'"]*New-Item""", code):
            continue
        yield f"{path.relative_to(root)}:{i}: {code}"


def test_the_scan_sees_the_scripts():
    names = {p.name for p in _files()}
    assert {"install-windows.ps1", "set-pac.ps1", "browser-extensions.ps1.tmpl",
            "rollout_kit.py", "extension-policy.ps1"} <= names


def test_every_new_item_on_a_registry_key_is_guarded():
    bad = [o for p in _files() for o in _offenders(p)]
    assert not bad, "New-Item without a Test-Path guard (wipes an existing key):\n" + "\n".join(bad)


def test_the_check_catches_the_pattern(tmp_path):
    ps1 = tmp_path / "x.ps1"
    ps1.write_text('New-Item -Path $Key -Force | Out-Null\n'
                   'if (-not (Test-Path $K)) { New-Item -Path $K -Force | Out-Null }\n'
                   'New-Item -ItemType Directory -Force -Path $Dir | Out-Null\n'
                   '# New-Item -Path $Key -Force  (a comment)\n')
    assert list(_offenders(ps1, tmp_path)) == ["x.ps1:1: New-Item -Path $Key -Force | Out-Null"]
    py = tmp_path / "gen.py"
    py.write_text("lines = ['New-Item -Path \"$F\\\\Proxy\" -Force | Out-Null']\n"
                  "# New-Item in prose is fine\n")
    assert len(list(_offenders(py, tmp_path))) == 1
