"""Machine policies the Windows installer sets from its properties
(docs/specs/rmm-kit-codex-hooks.md section 4.1): the AI proxy (PAC), the
Firefox policy and the browser extension in Chrome and Edge. The same values
the rollout kit's Intune scripts write (set-pac.ps1, firefox-policy.ps1,
browser-extensions.ps1); a test keeps the two in step.

  IncludeProxy=1         machine PAC pointing at the agent
  IncludeFirefox=1       Firefox trusts the Windows root store, HTTP/3 locked
                         off, and the agent's PAC when IncludeProxy is on too
  ExtensionIDs + ExtensionUpdateURL
                         each id forced in Chrome and Edge from that URL. Only
                         with ExtensionUpdateURL: older kits pass ExtensionIDs
                         for the native host alone, and may install the
                         extension from a store at another URL.

apply() is run by the installer's install-hooks step (as SYSTEM) on install,
repair and upgrade; remove() by uninstall-hooks. What apply() wrote is kept in
state/machine_policies.json, so:

  * a value that already held what we want is not ours: uninstall leaves it;
  * a value we replaced is restored on uninstall, unless something else has
    changed it since (then it is left alone);
  * a property dropped at upgrade takes its policy away the same way.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

#: The agent's loopback API (agent.json local_port default); the rollout kit
#: uses the same value (core/dlp/rollout_kit.py LOCAL_PORT).
LOCAL_PORT = 47823
PAC_URL = f"http://127.0.0.1:{LOCAL_PORT}/proxy.pac"

INTERNET_POLICY = r"SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings"
INTERNET_MACHINE = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings"
FIREFOX = r"SOFTWARE\Policies\Mozilla\Firefox"
FIREFOX_HTTP3_PREF = "network.http.http3.enable"
FIREFOX_PREFERENCES = '{"%s": {"Value": false, "Status": "locked"} }' % FIREFOX_HTTP3_PREF
FORCELISTS = (r"SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist",
              r"SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist")
STATE_FILE = "machine_policies.json"

SZ, DWORD, MULTI_SZ = "sz", "dword", "multi_sz"
_EXT_ID = re.compile(r"^[a-p]{32}$")


@dataclass(frozen=True)
class Entry:
    key: str
    name: str            # "" for a numbered list entry (the forcelists)
    kind: str
    value: Any
    ident: str           # what makes two entries the same policy
    group: str           # proxy, firefox or extension (for verify)


def _flag(settings: dict, key: str) -> bool:
    v = settings.get(key, False)
    if isinstance(v, bool):
        return v
    return str(v).strip().lower() in ("1", "true", "yes")


def wanted(settings: dict) -> list[Entry]:
    """The policy values these installer settings ask for."""
    out: list[Entry] = []
    proxy = _flag(settings, "IncludeProxy")
    if proxy:
        out += [Entry(INTERNET_POLICY, "ProxySettingsPerUser", DWORD, 0,
                      f"{INTERNET_POLICY}|ProxySettingsPerUser", "proxy"),
                Entry(INTERNET_MACHINE, "AutoConfigURL", SZ, PAC_URL,
                      f"{INTERNET_MACHINE}|AutoConfigURL", "proxy")]
    if _flag(settings, "IncludeFirefox"):
        cert = FIREFOX + r"\Certificates"
        out.append(Entry(cert, "ImportEnterpriseRoots", DWORD, 1,
                         f"{cert}|ImportEnterpriseRoots", "firefox"))
        if proxy:
            fp = FIREFOX + r"\Proxy"
            for name, kind, value in (("Mode", SZ, "autoConfig"), ("AutoConfigURL", SZ, PAC_URL),
                                      ("Locked", DWORD, 1)):
                out.append(Entry(fp, name, kind, value, f"{fp}|{name}", "firefox"))
        out.append(Entry(FIREFOX, "Preferences", MULTI_SZ, [FIREFOX_PREFERENCES],
                         f"{FIREFOX}|Preferences", "firefox"))
    url = str(settings.get("ExtensionUpdateURL") or "").strip()
    ids = settings.get("ExtensionIDs") or []
    if isinstance(ids, str):
        ids = [i.strip() for i in ids.split(",") if i.strip()]
    if url:
        for key in FORCELISTS:
            for i in ids:
                if _EXT_ID.match(str(i)):
                    out.append(Entry(key, "", SZ, f"{i};{url}", f"{key}|list|{i}", "extension"))
    return out


# ── the registry ─────────────────────────────────────────────────────


class FakeRegistry:
    """In memory: {key: {name: (kind, value)}}. For tests and dry runs."""

    def __init__(self, data: Optional[dict] = None):
        self.data: dict[str, dict[str, tuple]] = data if data is not None else {}

    def get(self, key: str, name: str) -> Optional[tuple]:
        return self.data.get(key, {}).get(name)

    def values(self, key: str) -> dict[str, tuple]:
        return dict(self.data.get(key, {}))

    def set(self, key: str, name: str, kind: str, value: Any) -> None:
        self.data.setdefault(key, {})[name] = (kind, value)

    def delete(self, key: str, name: str) -> None:
        self.data.get(key, {}).pop(name, None)


class WinRegistry:
    """winreg, always the 64-bit view. `hive` and `prefix` let the Windows CI
    run this against HKCU under a throwaway key instead of HKLM."""

    def __init__(self, hive=None, prefix: str = ""):
        import winreg  # type: ignore
        self.w = winreg
        self.hive = winreg.HKEY_LOCAL_MACHINE if hive is None else hive
        self.prefix = prefix
        self._kinds = {SZ: winreg.REG_SZ, DWORD: winreg.REG_DWORD, MULTI_SZ: winreg.REG_MULTI_SZ}
        self._names = {v: k for k, v in self._kinds.items()}

    def _open(self, key: str, write: bool = False):
        access = (self.w.KEY_ALL_ACCESS if write else self.w.KEY_READ) | self.w.KEY_WOW64_64KEY
        if write:
            return self.w.CreateKeyEx(self.hive, self.prefix + key, 0, access)
        return self.w.OpenKey(self.hive, self.prefix + key, 0, access)

    def values(self, key: str) -> dict[str, tuple]:
        out: dict[str, tuple] = {}
        try:
            with self._open(key) as k:
                i = 0
                while True:
                    try:
                        name, value, t = self.w.EnumValue(k, i)
                    except OSError:
                        break
                    out[name] = (self._names.get(t, str(t)), value)
                    i += 1
        except OSError:
            pass
        return out

    def get(self, key: str, name: str) -> Optional[tuple]:
        return self.values(key).get(name)

    def set(self, key: str, name: str, kind: str, value: Any) -> None:
        with self._open(key, write=True) as k:
            self.w.SetValueEx(k, name, 0, self._kinds[kind], value)

    def delete(self, key: str, name: str) -> None:
        try:
            with self._open(key, write=True) as k:
                self.w.DeleteValue(k, name)
        except OSError:
            pass


def default_registry():
    return WinRegistry()


# ── what we wrote ────────────────────────────────────────────────────


def _load(state_dir: Path) -> list[dict]:
    try:
        data = json.loads((Path(state_dir) / STATE_FILE).read_text())
        return [r for r in data.get("written", []) if isinstance(r, dict)]
    except (OSError, ValueError, AttributeError):
        return []


def _save(state_dir: Path, records: list[dict]) -> None:
    path = Path(state_dir) / STATE_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".votal-")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"written": records}, f, indent=2, sort_keys=True)
    os.replace(tmp, path)


def _same(cur: Optional[tuple], kind: str, value: Any) -> bool:
    if cur is None:
        return False
    ck, cv = cur
    if isinstance(cv, tuple):
        cv = list(cv)
    return ck == kind and cv == value


def _revert(reg, r: dict) -> bool:
    """Put back what was there before, if the value still holds what we wrote."""
    if not _same(reg.get(r["key"], r["name"]), r["kind"], r["value"]):
        return False             # changed by someone else since: theirs now
    prior = r.get("prior")
    if prior:
        reg.set(r["key"], r["name"], prior[0], prior[1])
    else:
        reg.delete(r["key"], r["name"])
    return True


def _free_name(existing: dict) -> str:
    n = 1
    while str(n) in existing:
        n += 1
    return str(n)


def apply(settings: dict, state_dir: Path, reg=None) -> dict:
    """Make the machine policies match the installer settings. Returns
    {"set": n, "kept": n, "removed": n}."""
    want = {e.ident: e for e in wanted(settings)}
    loaded = _load(state_dir)
    counts = {"set": 0, "kept": 0, "removed": 0}
    if not want and not loaded:
        return counts                 # nothing asked, nothing of ours: no registry access
    reg = reg or default_registry()
    old: dict[str, dict] = {}
    for r in loaded:
        e = want.get(r.get("ident", ""))
        if e is not None and e.value == r.get("value"):
            old[r["ident"]] = r
        elif _revert(reg, r):
            # Dropped, or a new value: put back what was there first, so a
            # new value written below records the original as its prior.
            counts["removed"] += 1
    records: list[dict] = []
    for ident, e in want.items():
        prev = old.get(ident)
        if e.name:
            cur = reg.get(e.key, e.name)
            if _same(cur, e.kind, e.value):
                if prev:
                    records.append(prev)
                counts["kept"] += 1
                continue
            prior = prev.get("prior") if prev else (list(cur) if cur else None)
            reg.set(e.key, e.name, e.kind, e.value)
            records.append({"ident": ident, "key": e.key, "name": e.name, "kind": e.kind,
                            "value": e.value, "prior": prior})
            counts["set"] += 1
            continue
        # A numbered list entry (the forcelists): keep others' entries.
        current = {n: v for n, v in reg.values(e.key).items() if n.isdigit()}
        same = [n for n, v in current.items() if _same(v, e.kind, e.value)]
        if same:
            if prev and prev.get("name") in same:
                records.append(prev)
            counts["kept"] += 1
            continue
        ext_id = e.value.split(";", 1)[0]
        other = sorted((n for n, v in current.items()
                        if isinstance(v[1], str) and v[1].startswith(ext_id + ";")), key=int)
        if other:
            # The same extension from another location (an older kit): replace it.
            name, prior = other[0], list(current[other[0]])
        else:
            name, prior = _free_name(current), None
        if prev and prev.get("prior") is not None:
            prior = prev["prior"]
        reg.set(e.key, name, e.kind, e.value)
        records.append({"ident": ident, "key": e.key, "name": name, "kind": e.kind,
                        "value": e.value, "prior": prior})
        counts["set"] += 1
    _save(state_dir, records)
    return counts


def remove(state_dir: Path, reg=None) -> int:
    """Uninstall: take away what apply() wrote. Returns how many were reverted."""
    loaded = _load(state_dir)
    if not loaded:
        return 0
    reg = reg or default_registry()
    n = sum(1 for r in loaded if _revert(reg, r))
    try:
        (Path(state_dir) / STATE_FILE).unlink()
    except OSError:
        pass
    return n


def status(settings: dict, reg=None) -> list[tuple[str, bool, str]]:
    """verify's lines, one per policy group the installer asked for."""
    entries_all = wanted(settings)
    if not entries_all:
        return []
    reg = reg or default_registry()
    groups: dict[str, list[Entry]] = {}
    for e in entries_all:
        groups.setdefault(e.group, []).append(e)
    names = {"proxy": "proxy set by install", "firefox": "Firefox policy set by install",
             "extension": "extension forced"}
    out = []
    for group, entries in groups.items():
        missing = []
        for e in entries:
            if e.name:
                ok = _same(reg.get(e.key, e.name), e.kind, e.value)
            else:
                ok = any(_same(v, e.kind, e.value) for v in reg.values(e.key).values())
            if not ok:
                missing.append(e.key.rsplit("\\", 2)[-2] + "\\" + (e.name or e.value.split(";")[0]))
        out.append((names[group], not missing,
                    "present" if not missing else "missing: " + ", ".join(missing[:4])))
    return out


__all__ = ["FakeRegistry", "PAC_URL", "WinRegistry", "apply", "remove", "status", "wanted"]
