r"""Machine policies the Windows installer sets from its properties
(docs/specs/rmm-kit-codex-hooks.md section 4.1): the AI proxy (PAC), the
Firefox policy and the browser extension in Chrome and Edge. The same values
the rollout kit's Intune scripts write (set-pac.ps1, firefox-policy.ps1,
browser-extensions.ps1); a test keeps the two in step.

  IncludeProxy=1         machine PAC pointing at the agent: the AutoConfigURL
                         value AND the "use setup script" flag in the machine's
                         connection record (Connections\DefaultConnectionSettings),
                         which is what WinINET, WinHTTP and Chromium read. Before
                         0.5.3 only the value was written and nothing was routed
                         (docs/specs/device-agent-053-windows.md, fix 1).
  IncludeFirefox=1       Firefox trusts the Windows root store, HTTP/3 locked
                         off, and the agent's PAC when IncludeProxy is on too
  ExtensionIDs + ExtensionUpdateURL
                         each id forced in Chrome and Edge from that URL. Only
                         with ExtensionUpdateURL: older kits pass ExtensionIDs
                         for the native host alone, and may install the
                         extension from a store at another URL.
  ExtensionForceInstall  managed (default): force in a browser only on a PC
                         it treats as managed (win_managed.detect), since
                         elsewhere the entry is [BLOCKED] and also removes a
                         copy loaded by hand; always: every PC (before
                         0.16.3); never: no forcelist, ids kept for the
                         native host. docs/specs/windows-extension-forcelist-managed.md

Embedded AI (docs/specs/ai-access-allowlist.md, task 5): the portal's
ai_access.block_embedded_ai, applied by the running service at each bundle
sync with apply_embedded_ai(), recorded in its own state file so the
installer's apply() and this never undo each other:

  Chrome  GeminiSettings = 1                       Gemini in Chrome off (the
          gemini.google.com site is the allow-list's, not this policy's)
  Edge    Microsoft365CopilotChatIconEnabled = 0   no Copilot in the toolbar
          or sidebar (Edge 141+). HubsSidebarEnabled is not set: it removes
          every sidebar app, not only Copilot.

apply() is run by the installer's install-hooks step (as SYSTEM) on install,
repair and upgrade; remove() by uninstall-hooks. What apply() wrote is kept in
state/machine_policies.json, so:

  * a value that already held what we want is not ours: uninstall leaves it;
  * a value we replaced is restored on uninstall, unless something else has
    changed it since (then it is left alone);
  * a property dropped at upgrade takes its policy away the same way.
"""

from __future__ import annotations

import base64
import json
import os
import re
import struct
import sys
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
CONNECTIONS = INTERNET_MACHINE + r"\Connections"
CONNECTION_VALUE = "DefaultConnectionSettings"
STATE_FILE = "machine_policies.json"
EMBEDDED_AI_STATE_FILE = "embedded_ai_policies.json"
CHROME = r"SOFTWARE\Policies\Google\Chrome"
EDGE = r"SOFTWARE\Policies\Microsoft\Edge"

SZ, DWORD, MULTI_SZ, BINARY = "sz", "dword", "multi_sz", "binary"
#: An Entry kind, not a registry type: the "use setup script" flag and URL
#: merged into the connection record, keeping everything else in it.
BINARY_PAC = "binary_pac"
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


FORCE_MODES = ("managed", "always", "never")
#: (browser, forcelist key, display name)
BROWSERS = (("chrome", FORCELISTS[0], "Chrome"), ("edge", FORCELISTS[1], "Edge"))
SKIP_REASONS = {
    ("chrome", "unmanaged"): "PC not domain-joined, Entra-joined, MDM-enrolled or in Chrome Browser Cloud Management",
    ("edge", "unmanaged"): "PC not domain-joined, Entra-joined or MDM-enrolled",
    ("chrome", "never"): "EXTENSIONFORCEINSTALL=never",
    ("edge", "never"): "EXTENSIONFORCEINSTALL=never",
}
DECISION_FILE = "extension_forcelist.json"


def force_mode(settings: dict) -> str:
    v = str(settings.get("ExtensionForceInstall") or "managed").strip().lower()
    return v if v in FORCE_MODES else "managed"


def _ext_ids(settings: dict) -> list[str]:
    ids = settings.get("ExtensionIDs") or []
    if isinstance(ids, str):
        ids = [i.strip() for i in ids.split(",") if i.strip()]
    return [str(i) for i in ids if _EXT_ID.match(str(i))]


def extension_asked(settings: dict) -> bool:
    """ExtensionUpdateURL and at least one id: the installer asks to force."""
    return bool(str(settings.get("ExtensionUpdateURL") or "").strip()) and bool(_ext_ids(settings))


def decide(settings: dict, managed: Optional[dict] = None) -> dict[str, str]:
    """Per browser: "forced", "skipped:unmanaged" or "skipped:never".
    ``managed`` is win_managed.detect()'s answer; None (could not tell, or
    not detected) forces, as before 0.16.3."""
    mode = force_mode(settings)
    out = {}
    for browser, _key, _label in BROWSERS:
        if mode == "always" or (mode == "managed" and managed is None):
            out[browser] = "forced"
        elif mode == "never":
            out[browser] = "skipped:never"
        else:
            ok = bool(managed.get("domain") or managed.get("entra") or managed.get("mdm")
                      or (browser == "chrome" and managed.get("cbcm")))
            out[browser] = "forced" if ok else "skipped:unmanaged"
    return out


def describe(decision: dict) -> str:
    """'Chrome forced; Edge skipped (PC not ...)'."""
    parts = []
    for browser, _key, label in BROWSERS:
        d = decision.get(browser, "forced")
        if d == "forced":
            parts.append(f"{label} forced")
        else:
            why = SKIP_REASONS.get((browser, d.split(":", 1)[-1]), d)
            parts.append(f"{label} skipped ({why})")
    return "; ".join(parts)


def save_decision(state_dir: Path, decision: dict, managed: Optional[dict]) -> None:
    import time
    p = Path(state_dir) / DECISION_FILE
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps({"decision": decision, "managed": managed, "at": int(time.time())}))
    os.replace(tmp, p)


def last_decision(state_dir: Path) -> Optional[dict]:
    """What the last apply() decided for the extension, or None."""
    try:
        d = json.loads((Path(state_dir) / DECISION_FILE).read_text())
        return d if isinstance(d, dict) and isinstance(d.get("decision"), dict) else None
    except (OSError, ValueError):
        return None


def wanted(settings: dict, managed: Optional[dict] = None) -> list[Entry]:
    """The policy values these installer settings ask for. ``managed``:
    win_managed.detect()'s answer (None forces the extension, as before)."""
    out: list[Entry] = []
    proxy = _flag(settings, "IncludeProxy")
    if proxy:
        out += [Entry(INTERNET_POLICY, "ProxySettingsPerUser", DWORD, 0,
                      f"{INTERNET_POLICY}|ProxySettingsPerUser", "proxy"),
                Entry(INTERNET_MACHINE, "AutoConfigURL", SZ, PAC_URL,
                      f"{INTERNET_MACHINE}|AutoConfigURL", "proxy"),
                Entry(CONNECTIONS, CONNECTION_VALUE, BINARY_PAC, PAC_URL,
                      f"{CONNECTIONS}|{CONNECTION_VALUE}", "proxy")]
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
    if url:
        decision = decide(settings, managed)
        for browser, key, _label in BROWSERS:
            if decision[browser] != "forced":
                continue
            for i in _ext_ids(settings):
                out.append(Entry(key, "", SZ, f"{i};{url}", f"{key}|list|{i}", "extension"))
    return out


def embedded_ai_entries(on: bool) -> list[Entry]:
    """The browser policies that turn off the AI built into Chrome and Edge."""
    if not on:
        return []
    return [Entry(CHROME, "GeminiSettings", DWORD, 1, f"{CHROME}|GeminiSettings", "embedded_ai"),
            Entry(EDGE, "Microsoft365CopilotChatIconEnabled", DWORD, 0,
                  f"{EDGE}|Microsoft365CopilotChatIconEnabled", "embedded_ai")]


# ── the connection record ────────────────────────────────────────────
#
# Connections\DefaultConnectionSettings (REG_BINARY), little endian:
#   u32 version (0x3C or 0x46), u32 change counter, u32 flags,
#   u32 len + proxy server, u32 len + bypass list, u32 len + setup script URL,
#   then auto-detect data, kept as it is.
# Flags: 0x01 direct, 0x02 manual proxy, 0x04 setup script, 0x08 auto-detect.

FLAG_DIRECT, FLAG_PROXY, FLAG_PAC, FLAG_AUTODETECT = 0x01, 0x02, 0x04, 0x08
CONNECTION_VERSIONS = (0x3C, 0x46)
_FRESH_TAIL = bytes(32)


def parse_connection(data) -> Optional[dict]:
    """The record's fields, or None when it is not one we can read safely."""
    if not isinstance(data, (bytes, bytearray)) or len(data) < 24:
        return None
    b = bytes(data)
    version, counter, flags = struct.unpack_from("<III", b, 0)
    if version not in CONNECTION_VERSIONS:
        return None
    i, strings = 12, []
    for _ in range(3):
        if i + 4 > len(b):
            return None
        (n,) = struct.unpack_from("<I", b, i)
        i += 4
        if n > 4096 or i + n > len(b):
            return None
        strings.append(b[i:i + n].decode("latin-1"))
        i += n
    return {"version": version, "counter": counter, "flags": flags, "proxy": strings[0],
            "bypass": strings[1], "pac_url": strings[2], "tail": b[i:]}


def build_connection(rec: dict) -> bytes:
    out = struct.pack("<III", rec["version"], rec["counter"] & 0xFFFFFFFF, rec["flags"])
    for key in ("proxy", "bypass", "pac_url"):
        raw = str(rec.get(key) or "").encode("latin-1", "replace")
        out += struct.pack("<I", len(raw)) + raw
    return out + bytes(rec.get("tail") or b"")


def fresh_connection() -> dict:
    return {"version": 0x46, "counter": 0, "flags": FLAG_DIRECT, "proxy": "", "bypass": "",
            "pac_url": "", "tail": _FRESH_TAIL}


def connection_has_pac(data, url: str) -> bool:
    rec = parse_connection(data)
    return bool(rec and rec["flags"] & FLAG_PAC and rec["pac_url"] == url)


def connection_with_pac(data, url: str) -> Optional[bytes]:
    """The record with the setup script turned on at `url`; the manual proxy,
    bypass list and auto-detect settings stay. None when the existing record
    cannot be read (never rewrite what we do not understand)."""
    if data is None:
        rec = fresh_connection()
    else:
        rec = parse_connection(data)
        if rec is None:
            return None
    rec = dict(rec, flags=rec["flags"] | FLAG_PAC, pac_url=url, counter=rec["counter"] + 1)
    return build_connection(rec)


def connection_without_pac(data, prior) -> Optional[bytes]:
    """Uninstall: the current record with the setup script flag and URL as
    they were in `prior` (None: no record existed). Changes made since to the
    proxy or bypass list are kept."""
    rec = parse_connection(data)
    if rec is None:
        return None
    before = parse_connection(prior) if prior is not None else None
    flags = rec["flags"] & ~FLAG_PAC
    url = ""
    if before is not None:
        flags |= before["flags"] & FLAG_PAC
        url = before["pac_url"]
    if not flags & (FLAG_PROXY | FLAG_PAC | FLAG_AUTODETECT):
        flags |= FLAG_DIRECT
    return build_connection(dict(rec, flags=flags, pac_url=url, counter=rec["counter"] + 1))


def notify_settings_changed() -> None:
    """Tell WinINET the settings changed (best effort). Apps already running
    pick up the PAC when they restart."""
    if sys.platform != "win32":
        return
    try:
        import ctypes
        wininet = ctypes.windll.wininet  # type: ignore[attr-defined]
        wininet.InternetSetOptionW(None, 39, None, 0)   # INTERNET_OPTION_SETTINGS_CHANGED
        wininet.InternetSetOptionW(None, 37, None, 0)   # INTERNET_OPTION_REFRESH
    except Exception:
        pass


def _b64(data) -> Optional[str]:
    return base64.b64encode(bytes(data)).decode() if data is not None else None


def _unb64(text) -> Optional[bytes]:
    try:
        return base64.b64decode(text) if text else None
    except (ValueError, TypeError):
        return None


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
        self._kinds = {SZ: winreg.REG_SZ, DWORD: winreg.REG_DWORD, MULTI_SZ: winreg.REG_MULTI_SZ,
                       BINARY: winreg.REG_BINARY}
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


def _load(state_dir: Path, state_file: str = STATE_FILE) -> list[dict]:
    try:
        data = json.loads((Path(state_dir) / state_file).read_text())
        return [r for r in data.get("written", []) if isinstance(r, dict)]
    except (OSError, ValueError, AttributeError):
        return []


def _save(state_dir: Path, records: list[dict], state_file: str = STATE_FILE) -> None:
    path = Path(state_dir) / state_file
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


def _current_connection(reg):
    cur = reg.get(CONNECTIONS, CONNECTION_VALUE)
    return cur[1] if cur else None


def _revert_connection(reg, r: dict) -> bool:
    data = _current_connection(reg)
    if not connection_has_pac(data, r["value"]):
        return False             # a VPN or GPO set its own since: theirs now
    prior = _unb64(r.get("prior"))
    new = connection_without_pac(data, prior)
    if new is None:
        return False
    rec = parse_connection(new)
    if prior is None and rec["flags"] == FLAG_DIRECT and not (rec["proxy"] or rec["bypass"]):
        reg.delete(CONNECTIONS, CONNECTION_VALUE)    # we created it; nothing else in it
    else:
        reg.set(CONNECTIONS, CONNECTION_VALUE, BINARY, new)
    return True


def _revert(reg, r: dict) -> bool:
    """Put back what was there before, if the value still holds what we wrote."""
    if r.get("kind") == BINARY_PAC:
        return _revert_connection(reg, r)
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


def apply(settings: dict, state_dir: Path, reg=None, managed: Optional[dict] = None) -> dict:
    """Make the machine policies match the installer settings. Returns
    {"set": n, "kept": n, "removed": n}. A forcelist entry an earlier agent
    wrote on a PC the browser does not honour it on is ours (recorded), so it
    is taken away here like any dropped policy."""
    out = _reconcile(wanted(settings, managed), state_dir, STATE_FILE, reg)
    if extension_asked(settings):
        try:
            save_decision(state_dir, decide(settings, managed), managed)
        except OSError:
            pass
    return out


def apply_embedded_ai(on: bool, state_dir: Path, reg=None) -> dict:
    """Make the embedded-AI browser policies match the bundle's switch. Off,
    with nothing of ours recorded: no registry access at all."""
    return _reconcile(embedded_ai_entries(on), state_dir, EMBEDDED_AI_STATE_FILE, reg)


def _reconcile(entries: list[Entry], state_dir: Path, state_file: str, reg=None) -> dict:
    want = {e.ident: e for e in entries}
    loaded = _load(state_dir, state_file)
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
        if e.kind == BINARY_PAC:
            data = _current_connection(reg)
            if connection_has_pac(data, e.value):
                if prev:
                    records.append(prev)
                counts["kept"] += 1
                continue
            new = connection_with_pac(data, e.value)
            if new is None:
                continue          # unreadable record: left alone, verify reports it
            reg.set(e.key, e.name, BINARY, new)
            records.append({"ident": ident, "key": e.key, "name": e.name, "kind": e.kind,
                            "value": e.value,
                            "prior": prev.get("prior") if prev else _b64(data)})
            counts["set"] += 1
            continue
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
    _save(state_dir, records, state_file)
    if counts["set"] or counts["removed"]:
        notify_settings_changed()
    return counts


def remove(state_dir: Path, reg=None) -> int:
    """Uninstall: take away what apply() and apply_embedded_ai() wrote.
    Returns how many were reverted."""
    n = 0
    for state_file in (STATE_FILE, EMBEDDED_AI_STATE_FILE):
        loaded = _load(state_dir, state_file)
        if not loaded:
            continue
        reg = reg or default_registry()
        n += sum(1 for r in loaded if _revert(reg, r))
        try:
            (Path(state_dir) / state_file).unlink()
        except OSError:
            pass
    if n:
        notify_settings_changed()
    return n


def status(settings: dict, reg=None, managed: Optional[dict] = None) -> list[tuple[str, bool, str]]:
    """verify's lines, one per policy group the installer asked for."""
    entries_all = wanted(settings, managed)
    if not entries_all and not extension_asked(settings):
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
            if e.kind == BINARY_PAC:
                ok = connection_has_pac(_current_connection(reg), e.value)
                if not ok:
                    missing.append("setup script flag (Connections\\DefaultConnectionSettings)")
                continue
            if e.name:
                ok = _same(reg.get(e.key, e.name), e.kind, e.value)
            else:
                ok = any(_same(v, e.kind, e.value) for v in reg.values(e.key).values())
            if not ok:
                missing.append(e.key.rsplit("\\", 2)[-2] + "\\" + (e.name or e.value.split(";")[0]))
        if group == "extension":
            continue                      # below, with the per-browser decision
        out.append((names[group], not missing,
                    "present" if not missing else "missing: " + ", ".join(missing[:4])))
    if extension_asked(settings):
        ext = groups.get("extension", [])
        missing = [e.key.rsplit("\\", 2)[-2] + "\\" + e.value.split(";")[0] for e in ext
                   if not any(_same(v, e.kind, e.value) for v in reg.values(e.key).values())]
        text = describe(decide(settings, managed))
        if missing:
            text += "; missing: " + ", ".join(missing[:4])
        elif not ext:
            text += "; a copy loaded by hand still reaches the agent"
        out.append((names["extension"], not missing, text))
    return out


__all__ = ["FakeRegistry", "PAC_URL", "WinRegistry", "apply", "decide", "describe",
           "last_decision", "remove", "status", "wanted"]
