# Spec: Control and hand off files downloaded from AI sites

Status: draft, awaiting approval (2026-12-08). Spec 5 of the NDML RFP "Not supported" set.

## 1. Problem & outcome

Shield never looks at downloads. The agent's only response hook reads
ChatGPT's file-create answer (`votal_device_agent/proxy.py:368-371`), and the
extension has no `downloads` permission (`examples/browser-extension/manifest.json:7-11`).
AG-26 ("download AI-generated executable or script files: existing endpoint
security controls detect malicious files") is today met only by the customer's
EDR, with nothing from Shield.

Outcome: when a tenant turns on download controls, files downloaded from an
AI site (ChatGPT code-interpreter files, Claude artifacts, Gemini and Copilot
exports) are:
- **Classified by type**: executable, script, archive, document, other.
- **Acted on by policy**: log, warn (download paused with Keep or Discard),
  or block (cancelled and removed), per type.
- **Checked when they are scripts**: script files up to 1 MB are read and
  checked with the `risky_script` rules from spec 3 (download-and-run,
  defence tampering, persistence, credential access).
- **Handed to the EDR**: with the device agent installed, the finished file's
  SHA-256 is recorded and, on Windows, a Microsoft Defender on-demand scan is
  started for it. Telemetry and SIEM get one `ai_download` event with site,
  file name, type, size, hash, Shield verdict and scan result, so the SOC can
  correlate with EDR alerts.

Observable success: on a POC Windows laptop with download controls on and
scripts set to warn, downloading a `.ps1` that ChatGPT generated shows "This
PowerShell script came from ChatGPT and downloads and runs code. Keep or
Discard". Discarding removes it. Keeping finishes the download, and Defender
scans it. Telemetry shows the `ai_download` row with the hash and both verdicts.

Non-goals:
- Malware analysis of binaries. That is the EDR's job; Shield classifies,
  applies policy, hashes and hands off.
- Third-party AV scan hooks other than Defender, and macOS on-demand scans
  (macOS has no supported on-demand XProtect CLI). The hash and SIEM event are
  the hand-off there.
- External reputation lookups (VirusTotal and similar). They would send file
  hashes outside the tenant; possible later as a tenant-keyed opt-in.
- Downloads from non-AI sites.

## 2. Plane & latency contract

- **Data plane**: `/guardrails/output` with `context.source = "ai_download"`
  for script content (fast tier: `risky_script` plus the reply profile of
  spec 1).
- **Admin plane**: a "Downloads from AI" settings card. Settings reach the
  extension through spec 3's `GET /v1/shield/extension-settings`.
- **Clients**: extension (`downloads` permission); device agent local API (hash
  and Defender scan).

Guard path: none changed. Downloads are not prompts; nothing is added to
`/guardrails/input`, `cap/mint` or `tools/call`.

User-visible latency:
- **Type-only decisions** (log, block by type) are made locally from the file
  name and MIME type, with no wait.
- **Script content checks** pause the download for at most 1.5 s (fast tier,
  no LLM), then follow `failOpen`.
- **Hash and scan** run after the download completes and never delay it.

## 3. Data model

Tenant config `tenant:{tenant_id}` gains an optional block (absent = off):

```json
"download_controls": {
  "enabled": false,
  "executables": "warn",      // off | log | warn | block
  "scripts": "warn",
  "archives": "log",
  "documents": "off",
  "check_script_content": true,
  "edr_handoff": true          // hash + Defender scan through the device agent
}
```

Type table (in `examples/browser-extension/download_kind.js`, mirrored in
`core/ai_download.py` for tests and Telemetry labels):

| Kind | Extensions |
|---|---|
| executable | exe, msi, msix, appx, dll, scr, com, pif, cpl, sys, app, pkg, dmg, deb, rpm, apk, jar |
| script | ps1, psm1, psd1, bat, cmd, vbs, vbe, js, jse, wsf, wsh, hta, sh, bash, zsh, command, py, rb, pl, applescript, scpt, reg, lnk, url, iso |
| archive | zip, 7z, rar, tar, gz, tgz, bz2, xz, cab |
| document | pdf, doc(x), xls(x/m), ppt(x/m), csv, txt, md, json, html |

Double extensions (`report.pdf.exe`) and a MIME type that disagrees with the
extension classify as the most dangerous kind found.

No new Redis keys. Telemetry is the `/guardrails/output` audit row (spec 1)
with `metadata.stage = "ai_download"` and `metadata.download = {site, name,
kind, size, sha256, action, script_verdict, edr: {engine, result}}`. The file
name is kept; the full local path is never sent (it contains the user name).

## 4. API / interface

**Extension** (`download_watch.js` in the background worker):
- `chrome.downloads.onCreated`: decide whether the download came from an AI
  site: `referrer` host, `blob:https://<ai host>/` URL, the initiating tab's
  URL, or a known AI file host (`files.oaiusercontent.com`,
  `*.claudeusercontent.com`, `lh3.googleusercontent.com` when the referrer is
  Gemini). Not from AI means untouched.
- Classify, then: `block` cancels and erases it with a notification; `warn`
  pauses it and opens a Keep or Discard prompt in the initiating tab (or a
  notification when there is no tab).
- Scripts with `check_script_content`: read up to 1 MB. Blob URLs are read by
  the content script in the initiating tab (same origin). HTTP URLs are read
  with a fetch without cookies. The text is posted as:

```json
{"output": "<script text>", "context": {"source": "ai_download", "destination": "chatgpt.com",
 "file_name": "setup.ps1", "kind": "script"}}
```

- `chrome.downloads.onChanged` with state `complete` and `edr_handoff`: ask
  the agent.

**Device agent local API** (loopback, existing port and secret from the
native host):

`POST /downloads/inspect` with `{"path": "<filename from chrome.downloads>", "download_id": 42, "site": "chatgpt.com"}`

Answer: `{"sha256": "...", "size": 1234, "edr": {"engine": "defender", "result": "clean|threat|not_run", "threat": "..."}}`

The agent:
- Hashes the file.
- On Windows, runs `MpCmdRun.exe -Scan -ScanType 3 -File <path> -DisableRemediation`
  without remediation, so Defender's own real-time policy still decides
  quarantine.
- Posts the Telemetry row.

**Webhook and SIEM**: new event `ai_download_flagged` (added to `VALID_EVENTS`)
for any download that was warned, blocked, had a risky script verdict, or a
Defender threat.

## 5. Security & backward compatibility

- Off by default per tenant. Kill switch `SHIELD_DOWNLOAD_CONTROLS=off`.
- New `downloads` permission:
  - Force-installed fleets (MDM, GPO, Windows MSI) accept it silently.
  - Manual and unpacked installs get Chrome's permission prompt and stay
    disabled until accepted. Release note and kit README say so (migration
    note).
- **The local API runs as root or LocalSystem, so `/downloads/inspect` must
  not become a file-read oracle.** It accepts a path only when all of these
  hold:
  1. The path resolves (symlinks followed) inside the console user's home
     directory.
  2. The file was modified in the last 10 minutes.
  3. The file is not a directory.
  4. The size is under 4 GB.
  5. The caller holds the local secret, as for every local API route.

  It returns only the hash and the scan result, never content.
- A user can disable the extension, or download outside the browser. Shield
  is a control alongside the EDR, not a replacement, as stated in the RFP
  answer.
- Privacy: file names and hashes of downloads from AI sites only. Nothing
  from other sites.

## 6. Packaging & deploy

- No new pip dependencies (`hashlib`; Defender through `subprocess`).
- New modules:
  - `core/ai_download.py`: type labels, `ai_download` handling in
    `/guardrails/output`, data plane.
  - Agent route in `local_api.py`.
- If the portal imports `core/ai_download.py` for the card's labels, add it to
  `Dockerfile.admin`.
- Depends on spec 3 task 1 (`risky_script`) and task 2 (extension settings
  endpoint).
- Rebuild: data-plane and admin images. Extension release (task 2) and agent
  release (task 3).

## 7. Failure modes & edge cases

- **onCreated fires after bytes start arriving.** Pause at once. A file that
  finishes before the pause takes effect is removed on block (`erase` plus
  `removeFile`), and Telemetry says "removed after completion".
- **No referrer** (opened in a new tab, `download` attribute, `data:` URL).
  Use the initiating tab's URL. If the tab is unknown, treat the download as
  not from AI and count `unknown_origin`.
- **Agent not installed or native host missing.** Type controls and the
  script check still run. `edr.result = "not_run"`.
- **Defender missing or disabled** (third-party AV). `edr.engine = "none"`.
  The hash is still sent for SIEM correlation.
- **macOS.** Hash only. The Gatekeeper quarantine attribute is left exactly as
  the browser set it.
- **Huge files.** Hashing is streamed. The Defender scan has a 120 s timeout,
  then `result: "timeout"`.
- **Shield slow or down during a script check.** After 1.5 s, apply
  `failOpen`: resume or keep paused with Retry.
- **Archives.** Contents are not unpacked in the browser. Archives follow the
  archive action. The Defender scan covers their contents on Windows.
- **Firefox.** `downloads.onCreated`, pause, cancel and `removeFile` exist;
  there is no `onDeterminingFilename`, which this design does not use.
- **Double extension or MIME disagreement.** Treat as the most dangerous kind.

## 8. Test plan (Definition of Done)

- Server: `ai_download` maps actions; the `risky_script` verdict on script
  text; Telemetry row with no local path; `ai_download_flagged` event; kill
  switch; existing output tests untouched.
- Extension (jsdom with a fake `chrome.downloads`):
  - origin detection (referrer, blob, tab, file hosts, non-AI ignored);
  - type table including double extensions and MIME disagreement;
  - block, warn Keep, warn Discard;
  - script read and `failOpen` on timeout;
  - EDR hand-off called on complete;
  - the manifest has `downloads`.
- Agent:
  - path guard: outside home, old file, symlink escape and directory are all
    refused;
  - hash;
  - Defender command line built correctly, with output parsed for clean,
    threat and missing (faked runner);
  - Telemetry row.
- Full suite green in a clean venv; CI `pytest` gate passes.

## Tasks (one PR each, in order; after spec 3 tasks 1-2)

1. **Server**: `core/ai_download.py`, `ai_download` in `/guardrails/output`,
   `ai_download_flagged` event, settings block, and a section on the spec 3
   portal card. Tests.
2. **Extension**: `download_watch.js` (origin detection, type table, block,
   warn, script check), the `downloads` permission and the release note.
   Tests.
3. **Agent**: `POST /downloads/inspect` (path guard, hash, Defender scan,
   Telemetry). Tests.
4. **Docs**: customer guide (what Shield does and what the EDR does) and the
   RFP POC steps for AG-26 (no em dashes).

## RFP items this closes

| Item | After this spec |
|---|---|
| AG-26 | Supported: Shield classifies, warns or blocks AI-site downloads by type, checks scripts, and hands each file to Defender with a hash and SIEM event; malware verdicts stay with the EDR |
| AG-24 | Strengthened: scripts saved as files, not only copied, are checked |
