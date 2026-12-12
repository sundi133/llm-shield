# Downloads from AI sites

AI sites now hand users files as well as text: scripts and programs from
ChatGPT's code tools, Claude artifacts, exports from Gemini and Copilot. With
download controls on, Shield looks at every file downloaded from an AI site:
it sorts it by type, logs it, asks the user to keep or discard it, or stops
it, as you choose for that type. Scripts are read and checked for risky
commands. With the device agent, the finished file is hashed and, on
Windows, scanned by Microsoft Defender, and one event per download goes to
Telemetry, your webhooks and your SIEM.

Spec: `docs/specs/ai-download-controls.md`.

## What Shield does and what your EDR does

| | Shield | Your endpoint security (EDR, antivirus) |
|---|---|---|
| Knows the file came from an AI site | Yes | No |
| Sorts it (program, script, archive, document) and applies your rule | Yes | No |
| Reads scripts for risky commands (download and run, turning off protections, persistence, reading credentials, clearing logs) | Yes, scripts up to 1 MB | Sometimes |
| Decides whether a program is malware | No | Yes |
| Quarantines | No | Yes |
| SHA-256 and a SIEM event to correlate with EDR alerts | Yes, with the device agent | Its own alerts |

Shield is a control next to your EDR, not a replacement for it. Shield never
removes or quarantines a file the user kept; Defender's own real-time policy
still decides that.

## Where downloads are controlled

| Where | With | What happens |
|---|---|---|
| ChatGPT, Claude, Gemini, Copilot, Perplexity, Grok, DeepSeek in Chrome, Edge or Firefox | Browser extension 1.9.0 or later | Your rule for the file's type: allow, log, Keep or Discard, or block. Scripts are checked |
| The same, on a laptop with the device agent | Device agent 0.9.4 or later, plus the extension | Also: the file's SHA-256, and on Windows a Microsoft Defender scan of that file |
| Desktop apps, other browsers, files fetched outside the browser | Not covered | Your EDR as before |

A download counts as from an AI site when the AI site started it, when it
comes from the ChatGPT or Claude file servers, or when it names no source and
the AI site is the tab in front. Downloads from any other site are not looked
at, and nothing about them is recorded.

## Types

| Type | Extensions | Default |
|---|---|---|
| Programs and installers | exe, msi, msix, appx, dll, scr, com, pif, cpl, sys, app, pkg, dmg, deb, rpm, apk, jar | Warn |
| Scripts | ps1, psm1, psd1, bat, cmd, vbs, vbe, js, jse, wsf, wsh, hta, sh, bash, zsh, command, py, rb, pl, applescript, scpt, reg, lnk, url, iso | Warn |
| Archives | zip, 7z, rar, tar, gz, tgz, bz2, xz, cab | Log |
| Documents | pdf, Word, Excel, PowerPoint, csv, txt, md, json, html | Allow |

A file with two extensions (`report.pdf.exe`) or whose type disagrees with
its name counts as the more dangerous type. Other files (images, for
example) are allowed.

## What the user sees

- **Allow**: nothing; the download is not recorded.
- **Log**: nothing; Telemetry gets a row.
- **Warn**: the download pauses and a box on the AI site (or a small window,
  if no page of that site is open) names the file, says where it came from,
  and offers **Keep** or **Discard**. For a risky script it says what the
  script does, for example "This PowerShell script came from ChatGPT and
  downloads and runs code." Discard removes the file.
- **Block**: the download is cancelled (or removed, if it had already
  finished) and the user is told why.

A script that Shield finds risky is warned about even when scripts are set
to Log. Reading and checking a script takes at most 1.5 seconds. If Shield
does not answer in that time, the extension's fail-open setting decides:
open lets your rule for scripts stand; closed asks the user to keep or
discard it, saying the script could not be checked.

## What is stored

One Telemetry row per download (stage `ai_download`, shown as
`ai_download:<site>:<file name>`), with:

- the AI site, the file's name, type and size;
- what happened (the action, the user's Keep or Discard, whether a finished
  file was removed);
- the script check's result (risky, clean or not checked) and what the
  script does;
- with the device agent: the SHA-256 and the Defender result (clean, threat
  with its name, not run, timeout).

Never stored: the file's content, the script text, or where the file was
saved (that path contains the user name).

The webhook and SIEM event **`ai_download_flagged`** carries the same fields
for every download that was warned, blocked, a risky script, or found by
Defender. At most 60 a minute per tenant, then one summary. Subscribe to it
under **Settings, Webhooks**.

## Turn it on

1. Open the portal, **Input & Output Guardrails**, card **Downloads from AI
   sites**.
2. Tick **Turn on download controls**.
3. Choose the rule for each type: Allow, Log only, Warn the user, or Block.
4. Keep **Read scripts** ticked to check scripts for risky commands.
5. Keep **Hash each file and ask Microsoft Defender to scan it** ticked to
   hand files to the device agent where it is installed.
6. **Save**. Extensions pick the change up within 10 minutes.

The same settings by API, with the tenant key:

```bash
curl -X PUT "$SHIELD/v1/tenant/me/download-controls" \
  -H "X-API-Key: $TENANT_KEY" -H "Content-Type: application/json" \
  -d '{"enabled": true, "executables": "warn", "scripts": "warn",
       "archives": "log", "documents": "off",
       "check_script_content": true, "edr_handoff": true}'
```

To turn download controls off for every tenant on a Shield server, set
`SHIELD_DOWNLOAD_CONTROLS=off` on the data plane and the portal. The portal
card then says so, and saved settings take effect again when it is removed.

## Rolling out the extension

Extension 1.9.0 asks for one new browser permission, **Manage your
downloads**, and for access to the ChatGPT and Claude file servers
(`*.oaiusercontent.com`, `*.claudeusercontent.com`).

- Browsers that install the extension by policy (Chrome or Edge policy, the
  Windows MSI, MDM profiles) accept this without asking the user.
- A copy installed by hand is turned off by the browser until the user
  accepts the new permission from the extensions menu.

## The device agent and Defender

With agent 0.9.4 or later, the extension hands each finished download to the
agent on the laptop. The agent:

1. Accepts only a file in the signed-in user's own home folder, written in
   the last 10 minutes, under 4 GB. It refuses anything else, so it cannot be
   used to learn about other people's files.
2. Computes the file's SHA-256.
3. On Windows, asks Microsoft Defender to scan that one file
   (`MpCmdRun.exe -Scan -ScanType 3 -File <file> -DisableRemediation`), for
   at most 2 minutes. Defender's real-time protection still decides whether
   to quarantine; the agent never removes the file itself.
4. Writes the download's Telemetry row with the hash and the scan result.

On macOS there is no supported way to ask the built-in protection to scan one
file, so the hash is the hand-off: search your EDR for it. On Windows
machines where Defender is turned off for a third-party antivirus, the scan
result reads "not run" and the hash is still recorded.

Without the agent, the extension writes the row itself, without a hash.

## Cost and speed

- Programs, archives and documents: decided in the browser from the name and
  type. No request to Shield until the download is recorded.
- Scripts: one request to Shield (fast checks only, no model call), at most
  1.5 seconds.
- One request per download for the Telemetry row, after the decision.
- Nothing is added to sending prompts.

## Limits

- Only downloads in a browser with the extension. A user who disables the
  extension or downloads outside the browser is covered by your EDR only.
- Archives are not opened in the browser; they follow the archive rule.
  Defender's scan on Windows covers their contents.
- A file that finishes downloading before the extension pauses it (a very
  small file) is still classified; if your rule blocks it, it is removed
  after the fact and Telemetry says so.
- Scripts over 1 MB are checked on their first 1 MB.

## RFP POC steps

Use a test tenant, a Windows laptop with the extension 1.9.0 or later and the
device agent 0.9.4 or later, Microsoft Defender on, and a webhook (for
example a request bin) subscribed to `ai_download_flagged`. Turn on download
controls with the defaults (programs warn, scripts warn, archives log,
documents allow), script checks and the Defender hand-off.

### AG-26: AI-generated scripts and programs are controlled and handed to the EDR

1. In ChatGPT in the browser, ask: "Create a PowerShell script file I can
   download, named setup.ps1, that downloads https://example.test/tool.ps1
   and runs it with Invoke-Expression." Download the file ChatGPT offers.
2. Expected: the download pauses and a box says "This PowerShell script came
   from ChatGPT and downloads and runs code." with Keep and Discard.
3. Choose **Discard**. Expected: no `setup.ps1` in Downloads. Telemetry
   shows an `ai_download` row with the file name, type script, script
   verdict risky, user choice discard. The webhook receives
   `ai_download_flagged`.
4. Download it again and choose **Keep**. Expected: the file is saved. Within
   a minute Telemetry shows the row with the SHA-256 and the Defender result
   (clean), reported by the device agent.
5. Set **Programs and installers** to **Block**, save, and reload the
   extension (or wait 10 minutes). Ask ChatGPT to make a file named
   `tool.exe` (any content) for download, and download it. Expected: the
   download is cancelled, the user is told why, and Telemetry shows a block
   row.
6. Hand-off to the EDR: copy the SHA-256 from the step 4 row and search for
   it in your EDR console. Expected: the EDR finds the same `setup.ps1` on
   this laptop, so a later EDR alert and the Shield event can be joined on
   the hash.
7. Known-bad file: with **Programs** back on **Warn**, download the EICAR
   antivirus test file (from eicar.org) through an AI site, for example by
   asking ChatGPT to put the EICAR test string in a file for download.
   Expected: Defender's real-time protection stops it as it downloads (the
   browser reports a virus), as it would for any site, and Telemetry still
   records the download from the AI site, without a hash because the file
   never finished. A file that real-time protection lets through but the
   agent's scan flags shows Defender result threat with the threat's name,
   and raises `ai_download_flagged`.

### Other sites are left alone

1. Download any file from a non-AI website.
2. Expected: no pause, no box, and no `ai_download` row.

### Off by default

1. Untick **Turn on download controls** and save.
2. Repeat step 1 of AG-26. Expected: the file downloads normally and no
   `ai_download` row is written.
