# votal-device-agent

On-laptop DLP for prompts to AI tools, for Mac and Windows. Rules first, then
the tenant's own Shield guardrails (`/guardrails/input`, asked with the
device's key) for the typed message, redacted by the rules. The agent runs no
model and ships no Ollama (from 0.5.3). Specs: `docs/specs/device-dlp-agent.md`,
`docs/specs/device-remote-model.md`, `docs/specs/device-agent-no-local-model.md`.

The agent core is task 4; capture (the local proxy, the per-device CA, the PAC
file, the reason page and the browser extension switch) is task 5. The
installers (task 6) come next.

## What it does

| Piece | Module | Notes |
|---|---|---|
| Bundle trust | `trust.py` | Verifies the signed DLP bundle against the key MDM pinned. Expired bundles are used for `grace_s`, then the fallback rules. Never accepts an older bundle, and never lets a wound-back clock extend one. |
| Decisions | `engine.py` | Rules (the same engine as the ICAP adapter), then Shield on the rule-redacted user turn. `fail_mode` when Shield cannot answer in time, and Shield's late answer recorded. |
| Model | `model.py` | `ShieldModel`: the `/guardrails/input` client with the device key. At most 60 calls a minute, a 10-minute cache per message, a 10-minute back-off after 401 or 403. |
| Audit | `audit.py` | shield-mavlink's hash-chained log. Holds verdicts, hashes and lengths; never the prompt. |
| Sync | `sync.py` | Enroll, pull the bundle, push the audit log as `dlp` events, send heartbeats. Offline is fine. |
| Loopback API | `local_api.py` | `127.0.0.1` only. Requires the per-install secret, the loopback Host header and no web Origin. Also serves `/proxy.pac` and the reason page `/justify/{token}`. |
| Local proxy | `proxy.py`, `capture.py`, `ws.py` | mitmproxy on `127.0.0.1:47824`. Intercepts TLS for AI hosts only and tunnels everything else untouched. Reads bodies with the ICAP adapter's decoder and extractor. Redacts by rewriting the JSON, and blocks with the provider's own error shape. |
| Device CA | `ca.py` | Name-constrained to the AI hosts, so a stolen key cannot impersonate any other site. Windows (`ca_mode` device): a CA made and trusted on the laptop. macOS (`ca_mode` tenant): a 7-day intermediate, renewed daily, under the tenant root that MDM trusts. The laptop's key never leaves it. |
| Browser | `native_host.py`, `examples/browser-extension/agent_client.js` | The extension gets the port and secret over native messaging and asks the agent. It falls back to Shield when there is no agent. |
| AI inventory | `discovery.py` | Off unless the device policy sets `discovery.enabled`. Matches installed AI apps, IDE extensions, CLI agents, local model ports and MCP servers against the catalog in the bundle, and reports matches only. With `discovery.running`, also which catalog tools ran today and as which OS users, from `ps` or `tasklist`; nothing else from the process list is sent. Specs: `docs/specs/ai-discovery.md`, `docs/specs/discovery-running-mcp-graph-posture.md`. |
| Clipboard helper | `clipboard.py` | 0.8.9. Runs in each signed-in user's session (macOS LaunchAgent `ai.votal.clipboard-helper`, Windows logon Run entry `VotalClipboardHelper`), because the service cannot see a user's clipboard. Reads the clipboard only when it changed while the ChatGPT or Claude desktop app is in front, asks the service over the loopback API (`POST /v1/local/copy`), which asks Shield `/guardrails/output` with source `ai_copy`. On block it clears the clipboard (only if it still holds that copy) and says why; on warn it says why. Standard library only (ctypes). `status` shows `clipboard_helper`. Spec: `docs/specs/clipboard-copy-controls.md`. |
| Downloads from AI sites | `downloads.py`, `local_api.py` | 0.9.4 (NDML RFP AG-26, docs/specs/ai-download-controls.md). The browser extension (1.9.0) hands over each finished download from an AI site: `POST /v1/local/downloads/inspect`. The path is accepted only when it resolves (links followed) inside the signed-in user's home folder, was written in the last 10 minutes, is a file and is under 4 GB; otherwise 403/404/413 and the extension writes the row itself. Accepted downloads are answered 202 at once; one worker thread then hashes the file (streamed SHA-256), on Windows runs `MpCmdRun.exe -Scan -ScanType 3 -File <path> -DisableRemediation` (120 s at most; Defender's real-time policy still decides quarantine; third-party antivirus reads as engine `none`), and posts the download's Telemetry row (`/guardrails/output`, source `ai_download`, with the hash and scan result, never the path). macOS: hash only. |
| Uninstall notice | `installed.py` | 0.9.3 (NDML RFP AG-31). `uninstall-hooks` (run by the macOS `uninstall.sh` and the Windows MSI on removal, never on upgrade) first sends a stop heartbeat with reason `uninstall`, waiting at most about 5 s; Shield then sends `device_agent_alert` reason `uninstalled` at once, with no silence timeout needed. A failure to reach Shield never stops the uninstall. |
| GitHub Copilot hooks | `agent_hooks.py`, `agent.py`, `local_api.py` | 0.9.5 (docs/specs/copilot-agent-hooks.md task 3). When the fleet's `agent_hooks` covers `copilot`, the agent writes a `votal-shield-hooks` plugin into `hooks/copilot-marketplace` and Copilot's managed settings (`/Library/Application Support/GitHubCopilot/managed-settings.json`, `/etc/github-copilot/`, `%ProgramData%\GitHubCopilot\`), which force-enable it with `allowManagedHooksOnly`. Its hooks run the shared script with `--target copilot --event <Event>` before and after each tool call and on each prompt; the script asks `POST /v1/local/copilot/hook?event=...`, and the agent asks Shield's `/v1/shield/hooks/copilot` with the device key. Managed settings it did not write are reported as `conflict` and left alone; `off` leaves both files empty but valid. Heartbeat: `agent_hooks.copilot`. |
| Microsoft 365 Copilot | `engine.py`, `proxy.py` | 0.9.3 (NDML RFP AG-01). With the policy's `m365_copilot` switch (portal: Endpoint DLP, policy, Microsoft 365 Copilot), laptops route `substrate.office.com` to the agent and the agent reads only `/m365Copilot/` paths on it: the Copilot chat socket, whose SignalR frames carry the typed turn. Outlook mail and calendar on the same host pass untouched (decrypted on the laptop, never read or sent). Mirrors the ICAP proxy's `SHIELD_M365_COPILOT`. Off by default; stored only when on. |
| AI replies (desktop apps) | `reply_tee.py`, `proxy.py` | 0.9.2 (spec `docs/specs/ai-reply-inspection.md`, task 5). Streamed replies from AI hosts (`text/event-stream`, and the ChatGPT and Claude reply endpoints) are passed on as they arrive; before 0.9.2 the proxy held each reply until it was complete. `VOTAL_STREAM_REPLIES=off` restores the old buffering. With AI reply inspection on for the tenant (the bundle's `ai_reply`), a reply in the ChatGPT or Claude desktop app is copied aside as it streams (byte for byte unchanged, text only, at most `max_chars`) and sent to Shield's `/guardrails/output` as `ai_reply` when it ends, off the proxy's loop. Monitor only: nothing is held or changed. A flagged reply gives a desktop notification "reply from Claude flagged" (enforce mode); Shield writes the Telemetry row. Browsers are left to the extension. Counters `reply_*`. |
| Warn notices | `engine.py`, `notify.py` | 0.9.1 (AG-40). Shield's `action: "warn"` sets `warned` on the decision, with a notice ("Flagged by your company's AI data policy: ... It was sent"). The extension shows it as a banner; a prompt or upload from a desktop app (or a browser without the extension) gets a desktop notification "message to ChatGPT flagged" under every `block_notifications` setting except off. Not in monitor mode, and not twice for a prompt the extension already showed. |
| Observe mode | `observe.py`, `pac.py` | 0.9.0. Off unless the tenant turns on unknown AI discovery for the device agent (the bundle's `unknown_ai`). The PAC then sends every other https site to the proxy with `; DIRECT` after it; the proxy only tunnels those (no certificate, no body read) and counts the CONNECT host name. Common sites, addresses, local names and the tenant's exclusions are dropped on the laptop; the heartbeat carries the 500 most visited names with counts once an hour (`domains_seen`). Release gate: `loadtest/tunnel_bench.py`. Spec: `docs/specs/unknown-ai-sites.md`. |
| Posture | `posture.py` | Off unless the device policy sets `discovery.posture`. Disk encryption, firewall, OS protection, app control and antivirus, each pass, fail or unknown, at most daily. No tool output is sent; output it cannot read is unknown. |

## Run it (from a Shield checkout)

`agent.json` is written by the MDM install:

```json
{"shield_url": "https://api.guardrails.votal.ai", "tenant_id": "acme", "fleet": "sales",
 "pinned_public_key": "<64 hex, from the admin portal, copied into the MDM profile>",
 "state_dir": "/Library/Application Support/Votal/agent"}
```

Enroll with a token from the portal (Enterprise Controls, then Device DLP):

```bash
PYTHONPATH=packages/votal-device-agent python -m votal_device_agent --config agent.json enroll --token vde....
```

Run the agent:

```bash
PYTHONPATH=packages/votal-device-agent python -m votal_device_agent --config agent.json run
```

Check one prompt:

```bash
echo "my key is AKIAIOSFODNN7EXAMPLE" | PYTHONPATH=packages/votal-device-agent python -m votal_device_agent --config agent.json check --destination chatgpt.com
```

Prompts the rules do not settle go to `shield_url` with the enrolled device
key; without enrollment only the rules run.

Point the system proxy at the PAC file (MDM does this in production):
`http://127.0.0.1:47823/proxy.pac`. Trust `<state_dir>/ca/mitmproxy-ca-cert.pem`
(the installer does this in task 6).

## Releasing

1. Set the new version in `votal_device_agent/_version.py` (and
   `core/dlp/kits.py DEFAULT_AGENT_VERSION`; a test keeps them equal).
2. Merge, then tag `device-agent-v<version>` on main. The
   `device-agent-release` workflow checks that the tag matches `_version.py`,
   builds one installer per OS (it fails if Ollama is in either one),
   signs and notarizes them when the repository secrets exist, and publishes a
   GitHub Release with `SHA256SUMS`. Without the secrets it publishes an
   **unsigned pre-release**, labelled so, for pilots.
3. If the **macOS pkg** job sits queued and is then cancelled (no macOS runner
   for the repository, so nothing is published), publish the Windows
   installer alone. Run the workflow by hand from main with the same tag:

   ```bash
   gh workflow run device-agent-release.yml --ref main -f tag=device-agent-v<version> -f windows_only=true
   ```

   Every job builds the tagged commit, not main. The release is titled
   "Windows only", its notes say so, and macOS kits for that version fail until
   a later version ships the `.pkg`. Delete a half-made release before running
   it again (`gh release delete device-agent-v<version>`, keeping the tag).
5. Test the new installer on Windows before telling customers:
   [docs/device-agent-windows-test.md](../../docs/device-agent-windows-test.md)
   (works from a Mac, with no Windows laptop).

Repository secrets for signed releases:

| Secret | What |
|---|---|
| `APPLE_APP_CERT_P12`, `APPLE_INSTALLER_CERT_P12` | Developer ID Application and Installer certificates, base64 `.p12` |
| `APPLE_CERT_PASSWORD` | Their password |
| `NOTARY_KEY_ID`, `NOTARY_ISSUER`, `NOTARY_KEY_P8` | App Store Connect API key for `notarytool` |
| `WINDOWS_SIGN_CERT_PFX`, `WINDOWS_SIGN_PASSWORD` | Code-signing certificate, base64 `.pfx` |

Then set `SHIELD_APPLE_TEAM_ID` on Shield so the kits' `get-installer.sh` and
the managed login item check Votal's Apple team.
