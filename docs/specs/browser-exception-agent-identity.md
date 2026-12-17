# Spec: a browser exception the device agent still blocks

Status: option A APPROVED 2026-12-17 and built (agent 0.16.0). Option B not chosen.

Builds on:
- `docs/specs/prompt-exception-requests.md`;
- `docs/specs/prompt-exception-always.md` (device identity, section 4);
- `docs/specs/agent-extension-one-upload-check.md` (the extension asks through the agent).

## 1. Problem & outcome

Reported 2026-12-17: "Browser request exception is still getting blocked by agent". On a laptop with the extension and the device agent (0.9.4), a prompt approved through the extension's **Request exception** is still blocked when sent.

**Root cause (confirmed by `tests/test_browser_exception_agent_gap.py`).** Two layers check one browser send, and they can use different identities.

1. **The extension.** It finds the agent only through native messaging: the host `ai.votal.device_agent` hands it the loopback port and secret (`examples/browser-extension/agent_client.js` `agentHello`).
   - **With the agent:** the extension checks, asks and is approved through the agent, as `device:{device_id}`. The proxy check of the same send then matches. This works and is tested (`tests/test_device_agent_exceptions.py`, the "extension asks through the agent" tests).
   - **Without it:** it falls back to Shield directly as `X-Agent-Key: <user>` (the policy userId or email). The approval is bound to that user.
2. **The agent's proxy** checks the same request to chatgpt.com with the laptop's device key, as `device:{device_id}`. No approval for `ana@co.com` matches `device:dev_1`, so the send is blocked. The destination is the same on both sides (`chatgpt.com`); only the identity differs.

**When the extension cannot reach the agent.** The agent registers the native host only (`votal_device_agent/installed.py`, `platform/native_messaging.py`):
- **for the extension ids in the MDM setting `ExtensionIDs`.** With none, nothing is registered (`install()` returns early). Portal kits pre-fill that field from `SHIELD_BROWSER_EXTENSION_IDS`, which is empty unless set on the server, so a kit made with the defaults registers nothing;
- **for Chrome and Edge.** Firefox is never registered, so the Firefox extension always screens directly;
- **while the agent is running.** A stopped agent also means a fallback (for 60 s at a time).

**Outcome.** On a laptop with both, an approval made in the browser covers the agent's check of the same send, and the person asks once.

**Non-goals**
- Approvals made in one browser profile applying to another laptop.
- Changing how a laptop without the extension asks (agent pages) or a browser without the agent asks (extension to Shield).

## 2. Plane & latency contract

- **Option A:** mostly the agent. Two small Shield changes, both off the guard path:
  - data plane: the device heartbeat (`POST /v1/devices/heartbeat`) stores an optional `extension` report;
  - admin plane: the Devices list shows it.

  Nothing on `/guardrails/*`, `cap/mint` or `tools/call` changes.
- **Option B (server):** data plane, `/guardrails/input` and `/guardrails/file`.
  - The new lookup runs only when a **device-key** call is already blocked and no rule matched: two HMGETs (directory keys, then rules for one more user id), cached 15 s like the rule lookup.
  - Passes, tenant keys and tenants without a directory do no new work. Budget: under 3 ms p50 added to a device-key block.

## 3. Data model

- **Option A:** one optional field in the existing per-device heartbeat record (`devices.py` seen hash): `extension: {"hosts": ["chrome", "edge", "firefox"], "last_hello_at": <server time or null>}`. The agent sends `last_hello_s_ago`, a duration, so no clock agreement is needed. Older agents send nothing and their rows are unchanged.
- **Option B:** no new keys. It reads the existing directory keys (`core/directory/store.py`, `k_keys`) and the existing standing rules and grants (`prompt_exception_rules`).

## 4. API / interface

### Option A: make the extension reach the agent (recommended first)

1. **Always register the Votal extensions.** The agent's native host allows the ids in `ExtensionIDs` plus Votal's own published ids:
   - the Chrome id `gcbcablddjeicimnfipalnckffoiihnb` (`core/dlp/rollout_kit.py` `VOTAL_EXTENSION_ID`);
   - the Edge Add-ons id, if it differs.

   An empty `ExtensionIDs` no longer means "not registered".
2. **Register for Firefox.** The manifest gets `allowed_extensions` with the add-on's gecko id. It is written to:
   - macOS: `/Library/Application Support/Mozilla/NativeMessagingHosts/ai.votal.device_agent.json`;
   - Windows: `HKLM\SOFTWARE\Mozilla\NativeMessagingHosts\ai.votal.device_agent`.

   The extension already calls `sendNativeMessage`, which Firefox supports.
3. **Say when it is broken.**
   - `votal-device-agent verify` always checks "browser extension host": the browsers registered, Votal's and MDM's ids, and when an extension last reached the agent (a local API call with the secret and an extension origin).
   - The heartbeat carries the same as `extension`. Devices shows **Extension cannot reach the agent** in the Capture column for a laptop with no browser registered.

Dropped from the draft:
- **A "both identities in the same hour" flag.** Matching a person's email to a laptop is guesswork without option B's directory lookup; "no browser registered" is the dependable signal.
- **Defaulting `SHIELD_BROWSER_EXTENSION_IDS`.** That setting also turns on force-install policies in kits, a separate decision. Registration no longer depends on it.

Agent 0.16.0. Extension: no change.

### Option B: Shield honours the extension's approval for the laptop's person (optional, after A)

On a blocked device-key check with no rule or grant for `device:{device_id}`, Shield looks up the laptop's **console user** (heartbeat `users.console`):
- It resolves that user through the tenant's **directory sync, by SID only**, never by the laptop's UPN hint, which `identity.py` says is never policy.
- If that gives an email, standing rules and grants for that email and the same destination are checked too.
- No directory, or no SID match: unchanged.

## 5. Security & backward compatibility

**Option A**
- Registering more ids only lets Votal's own extensions talk to the agent. They already need the loopback secret the host hands over.
- Firefox registration is new, on the same terms.
- Nothing changes for a laptop whose extension already reaches the agent.

**Option B**
- It widens what releases a device-key block: an approval made for `ana@co.com` now covers the laptop where the directory says Ana is signed in.
- The extension's user id is a header from managed policy, unverified, as it is today for the extension's own requests. A person who set someone else's user id in an unmanaged extension could get that person's approvals applied, but only on a laptop where the directory says that person is the console user.
- **Opt-in:** a tenant setting "Approvals in the browser also cover the laptop's agent", off by default.

## 6. Packaging & deploy

- **A:** agent 0.16.0 (kits pin it); MSI and pkg unchanged apart from the agent; tag `device-agent-v0.16.0`.
- **A:** data plane and admin plane redeploy for the Devices flag (`core/dlp/devices.py`, `static/tenant.html`). No new modules or dependencies; nothing for `Dockerfile.admin`. No env flags.
- **B:** data plane redeploy. No new modules or dependencies.

## 7. Failure modes & edge cases

| Case | Behaviour |
|---|---|
| Firefox add-on not signed (unsigned xpi) | Native messaging still works for an installed add-on with the listed gecko id. |
| An extension id typed wrong in MDM | Votal's own ids are registered anyway. |
| The agent is stopped | The extension falls back to Shield, as today; with A, Devices says so. |
| Option B: directory lookup fails | The block stands (fail closed). |
| Option B: the console user changed between the ask and the send | The current console user is used. |

## 8. Test plan (Definition of Done)

- `tests/test_browser_exception_agent_gap.py`: the strict-xfail reproduction becomes a pass under B. Under A alone it stays, documenting the direct-fallback case.
- **A:**
  - `install()` with no `ExtensionIDs` registers Votal's ids;
  - Firefox manifest paths and the `allowed_extensions` shape on macOS and Windows;
  - `verify` reports it, ok and broken;
  - only a call with the secret and an extension origin counts as a hello;
  - Shield stores the report, drops unknown browsers and bad durations, and the Devices row flags no browser;
  - Votal's ids equal `rollout_kit.VOTAL_EXTENSION_ID` and `pack_extension.GECKO_ID`.

  All in `tests/test_native_host_registration.py`.
- **B:**
  - a SID-matched console user releases;
  - a UPN-only match does not;
  - no directory does not;
  - the setting off does not;
  - a store error keeps the block;
  - passes do no lookup.
- Full suite green in a clean venv; CI `pytest`.

## Diagnose a laptop today (no code)

- **Telemetry.** A browser prompt row shows the person's email (the extension went to Shield directly) or the laptop's `device:` identity (it went through the agent).
- **On the laptop.** One of these should exist:
  - Windows: `reg query HKLM\SOFTWARE\Google\Chrome\NativeMessagingHosts\ai.votal.device_agent`;
  - macOS: `/Library/Google/Chrome/NativeMessagingHosts/ai.votal.device_agent.json`.

  If it is missing, the MDM settings have no `ExtensionIDs`.
- **Workaround.** When the agent blocks the send, it shows a desktop notification. The person asks again from 127.0.0.1:47823/blocked, and an every-time approval of that request covers the agent's check from then on.

## Tasks

1. Option A agent: always-registered Votal ids and Firefox registration, `native_host` in verify and the heartbeat; agent 0.16.0.
2. Option A portal and server: the Devices flag; `SHIELD_BROWSER_EXTENSION_IDS` default.
3. Option B (only if chosen): the directory-resolved release behind the tenant setting.
4. Docs: the runbook's exception section and the diagnosis above.
