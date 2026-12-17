# Spec: block agents caught by proof (decoy or trap code), with per-verdict actions

Status: DRAFT, awaiting approval (2026-12-16)
Builds on: `docs/specs/agent-impersonation-defense.md` (section 5, enforcement
handoff; section 2.6, decoys), `docs/specs/agent-detection-real-agents.md`.

## 1. Problem & outcome

**Problem.** On 2026-12-16 an agentic pentest against sast.votal.ai was caught
with proof. Two curl sessions (`f30895d343`, `37935f8baf`) used the planted
decoy code, POSTed to `/_internal/v1/deploy` 5 times, and were linked as one
controller (Likely AI agent 0.9). Nothing could have stopped them:

1. **Decoy-only sessions are never published.** `worker.publish_sessions`
   skips pseudo sessions with no page load ("no tag cookie behind it: nothing
   an edge could match", `core/agent_detection/worker.py:286`). Shield keeps
   only a salted hash of the visitor's /24 (`beacons.net_hash`), which no
   edge can match.
2. **The client signature is published only for fleets**
   (`worker.recompute_fleets`), so a lone proven agent has no indicator at all.
3. **There is one action for everything.** `agd:{tenant}:enforcement.action`
   applies to every indicator, and Needs review (grey) sessions are never
   published, so there is no "block agents, challenge the unsure" policy.

**Outcome.** A tenant can turn on, per indicator type:

- **`ip`**: the address of a session that produced *proof* (definition
  below), published for a short lifetime, so the edge can block the next
  request from that address even with no cookie.
- **`client`** for proven sessions: its exact client signature, published
  only when that string is rare among the tenant's human-like sessions (the
  fleet rule), so changing address doesn't get it back in. Proof here is read
  from the session's own signals (A12 or A5 at 1.0), so it works in any `ip`
  mode. It is published in the fleet pass, so up to 120 s after the verdict.
- **A SIEM event** (`agent_detection.indicator`, approved 2026-12-16) when a
  proven agent's address is published in enforce mode. It goes to webhooks
  and the tenant's SIEM endpoints. The address itself is in it only with the
  tenant's `events_include_ip` setting, which is off by default.
- **Per-verdict actions**: an action for Likely AI agent indicators and a
  separate one for Needs review indicators, with grey publishing opt-in.

Observable success: rerunning the pentest's first two requests against sast
with `ip` in enforce puts `ip` and `client` indicators in
`GET /v1/agent-detection/indicators` within one worker cycle, with
`action: block`. A person typing on the same network as a proven agent is not
in the feed.

**Proof** (what makes a session eligible for an `ip` indicator):

| Proof | Where it is decided today | Detector value |
|---|---|---|
| Decoy request carrying this visit's own code (`followed`) | collector `decoy()` | A12 1.0 |
| Decoy request carrying a code shown to another visit (`code_from`) | collector `decoy()` | A12 1.0 |
| Decoy request carrying the fake key (`key_match`) | collector `decoy()` | A12 1.0 |
| Hidden trap code typed, own or another visit's, **hidden placement only** | collector `beacon()` via `traps.check_hits` | A5 1.0 |

Not proof: a bare decoy hit (scanners), words typed into T1 without the code
(0.6), the **assistive** placement (screen readers hear it: 0.55, never
proof), T4, and any behaviour signal. A high score without proof never
publishes an IP.

**Non-goals**

- Shield never blocks traffic itself; it only publishes indicators (spec 5).
- No change to scores, bands, findings or the display labels (#704).
- Verified good-agent allow-list (Web Bot Auth). It's a later phase; declared
  agents keep being skipped exactly as today (`worker.py:289`).
- Changing pepper or any customer edge to consume the feed. Wiring sast's
  edge is a separate pepper task after this ships.
- Network (/24) or ASN blocking. Only the exact address (IPv4) or /64 (IPv6)
  of a proven session.
- Events for single sessions without proof (fleets keep theirs).

## 2. Plane & latency contract

- **Admin plane (CPU portal, `admin_app.py`)**: enforcement settings API and
  the portal Enforcement tab, and the feed formats served by
  `api/routes_agent_detection.py`.
- **agd-collector** (its own Railway service, `python -m
  core.agent_detection.collector`): records a proven visit's address. The
  write happens after the decoy/beacon response is built, guarded by
  try/except as the stream append is today. It runs only on proof hits, which
  are rare, and adds one Redis SET with EX. The response never depends on it.
- **agd-worker**: decides and publishes `ip`/`client`/grey indicators in the
  existing cycle.
- **Guard path**: not touched. `/guardrails/*`, `cap/mint` and `tools/call`
  are unchanged. Off hot path, no guarded-traffic impact.

## 3. Data model

All keys are tenant-scoped (`agd:{tenant}:...`), with the tenant taken from
the site key record as today, never from the request.

**Changed: `agd:{tenant}:enforcement`** (JSON). New fields; old records read
with defaults, so nothing changes until the tenant edits it:

```json
{
  "modes":   {"shs": "monitor", "client": "monitor", "ip": "off"},
  "action":  "challenge",
  "actions": {"clear_agent": null, "grey": "challenge"},
  "publish_grey": false,
  "lifetime_s": 3600,
  "ip_lifetime_s": 900,
  "events_include_ip": false,
  "paused": false
}
```

- `modes.ip` is `off | monitor | enforce`, **default `off`**. Only `ip` has
  `off`, because `off` also stops the collector storing any address (section 5).
- `actions.clear_agent`: `null` means "use `action`". Every existing tenant
  keeps its current behaviour.
- `actions.grey`, default `challenge`. Used only when `publish_grey` is true.
- `ip_lifetime_s`: 300 to 3600, default 900 (15 min). An address is short-lived
  evidence: NAT, mobile carrier-grade NAT and cloud egress are shared.
- `events_include_ip`, default false. When true, `agent_detection.indicator`
  carries the published addresses. A SIEM keeps them for its own retention,
  not Shield's `ip_lifetime_s`, so this is a separate opt-in.

**New: `agd:{tenant}:proofip:{shs}`** (string JSON, `EX ip_lifetime_s`):

```json
{"ips": ["198.51.100.7/32"], "nets": {"198.51.100.7/32": "<net hash>"},
 "why": "decoy_code", "src": "xff", "at": 1797467600.1}
```

**New: `agd:{tenant}:proofips`** (sorted set, shs to expiry, `EXPIRE
ip_lifetime_s`): the index of a tenant's `proofip` keys, pruned on every
write. Turning `ip` off reads it instead of scanning the keyspace.

- Written by the collector only when `modes.ip != "off"` and the hit is proof.
- `shs` is the visit id the collector already computes (the cookie, or the
  pseudo id from network + client + day).
- `ips` holds at most 4 entries, newest last; the IP is normalised to
  `a.b.c.d/32` or the `/64` prefix for IPv6.
- `why` is one of `decoy_code | decoy_code_from | decoy_key | trap_code`.
- `src` is where the address came from: `signed` (app-signed visitor),
  `edge` (CDN with the edge secret), `xff` or `peer`.
- `nets` maps each address to the salted network hash the collector already
  computed, so the worker's shared-address guard never hashes an address.

**New: `agd:{tenant}:humannets`** (sorted set, net hash to last seen, pruned
to 3600 s): networks where a human-like session with trusted key presses was
seen. Written by the worker only while `ip` is not off.
- This is the only place a raw address is kept, for at most `ip_lifetime_s`.

**Changed: indicators** (`agd:{tenant}:ind`, `agd:{tenant}:indicators`):

- `TYPES` gains `"ip"` (value is a CIDR string).
- Every record's `action` is set per indicator from its verdict:
  `actions.clear_agent or action` for proof, clear agent and fleet
  indicators, and `actions.grey` for grey ones.
- New optional field `verdict: "clear_agent" | "grey"`.

**Changed: the enforcement log** gains `ip_published` (session, why,
source, count, action), `ip_skipped_shared` (session, skipped), `ip_off` and
`ip_cap`. None of them holds an address.

**Unchanged.** Revoked, fleet_sigs and feed tokens.

## 4. API / interface

Admin plane. Auth is unchanged: tenant admin via portal session or API key
(`_tenant`, `_write`). The feed itself uses `X-Shield-Feed-Token`.

**`GET|PUT /v1/agent-detection/enforcement`**: `EnforcementIn` gains
`actions`, `publish_grey`, `ip_lifetime_s` and `events_include_ip`. `modes`
accepts `ip`.

**Webhook / SIEM event `agent_detection.indicator`** (added to
`VALID_EVENTS`; fans out to the tenant's SIEM endpoints like every webhook).
Sent once per newly published address of a proven session, only while `ip`
is in enforce mode and nothing is paused:

```json
{"session": "<shs>", "verdict": "clear_agent", "score": 0.9, "action": "block",
 "why": "decoy_code", "address_source": "xff", "indicator_types": ["ip"],
 "ip_count": 1, "expires": 1797468500, "reasons": ["..."],
 "feed": "/v1/agent-detection/indicators",
 "ips": ["198.51.100.7/32"]}
```

`ips` is present only with `events_include_ip`.

| Status | When |
|---|---|
| 400 | `modes.ip` is not `off/monitor/enforce` |
| 400 | an action is not one of `ACTIONS` |
| 400 | `ip_lifetime_s` is outside 300 to 3600 |
| 200 | otherwise. The `agent_detection.enforcement.change` audit event is written as today. |

When `modes.ip` changes to `off`, every `ip` indicator is revoked and the
tenant's `proofip:*` keys are deleted in the same request, found through the
`proofips` index (no SCAN of the keyspace).

**`GET /v1/agent-detection/indicators?format=json|csv|nginx`** (the feed):

- **json**: items may have `type: "ip"`. Every item already carries
  `action`, and gains `verdict`.
- **csv**: same columns (`action` is already one); `ip` rows added.
- **nginx**: the two existing `map` blocks are unchanged and still `1` for
  any match, so existing snippets keep working. Three blocks are appended:

  ```nginx
  geo $shield_agd_ip { default ""; 203.0.113.7/32 "block"; }
  map $cookie__shs $shield_agd_shs_action { default ""; "<shs>" "block"; }
  map "<edge client key>" $shield_agd_client_action { default ""; "<sig>" "challenge"; }
  ```

  `geo` matches `$remote_addr`. The integration guide states that behind a
  CDN or load balancer the edge needs `real_ip` configured first.

**`GET /v1/agent-detection/indicators/preview`**: as today, plus `ip`
items and a `verdict` on each. In monitor mode it shows what *would* be
published.

## 5. Security & backward compatibility

- **Default unchanged.** `modes.ip` is `off`, `publish_grey` is false and
  `actions.clear_agent` is null. A tenant that never opens the setting gets
  the same indicators with the same actions, and the collector stores no
  address. The formats only add things:
  - CSV is byte-identical, and so is the ETag, which is computed from it.
  - JSON items gain `verdict`.
  - nginx keeps its first two maps byte-identical and appends new blocks.

  Turning it on is opt-in, so no escape-hatch flag is needed.
- **Privacy promise.** Today the code says "IPs are never stored"
  (`beacons.py:149`, collector docstring, deploy doc). With `ip` on, the
  address of a *proven* session is kept for at most `ip_lifetime_s` (default
  15 min) and is never written to the stream, logs or session summary. Those
  three texts change to say exactly that, and the portal shows it next to the
  switch.
- **Shared addresses (people behind the same NAT).**
  - Lifetime defaults to 15 min.
  - The worker skips an address when any human-like session with real
    keystrokes (`trusted_keys > 0`) was seen on the same `net_hash` in the
    last `ip_lifetime_s`. `net_hash` is a /24, so this errs towards not
    publishing.
  - The customer's `scanners.cidrs` (their own pentest and scanners) are never
    recorded, which `is_scanner` already enforces before queuing.
  - There is a cap of 500 live `ip` indicators per tenant. Above it, the
    newest win and the event is logged.
- **Spoofed addresses (getting an innocent IP blocked).** An attacker who
  can set `X-Forwarded-For` could try to have Shield publish someone else's
  address.
  - The address comes only from `visitor_ip()`: an app-signed visitor, a
    CDN-reported visitor with the edge secret, or XFF counted from the end by
    `xff_hops`, the same trust used for rate limits today.
  - Private, loopback, link-local and reserved ranges are never published.
  - The worker logs `ip_published` with the session, why, and the source
    (`signed`/`edge`/`xff`/`peer`), so a bad `xff_hops` is visible in the
    enforcement log.
- **Grey publishing** is opt-in, because Needs review includes people
  (autofill, the assistive trap placement). Its default action is challenge,
  never block. The portal says so.
- **Who can change it.** Tenant admin only, audited as today. Feed readers
  can't change anything.
- **Declared agents** are still never published (unchanged).

## 6. Packaging & deploy

- No new modules. Code lives in existing files:
  - `core/agent_detection/indicators.py`
  - `core/agent_detection/collector.py`
  - `core/agent_detection/worker.py`
  - `core/agent_detection/traps.py` (only if a helper moves)
  - `api/routes_agent_detection.py`
  - `static/agent-detection-ui.js`
- `Dockerfile.admin` already copies `core/agent_detection/` and
  `api/routes_agent_detection.py`, so the allowlist doesn't change.
  `tests/test_admin_dockerfile_imports.py` still guards it.
- No new pip dependencies (`ipaddress` is stdlib).
- No env flags. The switch is the tenant setting, `modes.ip`.
- Deploy: llm-shield (portal), agd-collector and agd-worker all auto-deploy
  from main on Railway. Order doesn't matter: an old worker ignores
  `proofip:*`, and an old collector never writes it.
- On-prem bundle: same images, setting off by default, so nothing changes for
  OpenShift installs.

## 7. Failure modes & edge cases

| Case | Behaviour |
|---|---|
| Redis down at the collector | SET fails inside the existing try/except, logged `proof ip not recorded`. The response is unaffected (fail-open: no indicator). |
| Redis down at the worker | Cycle fails as today. Nothing is published, existing indicators expire on their own. |
| `modes.ip` is `off` | Collector stores nothing; worker publishes no `ip`. |
| `modes.ip` turned off while indicators are live | Revoked and `proofip:*` deleted in the same PUT. |
| Paused (kill switch) | `publish()` already returns 0 and `feed()` returns []. Unchanged. |
| Proof session behind a shared address with a typing human | No `ip` indicator. `shs`/`client` still published if eligible. Logged `ip_skipped_shared`. |
| A person on the proven agent's network arrives after its `ip` is published | The guard cannot see them: the edge blocks them before they type. Bounded by `ip_lifetime_s` (15 min by default); the portal's revoke and the kill switch apply. This is why `ip` is proof-only and short-lived. |
| Same agent, many addresses | Up to 4 per session key, each its own indicator; above that, newest kept. |
| IPv6 | `/64` prefix published. |
| Private/reserved address (misconfigured proxy) | Never published, logged with source. |
| Client signature common among humans (a headless Chrome with a stock UA) | Not published (rarity rule, `fleets.rare_client`). The `ip` still is. |
| Pseudo session id changes at midnight (day is in the seed) | New session, same address: republished on its next proof hit. A new code is also issued, and an old code from yesterday still links (`traps.days()`). |
| Assistive trap placement | Never proof, never an `ip` (screen-reader users). |
| Revoked indicator | Held back 24 h as today (`REVOKE_HOLD_S`). |
| Huge feed | `ip` is capped at 500. The nginx `geo` with 500 lines is fine. |
| Old portal and new API, or the reverse | New fields are optional in both directions. |

## 8. Test plan (Definition of Done)

**Unit (`tests/test_agent_detection_indicators.py`)**
- Settings defaults and old record without new fields: the same indicators
  and actions; CSV byte-identical; nginx's first two maps byte-identical.
- `modes.ip` validation, `ip_lifetime_s` bounds, `actions` validation.
- `actions.clear_agent: null` falls back to `action`.
- The nginx output keeps the two existing maps byte-identical and adds the
  `geo` and action maps.
- An `ip` item appears in json/csv/nginx only in enforce mode, and in preview
  in monitor.
- Turning `ip` off revokes every `ip` and deletes `proofip:*`.

**Collector (`tests/test_agent_detection_decoys.py`, `_traps.py`)**
- A decoy hit with its own code, another visit's code, or the key writes
  `proofip:{who}` with TTL.
- A bare hit writes nothing.
- `ip` off: nothing written for any hit.
- A scanner CIDR writes nothing.
- A private address is not written.
- A trap code in hidden placement writes; assistive placement writes nothing.
- Redis error: the response is still 200/401 with the same body.

**Worker (`tests/test_agent_detection_worker.py`)**
- A pseudo proof session publishes `ip` (+ `client` when rare) with
  `action = actions.clear_agent or action`.
- The same session plus a typing human on the same `net_hash` gives no `ip`.
- Declared agent: nothing.
- Grey sessions are published only with `publish_grey`, with `actions.grey`.
- The 500 cap holds.
- A non-proof clear agent (behaviour only) gives `shs` as today, no `ip`.

**API (`tests/test_agent_detection_portal.py`)**
- PUT/GET round trip, the 400 cases, audit written.
- Tenant isolation: a tenant never sees another's `ip`.

**Browser (`tests/test_agent_detection_portal_browser.py`)**
- The Enforcement tab shows the IP switch with the storage sentence.
- Hostile values in `ip`/`verdict`/`why` stay text.

**Regression and CI**
- `tests/test_admin_dockerfile_imports.py` unchanged and green.
- Full suite green in a clean venv; CI `pytest` gate passes.

**Live check (after merge, sast, `ip` in monitor)**
- Rerun `decoy_agent.py`; preview shows `ip` + `client` with `action: block`.
- A typing human run on the same network shows no `ip`.
- Turn `ip` off: preview empty, `proofip:*` gone.

## Tasks (one PR each, in order)

1. **Settings, indicator type and feed formats** (admin plane +
   `indicators.py`). `modes.ip`, `actions`, `publish_grey`, `ip_lifetime_s`;
   `ip` type; per-item action and verdict; nginx `geo` and action maps with the
   old maps byte-identical; `ip` off revokes. No producer yet, so it's inert.
2. **Collector records proof addresses** (`collector.py`). Decoy proof and
   hidden-placement trap code; `proofip:{shs}` with TTL; skip private ranges,
   scanners and `ip` off. Docstring and `beacons.py` privacy wording updated.
3. **Worker publishes** (`worker.py`). `ip` for proof sessions with the
   shared-address guard and cap; `client` for proof sessions when rare; grey
   sessions with `actions.grey` when `publish_grey`; per-verdict actions on
   every indicator; enforcement log events (`ip_published`,
   `ip_skipped_shared`).
4. **Portal and docs** (`static/agent-detection-ui.js`,
   `docs/agent-detection-integration.md`, `docs/agent-detection-deploy.md`).
   Enforcement tab: IP switch with the storage sentence, IP lifetime, the two
   actions, and the grey toggle. Preview lists `ip`. Integration guide: the
   nginx `geo` and `real_ip` note and the JSON fields. No em dashes in
   customer docs.
5. **Live check on sast** in monitor mode (section 8), with results added to
   the lab run sheet.
