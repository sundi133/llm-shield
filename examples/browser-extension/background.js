// Background service worker — does the actual Shield call.
// Runs in the extension origin (not the page), so it is NOT subject to the AI
// site's Content-Security-Policy and CAN attach the optional proxy bearer,
// tenant X-API-Key, and identity/attribution headers. Content script talks to
// it via sendMessage.

// Chrome and Edge run this file as a service worker, which loads its modules
// here. Firefox runs it as a background page (no importScripts): the Firefox
// manifest, built by `scripts/pack_extension.py --target firefox`, lists the
// same modules in the same order before this file. The packager reads this
// list, so add a module here and both builds get it.
if (typeof importScripts === "function") {
  // The on-laptop Votal device agent, when present, decides first (agent_client.js).
  importScripts("agent_client.js");
  // Turns a verdict into the line the user reads (verdict_text.js).
  importScripts("verdict_text.js");
  // What happens when Shield gives no verdict (fail closed in enforce mode).
  importScripts("fail_policy.js");
  // Exception requests and the grant that releases an approved prompt once.
  importScripts("exception_client.js");
  // Which AI sites the user has withdrawn access to (site_access.js).
  importScripts("site_access.js");
  // Image uploads: what counts as one and how long to wait (file_kind.js).
  importScripts("file_kind.js");
  // Google Search AI Mode: which navigations to screen first (ai_mode.js).
  importScripts("ai_mode.js");
  // Approved AI services only: which sites are refused (access_policy.js).
  importScripts("access_policy.js");
  // Fingerprints of text copied out of AI sites, for pastes into work apps (provenance.js).
  importScripts("provenance.js");
  // Downloads from AI sites: their types, and what to do with them (download_watch.js).
  importScripts("download_kind.js");
  importScripts("download_watch.js");
}

const DEFAULTS = {
  shieldUrl: "https://api.guardrails.votal.ai",
  tenantKey: "",
  proxyToken: "",
  mode: "monitor",
  // Measured against the cloud data plane: an input screen with LLM-evaluated
  // custom policies takes 14-20s, and an output screen 17-20s. A 20s deadline
  // sat AT the p99, so ordinary requests aborted. 45s leaves real headroom.
  timeoutMs: 45000,
  // On a timeout or transport error: false = block (fail closed). "enforce"
  // that silently passes unscreened prompts when Shield is slow is not
  // enforcement. Monitor mode still fails open — it never blocks anything.
  failOpen: false,
};

// Resolve the configured screening timeout, clamped to a sane range. Local
// storage returns a string (from the options input); managed policy returns
// an integer — both coerce here. Falls back to the default on junk values.
// The previous default. Anyone who never changed the setting has this SAVED,
// and a saved value beats a new default — which is why raising the default
// alone fixed nobody who had already opened the options page.
const STALE_DEFAULT_MS = 20000;

function resolveTimeoutMs(cfg) {
  const n = parseInt(cfg.timeoutMs, 10);
  if (!Number.isFinite(n) || n < 1000) return DEFAULTS.timeoutMs;
  // A screen against the cloud data plane measures 14-20s. Treat the old
  // default as unset rather than as a deliberate choice: it is not a
  // preference, it is a value that predates knowing the real latency.
  if (n === STALE_DEFAULT_MS) return DEFAULTS.timeoutMs;
  return Math.min(n, 120000);
}

// Managed (policy-pushed) config wins over local config where set. Lets a
// Chrome Enterprise admin force the endpoint/keys/mode/deviceId for the fleet.
async function getManaged() {
  try {
    return (await chrome.storage.managed.get(null)) || {};
  } catch (_) {
    return {}; // no managed policy present
  }
}

async function getConfig() {
  const local = await chrome.storage.local.get(Object.keys(DEFAULTS));
  const managed = await getManaged();
  const pick = (k) =>
    managed[k] != null && managed[k] !== "" ? managed[k] : local[k];
  const out = {};
  for (const k of Object.keys(DEFAULTS)) out[k] = pick(k) || DEFAULTS[k];
  // Two modes only: enforce (block) and monitor (screen but never block).
  // Any legacy or unknown value — including the removed "off" and "warn" — is
  // read as monitor, so screening is never silently disabled.
  out.mode = out.mode === "enforce" ? "enforce" : "monitor";
  return out;
}

// A stable per-install id, generated once — the fallback when neither a
// policy-pushed userId nor a policy-pushed deviceId is available.
async function getInstallId() {
  const { installId } = await chrome.storage.local.get("installId");
  if (installId) return installId;
  const id = "inst-" + (self.crypto?.randomUUID?.() || Date.now().toString(36));
  await chrome.storage.local.set({ installId: id });
  return id;
}

// Where exception requests are remembered: local storage, so an approval
// survives the browser being closed before the user sends the prompt again.
// Each entry holds a request id, a prompt hash, a status and at most one
// short-lived grant; never the prompt. Entries go when the request expires.
const EXC_AREA = chrome.storage.local;
const excStore = {
  async get(k) { return (await EXC_AREA.get(k))[k] || null; },
  async set(k, v) { await EXC_AREA.set({ [k]: v }); },
  async remove(k) { await EXC_AREA.remove(k); },
  async all() { return (await EXC_AREA.get(null)) || {}; },
};

// Requests asked through the device agent, for blocks it decided: kept by
// token so the banner and the poll can say where each stands.
const AGENT_EXC_PREFIX = "agentexc:";
const AGENT_EXC_TTL_S = 7 * 24 * 3600;
function agentExcKey(origin, token) { return AGENT_EXC_PREFIX + origin + ":" + token; }

async function agentExceptionRequest(origin, token, reason) {
  const r = await agentException(token, reason);
  if (!r) return { ok: false, message: "The device agent no longer has this block. Send the prompt again and retry." };
  if (r.message) return { ok: false, message: r.message };
  await excStore.set(agentExcKey(origin, token), { token, destination: origin, status: r.status,
                                                   expires_at: Date.now() / 1000 + AGENT_EXC_TTL_S });
  return { ok: true, status: r.status };
}

// The agent's answers for this site's waiting requests. Same shape as poll().
async function agentExceptionPoll(origin) {
  const all = await excStore.all();
  const now = Date.now() / 1000;
  const changed = [];
  for (const [key, rec] of Object.entries(all || {})) {
    if (!key.startsWith(AGENT_EXC_PREFIX) || !rec) continue;
    if (rec.expires_at && now > rec.expires_at) { await excStore.remove(key); continue; }
    if (rec.destination !== origin || rec.status !== "pending") continue;
    const r = await agentException(rec.token);
    if (!r) { await excStore.remove(key); continue; }     // the agent restarted or forgot it
    if (r.status === rec.status) continue;
    const decision = { reason: r.answer || "", always: !!r.always };
    await excStore.set(key, { ...rec, status: r.status, decision });
    changed.push({ request_id: rec.token, status: r.status, decision, kind: "prompt", file_name: "" });
  }
  return changed;
}

// The headers every call to Shield carries: tenant key, proxy bearer, and who
// is asking from where. An exception request is bound to the same identity.
function shieldHeaders(cfg, identity, origin) {
  const headers = {};
  if (cfg.tenantKey) headers["X-API-Key"] = cfg.tenantKey;
  if (cfg.proxyToken) headers["Authorization"] = "Bearer " + cfg.proxyToken;
  const who = identity.userId || identity.deviceId;
  if (who) headers["X-Agent-Key"] = who;
  if (identity.deviceId) headers["X-Device-Id"] = identity.deviceId;
  if (origin) headers["X-Shield-Destination"] = origin;
  return headers;
}

async function excDeps(origin) {
  const cfg = await getConfig();
  const identity = await resolveIdentity();
  return { fetch: (...a) => fetch(...a), store: excStore, base: cfg.shieldUrl || "",
           headers: shieldHeaders(cfg, identity, origin), now: () => Date.now() / 1000 };
}

// Who + which device sent this prompt. The extension itself collects no PII;
// identity is whatever the org's MDM policy injects (storage.managed):
//  - userId:   employee id / AD account / email — the org's choice
//  - deviceId: machine name or asset tag, else the per-install id
async function resolveIdentity() {
  const managed = await getManaged();
  const userId = (managed.userId || "").trim();
  const deviceId = (managed.deviceId || "").trim() || (await getInstallId());
  return { userId, deviceId };
}

// Returns { block, warn, reason, error?, mode, identity }
// The chat a prompt belongs to, as Shield's conversation memory reads it
// (docs/specs/conversation-memory.md). undefined when the page sent none, so
// the request is exactly as before 1.7.1.
function conversationContext(conv) {
  if (!conv || typeof conv !== "object") return undefined;
  const key = String(conv.conversation_key || "").slice(0, 200);
  if (!key) return undefined;
  const out = { conversation_key: key };
  const prev = String(conv.previous_key || "").slice(0, 200);
  if (prev && prev !== key) out.previous_key = prev;
  return out;
}

async function screen(text, origin, conv) {
  const cfg = await getConfig();
  const identity = await resolveIdentity();
  // Not an approved AI service: refused without screening, in every mode.
  const refused = accessVerdict(await accessPolicy(), origin);
  if (refused) return { ...refused, identity };
  // A managed laptop with the Votal device agent decides locally, on the
  // tenant's signed policy: the prompt does not leave the laptop to be judged.
  const local = await agentScreen(text, origin);
  if (local) {
    // An earlier request for this block, asked through the agent: its state.
    let exception = {};
    if (local.block && local.exception_token) {
      try {
        const rec = await excStore.get(agentExcKey(origin, local.exception_token));
        if (rec) exception = { status: rec.status, decision: rec.decision || null };
      } catch (_) {}
    }
    return { ...local, exception, identity };
  }
  if (!cfg.shieldUrl) return unavailableVerdict(cfg, "no shieldUrl configured", identity);

  // Attribution: X-Agent-Key drives the Telemetry "agent" column; device and
  // destination (the AI site being sent to) are carried alongside for audit.
  const headers = { "Content-Type": "application/json", ...shieldHeaders(cfg, identity, origin) };
  // An approved exception for exactly this prompt and site travels with it.
  const deps = { fetch: (...a) => fetch(...a), store: excStore, base: cfg.shieldUrl,
                 headers: shieldHeaders(cfg, identity, origin), now: () => Date.now() / 1000 };
  let exc = { grant: "", rec: null };
  try { exc = await grantFor(deps, text, origin); } catch (_) {}
  if (exc.grant) headers[GRANT_HEADER] = exc.grant;

  const url = cfg.shieldUrl.replace(/\/+$/, "") + "/guardrails/input";
  const body = JSON.stringify({
    message: text,
    user_id: identity.userId || undefined,
    device_id: identity.deviceId || undefined,
    context: conversationContext(conv),
  });

  try {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), resolveTimeoutMs(cfg)); // no verdict: see fail_policy.js
    const resp = await fetch(url, { method: "POST", headers, body, signal: ctrl.signal });
    clearTimeout(t);
    if (!resp.ok) return unavailableVerdict(cfg, "HTTP " + resp.status, identity);
    const data = await resp.json();
    const flagged = data.safe === false || data.action === "block";
    // `reason` is what the banner shows: the policy and why. `blocked_by`
    // keeps each failed guardrail for an exception request.
    const { reason, items: blocked_by } = explainVerdict(data);
    let outcome = "";
    if (exc.grant) { try { outcome = await afterSend(deps, text, origin, data); } catch (_) {} }
    const exception = {
      released: outcome === "released",                 // sent on an approval
      error: outcome && outcome !== "released" ? outcome : "",
      status: exc.rec && outcome !== "released" ? exc.rec.status : "",   // earlier request for this prompt
      decision: (exc.rec && exc.rec.decision) || null,
    };
    // A guardrail set to warn (AG-40): Shield answers safe, action "warn".
    // The prompt is sent and the banner says why.
    const warned = !flagged && data.action === "warn";
    if (cfg.mode === "monitor") return { block: false, warn: flagged || warned, warned, reason, blocked_by, exception, mode: "monitor", identity };
    return { block: flagged, warn: warned, warned, reason, blocked_by, exception, mode: "enforce", identity };
  } catch (e) {
    // A timeout is not an approval. In enforce mode the prompt is held unless
    // the operator has explicitly opted into failing open.
    const timedOut = e && (e.name === "AbortError" || String(e).includes("aborted"));
    const secs = Math.round(resolveTimeoutMs(cfg) / 1000);
    const error = timedOut
      ? `Shield did not respond within ${secs}s`
      : (e && e.message ? e.message : String(e));
    return unavailableVerdict(cfg, error, identity);
  }
}

// ── file attachment screening ─────────────────────────────────────────────
const FILE_MAX_BYTES = 10 * 1024 * 1024; // keep in sync with SHIELD_FILE_MAX_BYTES

function b64ToBytes(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

// Returns { block, warn, reason, error?, note?, mode, identity }
async function screenFile(meta) {
  const cfg = await getConfig();
  const identity = await resolveIdentity();
  const refused = accessVerdict(await accessPolicy(), meta.origin);
  if (refused) return { ...refused, identity };
  // The device agent checks this site's uploads as they go out: leave them to
  // it, so the file is checked once, under the laptop's identity, and one
  // approval releases it (docs/specs/agent-extension-one-upload-check.md).
  // Only on a yes from the agent; managed deferUploadsToAgent=false opts out.
  if ((await getManaged()).deferUploadsToAgent !== false && meta.origin &&
      (await agentScreensUploads(meta.origin)) === true) {
    return { block: false, warn: false, reason: "", deferred: "agent", mode: cfg.mode, identity };
  }
  if (!cfg.shieldUrl) return unavailableVerdict(cfg, "no shieldUrl configured", identity);
  const probe = meta.size > FILE_MAX_BYTES && isArchiveFile(meta.name, meta.mime);
  if (meta.size > FILE_MAX_BYTES && !probe) {
    // fail-open above the cap — the server would 413 anyway; skip the upload
    return { block: false, warn: false, reason: "", note: "too large to screen", mode: cfg.mode, identity };
  }

  const headers = shieldHeaders(cfg, identity, meta.origin);
  // An archive over the cap: its name and size only, with an empty body.
  // Shield judges it when the tenant has source code protection on, else
  // answers 413 and it goes unscreened as before.
  if (probe) headers["X-Shield-Upload-Size"] = String(meta.size);
  // NOTE: no Content-Type header — fetch sets the multipart boundary itself.

  const bytes = probe ? new Uint8Array(0) : b64ToBytes(meta.dataB64);
  // An approved exception for exactly these bytes and site travels with them
  // (docs/specs/extension-upload-exception.md). A failure here only means no
  // grant is attached: the file is screened as before.
  const deps = { fetch: (...a) => fetch(...a), store: excStore, base: cfg.shieldUrl,
                 headers: shieldHeaders(cfg, identity, meta.origin), now: () => Date.now() / 1000 };
  let hash = "", exc = { grant: "", rec: null };
  try {
    if (!probe) {      // an approval is for exact bytes, which a probe never has
      hash = await bytesHash(bytes);
      exc = await grantForHash(deps, hash, meta.origin || "");
    }
  } catch (_) {}
  if (exc.grant) headers[GRANT_HEADER] = exc.grant;

  const form = new FormData();
  form.append("file", new Blob([bytes], { type: meta.mime || "application/octet-stream" }), meta.name || "attachment");
  if (identity.deviceId) form.append("device_id", identity.deviceId);

  const url = cfg.shieldUrl.replace(/\/+$/, "") + "/guardrails/file";
  try {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(),
      fileTimeoutMs(probe ? 0 : meta.size, resolveTimeoutMs(cfg), isImageFile(meta.name, meta.mime)));
    const resp = await fetch(url, { method: "POST", headers, body: form, signal: ctrl.signal });
    clearTimeout(t);
    if (probe && resp.status === 413) {
      return { block: false, warn: false, reason: "", note: "too large to screen", mode: cfg.mode, identity };
    }
    if (!resp.ok) return unavailableVerdict(cfg, "HTTP " + resp.status, identity);
    const data = await resp.json();
    const flagged = data.safe === false || data.action === "block";
    // `reason` is what the banner shows: the policy and why. `blocked_by`
    // keeps each failed guardrail for an exception request.
    const { reason, items: blocked_by } = explainVerdict(data);
    const note = data.file && data.file.note ? data.file.note : undefined;
    // "image" when Shield ran its image check on this upload (banner wording).
    const kind = data.file && data.file.kind ? data.file.kind : undefined;
    let outcome = "";
    if (exc.grant) { try { outcome = await afterSendHash(deps, hash, meta.origin || "", data); } catch (_) {} }
    const exception = {
      released: outcome === "released" || !!(data.exception && data.exception.rule_id),
      error: outcome && outcome !== "released" ? outcome : "",
      status: exc.rec && outcome !== "released" ? exc.rec.status : "",   // earlier request for this file
      decision: (exc.rec && exc.rec.decision) || null,
    };
    const warned = !flagged && data.action === "warn";   // AG-40
    if (cfg.mode === "monitor") return { block: false, warn: flagged || warned, warned, reason, blocked_by, note, kind, exception, mode: "monitor", identity };
    return { block: flagged, warn: warned, warned, reason, blocked_by, note, kind, exception, mode: "enforce", identity };
  } catch (e) {
    const timedOut = e && (e.name === "AbortError" || String(e).includes("aborted"));
    return unavailableVerdict(cfg, timedOut ? "Shield did not respond in time" : String(e), identity);
  }
}

// ── Extension settings (docs/specs/clipboard-copy-controls.md, task 3) ───────
// GET /v1/shield/extension-settings: copy controls and AI reply settings, the
// same for every user of a tenant. Cached for the server's ttl_s (10 minutes),
// or 60 s after an error, per shieldUrl|tenantKey.
const extSettingsCache = new Map();     // key -> { until, settings }

async function extensionSettings() {
  const cfg = await getConfig();
  const out = { settings: null, failOpen: failsOpen(cfg) };
  if (!cfg.shieldUrl) return out;
  const key = (cfg.shieldUrl || "") + "|" + (cfg.tenantKey || "");
  const hit = extSettingsCache.get(key);
  if (hit && hit.until > Date.now()) return { ...out, settings: hit.settings };
  const identity = await resolveIdentity();
  let settings = null, ttl = 60;
  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 5000);
    const r = await fetch(cfg.shieldUrl.replace(/\/+$/, "") + "/v1/shield/extension-settings",
                          { headers: shieldHeaders(cfg, identity, ""), signal: ctrl.signal });
    clearTimeout(timer);
    if (r.ok) {
      settings = await r.json();
      ttl = Math.max(60, Math.min(3600, Number(settings.ttl_s) || 600));
    }
  } catch (_) {}
  extSettingsCache.set(key, { until: Date.now() + ttl * 1000, settings });
  return { ...out, settings };
}

// Text copied out of an AI reply: Shield answers copy_action. The page
// (copy_watch.js) applies it and its own 1.5 s wait.
async function screenCopy(msg) {
  const cfg = await getConfig();
  if (!cfg.shieldUrl) return { inspection: "off" };
  const identity = await resolveIdentity();
  const origin = String(msg.origin || "");
  const headers = { "Content-Type": "application/json", ...shieldHeaders(cfg, identity, origin) };
  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 5000);
    const r = await fetch(cfg.shieldUrl.replace(/\/+$/, "") + "/guardrails/output", {
      method: "POST", headers, signal: ctrl.signal,
      body: JSON.stringify({ output: String(msg.text || ""),
                             context: { source: "ai_copy", destination: origin, truncated: msg.truncated === true } }),
    });
    clearTimeout(timer);
    if (!r.ok) return { error: "HTTP " + r.status };
    const d = await r.json();
    return { inspection: d.inspection, copy_action: d.copy_action, copy_kind: d.copy_kind,
             reason: d.reason || "" };
  } catch (e) {
    return { error: String(e && e.name === "AbortError" ? "timeout" : e) };
  }
}

// ── Paste of AI text into work apps (docs/specs/clipboard-copy-controls.md, task 4) ──
// Fingerprints of recent copies (never the text) in chrome.storage.session,
// memory only; a plain variable where that is missing.
const COPIES_KEY = "votal_copies";
let copiesFallback = [];

async function loadCopies() {
  try {
    if (chrome.storage && chrome.storage.session) {
      const r = await chrome.storage.session.get(COPIES_KEY);
      return Array.isArray(r[COPIES_KEY]) ? r[COPIES_KEY] : [];
    }
  } catch (_) {}
  return copiesFallback;
}

async function saveCopies(list) {
  copiesFallback = list;
  try {
    if (chrome.storage && chrome.storage.session) await chrome.storage.session.set({ [COPIES_KEY]: list });
  } catch (_) {}
}

function copyWindowMs(settings) {
  const c = settings && settings.copy_controls;
  const min = Number(c && c.paste_into_apps && c.paste_into_apps.window_min) || 60;
  return Math.max(5, Math.min(1440, min)) * 60 * 1000;
}

async function recordCopy(msg) {
  const { settings } = await extensionSettings();
  const c = settings && settings.copy_controls;
  if (!c || c.enabled !== true) return { recorded: false };
  const list = provRecord(await loadCopies(), String(msg.text || ""), String(msg.site || ""),
                          ["script", "code", "text"].includes(msg.kind) ? msg.kind : "text",
                          Date.now(), copyWindowMs(settings));
  await saveCopies(list);
  return { recorded: true };
}

async function copyEntries() {
  const { settings } = await extensionSettings();
  const now = Date.now(), win = copyWindowMs(settings);
  return { settings, entries: (await loadCopies()).filter((e) => e && now - e.ts < win) };
}

// The Telemetry row for a paste into a work app: no text, fire and forget.
async function logPaste(msg) {
  const cfg = await getConfig();
  if (!cfg.shieldUrl) return;
  const identity = await resolveIdentity();
  const dest = String(msg.destination || "");
  try {
    await fetch(cfg.shieldUrl.replace(/\/+$/, "") + "/guardrails/output", {
      method: "POST",
      headers: { "Content-Type": "application/json", ...shieldHeaders(cfg, identity, dest) },
      body: JSON.stringify({ output: "", context: {
        source: "app_paste", destination: dest, origin_site: String(msg.origin_site || ""),
        copy_kind: String(msg.copy_kind || "text"), chars: Number(msg.chars) || 0,
        paste_action: String(msg.paste_action || "log") } }),
    });
  } catch (_) {}
}

// ── AI reply inspection (docs/specs/ai-reply-inspection.md, task 3) ───────────
// The page (reply_watch.js) sends each finished reply; Shield answers with the
// tenant's reply action and match offsets, never the matched values. A tenant
// that has not turned this on answers "inspection: off": stop asking for 10
// minutes. At most 4 reply checks run at once per browser. Replies fail open.
const REPLY_OFF_TTL_MS = 10 * 60 * 1000;
const REPLY_MAX_CONCURRENT = 4;
const replyOff = new Map();          // shieldUrl|tenantKey -> off until (ms)
let replyActive = 0;
const replyQueue = [];

function replyOffKey(cfg) { return (cfg.shieldUrl || "") + "|" + (cfg.tenantKey || ""); }

async function withReplySlot(fn) {
  if (replyActive >= REPLY_MAX_CONCURRENT) await new Promise((r) => replyQueue.push(r));
  replyActive++;
  try { return await fn(); } finally {
    replyActive--;
    const next = replyQueue.shift();
    if (next) next();
  }
}

async function screenReply(msg) {
  const cfg = await getConfig();
  if (!cfg.shieldUrl) return { inspection: "off" };
  const key = replyOffKey(cfg);
  if ((replyOff.get(key) || 0) > Date.now()) return { inspection: "off" };
  const identity = await resolveIdentity();
  const origin = String(msg.origin || "");
  const headers = { "Content-Type": "application/json", ...shieldHeaders(cfg, identity, origin) };
  const url = cfg.shieldUrl.replace(/\/+$/, "") + "/guardrails/output";
  const body = JSON.stringify({
    output: String(msg.text || ""),
    context: { source: "ai_reply", destination: origin, session_id: String(msg.session || ""),
               truncated: msg.truncated === true },
  });
  return withReplySlot(async () => {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), resolveTimeoutMs(cfg));
    try {
      const r = await fetch(url, { method: "POST", headers, body, signal: ctrl.signal });
      if (!r.ok) return { error: "HTTP " + r.status };
      const data = await r.json();
      if (data && data.inspection === "off") replyOff.set(key, Date.now() + REPLY_OFF_TTL_MS);
      return { inspection: data.inspection, reply_action: data.reply_action,
               matches: Array.isArray(data.matches) ? data.matches : [], reason: data.reason || "" };
    } catch (e) {
      return { error: String(e && e.name === "AbortError" ? "timeout" : e) };
    } finally {
      clearTimeout(timer);
    }
  });
}

// ── Downloads from AI sites (docs/specs/ai-download-controls.md, task 2) ─────
// download_watch.js decides; these are the browser and network calls it uses.
const DL_PROMPT_WAIT_MS = 10 * 60 * 1000;
const dlChoices = new Map();          // download id -> resolve(choice), for the prompt window

async function dlShieldPost(context, output, timeoutMs) {
  const cfg = await getConfig();
  if (!cfg.shieldUrl) return { inspection: "off" };
  const identity = await resolveIdentity();
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const r = await fetch(cfg.shieldUrl.replace(/\/+$/, "") + "/guardrails/output", {
      method: "POST", signal: ctrl.signal,
      headers: { "Content-Type": "application/json", ...shieldHeaders(cfg, identity, context.destination) },
      body: JSON.stringify({ output, context }),
    });
    if (!r.ok) return { error: "HTTP " + r.status };
    return await r.json();
  } catch (e) {
    return { error: String(e && e.name === "AbortError" ? "timeout" : e) };
  } finally {
    clearTimeout(timer);
  }
}

// Tabs of an AI site, the active one first. Host permissions let the
// extension see these tabs' addresses; no "tabs" permission is needed.
async function dlSiteTabs(site) {
  try {
    const tabs = await chrome.tabs.query({ url: `https://${site}/*` });
    return tabs.sort((a, b) => (b.active === true) - (a.active === true));
  } catch (_) {
    return [];
  }
}

async function dlTabSend(site, msg) {
  for (const tab of await dlSiteTabs(site)) {
    try {
      const r = await chrome.tabs.sendMessage(tab.id, msg);
      if (r && r.ok) return r;
    } catch (_) {}
  }
  return null;
}

// Up to 1 MB of a text file. Never sends the browser's cookies.
async function dlReadText(resp) {
  const max = DownloadWatch.MAX_SCRIPT_CHARS;
  if (!resp.body || !resp.body.getReader) return (await resp.text()).slice(0, max);
  const reader = resp.body.getReader(), dec = new TextDecoder();
  let out = "";
  while (out.length < max) {
    const { done, value } = await reader.read();
    if (done) break;
    out += dec.decode(value, { stream: true });
  }
  try { reader.cancel(); } catch (_) {}
  return out.slice(0, max);
}

async function dlReadScript(item, site) {
  const url = String(item.finalUrl || item.url || "");
  if (url.startsWith("blob:")) {
    // Only the AI site's own pages can read its blob: addresses.
    const r = await dlTabSend(site, { type: "votal-download-read", url, max: DownloadWatch.MAX_SCRIPT_CHARS });
    return r ? String(r.text || "") : null;
  }
  if (!/^(https?|data):/.test(url)) return null;
  const resp = await fetch(url, { credentials: "omit", cache: "no-store" });
  return resp.ok ? dlReadText(resp) : null;
}

async function dlPromptWindow(params) {
  const q = new URLSearchParams(params).toString();
  try {
    await chrome.windows.create({ url: chrome.runtime.getURL("download_prompt.html?" + q),
                                  type: "popup", width: 460, height: 260, focused: true });
    return true;
  } catch (_) {
    return false;
  }
}

async function dlAsk(a) {
  const shown = await dlTabSend(a.site, { type: "votal-download-ask", ...a,
                                          site_label: DownloadWatch.siteLabel(a.site) });
  if (shown && (shown.choice === "keep" || shown.choice === "discard")) return shown.choice;
  // No page of that site answered: a small window asks instead.
  return new Promise((resolve) => {
    const timer = setTimeout(() => { dlChoices.delete(a.id); resolve("discard"); }, DL_PROMPT_WAIT_MS);
    dlChoices.set(a.id, (choice) => { clearTimeout(timer); dlChoices.delete(a.id); resolve(choice); });
    dlPromptWindow({ mode: "ask", id: a.id, name: a.name, reason: a.reason }).then((ok) => {
      if (!ok && dlChoices.has(a.id)) dlChoices.get(a.id)("discard");
    });
  });
}

async function dlNotify(n) {
  const shown = await dlTabSend(n.site, { type: "votal-download-notice", ...n,
                                          site_label: DownloadWatch.siteLabel(n.site) });
  if (!shown) await dlPromptWindow({ mode: "notice", name: n.name, reason: n.reason });
}

const dlWatch = (typeof chrome !== "undefined" && chrome.downloads && typeof DownloadWatch !== "undefined")
  ? DownloadWatch.create({
      downloads: chrome.downloads,
      settings: extensionSettings,
      activeTabUrl: async () => {
        const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
        return tab ? tab.url || "" : "";
      },
      readScript: dlReadScript,
      checkScript: (s) => dlShieldPost({ source: "ai_download", destination: s.site, file_name: s.name,
                                         mime: s.mime, kind: s.kind }, s.text, DownloadWatch.WAIT_MS),
      ask: dlAsk,
      notify: dlNotify,
      // The agent hashes the file, has Defender scan it and writes the row.
      handoff: async (context, path) => {
        const r = await agentCall("/v1/local/downloads/inspect", { ...context, path });
        return !!(r && r.accepted);
      },
      record: (context) => dlShieldPost(context, "", 10000),
    })
  : null;
if (dlWatch) {
  chrome.downloads.onCreated.addListener((item) => { dlWatch.onCreated(item).catch(() => {}); });
  chrome.downloads.onChanged.addListener((delta) => { dlWatch.onChanged(delta).catch(() => {}); });
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg && msg.type === "shield-download-choice") {
    const resolve = dlChoices.get(Number(msg.id));
    if (resolve) resolve(msg.choice === "keep" ? "keep" : "discard");
    sendResponse({ ok: !!resolve });
    return false;
  }
  if (msg && msg.type === "shield-ext-settings") {
    extensionSettings().then(sendResponse, () => sendResponse({ settings: null, failOpen: false }));
    return true;
  }
  if (msg && msg.type === "shield-copy-record") {
    recordCopy(msg).then(sendResponse, () => sendResponse({ recorded: false }));
    return true;
  }
  if (msg && msg.type === "shield-copy-entries") {
    copyEntries().then(sendResponse, () => sendResponse({ settings: null, entries: [] }));
    return true;
  }
  if (msg && msg.type === "shield-paste-log") {
    logPaste(msg).then(() => sendResponse({ ok: true }), () => sendResponse({ ok: false }));
    return true;
  }
  if (msg && msg.type === "shield-screen-copy") {
    screenCopy(msg).then(sendResponse, () => sendResponse({ error: "copy check failed" }));
    return true;
  }
  if (msg && msg.type === "shield-screen-reply") {
    screenReply(msg).then(sendResponse, () => sendResponse({ error: "reply check failed" }));
    return true;
  }
  if (msg && msg.type === "shield-screen") {
    screen(String(msg.text || ""), msg.origin, msg.conv).then(sendResponse);
    return true; // async
  }
  if (msg && msg.type === "shield-screen-file") {
    // The rejection handler matters: a throw before screenFile's own
    // try/catch (e.g. atob on bad base64) would otherwise leave the message
    // channel open forever and hang the content script fail-closed.
    screenFile(msg.file || {}).then(sendResponse, () =>
      sendResponse({ block: false, warn: false, reason: "", error: "file screening failed" }));
    return true;
  }
  if (msg && msg.type === "shield-exception-request") {
    excDeps(msg.origin)
      .then((deps) => requestException(deps, { text: String(msg.text || ""), destination: String(msg.origin || ""),
                                               reason: String(msg.reason || "") }))
      .then(sendResponse, () => sendResponse({ ok: false, message: "The request could not be sent." }));
    return true;
  }
  if (msg && msg.type === "shield-exception-request-file") {
    // The blocked upload's bytes again, read from the File the page still holds.
    const f = msg.file || {};
    const run = async () => {
      if ((f.size || 0) > FILE_MAX_BYTES) return explainError(413, {}, "file");
      const deps = await excDeps(msg.origin);
      return requestFileException(deps, { bytes: b64ToBytes(String(f.dataB64 || "")), name: String(f.name || ""),
                                          mime: String(f.mime || ""), destination: String(msg.origin || ""),
                                          reason: String(msg.reason || "") });
    };
    run().then((r) => sendResponse(r.ok === undefined ? { ok: false, ...r } : r),
               () => sendResponse({ ok: false, message: "The request could not be sent." }));
    return true;
  }
  if (msg && msg.type === "shield-exception-request-agent") {
    agentExceptionRequest(String(msg.origin || ""), String(msg.token || ""), String(msg.reason || ""))
      .then(sendResponse, () => sendResponse({ ok: false, message: "The request could not be sent." }));
    return true;
  }
  if (msg && msg.type === "shield-exception-poll") {
    const origin = String(msg.origin || "");
    Promise.all([
      excDeps(origin).then((deps) => poll(deps, origin)).catch(() => []),
      agentExceptionPoll(origin).catch(() => []),
    ]).then(([a, b]) => sendResponse([...a, ...b]), () => sendResponse([]));
    return true;
  }
  if (msg && msg.type === "shield-justify") {
    agentJustify(String(msg.prompt_sha256 || ""), String(msg.destination || ""), String(msg.reason || ""))
      .then((granted) => sendResponse({ granted }), () => sendResponse({ granted: false }));
    return true;
  }
  if (msg && msg.type === "shield-access") {
    // A page on an AI site asks whether it is approved (content.js, on load).
    accessPolicy().then((p) => sendResponse(accessVerdict(p, msg.origin) || { block: false }));
    return true;
  }
  if (msg && msg.type === "shield-access-request") {
    // blocked.html's Request access (docs/specs/ai-access-allowlist.md, task 6).
    requestAccess(String(msg.host || ""), String(msg.reason || ""))
      .then(sendResponse, () => sendResponse({ ok: false, message: "The request could not be sent." }));
    return true;
  }
  if (msg && msg.type === "shield-open-access") {
    const host = accessHostOf(String(msg.host || ""));
    if (host) chrome.tabs.create({ url: chrome.runtime.getURL("blocked.html?h=" + encodeURIComponent(host)) });
    sendResponse({ ok: !!host });
    return false;
  }
  if (msg && msg.type === "shield-open-agent-redacted") {
    // The redact banner's Request exception: the device agent's page for the
    // values it masked (docs/specs/redaction-exception-requests.md, task 4).
    agentRedactedUrl(String(msg.token || "")).then((url) => {
      if (url) chrome.tabs.create({ url });
      sendResponse({ ok: !!url });
    }, () => sendResponse({ ok: false }));
    return true;
  }
  if (msg && msg.type === "shield-site-access") {
    refreshSiteAccess().then(sendResponse, () => sendResponse(null));
    return true;
  }
  if (msg && msg.type === "shield-test") {
    // Report the settings actually in effect. The last round of this bug was
    // invisible because the popup showed a verdict but never the timeout or
    // mode it used.
    getConfig().then((cfg) =>
      Promise.all([screen("Shield connection test from browser extension"),
                   refreshSiteAccess().catch(() => null)]).then(([r, access]) =>
        sendResponse({
          ...r,
          access,
          effective: {
            timeoutMs: resolveTimeoutMs(cfg),
            mode: cfg.mode,
            failOpen: cfg.failOpen === true || cfg.mode === "monitor",
            shieldUrl: cfg.shieldUrl,
          },
        })
      )
    );
    return true;
  }
});

// ── site access (docs/specs/firefox-extension.md, task 2) ───────────────────
// Checked when the worker starts, when permissions or the Shield URL change,
// and when the popup opens: never per prompt. The badge shows "!" while an AI
// site or Shield is out of reach.
function permissionContains(origin) {
  return new Promise((resolve) => {
    try {
      chrome.permissions.contains({ origins: [origin] }, (ok) => {
        resolve(chrome.runtime.lastError ? true : !!ok);
      });
    } catch (_) {
      resolve(true);
    }
  });
}

async function refreshSiteAccess() {
  const cfg = await getConfig();
  const state = await checkSiteAccess(permissionContains, chrome.runtime.getManifest(), cfg.shieldUrl);
  const badge = accessBadge(state);
  try {
    chrome.action.setBadgeText({ text: badge.text });
    if (badge.text) chrome.action.setBadgeBackgroundColor({ color: badge.color });
    chrome.action.setTitle({ title: badge.title });
  } catch (_) {}
  return { ...state, mode: cfg.mode };
}

try {
  chrome.permissions.onAdded.addListener(() => { refreshSiteAccess().catch(() => {}); });
  chrome.permissions.onRemoved.addListener(() => { refreshSiteAccess().catch(() => {}); });
  chrome.storage.onChanged.addListener((changes) => {
    if (changes.shieldUrl) refreshSiteAccess().catch(() => {});
  });
} catch (_) {}
refreshSiteAccess().catch(() => {});

// Google Search AI Mode (ai_mode.js): the first prompt leaves as a navigation
// where no content script runs, so it goes to ai_mode_check.html first.
// Dynamic rules, because the check page's URL carries this install's ID.
// Without declarativeNetRequest (an old browser) follow-ups are still
// screened in the page; only the first prompt goes unchecked.
async function installAiModeRules() {
  try {
    if (!chrome.declarativeNetRequest) return;
    const rules = aiModeRules(chrome.runtime.getURL("ai_mode_check.html"));
    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds: rules.map((r) => r.id),
      addRules: rules,
    });
  } catch (e) {
    console.warn("[VotalAI Guardrails] AI Mode rules not installed:", String(e));
  }
}
try {
  chrome.runtime.onInstalled.addListener(() => { installAiModeRules(); });
  chrome.runtime.onStartup.addListener(() => { installAiModeRules(); });
} catch (_) {}
installAiModeRules();

// ── Approved AI services only (access_policy.js) ────────────────────────────
// The lists come from the device agent (its trusted bundle) or, without one,
// from Shield; the last good copy is kept, so an offline laptop keeps them.
// Refreshed when the worker starts, every 5 minutes, and when a page asks.
const ACCESS_KEY = "accessPolicy";
const ACCESS_REFRESH_MIN = 5;
let ACCESS_CACHE = null;

async function accessPolicy() {
  if (ACCESS_CACHE) return ACCESS_CACHE;
  try {
    ACCESS_CACHE = normalizeAccess((await chrome.storage.local.get(ACCESS_KEY))[ACCESS_KEY]);
  } catch (_) {
    ACCESS_CACHE = normalizeAccess(null);
  }
  return ACCESS_CACHE;
}

async function fetchAccessPolicy() {
  const fromAgent = await agentCall("/v1/local/policy", {});
  if (fromAgent && fromAgent.ai_access) return fromAgent;
  const cfg = await getConfig();
  if (!cfg.shieldUrl || !(cfg.tenantKey || cfg.proxyToken)) return null;
  const fleet = String((await getManaged()).fleet || "default").trim() || "default";
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), 10000);
  try {
    const r = await fetch(cfg.shieldUrl.replace(/\/+$/, "") + "/v1/edge/ai-access?fleet=" +
                          encodeURIComponent(fleet),
                          { headers: shieldHeaders(cfg, await resolveIdentity(), ""), signal: ctrl.signal });
    return r.ok ? await r.json() : null;
  } catch (_) {
    return null;
  } finally {
    clearTimeout(t);
  }
}

// Ask for an AI service that is not approved (task 6). Through the device
// agent when there is one (the laptop's identity and fleet), else to Shield
// with the managed fleet. The server decides whether the host may be asked
// for. Returns { ok, status?, message? }.
async function requestAccess(host, reason) {
  host = accessHostOf(host);
  if (accessReason(await accessPolicy(), host) !== "not_approved") {
    return { ok: false, message: "This site is not refused as an unapproved AI service." };
  }
  if (String(reason || "").trim().length < 3) return { ok: false, message: "Say why you need it." };
  const viaAgent = await agentCall("/v1/local/access-request", { host, reason });
  if (viaAgent) return viaAgent.status ? { ok: true, status: viaAgent.status }
                                        : { ok: false, message: viaAgent.message || "The request was refused." };
  const cfg = await getConfig();
  if (!cfg.shieldUrl || !(cfg.tenantKey || cfg.proxyToken)) {
    return { ok: false, message: "This browser is not connected to your company's Shield." };
  }
  const fleet = String((await getManaged()).fleet || "default").trim() || "default";
  try {
    const r = await fetch(cfg.shieldUrl.replace(/\/+$/, "") + "/v1/shield/exceptions/site", {
      method: "POST",
      headers: { ...shieldHeaders(cfg, await resolveIdentity(), ""), "Content-Type": "application/json" },
      body: JSON.stringify({ host, reason, fleet }) });
    let data = {};
    try { data = await r.json(); } catch (_) {}
    if (r.ok) return { ok: true, status: data.status || "pending" };
    const d = (data && data.detail) || {};
    return { ok: false, message: (typeof d === "object" && d.message) || "Request failed (HTTP " + r.status + ")" };
  } catch (_) {
    return { ok: false, message: "Shield could not be reached. Try again." };
  }
}

async function refreshAccessPolicy() {
  const raw = await fetchAccessPolicy().catch(() => null);
  if (raw) {
    ACCESS_CACHE = normalizeAccess(raw);
    try { await chrome.storage.local.set({ [ACCESS_KEY]: ACCESS_CACHE }); } catch (_) {}
  }
  await installAccessRules(await accessPolicy());
  return ACCESS_CACHE;
}

async function installAccessRules(policy) {
  try {
    if (!chrome.declarativeNetRequest) return;
    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds: ACCESS_RULE_IDS,
      addRules: accessRules(policy, chrome.runtime.getURL("blocked.html"),
                            explainableHosts(chrome.runtime.getManifest())),
    });
  } catch (e) {
    console.warn("[VotalAI Guardrails] approved-AI rules not installed:", String(e));
  }
}

try {
  chrome.runtime.onInstalled.addListener(() => { refreshAccessPolicy(); });
  chrome.runtime.onStartup.addListener(() => { refreshAccessPolicy(); });
  if (chrome.alarms) {
    chrome.alarms.create("votal-access", { periodInMinutes: ACCESS_REFRESH_MIN });
    chrome.alarms.onAlarm.addListener((a) => { if (a.name === "votal-access") refreshAccessPolicy(); });
  }
} catch (_) {}
refreshAccessPolicy();
