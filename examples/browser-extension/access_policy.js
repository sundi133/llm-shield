// Approved AI services only (docs/specs/ai-access-allowlist.md, task 4).
//
// The tenant's resolved lists come from the device agent (/v1/local/policy,
// the trusted signed bundle) or, without an agent, from Shield
// (/v1/edge/ai-access?fleet=). The background keeps the last good copy in
// storage.local, so a laptop that is offline keeps enforcing it.
//
// Two layers, both independent of the agent being up:
//   1. Network rules (declarativeNetRequestWithHostAccess): requests to a
//      denied host are refused, and a page load is sent to blocked.html,
//      which names the approved service. They apply only on the hosts in the
//      manifest's host_permissions (Claude, Gemini, Copilot, Perplexity, Grok,
//      DeepSeek): the broader declarativeNetRequest permission would add a
//      warning that disables the extension for every store user until they
//      accept it. The device agent refuses the rest of the catalog.
//   2. Sends: on a non-approved AI site the extension runs on, every prompt
//      and upload is refused without being screened.
// Same precedence as the agent's engine.block_reason: an explicit block wins,
// then an approved host passes (even under a denied parent: auth.openai.com
// for ChatGPT while openai.com is denied), then a denied host is refused.
//
// Loaded by background.js (importScripts / Firefox background scripts) and by
// blocked.html; tested in node.

const ACCESS_RULE_BLOCKED = 9200;   // explicit blocks, every request type
const ACCESS_RULE_APPROVED = 9201;  // approved hosts: allowed past a denied parent
const ACCESS_RULE_REDIRECT = 9202;  // denied page loads this extension can explain
const ACCESS_RULE_DENIED = 9203;    // denied hosts, every request type
const ACCESS_RULE_IDS = [ACCESS_RULE_BLOCKED, ACCESS_RULE_APPROVED, ACCESS_RULE_REDIRECT,
                         ACCESS_RULE_DENIED];
const ACCESS_TYPES = ["main_frame", "sub_frame", "xmlhttprequest", "websocket", "script",
                      "image", "media", "font", "stylesheet", "ping", "other"];
const ACCESS_OPEN = Object.freeze({ mode: "open" });
const ACCESS_HOST = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

function accessHosts(list) {
  if (!Array.isArray(list)) return [];
  const out = [];
  for (const h of list) {
    const v = String(h || "").trim().toLowerCase().replace(/\.$/, "");
    if (ACCESS_HOST.test(v) && !out.includes(v)) out.push(v);
  }
  return out.sort();
}

// A policy from the agent or Shield, as the extension uses it. Anything
// malformed is "open": a broken answer never blocks the approved service.
function normalizeAccess(raw) {
  const a = raw && typeof raw === "object" ? (raw.ai_access || raw) : null;
  if (!a || a.mode !== "allowlist") {
    // An explicit block from the AI inventory applies in open mode too.
    const blocked = a ? accessHosts(a.blocked) : [];
    return blocked.length ? { mode: "open", blocked } : ACCESS_OPEN;
  }
  return {
    mode: "allowlist",
    approved: accessHosts(a.approved),
    approved_names: Array.isArray(a.approved_names)
      ? a.approved_names.map((n) => String(n).slice(0, 80)).slice(0, 50) : [],
    denied: accessHosts(a.denied),
    blocked: accessHosts(a.blocked),
    request_access: a.request_access !== false,
  };
}

function accessHostOf(urlOrHost) {
  let h = String(urlOrHost || "");
  try { if (h.includes("://")) h = new URL(h).hostname; } catch (_) { return ""; }
  return h.trim().toLowerCase().replace(/\.$/, "").replace(/:\d+$/, "");
}

function accessUnder(host, list) {
  return (list || []).some((e) => host === e || host.endsWith("." + e));
}

// "blocked", "not_approved" or null for a URL or hostname.
function accessReason(policy, urlOrHost) {
  const p = policy || ACCESS_OPEN;
  const h = accessHostOf(urlOrHost);
  if (!h) return null;
  if (accessUnder(h, p.blocked)) return "blocked";
  if (p.mode !== "allowlist") return null;
  if (accessUnder(h, p.approved)) return null;
  if (accessUnder(h, p.denied)) return "not_approved";
  return null;
}

// The line the person reads, naming what they may use instead.
function accessNotice(policy, urlOrHost) {
  const h = accessHostOf(urlOrHost) || String(urlOrHost || "this site");
  const why = accessReason(policy, urlOrHost);
  if (why === "blocked") {
    return `${h} is blocked by your company's AI policy. Ask your security team which AI services are approved.`;
  }
  const names = (policy && policy.approved_names) || [];
  const use = names.length === 0 ? ""
    : " Use " + (names.length === 1 ? names[0]
      : names.slice(0, -1).join(", ") + " or " + names[names.length - 1]) + " instead.";
  return `${h} is not an approved AI service at your company.${use}`;
}

// declarativeNetRequest dynamic rules for a policy. blockedPage is
// runtime.getURL("blocked.html"); explainable are the hosts this extension
// has host access to (a redirect needs it), from the manifest.
function accessRules(policy, blockedPage, explainable) {
  const p = policy || ACCESS_OPEN;
  const rules = [];
  if ((p.blocked || []).length) {
    rules.push({ id: ACCESS_RULE_BLOCKED, priority: 5, action: { type: "block" },
                 condition: { requestDomains: p.blocked, resourceTypes: ACCESS_TYPES } });
  }
  if (p.mode !== "allowlist" || !(p.denied || []).length) return rules;
  if ((p.approved || []).length) {
    rules.push({ id: ACCESS_RULE_APPROVED, priority: 4, action: { type: "allow" },
                 condition: { requestDomains: p.approved, resourceTypes: ACCESS_TYPES } });
  }
  const shown = p.denied.filter((d) => accessUnder(d, explainable) || (explainable || []).some((e) => accessUnder(e, [d])));
  if (shown.length && blockedPage) {
    rules.push({ id: ACCESS_RULE_REDIRECT, priority: 3,
                 action: { type: "redirect", redirect: { regexSubstitution: blockedPage + "?h=\\1" } },
                 condition: { requestDomains: shown, resourceTypes: ["main_frame"],
                              regexFilter: "^https?://([^/:?#]+)" } });
  }
  rules.push({ id: ACCESS_RULE_DENIED, priority: 2, action: { type: "block" },
               condition: { requestDomains: p.denied, resourceTypes: ACCESS_TYPES } });
  return rules;
}

// The hosts in the manifest's host_permissions (https://x/* -> x).
function explainableHosts(manifest) {
  const out = [];
  for (const pat of (manifest && manifest.host_permissions) || []) {
    const m = /^https:\/\/(\*\.)?([^/*]+)\//.exec(String(pat));
    if (m && !out.includes(m[2])) out.push(m[2]);
  }
  return out;
}

// A verdict for a send on a site that is not approved: refused without
// screening, in every mode (it is the tenant's access policy, not a DLP
// verdict, so monitor mode and failOpen do not loosen it).
function accessVerdict(policy, origin) {
  const why = accessReason(policy, origin);
  if (!why) return null;
  return { block: true, warn: false, access: why, reason: accessNotice(policy, origin),
           request_access: why === "not_approved" && !!(policy && policy.request_access),
           mode: "enforce" };
}

if (typeof module !== "undefined") {
  module.exports = { ACCESS_RULE_IDS, ACCESS_RULE_BLOCKED, ACCESS_RULE_APPROVED,
                     ACCESS_RULE_REDIRECT, ACCESS_RULE_DENIED, ACCESS_TYPES, normalizeAccess,
                     accessReason, accessNotice, accessRules, explainableHosts, accessVerdict,
                     accessHostOf };
}
