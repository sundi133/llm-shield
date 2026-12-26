// Know Your Agent at your edge: the shared core (spec know-your-agent, 3.6 and 4.4).
//
// Verifies a request's Web Bot Auth signature (RFC 9421, Ed25519,
// tag="web-bot-auth") against the operator keys in your Shield feed, then
// applies your agent policy. Nothing here calls Shield per request: the feed
// is polled at most once a minute (FeedCache) and everything else is local.
//
// Runs wherever WebCrypto has Ed25519: Cloudflare Workers, Node 20+ (so
// Lambda@Edge on nodejs20.x and later, and Node apps). The wrappers next to
// this file (cloudflare-worker.mjs, lambda-edge.mjs, node-middleware.mjs)
// only translate their platform's request shape. kya_edge.py is the Python
// twin; tests/test_kya_edge_recipes.py checks that both decide the same way.
//
// What the app receives (and the edge always strips first, so a visitor can't
// send its own):
//   X-KYA-Agent:  verified; operator="https://chatgpt.com"; kid="..."
//   X-KYA-Action: allow | agent_lane | limit

export const TAG = "web-bot-auth";
const MAX_SKEW_S = 60;
const MAX_AGE_NO_EXPIRES_S = 3600;
const MAX_HEADER = 4096;
const TOKEN = /^[a-z0-9_*-][a-z0-9_.*-]*$/;

// ── structured fields (the subset Web Bot Auth uses) ──────────────────

function splitMembers(value) {
  const out = [];
  let buf = "", depth = 0, quoted = false, esc = false;
  for (const ch of value) {
    if (quoted) {
      buf += ch;
      if (esc) esc = false;
      else if (ch === "\\") esc = true;
      else if (ch === '"') quoted = false;
      continue;
    }
    if (ch === '"') quoted = true;
    else if (ch === "(") depth++;
    else if (ch === ")") depth--;
    else if (ch === "," && depth === 0) { out.push(buf.trim()); buf = ""; continue; }
    buf += ch;
  }
  if (buf.trim()) out.push(buf.trim());
  return out;
}

function sfDict(value) {
  const out = new Map();
  for (const m of splitMembers(value)) {
    const i = m.indexOf("=");
    if (i < 0) continue;
    const label = m.slice(0, i).trim();
    if (TOKEN.test(label)) out.set(label, m.slice(i + 1).trim());
  }
  return out;
}

function sfParams(tail) {
  const out = {};
  for (const m of tail.matchAll(/;\s*([a-z][a-z0-9_-]*)=("[^"]*"|-?\d+)/g)) out[m[1]] = m[2].replace(/^"|"$/g, "");
  return out;
}

function innerList(raw) {
  const m = /^\((.*?)\)(.*)$/s.exec(raw.trim());
  if (!m) return null;
  const items = m[1].match(/"[^"]+"(?:;[a-z]+="[^"]*")*/g) || [];
  if (items.join("").replace(/ /g, "") !== m[1].replace(/ /g, "")) return null;
  return [items, m[2]];
}

function agentUrls(header) {
  const h = header.trim();
  if (h.startsWith('"') && h.endsWith('"') && (h.match(/"/g) || []).length === 2) return new Map([["", h.slice(1, -1)]]);
  const out = new Map();
  for (const [k, v] of sfDict(h)) if (v.startsWith('"') && v.endsWith('"')) out.set(k, v.slice(1, -1));
  return out;
}

export function normalizeOrigin(value) {
  const v = String(value || "").trim().replace(/^"|"$/g, "").trim();
  let u;
  try { u = new URL(v); } catch { return ""; }
  if (u.protocol !== "https:" || !u.hostname || u.username || u.password) return "";
  if (!["", "/", "/.well-known/http-message-signatures-directory"].includes(u.pathname) || u.search || u.hash) return "";
  // URL drops the default port and lower-cases the host
  return `https://${u.host}`;
}

function b64decode(s) {
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(s) || s.length % 4) return null;
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

const keyCache = new Map();

async function importKey(jwk) {
  const id = jwk.x;
  if (keyCache.has(id)) return keyCache.get(id);
  const data = { kty: "OKP", crv: "Ed25519", x: jwk.x };
  let key;
  try {
    key = await crypto.subtle.importKey("jwk", data, { name: "Ed25519" }, false, ["verify"]);
  } catch {
    // older Workers runtimes name it NODE-ED25519
    key = await crypto.subtle.importKey("jwk", data, { name: "NODE-ED25519", namedCurve: "NODE-ED25519" }, false, ["verify"]);
  }
  if (keyCache.size > 500) keyCache.clear();
  keyCache.set(id, key);
  return key;
}

async function edVerify(key, sig, data) {
  try {
    return await crypto.subtle.verify({ name: key.algorithm.name }, key, sig, data);
  } catch {
    return false;
  }
}

// ── verification ──────────────────────────────────────────────────────

/**
 * Check one request. `req` = {method, path, query, host, scheme, headers}
 * where headers is a Headers object or a plain object with lower-case keys.
 * `operators` = feed.agents.operators. Answers null (no claim) or
 * {kind: "verified"|"unverified"|"forged", operator, kid, reason}.
 */
export async function check(req, operators, now = Date.now() / 1000) {
  const get = (n) => String((typeof req.headers.get === "function" ? req.headers.get(n) : req.headers[n]) || "");
  const agentHdr = get("signature-agent").slice(0, MAX_HEADER);
  const sigInput = get("signature-input").slice(0, MAX_HEADER);
  const sigHdr = get("signature").slice(0, MAX_HEADER);
  const inputs = sigInput ? sfDict(sigInput) : new Map();
  let label = null;
  for (const [l, v] of inputs) if (sfParams((innerList(v) || [[], ""])[1]).tag === TAG) { label = l; break; }
  // Other HTTP signatures without a Signature-Agent are not an agent claim.
  if (!agentHdr && label === null) return null;
  const agents = agentHdr ? agentUrls(agentHdr) : new Map();
  const first = agents.values().next().value || "";
  const claim = (reason, operator = normalizeOrigin(first) || first.slice(0, 200), kid = "") =>
    ({ kind: reason === "ok" ? "verified" : reason === "bad_signature" ? "forged" : "unverified", operator, kid, reason });

  if (!sigInput || !sigHdr) return claim("no_signature_input");
  if (label === null) return claim("unsupported");
  const parsed = innerList(inputs.get(label));
  const rawSig = sfDict(sigHdr).get(label) || "";
  if (!parsed || !(rawSig.startsWith(":") && rawSig.endsWith(":"))) return claim("malformed");
  const [covered, tail] = parsed;
  const p = sfParams(tail);
  if ((p.alg || "ed25519") !== "ed25519") return claim("unsupported");
  const signature = b64decode(rawSig.slice(1, -1));
  const created = /^-?\d+$/.test(p.created || "") ? Number(p.created) : NaN;
  const expires = p.expires !== undefined ? (/^-?\d+$/.test(p.expires) ? Number(p.expires) : NaN) : created + MAX_AGE_NO_EXPIRES_S;
  if (!signature || Number.isNaN(created) || Number.isNaN(expires)) return claim("malformed");

  let url = null;
  for (const cid of covered) {
    if (cid.startsWith('"signature-agent"')) {
      const k = /;key="([^"]+)"/.exec(cid);
      url = agents.has(k ? k[1] : "") ? agents.get(k ? k[1] : "") : undefined;
      if (url === undefined) return claim("malformed");
    }
  }
  if (url === null) url = first;
  const origin = normalizeOrigin(url);
  if (!origin) return claim(url ? "malformed" : "unknown_operator", url.slice(0, 200));
  const op = (operators || {})[origin];
  if (!op) return claim("unknown_operator", origin);
  const kid = p.keyid || "";
  const jwk = (op.keys || {})[kid];
  if (!jwk) return claim("unknown_key", origin, kid);
  if (created > now + MAX_SKEW_S || expires < now - MAX_SKEW_S || expires < created) return claim("expired", origin, kid);

  const authority = String(req.host || "").trim().toLowerCase();
  const scheme = String(req.scheme || "https").toLowerCase();
  const path = req.path || "/";
  const query = req.query || "";
  const lines = [];
  for (const cid of covered) {
    const name = cid.split(";", 1)[0].replace(/^"|"$/g, "");
    let v;
    if (name === "@authority") v = authority;
    else if (name === "@method") v = String(req.method || "GET").toUpperCase();
    else if (name === "@path") v = path;
    else if (name === "@query") v = "?" + query;
    else if (name === "@scheme") v = scheme;
    else if (name === "@target-uri") v = `${scheme}://${authority}${path}` + (query ? `?${query}` : "");
    else if (name === "signature-agent") v = `"${url}"`;
    else if (name.startsWith("@") || cid.includes(";")) return claim("malformed", origin, kid);
    else v = get(name).trim();
    lines.push(`${cid}: ${v}`);
  }
  lines.push(`"@signature-params": ${inputs.get(label)}`);
  let key;
  try { key = await importKey(jwk); } catch { return claim("unknown_key", origin, kid); }
  const ok = await edVerify(key, signature, new TextEncoder().encode(lines.join("\n")));
  return claim(ok ? "ok" : "bad_signature", origin, kid);
}

// ── policy ────────────────────────────────────────────────────────────

export function actionGroup(policy, path) {
  for (const [group, pats] of Object.entries((policy && policy.action_paths) || {})) {
    for (const pat of pats) {
      if (pat.endsWith("*") ? path.startsWith(pat.slice(0, -1)) : path === pat) return group;
    }
  }
  return "";
}

/** Per operator request budget for `limit`, per edge instance (approximate). */
export class Budget {
  constructor() { this.windows = new Map(); }
  take(operator, perMinute, now) {
    const win = Math.floor(now / 60);
    const w = this.windows.get(operator);
    if (!w || w.win !== win) {
      if (this.windows.size > 1000) this.windows.clear();
      this.windows.set(operator, { win, n: 1 });
      return { ok: true, retryAfter: 0 };
    }
    w.n += 1;
    return { ok: w.n <= perMinute, retryAfter: Math.max(1, (win + 1) * 60 - Math.floor(now)) };
  }
}

function stop(status, extra = {}) {
  return { status, headers: {}, ...extra };
}

/**
 * The whole decision for one request. Answers
 *   {status: 0, headers: {X-KYA-...}}    forward to your app with these headers
 *   {status: 302, location}              challenge (your step-up page)
 *   {status: 401, wwwAuthenticate}       grant required (task 5)
 *   {status: 403} | {status: 429, retryAfter}
 * plus `claim` (null or check()'s answer) for your logs.
 */
export async function decide(req, agents, { now = Date.now() / 1000, budget = null } = {}) {
  agents = agents || {};
  const policy = agents.policy || {};
  const claim = await check(req, agents.operators || {}, now);
  const pass = (headers = {}) => ({ status: 0, headers, claim });
  if (!claim) return pass();
  const onClaim = (action) => {
    if (action === "block") return { ...stop(403), claim };
    if (action === "challenge" && policy.challenge_url) return { ...stop(302, { location: policy.challenge_url }), claim };
    return pass();                                     // detect: the tag scores it
  };
  if (claim.kind === "forged") return onClaim(policy.forged || "detect");
  if (claim.kind === "unverified") return onClaim(policy.unverified_claim || "detect");

  const rule = (policy.operators || {})[claim.operator] || {};
  const action = rule.action || policy.default_verified || "allow";
  const group = actionGroup(policy, req.path || "/");
  if (group && (rule.require_grant_for || []).includes(group)) {
    const base = policy.consent_url || "/";
    const q = new URLSearchParams({ operator: claim.operator, jkt: claim.kid, scope: group }).toString();
    return { ...stop(401, { wwwAuthenticate: `KYA consent="${base}${base.includes("?") ? "&" : "?"}${q}"` }), claim };
  }
  if (action === "block") return { ...stop(403), claim };
  if (action === "challenge") return { ...stop(302, { location: policy.challenge_url || "/" }), claim };
  if (action === "limit") {
    const b = (budget || defaultBudget).take(claim.operator, rule.per_minute || 60, now);
    if (!b.ok) return { ...stop(429, { retryAfter: b.retryAfter }), claim };
  }
  return pass({
    "X-KYA-Agent": `verified; operator="${claim.operator}"; kid="${claim.kid}"`,
    "X-KYA-Action": action,
  });
}

const defaultBudget = new Budget();

/** Names of inbound headers to drop before forwarding: every X-KYA-*. */
export function kyaHeaderNames(headers) {
  const names = typeof headers.keys === "function" ? [...headers.keys()] : Object.keys(headers);
  return names.filter((n) => n.toLowerCase().startsWith("x-kya-"));
}

// ── the feed ──────────────────────────────────────────────────────────

/** Polls GET /v1/agent-detection/indicators?format=json at most every
 * `ttlS` seconds with its ETag. When Shield can't be reached it keeps the
 * last feed, so your edge never waits on or fails with Shield. */
export class FeedCache {
  constructor(url, token, { ttlS = 60, fetchImpl = null } = {}) {
    this.url = url; this.token = token; this.ttlS = ttlS;
    this.fetchImpl = fetchImpl; this.at = 0; this.etag = ""; this.agents = {};
  }
  async get(now = Date.now() / 1000) {
    if (now - this.at < this.ttlS) return this.agents;
    this.at = now;
    try {
      const headers = { "X-Shield-Feed-Token": this.token };
      if (this.etag) headers["If-None-Match"] = this.etag;
      const resp = await (this.fetchImpl || fetch)(this.url, { headers });
      if (resp.status === 200) {
        const doc = await resp.json();
        this.agents = doc.agents || {};
        this.etag = resp.headers.get("etag") || "";
      }
    } catch {
      // keep the last feed
    }
    return this.agents;
  }
}
