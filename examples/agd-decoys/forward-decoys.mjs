// Shield decoys through your own app, when no Nginx or CDN can forward them.
// Works where requests and responses are the standard web ones: Next.js
// middleware, a Cloudflare Worker, Node 20+.
//
//   import { decoyConfig, forwardDecoy, visitorAddress } from "./forward-decoys.mjs";
//   const cfg = decoyConfig(process.env);
//   const decoy = await forwardDecoy(cfg, request, visitorAddress(request));
//   if (decoy) return decoy;        // null for every path that is not a decoy
//
// Only decoy paths are ever sent, never a request body, and only Shield's own
// `_shs` cookie. If Shield is slow or down, the decoy answers 404.

const TIMEOUT_MS = 3000;
const KEEP = ["user-agent", "sec-ch-ua", "sec-ch-ua-platform", "sec-ch-ua-mobile", "accept-language",
  "authorization", "x-api-key", "signature", "signature-input", "signature-agent"];

/** Settings from environment variables. Without them, nothing is forwarded. */
export function decoyConfig(env) {
  return {
    collector: String(env.SHIELD_AGD_COLLECTOR_URL || "").replace(/\/+$/, ""),
    siteKey: env.SHIELD_AGD_SITE_KEY || "",
    secret: env.SHIELD_AGD_FORWARD_SECRET || "",
    header: String(env.SHIELD_AGD_DECOY_HEADER || "").toLowerCase(),
    paths: String(env.SHIELD_AGD_DECOY_PATHS || "").split(",").map((s) => s.trim()).filter(Boolean),
  };
}

/** The visitor's address: the entry your own `hops` proxies added to
 *  X-Forwarded-For. Entries further left can be made up by the visitor. */
export function visitorAddress(request, hops = 1) {
  const parts = (request.headers.get("x-forwarded-for") || "").split(",").map((s) => s.trim()).filter(Boolean);
  return parts.length >= hops ? parts[parts.length - hops] : "";
}

async function sign(secret, message) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(message)));
  return [...mac].map((b) => b.toString(16).padStart(2, "0")).join("");
}

const notFound = () => new Response("Not Found", { status: 404, headers: { "content-type": "text/plain" } });

/** Shield's answer for a decoy path, or null when the path is yours. */
export async function forwardDecoy(cfg, request, visitor, { fetchImpl = fetch, now = Date.now() } = {}) {
  const url = new URL(request.url);
  let path = url.pathname;
  try {
    path = decodeURIComponent(path);      // Shield checks the signature on the decoded path
  } catch { /* keep it as it came */ }
  if (!cfg.collector || !cfg.siteKey || !cfg.secret) return null;
  if (!cfg.paths.some((p) => (p.endsWith("/") ? path.startsWith(p) : path === p))) return null;
  try {
    const headers = new Headers();
    for (const name of [...KEEP, cfg.header]) {
      const value = name && request.headers.get(name);
      if (value) headers.set(name, value);
    }
    const session = /(?:^|;\s*)_shs=([0-9a-f]{24})(?:;|$)/.exec(request.headers.get("cookie") || "");
    if (session) headers.set("cookie", `_shs=${session[1]}`);
    const ts = Math.floor(now / 1000);
    headers.set("x-shield-site", cfg.siteKey);
    headers.set("x-shield-host", request.headers.get("host") || url.host);
    headers.set("x-shield-visitor", visitor);
    headers.set("x-shield-visitor-sig", `${ts}.${await sign(cfg.secret, `v1|${ts}|${cfg.siteKey}|${visitor}|${path}`)}`);
    const answer = await fetchImpl(`${cfg.collector}/decoy${url.pathname}${url.search}`,
      { method: request.method, headers, redirect: "manual", signal: AbortSignal.timeout(TIMEOUT_MS) });
    if (answer.status >= 500) return notFound();
    const body = request.method === "HEAD" ? null : await answer.text();
    return new Response(body, { status: answer.status, headers: {
      "content-type": answer.headers.get("content-type") || "text/plain",
      "cache-control": "no-store", "x-robots-tag": "noindex, nofollow" } });
  } catch {
    return notFound();
  }
}
