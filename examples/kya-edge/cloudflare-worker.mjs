// Know Your Agent on Cloudflare Workers.
//
// Deploy with kya-edge.mjs next to this file, on the route in front of your
// site. Settings (Worker variables / secrets):
//   SHIELD_FEED_URL    https://<shield>/v1/agent-detection/indicators?format=json
//   SHIELD_FEED_TOKEN  a feed token (Portal: Agent detection, then Enforcement, then Feed tokens)
//
// Every request: drop inbound X-KYA-* headers, verify any Web Bot Auth
// signature against the feed's operator keys, apply your agent policy, and
// forward to your origin with X-KYA-Agent / X-KYA-Action for verified agents.
// If anything here fails, the request is forwarded unchanged (minus X-KYA-*).

import { decide, FeedCache, kyaHeaderNames } from "./kya-edge.mjs";

let feed = null;

export function respond(d) {
  const headers = new Headers();
  if (d.location) headers.set("Location", d.location);
  if (d.wwwAuthenticate) headers.set("WWW-Authenticate", d.wwwAuthenticate);
  if (d.retryAfter) headers.set("Retry-After", String(d.retryAfter));
  const body = { 401: "Grant required", 403: "Forbidden", 429: "Too many requests" }[d.status] || null;
  return new Response(body, { status: d.status, headers });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const headers = new Headers(request.headers);
    for (const n of kyaHeaderNames(headers)) headers.delete(n);
    try {
      feed ||= new FeedCache(env.SHIELD_FEED_URL, env.SHIELD_FEED_TOKEN);
      const agents = await feed.get();
      const d = await decide({
        method: request.method, path: url.pathname, query: url.search.slice(1),
        host: request.headers.get("host") || url.host, scheme: url.protocol.replace(":", ""),
        headers: request.headers,
      }, agents);
      if (d.status) return respond(d);
      for (const [k, v] of Object.entries(d.headers)) headers.set(k, v);
    } catch {
      // fail open: forward as a normal request
    }
    return fetch(new Request(request, { headers }));
  },
};
