// Know Your Agent in a Node app (Express, Connect, or plain http), for sites
// behind plain nginx or any proxy that can't verify Ed25519. Node 20+.
//
//   import { kyaMiddleware } from "./node-middleware.mjs";
//   app.use(kyaMiddleware({ feedUrl: process.env.SHIELD_FEED_URL, feedToken: process.env.SHIELD_FEED_TOKEN }));
//   // later: req.headers["x-kya-agent"], req.headers["x-kya-action"]
//
// Set `hostHeader: "x-forwarded-host"` only when your proxy always sets it
// (and overwrites a visitor's own); the signature covers the host the agent
// called. Any error passes the request on unchanged (minus X-KYA-*).

import { decide, FeedCache } from "./kya-edge.mjs";

export function kyaMiddleware({ feedUrl, feedToken, hostHeader = "host", feed = null, budget = null } = {}) {
  const cache = feed || new FeedCache(feedUrl, feedToken);
  return async function kya(req, res, next) {
    for (const name of Object.keys(req.headers)) if (name.startsWith("x-kya-")) delete req.headers[name];
    try {
      const raw = req.originalUrl || req.url || "/";
      const q = raw.indexOf("?");
      const headers = {};
      for (const [k, v] of Object.entries(req.headers)) headers[k] = Array.isArray(v) ? v.join(", ") : v;
      const d = await decide({
        method: req.method, path: q < 0 ? raw : raw.slice(0, q), query: q < 0 ? "" : raw.slice(q + 1),
        host: headers[hostHeader] || "", scheme: "https", headers,
      }, await cache.get(), { budget });
      if (d.status) {
        res.statusCode = d.status;
        if (d.location) res.setHeader("Location", d.location);
        if (d.wwwAuthenticate) res.setHeader("WWW-Authenticate", d.wwwAuthenticate);
        if (d.retryAfter) res.setHeader("Retry-After", String(d.retryAfter));
        res.end();
        return;
      }
      for (const [k, v] of Object.entries(d.headers)) req.headers[k.toLowerCase()] = v;
    } catch {
      // fail open
    }
    next();
  };
}
