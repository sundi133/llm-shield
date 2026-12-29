// Shield tagless agent detection on Cloudflare Workers, in front of your site.
//
// Deploy with agd-tagless.mjs next to this file. Worker variables / secrets:
//   SHIELD_AGD_COLLECTOR_URL     your collector URL (SHIELD_AGD_COLLECTOR also accepted)
//   SHIELD_AGD_SITE_KEY          the site key (shs_pk_...)
//   SHIELD_AGD_FORWARD_SECRET    its forward secret (secret)
//   SHIELD_AGD_TAGLESS_CONFIG    the JSON the portal shows for this site key
//
// Each request goes to your origin unchanged. Afterwards the Worker builds the
// summary and sends batches with ctx.waitUntil, so responses never wait. A
// breadcrumb header is added only to 401/403/404/405 answers of your API
// routes. A Worker instance can be recycled at any time; summaries still in
// its buffer are lost then, which is accepted (fail open).

import { BODY_READ_MAX, BODY_SCAN, BREADCRUMB_HEADER, Limiter, Sender, configFromEnv, hint, summarize } from "./agd-tagless.mjs";

let sender = null;
const limiter = new Limiter();

/** The first 8 KB of the body, from a clone (the origin still gets all of it).
 *  Bodies declared larger than BODY_READ_MAX are not read. */
async function firstBytes(request) {
  if (["GET", "HEAD"].includes(request.method) || !request.body) return "";
  const declared = request.headers.get("content-length");
  if (declared !== null && Number(declared) > BODY_READ_MAX) return "";
  const reader = request.clone().body.getReader();
  const parts = [];
  let n = 0;
  try {
    while (n < BODY_SCAN) {
      const { done, value } = await reader.read();
      if (done) break;
      parts.push(value);
      n += value.length;
    }
  } finally {
    reader.cancel().catch(() => {});
  }
  const all = new Uint8Array(Math.min(n, BODY_SCAN));
  let off = 0;
  for (const p of parts) {
    const take = Math.min(p.length, all.length - off);
    all.set(p.subarray(0, take), off);
    off += take;
    if (off >= all.length) break;
  }
  return new TextDecoder("utf-8").decode(all);
}

async function info(request) {
  const url = new URL(request.url);
  const body = await firstBytes(request);
  return {
    method: request.method, path: url.pathname, query: url.search.slice(1), headers: request.headers,
    ip: request.headers.get("cf-connecting-ip") || "", body,
    ja4: (request.cf && request.cf.botManagement && request.cf.botManagement.ja4) || "",
  };
}

/** Send what is buffered now (tests, or a scheduled handler if you add one). */
export async function drain() {
  if (sender) await sender.flush();
}

export default {
  async fetch(request, env, ctx) {
    let cfg, req;
    try {
      cfg = configFromEnv(env);
      req = await info(request);
    } catch {
      return fetch(request);
    }
    const resp = await fetch(request);
    try {
      const now = Date.now();
      let out = resp;
      const value = await hint(cfg, req, resp.status, now);
      if (value) {
        out = new Response(resp.body, resp);
        out.headers.set(BREADCRUMB_HEADER, value);
      }
      const size = Number(resp.headers.get("content-length") || 0);
      ctx.waitUntil((async () => {
        try {
          if (!limiter.allow(`${req.ip}|${request.headers.get("user-agent") || ""}`, now)) return;
          const rec = await summarize(cfg, req, { status: resp.status, size, hinted: Boolean(value) }, now);
          sender ||= new Sender(cfg);
          if (rec) sender.push(rec);
          if (sender.due()) await sender.flush();
        } catch { /* fail open */ }
      })());
      return out;
    } catch {
      return resp;
    }
  },
};
