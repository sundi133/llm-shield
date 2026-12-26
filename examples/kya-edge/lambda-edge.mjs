// Know Your Agent on CloudFront with Lambda@Edge (viewer request, nodejs20.x or later).
//
// Bundle kya-edge.mjs with this file. Lambda@Edge has no environment
// variables: set FEED_URL and FEED_TOKEN below at build time (or read them
// from SSM Parameter Store at cold start). The feed is fetched at most once a
// minute per instance and kept when Shield can't be reached.
//
// Every request: drop inbound X-KYA-* headers, verify any Web Bot Auth
// signature, apply your agent policy, and pass X-KYA-Agent / X-KYA-Action to
// your origin for verified agents. Any error forwards the request unchanged.

import { decide, FeedCache } from "./kya-edge.mjs";

const FEED_URL = "https://SHIELD_HOST/v1/agent-detection/indicators?format=json";
const FEED_TOKEN = "REPLACE_WITH_FEED_TOKEN";

let feed = null;

export function configure(url, token, fetchImpl = null) {
  feed = new FeedCache(url, token, { fetchImpl });
}

function plainHeaders(cfHeaders) {
  const out = {};
  for (const [name, list] of Object.entries(cfHeaders || {})) out[name.toLowerCase()] = (list[0] || {}).value || "";
  return out;
}

export async function handler(event) {
  const request = event.Records[0].cf.request;
  const headers = plainHeaders(request.headers);
  for (const name of Object.keys(request.headers || {})) {
    if (name.toLowerCase().startsWith("x-kya-")) delete request.headers[name];
  }
  try {
    feed ||= new FeedCache(FEED_URL, FEED_TOKEN);
    const agents = await feed.get();
    const d = await decide({
      method: request.method, path: request.uri, query: request.querystring || "",
      host: headers.host || "", scheme: "https", headers,
    }, agents);
    if (d.status) {
      const out = { status: String(d.status), headers: {} };
      if (d.location) out.headers.location = [{ key: "Location", value: d.location }];
      if (d.wwwAuthenticate) out.headers["www-authenticate"] = [{ key: "WWW-Authenticate", value: d.wwwAuthenticate }];
      if (d.retryAfter) out.headers["retry-after"] = [{ key: "Retry-After", value: String(d.retryAfter) }];
      return out;
    }
    for (const [k, v] of Object.entries(d.headers)) request.headers[k.toLowerCase()] = [{ key: k, value: v }];
  } catch {
    // fail open
  }
  return request;
}
