// Test driver for examples/kya-edge (tests/test_kya_edge_recipes.py).
//   node kya_edge_runner.mjs decide   <vectors.json>   -> one result per vector
//   node kya_edge_runner.mjs wrappers <case.json>      -> what each wrapper forwarded or answered
import { readFileSync } from "node:fs";
import { decide, Budget } from "../examples/kya-edge/kya-edge.mjs";

const [mode, file] = process.argv.slice(2);
const input = JSON.parse(readFileSync(file, "utf8"));

function plain(d) {
  return {
    status: d.status, headers: d.headers, kind: d.claim ? d.claim.kind : null,
    reason: d.claim ? d.claim.reason : null, location: d.location || null,
    www_authenticate: d.wwwAuthenticate || null, retry_after: d.retryAfter || null,
  };
}

async function runDecide() {
  const out = [];
  for (const v of input) {
    const budget = new Budget();
    const runs = [];
    for (let i = 0; i < (v.repeat || 1); i++) runs.push(plain(await decide(v.req, v.agents, { now: v.now, budget })));
    out.push(runs);
  }
  return out;
}

function feedFetch(agents) {
  return async (url, init) => new Response(JSON.stringify({ indicators: [], agents }), {
    status: 200, headers: { etag: '"x"', "content-type": "application/json" },
  });
}

async function runWrappers() {
  const { req, agents } = input;
  const result = {};
  const realFetch = globalThis.fetch;

  // Cloudflare Worker: the feed and the origin are both fetch()
  const worker = (await import("../examples/kya-edge/cloudflare-worker.mjs")).default;
  let forwarded = null;
  globalThis.fetch = async (target, init) => {
    if (typeof target === "string" && target.includes("/v1/agent-detection/indicators")) return feedFetch(agents)(target, init);
    forwarded = Object.fromEntries(target.headers);
    return new Response("origin");
  };
  const url = `https://${req.host}${req.path}${req.query ? "?" + req.query : ""}`;
  const resp = await worker.fetch(new Request(url, { method: req.method, headers: req.headers }),
    { SHIELD_FEED_URL: "https://shield.example/v1/agent-detection/indicators?format=json", SHIELD_FEED_TOKEN: "t" });
  result.worker = { status: resp.status, forwarded, location: resp.headers.get("location") };
  globalThis.fetch = realFetch;

  // Lambda@Edge viewer request
  const lambda = await import("../examples/kya-edge/lambda-edge.mjs");
  lambda.configure("https://shield.example/feed", "t", feedFetch(agents));
  const cfHeaders = { host: [{ key: "Host", value: req.host }] };   // CloudFront always sends Host
  for (const [k, v] of Object.entries(req.headers)) cfHeaders[k.toLowerCase()] = [{ key: k, value: v }];
  const out = await lambda.handler({ Records: [{ cf: { request: {
    method: req.method, uri: req.path, querystring: req.query || "", headers: cfHeaders } } }] });
  result.lambda = out.status
    ? { status: Number(out.status), forwarded: null, location: (out.headers.location || [{}])[0].value || null }
    : { status: 200, forwarded: Object.fromEntries(Object.entries(out.headers).map(([k, l]) => [k, l[0].value])), location: null };

  // Node middleware
  const { kyaMiddleware } = await import("../examples/kya-edge/node-middleware.mjs");
  const { FeedCache } = await import("../examples/kya-edge/kya-edge.mjs");
  const mw = kyaMiddleware({ feed: new FeedCache("https://shield.example/feed", "t", { fetchImpl: feedFetch(agents) }) });
  const nreq = { method: req.method, url: req.path + (req.query ? "?" + req.query : ""), headers: { host: req.host } };
  for (const [k, v] of Object.entries(req.headers)) nreq.headers[k.toLowerCase()] = v;
  const res = { statusCode: 200, hdrs: {}, setHeader(k, v) { this.hdrs[k.toLowerCase()] = v; }, end() { this.ended = true; } };
  let nextCalled = false;
  await mw(nreq, res, () => { nextCalled = true; });
  result.node = nextCalled
    ? { status: 200, forwarded: nreq.headers, location: null }
    : { status: res.statusCode, forwarded: null, location: res.hdrs.location || null };
  return result;
}

const result = mode === "decide" ? await runDecide() : await runWrappers();
process.stdout.write(JSON.stringify(result));
