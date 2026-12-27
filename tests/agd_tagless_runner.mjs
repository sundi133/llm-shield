// Test driver for examples/agd-tagless (tests/test_agd_tagless_recipes.py).
//   node agd_tagless_runner.mjs vectors  <vectors.json>  -> the JS core's answer for every vector
//   node agd_tagless_runner.mjs node     <case.json>     -> what the Node middleware answered and sent
//   node agd_tagless_runner.mjs worker   <case.json>     -> what the Cloudflare Worker answered and sent
import { readFileSync } from "node:fs";
import http from "node:http";
import * as core from "../examples/agd-tagless/agd-tagless.mjs";

const [mode, file] = process.argv.slice(2);
const input = JSON.parse(readFileSync(file, "utf8"));

async function vectors(v) {
  const s = v.secret, H = v.hour;
  return {
    patterns: core.PATTERNS, discovery: core.DISCOVERY, bypass: core.BYPASS_HEADERS,
    labels: v.labels.map((x) => core.labels(x.path, x.query, x.body, x.headers)),
    template: await Promise.all(v.template.map((x) => core.template(x.path, H, s))),
    routes: v.routes.map((x) => core.routeGroup(x.path, x.routes)),
    crumb_net: v.crumb_net.map((x) => core.crumbNet(x.ip)),
    breadcrumb: await Promise.all(v.breadcrumb.map((x) => core.breadcrumbCode(s, x.ip, x.ua, x.chua, H))),
    valid: await Promise.all(v.valid.map((x) => core.breadcrumbValid(s, x.code))),
    decoy_key: v.decoy_key.map((x) => core.decoyKey(x.cfg, x.headers, x.query, x.body)),
    size_bucket: v.size_bucket.map((x) => core.sizeBucket(x.n)),
    summaries: await Promise.all(v.summaries.map((x) => core.summarize(x.cfg, x.req, x.res, x.now, () => 0.5))),
    hint: await Promise.all(v.hint.map((x) => core.hint(x.cfg, x.req, x.status, x.now))),
  };
}

function recorder() {
  const sent = [];
  const fetchImpl = async (url, init) => {
    sent.push({ url, headers: init.headers, batch: JSON.parse(init.body) });
    return new Response(null, { status: 204 });
  };
  return { sent, fetchImpl };
}

async function nodeCase(c) {
  const { taglessMiddleware } = await import("../examples/agd-tagless/node-middleware.mjs");
  const rec = recorder();
  const sender = new core.Sender(c.cfg, { fetchImpl: rec.fetchImpl });
  const mw = taglessMiddleware(c.cfg, { sender, ipHeader: "x-forwarded-for", authOf: () => "service" });
  const server = http.createServer((req, res) => {
    mw(req, res, () => {
      if (req.url.startsWith("/boom")) throw new Error("app error");          // the app's own error
      const route = c.routes[req.url.split("?")[0]] || { status: 404, body: "nope" };
      res.statusCode = route.status;
      res.setHeader("content-type", "text/plain");
      res.end(route.body);                                                    // implicit writeHead
    }).catch(() => {});
  });
  server.on("clientError", () => {});
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${server.address().port}`;
  const answers = [];
  for (const r of c.requests) {
    const resp = await fetch(base + r.path, { method: r.method || "GET", headers: r.headers || {} });
    answers.push({ status: resp.status, hint: resp.headers.get("x-debug-hint"), body: await resp.text() });
  }
  await new Promise((r) => setTimeout(r, 50));                                 // let finish handlers run
  await sender.flush();
  server.close();
  return { answers, sent: rec.sent };
}

async function workerCase(c) {
  const worker = (await import("../examples/agd-tagless/cloudflare-worker.mjs")).default;
  const rec = recorder();
  const realFetch = globalThis.fetch;
  const answers = [];
  globalThis.fetch = async (target, init) => {
    if (typeof target === "string" && target.endsWith("/r")) return rec.fetchImpl(target, init);
    const url = new URL(target.url);
    if (url.pathname === "/throw") throw new Error("origin down");
    const route = c.routes[url.pathname] || { status: 404, body: "nope" };
    return new Response(route.body, { status: route.status, headers: { "content-length": String(route.body.length) } });
  };
  for (const r of c.requests) {
    const waits = [];
    try {
      const resp = await worker.fetch(new Request("https://shop.example" + r.path, { method: r.method || "GET",
        headers: r.headers || {}, body: r.body || undefined }), c.env, { waitUntil: (p) => waits.push(p) });
      answers.push({ status: resp.status, hint: resp.headers.get("x-debug-hint"), body: await resp.text() });
    } catch (e) {
      answers.push({ error: String(e.message) });
    }
    await Promise.all(waits);
  }
  await (await import("../examples/agd-tagless/cloudflare-worker.mjs")).drain();
  globalThis.fetch = realFetch;
  return { answers, sent: rec.sent };
}

const out = mode === "vectors" ? await vectors(input) : mode === "node" ? await nodeCase(input) : await workerCase(input);
process.stdout.write(JSON.stringify(out));
