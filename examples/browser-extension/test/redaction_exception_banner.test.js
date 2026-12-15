// node --test examples/browser-extension/test
// Values the device agent masked: the banner offers Request exception, which
// opens the agent's page to pick the values to keep (extension 1.11.0, agent
// 0.14.0; docs/specs/redaction-exception-requests.md, task 4).
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const source = fs.readFileSync(path.join(__dirname, "..", "content.js"), "utf8");

function fn(name) {
  const start = source.indexOf("  function " + name + "(");
  assert.ok(start > 0, "content.js layout changed: " + name);
  const end = source.indexOf("\n  }\n", start);
  return source.slice(start, end + 4);
}

const same = (a, b) => assert.strictEqual(JSON.stringify(a), JSON.stringify(b));

function load() {
  const ctx = { shown: [], sent: [], hidden: 0 };
  vm.runInNewContext(`
    function banner(kind, msg, opts) { shown.push({ kind, msg, opts: opts || {} }); }
    function hideBanner() { hidden++; }
    const chrome = { runtime: { sendMessage(m) { sent.push(m); } } };
  ` + fn("redactBanner"), ctx);
  return ctx;
}

test("masked values with a token: a sticky banner whose button opens the agent's page", () => {
  const ctx = load();
  vm.runInContext("redactBanner({ reason: 'Values were masked: rule email-mask.', redaction_token: 'AbCdEfGhIjKlMnOpQrStUvWx' })", ctx);
  const b = ctx.shown[0];
  assert.strictEqual(b.kind, "warn");
  assert.strictEqual(b.msg, "Values were masked: rule email-mask.");
  assert.strictEqual(b.opts.sticky, true);
  same(b.opts.actions.map((a) => a.label), ["Request exception"]);
  b.opts.actions[0].onClick();
  same(ctx.sent, [{ type: "shield-open-agent-redacted", token: "AbCdEfGhIjKlMnOpQrStUvWx" }]);
  assert.strictEqual(ctx.hidden, 1);
});

test("without a token (older agent, or requests off) the banner is as before", () => {
  const ctx = load();
  vm.runInContext("redactBanner({ reason: '' , redaction_token: '' })", ctx);
  same(ctx.shown[0], { kind: "warn", msg: "Sensitive values were replaced before sending", opts: {} });
});

test("the redact branch of guard uses it", () => {
  const branch = source.slice(source.indexOf("      if (v.redact) {"), source.indexOf("      if (v.justify) {"));
  assert.match(branch, /redactBanner\(v\);/);
});

// ── agent_client.js ──

function client(responses) {
  delete require.cache[require.resolve("../agent_client.js")];
  global.chrome = { runtime: { lastError: null, sendNativeMessage(_n, _m, cb) {
    cb({ ok: true, port: 47823, secret: "s3cret" }); } } };
  global.fetch = async () => {
    const next = responses.shift();
    return { status: 200, ok: true, json: async () => next };
  };
  return require("../agent_client.js");
}

const TOKEN = "AbCdEfGhIjKlMnOpQrStUvWx";

test("the agent's redact carries its token, and its link leaves the banner text", async () => {
  const mod = client([{ action: "redact", verdict: "redact", enforced: true, text: "to [EMAIL]",
    notice: `Values were masked: rule email-mask. To keep some of them, ask at http://127.0.0.1:47823/redacted/${TOKEN}`,
    redaction_token: TOKEN }]);
  const v = await mod.agentScreen("to ana@x.io", "claude.ai");
  assert.deepStrictEqual([v.redact, v.text, v.redaction_token, v.reason],
                         [true, "to [EMAIL]", TOKEN, "Values were masked: rule email-mask."]);
  assert.strictEqual(await mod.agentRedactedUrl(TOKEN), `http://127.0.0.1:47823/redacted/${TOKEN}`);
});

test("a token that is not the agent's shape is dropped, and opens nothing", async () => {
  const mod = client([{ action: "redact", verdict: "redact", enforced: true, text: "x",
    notice: "Masked. To keep some of them, ask at http://evil/", redaction_token: "../../v1/local/status" }]);
  const v = await mod.agentScreen("x", "claude.ai");
  assert.strictEqual(v.redaction_token, "");
  assert.strictEqual(v.reason, "Masked. To keep some of them, ask at http://evil/");
  assert.strictEqual(await mod.agentRedactedUrl("../../v1/local/status"), null);
  assert.strictEqual(await mod.agentRedactedUrl(""), null);
});
