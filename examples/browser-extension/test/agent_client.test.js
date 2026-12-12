// node --test examples/browser-extension/test
// The extension's device-agent client, with chrome.runtime and fetch stubbed.
const test = require("node:test");
const assert = require("node:assert");

function load({ hello, responses }) {
  delete require.cache[require.resolve("../agent_client.js")];
  const calls = { native: 0, fetch: [] };
  global.chrome = {
    runtime: {
      lastError: null,
      sendNativeMessage(name, msg, cb) {
        calls.native++;
        assert.strictEqual(name, "ai.votal.device_agent");
        const r = typeof hello === "function" ? hello(calls.native) : hello;
        global.chrome.runtime.lastError = r === "missing" ? { message: "not found" } : null;
        cb(r === "missing" ? undefined : r);
      },
    },
  };
  global.fetch = async (url, opts) => {
    calls.fetch.push({ url, opts });
    const next = responses.shift();
    if (next instanceof Error) throw next;
    return { status: next.status || 200, ok: (next.status || 200) < 400, json: async () => next.body };
  };
  const mod = require("../agent_client.js");
  return { mod, calls };
}

const HELLO = { ok: true, port: 47823, secret: "s3cret" };

test("no agent: null, so the extension screens through Shield as before", async () => {
  const { mod, calls } = load({ hello: "missing", responses: [] });
  assert.strictEqual(await mod.agentScreen("hi", "chatgpt.com"), null);
  assert.strictEqual(await mod.agentScreen("hi", "chatgpt.com"), null);
  assert.strictEqual(calls.native, 1, "a missing agent is remembered, not asked every prompt");
  assert.strictEqual(calls.fetch.length, 0);
});

test("asks the loopback API with the secret and maps a block", async () => {
  const { mod, calls } = load({ hello: HELLO, responses: [{ body: {
    action: "block", verdict: "block", enforced: true, notice: "Blocked: credentials",
    prompt_sha256: "ab", destination: "chatgpt.com" } }] });
  const v = await mod.agentScreen("my password", "chatgpt.com");
  assert.deepStrictEqual([v.block, v.source, v.reason], [true, "agent", "Blocked: credentials"]);
  const call = calls.fetch[0];
  assert.strictEqual(call.url, "http://127.0.0.1:47823/v1/local/check");
  assert.strictEqual(call.opts.headers["X-Votal-Local-Secret"], "s3cret");
  assert.deepStrictEqual(JSON.parse(call.opts.body), { text: "my password", destination: "chatgpt.com", app: "browser" });
});

test("redact carries the text to send; justify carries what the reason needs", async () => {
  const { mod } = load({ hello: HELLO, responses: [
    { body: { action: "redact", verdict: "redact", enforced: true, text: "key [AWS_KEY]" } },
    { body: { action: "justify", verdict: "justify", enforced: true, prompt_sha256: "cd", destination: "claude.ai", notice: "Looks like health data" } },
    { body: { granted: true } },
  ] });
  const r = await mod.agentScreen("key AKIA...", "chatgpt.com");
  assert.deepStrictEqual([r.redact, r.text], [true, "key [AWS_KEY]"]);
  const j = await mod.agentScreen("patient notes", "claude.ai");
  assert.deepStrictEqual([j.justify, j.prompt_sha256, j.destination], [true, "cd", "claude.ai"]);
  assert.strictEqual(await mod.agentJustify("cd", "claude.ai", "case 42"), true);
});

test("monitor mode allows and says what would have happened", async () => {
  const { mod } = load({ hello: HELLO, responses: [
    { body: { action: "allow", verdict: "block", enforced: false } }] });
  const v = await mod.agentScreen("x", "chatgpt.com");
  assert.deepStrictEqual([v.block, v.warn, v.mode], [false, true, "monitor"]);
});

test("a new secret after a reinstall is fetched once, then the call is retried", async () => {
  let n = 0;
  const { mod, calls } = load({ hello: () => ({ ok: true, port: 47823, secret: "s" + (++n) }), responses: [
    { status: 401, body: { error: "wrong secret" } },
    { body: { action: "allow", verdict: "allow", enforced: true } }] });
  const v = await mod.agentScreen("x", "chatgpt.com");
  assert.strictEqual(v.block, false);
  assert.strictEqual(calls.fetch[1].opts.headers["X-Votal-Local-Secret"], "s2");
});

test("an agent that stopped answering falls back, and is looked for again", async () => {
  const { mod, calls } = load({ hello: HELLO, responses: [new Error("ECONNREFUSED"),
    { body: { action: "allow", verdict: "allow", enforced: true } }] });
  assert.strictEqual(await mod.agentScreen("x", "chatgpt.com"), null);
  assert.notStrictEqual(await mod.agentScreen("x", "chatgpt.com"), null);
  assert.strictEqual(calls.native, 2);
});

// ── one check, one request (docs/specs/agent-extension-one-upload-check.md) ──

test("uploads are left to the agent only on its yes, remembered per site for a minute", async () => {
  const { mod, calls } = load({ hello: HELLO, responses: [
    { body: { screens: true } }, { body: { screens: false } }, { status: 404, body: {} }, { body: { screens: true } }] });
  mod.UPLOAD_ANSWERS.clear();
  assert.strictEqual(await mod.agentScreensUploads("chatgpt.com"), true);
  assert.strictEqual(await mod.agentScreensUploads("chatgpt.com"), true);       // cached
  assert.strictEqual(calls.fetch.length, 1);
  assert.strictEqual(calls.fetch[0].url, "http://127.0.0.1:47823/v1/local/uploads");
  assert.deepStrictEqual(JSON.parse(calls.fetch[0].opts.body), { destination: "chatgpt.com" });
  assert.strictEqual(await mod.agentScreensUploads("gemini.google.com"), false);
  assert.strictEqual(await mod.agentScreensUploads("claude.ai"), null);          // an older agent: 404
  const realNow = Date.now;
  Date.now = () => realNow() + 61000;
  try { assert.strictEqual(await mod.agentScreensUploads("chatgpt.com"), true); } finally { Date.now = realNow; }
  assert.strictEqual(calls.fetch.length, 4);
});

test("no agent: uploads are not left to anyone", async () => {
  const { mod } = load({ hello: "missing", responses: [] });
  mod.UPLOAD_ANSWERS.clear();
  assert.strictEqual(await mod.agentScreensUploads("chatgpt.com"), null);
});

test("a block the agent decided carries its exception token; asking goes to the agent", async () => {
  const { mod, calls } = load({ hello: HELLO, responses: [
    { body: { action: "block", verdict: "block", enforced: true, notice: "n", exception_token: "tok1" } },
    { body: { status: "pending", always: false, answer: "" } },
    { status: 409, body: { status: "blocked", message: "Say why you need to send it (at least 3 characters)." } },
    { status: 404, body: { error: "no such block" } }] });
  assert.strictEqual((await mod.agentScreen("x", "chatgpt.com")).exception_token, "tok1");
  assert.deepStrictEqual(await mod.agentException("tok1", "Audit season"), { status: "pending", always: false, answer: "" });
  assert.strictEqual(calls.fetch[1].url, "http://127.0.0.1:47823/v1/local/exception");
  assert.deepStrictEqual(JSON.parse(calls.fetch[1].opts.body), { token: "tok1", reason: "Audit season" });
  assert.match((await mod.agentException("tok1", "x")).message, /3 characters/);
  assert.strictEqual(await mod.agentException("gone"), null);
  assert.deepStrictEqual(JSON.parse(calls.fetch[3].opts.body), { token: "gone" });   // status only
});

test("the agent's request link is left out of the banner text when the button asks instead", async () => {
  const notice = "Blocked by your company's AI data policy: pricing. Ask for an exception at http://127.0.0.1:47823/exception/tok1";
  let { mod } = load({ hello: HELLO, responses: [
    { body: { action: "block", verdict: "block", enforced: true, notice, exception_token: "tok1" } }] });
  assert.strictEqual((await mod.agentScreen("x", "chatgpt.com")).reason,
                     "Blocked by your company's AI data policy: pricing.");
  ({ mod } = load({ hello: HELLO, responses: [
    { body: { action: "block", verdict: "block", enforced: true, notice: "Blocked: rule r1." } }] }));
  assert.strictEqual((await mod.agentScreen("x", "chatgpt.com")).reason, "Blocked: rule r1.");
});

test("a guardrail set to warn: sent, and marked warned so the banner shows (AG-40)", async () => {
  const { mod } = load({ hello: HELLO, responses: [
    { body: { action: "allow", verdict: "monitor", enforced: true, warned: true,
              notice: "Flagged by your company's AI data policy: toxicity. It was sent; take care with what you share." } },
    { body: { action: "allow", verdict: "allow", enforced: true, warned: false } },
  ] });
  const w = await mod.agentScreen("you idiot", "chatgpt.com");
  assert.deepStrictEqual([w.block, w.warn, w.warned, w.mode], [false, true, true, "enforce"]);
  assert.match(w.reason, /^Flagged by your company's AI data policy/);
  const ok = await mod.agentScreen("hello", "chatgpt.com");
  assert.deepStrictEqual([ok.warn, ok.warned], [false, undefined]);
});
