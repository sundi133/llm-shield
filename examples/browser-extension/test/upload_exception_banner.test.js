// node --test examples/browser-extension/test
// Blocked uploads offer "Request exception" like blocked prompts
// (docs/specs/extension-upload-exception.md, task 3). The real blockBanner,
// guardFiles and approvedDetail from content.js run here with banner() and
// the screening call stubbed.
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const source = fs.readFileSync(path.join(__dirname, "..", "content.js"), "utf8");

function fn(name) {
  const start = source.indexOf("  function " + name + "(") >= 0
    ? source.indexOf("  function " + name + "(")
    : source.indexOf("  async function " + name + "(");
  assert.ok(start > 0, "content.js layout changed: " + name);
  const end = source.indexOf("\n  }\n", start);
  return source.slice(start, end + 4);
}

function load(verdicts) {
  const ctx = { shown: [], asked: [], verdicts: verdicts || [] };
  vm.runInNewContext(`
    function banner(kind, msg, opts) { shown.push({ kind, msg, actions: ((opts || {}).actions || []) }); }
    function askForm(text, file, agentToken) { asked.push({ text, file, agentToken }); }
    function unavailableNotice() { return { kind: "block", title: "Unavailable.", detail: "" }; }
    let i = 0;
    async function screenOneFile() { return verdicts[i++]; }
  ` + fn("sentence") + fn("blockBanner") + fn("approvedDetail") + fn("guardFiles"), ctx);
  return ctx;
}

// Values made inside the vm are another realm's objects: compare as JSON.
const same = (a, b) => assert.strictEqual(JSON.stringify(a), JSON.stringify(b));

const FILE = { name: "vendors.xlsx", type: "application/vnd.ms-excel", size: 10 };

test("a blocked upload offers Request exception, and asking is for that file", async () => {
  const ctx = load([{ block: true, reason: "Custom input policy: shares account numbers" }]);
  const r = await ctx.guardFiles([FILE]);
  assert.strictEqual(r.allow, false);
  const b = ctx.shown[0];
  assert.strictEqual(b.kind, "block");
  assert.strictEqual(b.msg.detail, "Attachment 'vendors.xlsx': Custom input policy: shares account numbers.");
  same(b.actions.map((a) => a.label), ["Request exception"]);
  b.actions[0].onClick();
  assert.strictEqual(ctx.asked[0].file, FILE);
});

test("a pending, denied or no-longer-covered upload says so", async () => {
  let ctx = load([{ block: true, reason: "r", exception: { status: "pending" } }]);
  await ctx.guardFiles([FILE]);
  assert.match(ctx.shown[0].msg.detail, /waiting for review\.$/);
  same(ctx.shown[0].actions, []);

  ctx = load([{ block: true, reason: "r", exception: { status: "denied", decision: { reason: "Not this file" } } }]);
  await ctx.guardFiles([FILE]);
  assert.match(ctx.shown[0].msg.detail, /denied: Not this file\.$/);
  same(ctx.shown[0].actions.map((a) => a.label), ["Ask again"]);

  ctx = load([{ block: true, reason: "r", exception: { error: "new_violation" } }]);
  await ctx.guardFiles([FILE]);
  assert.match(ctx.shown[0].msg.detail, /does not cover this\.$/);
});

test("an upload released by an approval says so; monitor mode never offers a request", async () => {
  let ctx = load([{ block: false, exception: { released: true } }]);
  assert.strictEqual((await ctx.guardFiles([FILE])).allow, true);
  assert.strictEqual(ctx.shown[0].kind, "ok");
  assert.match(ctx.shown[0].msg.detail, /'vendors.xlsx'/);

  ctx = load([{ block: false, warn: true, reason: "r", exception: {} }]);
  assert.strictEqual((await ctx.guardFiles([FILE])).allow, true);
  assert.ok(ctx.shown.every((s) => s.actions.length === 0));
});

test("a text block still offers the same request for the prompt", () => {
  const ctx = load();
  vm.runInContext("blockBanner('the prompt', { reason: 'r' })", ctx);
  same(ctx.shown[0].msg, { title: "Blocked by Shield.", detail: "r." });
  ctx.shown[0].actions[0].onClick();
  assert.strictEqual(ctx.asked[0].text, "the prompt");
  assert.strictEqual(ctx.asked[0].file, undefined);
  assert.strictEqual(ctx.asked[0].agentToken, null);
});

test("the approval notice says what to do: attach again, once or every time", () => {
  const ctx = load();
  const say = (c) => vm.runInContext("approvedDetail(" + JSON.stringify(c) + ")", ctx);
  assert.strictEqual(say({ kind: "file", file_name: "a.pdf", decision: { always: true } }),
                     "Attach 'a.pdf' again to upload it. It is allowed every time from now on.");
  assert.strictEqual(say({ kind: "file", file_name: "a.pdf", decision: {} }), "Attach 'a.pdf' again to upload it once.");
  assert.strictEqual(say({ kind: "prompt", decision: null }), "Send the same prompt again to send it once.");
  assert.strictEqual(say({ kind: "prompt", decision: { always: true } }),
                     "Send the same prompt again. It is allowed every time from now on.");
});

// ── blocks the device agent decided (docs/specs/agent-extension-one-upload-check.md) ──

test("an agent block with a token asks through the agent; without one there is nothing to ask", () => {
  const ctx = load();
  vm.runInContext("blockBanner('p', { reason: 'r', source: 'agent', exception_token: 'tok1' })", ctx);
  same(ctx.shown[0].actions.map((a) => a.label), ["Request exception"]);
  ctx.shown[0].actions[0].onClick();
  assert.strictEqual(ctx.asked[0].text, "p");
  assert.strictEqual(ctx.asked[0].agentToken, "tok1");
  vm.runInContext("blockBanner('p', { reason: 'r', source: 'agent', exception_token: '' })", ctx);
  same(ctx.shown[1].actions, []);
  vm.runInContext("blockBanner('p', { reason: 'r', source: 'agent', exception_token: 'tok1', exception: { status: 'pending' } })", ctx);
  assert.match(ctx.shown[2].msg.detail, /waiting for review\.$/);
});

test("an upload left to the agent passes with no banner", async () => {
  const ctx = load([{ block: false, warn: false, reason: "", deferred: "agent" }]);
  assert.strictEqual((await ctx.guardFiles([FILE])).allow, true);
  same(ctx.shown, []);
});

test("a prompt the agent blocked gets the block banner with Request exception (1.6.7)", async () => {
  // 1.6.5 showed the agent's text only: no button, a 127.0.0.1 link instead.
  const ctx = { shown: [], asked: [] };
  vm.runInNewContext(`
    function banner(kind, msg, opts) { shown.push({ kind, msg, actions: ((opts || {}).actions || []) }); }
    function askForm(text, file, agentToken) { asked.push({ text, file, agentToken }); }
    function getText() { return "our margin is 62%"; }
    let next = null;
    async function screen() { return next; }
  ` + fn("sentence") + fn("blockBanner") + fn("guard"), ctx);
  vm.runInContext("next = { source: 'agent', block: true, reason: 'Blocked by your company\\'s AI data policy: pricing.', exception_token: 'tok1' }", ctx);
  assert.strictEqual((await ctx.guard(() => ({}))).allow, false);
  assert.strictEqual(ctx.shown[0].msg.title, "Blocked by Shield.");
  same(ctx.shown[0].actions.map((a) => a.label), ["Request exception"]);
  ctx.shown[0].actions[0].onClick();
  same(ctx.asked[0], { text: "our margin is 62%", agentToken: "tok1" });
  vm.runInContext("next = { source: 'agent', block: true, reason: 'Matches rule r1', exception_token: '' }", ctx);
  await ctx.guard(() => ({}));
  same(ctx.shown[1].actions, []);
});
