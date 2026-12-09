// node --test examples/browser-extension/test
// AI reply inspection in the page (docs/specs/ai-reply-inspection.md, task 3).
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const RW = require("../reply_watch.js");

test("ChatGPT and Claude replies are watched; other sites are not (yet)", () => {
  assert.strictEqual(RW.siteFor("chatgpt.com").name, "chatgpt.com");
  assert.strictEqual(RW.siteFor("chat.openai.com").name, "chat.openai.com");
  assert.strictEqual(RW.siteFor("claude.ai").name, "claude.ai");
  assert.strictEqual(RW.siteFor("gemini.google.com"), null);
  assert.strictEqual(RW.siteFor("evilchatgpt.com"), null);
});

test("the conversation id ties the reply row to its prompt row", () => {
  assert.strictEqual(RW.conversationId(RW.siteFor("chatgpt.com"), "/c/6750-ab12"), "6750-ab12");
  assert.strictEqual(RW.conversationId(RW.siteFor("claude.ai"), "/chat/9f2e-11"), "9f2e-11");
  assert.strictEqual(RW.conversationId(RW.siteFor("claude.ai"), "/new"), "");
});

test("the same text hashes the same; any change does not", () => {
  assert.strictEqual(RW.textHash("hello world"), RW.textHash("hello world"));
  assert.notStrictEqual(RW.textHash("hello world"), RW.textHash("hello world!"));
  assert.match(RW.textHash(""), /^[0-9a-f]{8}$/);
});

test("a short reply is sent whole and offsets map one to one", () => {
  const p = RW.prepare("abc def");
  assert.strictEqual(p.text, "abc def");
  assert.strictEqual(p.truncated, false);
  assert.strictEqual(p.toOriginal(4), 4);
});

test("a long reply sends its head and tail, and tail offsets map back", () => {
  const text = "h".repeat(RW.HEAD_CHARS) + "m".repeat(50000) + "SECRET" + "t".repeat(RW.TAIL_CHARS - 6);
  const p = RW.prepare(text);
  assert.strictEqual(p.truncated, true);
  assert.ok(p.text.length < RW.MAX_CHARS + 20);
  const at = p.text.indexOf("SECRET");
  assert.ok(at > 0);
  const orig = p.toOriginal(at);
  assert.strictEqual(text.slice(orig, orig + 6), "SECRET");
  assert.strictEqual(p.toOriginal(RW.HEAD_CHARS + 2), -1, "inside the cut marker");
});

test("a match inside one text node masks that node's range", () => {
  // "Project Falcon" at 6..20 of "Sure. Project Falcon ships"
  assert.deepStrictEqual(RW.planMask([26], [{ start: 6, end: 20 }]),
    [{ node: 0, start: 6, end: 20 }]);
});

test("a match split across text nodes (code highlighting) masks each node's share", () => {
  // nodes: "key = " (6) | "INT-20" (6) | "4511;" (5)
  const plan = RW.planMask([6, 6, 5], [{ start: 6, end: 16 }]);
  assert.deepStrictEqual(plan, [{ node: 1, start: 0, end: 6 }, { node: 2, start: 0, end: 4 }]);
});

test("several matches in one node are applied from the end, so offsets stay valid", () => {
  const plan = RW.planMask([40], [{ start: 2, end: 5 }, { start: 20, end: 30 }]);
  assert.deepStrictEqual(plan.map((p) => p.start), [20, 2]);
});

test("a match that cannot be placed returns null, so the reply is hidden instead", () => {
  assert.strictEqual(RW.planMask([10], [{ start: 5, end: 50 }]), null);
  assert.strictEqual(RW.planMask([10], [{ start: 5, end: 5 }]), null);
  assert.strictEqual(RW.planMask([10], [{ start: "a", end: 3 }]), null);
  const p = RW.prepare("h".repeat(RW.HEAD_CHARS + RW.TAIL_CHARS + 100));
  assert.strictEqual(RW.planMask([p.text.length + 100], [{ start: RW.HEAD_CHARS + 1, end: RW.HEAD_CHARS + 3 }],
    p.toOriginal), null, "a match in the cut marker cannot be placed");
});

test("Shield's answer becomes what the page does", () => {
  assert.deepStrictEqual(RW.decide({ inspection: "off" }), { kind: "off" });
  assert.strictEqual(RW.decide({ inspection: "on", reply_action: "mask", reason: "r" }).kind, "mask");
  assert.strictEqual(RW.decide({ inspection: "on", reply_action: "hide" }).kind, "hide");
  assert.strictEqual(RW.decide({ inspection: "on", reply_action: "flag" }).kind, "flag");
  assert.strictEqual(RW.decide({ inspection: "on", reply_action: "pass" }).kind, "pass");
  assert.strictEqual(RW.decide({ error: "timeout" }).kind, "none", "fail open");
  assert.strictEqual(RW.decide(null).kind, "none");
});

test("the manifest loads reply_watch.js on ChatGPT and Claude", () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "manifest.json"), "utf8"));
  const cs = manifest.content_scripts.find((c) => c.js.includes("reply_watch.js"));
  assert.ok(cs, "reply_watch.js is not a content script");
  for (const host of ["https://chatgpt.com/*", "https://claude.ai/*"]) assert.ok(cs.matches.includes(host));
});

test("the background answers shield-screen-reply", () => {
  const bg = fs.readFileSync(path.join(__dirname, "..", "background.js"), "utf8");
  assert.match(bg, /msg\.type === "shield-screen-reply"/);
  assert.match(bg, /source: "ai_reply"/);
});
