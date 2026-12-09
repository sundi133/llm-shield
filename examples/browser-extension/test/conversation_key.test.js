// node --test examples/browser-extension/test/*.test.js
// Which chat a prompt belongs to (docs/specs/conversation-memory.md, task 3).
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { chatIdFromPath, conversationTracker } = require("../conversation_key.js");

test("the chat id is read from each site's URL", () => {
  assert.strictEqual(chatIdFromPath("/c/6750a1b2-0000-4000-8000-00000000c0de"),
    "6750a1b2-0000-4000-8000-00000000c0de");
  assert.strictEqual(chatIdFromPath("/g/g-abc123-helper/c/67aa00bb11"), "67aa00bb11");
  assert.strictEqual(chatIdFromPath("/chat/9f2e1100-aaaa"), "9f2e1100-aaaa");
  assert.strictEqual(chatIdFromPath("/app/0f1e2d3c4b5a"), "0f1e2d3c4b5a");
  for (const p of ["/", "/new", "", "/c/", "/c/ab", "/settings/c/0123456789", undefined]) {
    assert.strictEqual(chatIdFromPath(p), "", String(p));
  }
});

test("a known chat sends its id only", () => {
  const t = conversationTracker(() => "r1");
  assert.deepStrictEqual(t.next("/c/chat-aaaa01"), { conversation_key: "chat-aaaa01" });
  assert.deepStrictEqual(t.next("/c/chat-aaaa01"), { conversation_key: "chat-aaaa01" });
});

test("a new chat uses the page key, then hands it to the real id", () => {
  const t = conversationTracker(() => "r1");
  assert.deepStrictEqual(t.next("/"), { conversation_key: "tab:r1" });
  const handed = { conversation_key: "chat-bbbb02", previous_key: "tab:r1" };
  assert.deepStrictEqual(t.next("/c/chat-bbbb02"), handed);
  assert.deepStrictEqual(t.next("/c/chat-bbbb02"), handed, "repeated: a blocked prompt moves nothing");
});

test("opening another chat does not carry the page key there", () => {
  const t = conversationTracker(() => "r1");
  t.next("/");
  t.next("/c/chat-bbbb02");
  assert.deepStrictEqual(t.next("/c/chat-cccc03"), { conversation_key: "chat-cccc03" });
});

test("starting a new chat after being in one gets a new page key", () => {
  let n = 0;
  const t = conversationTracker(() => "r" + ++n);
  t.next("/c/chat-aaaa01");
  assert.deepStrictEqual(t.next("/"), { conversation_key: "tab:r2" });
  assert.deepStrictEqual(t.next("/c/chat-dddd04"), { conversation_key: "chat-dddd04", previous_key: "tab:r2" });
});

test("page keys are random per page", () => {
  const a = conversationTracker().next("/").conversation_key;
  const b = conversationTracker().next("/").conversation_key;
  assert.match(a, /^tab:[0-9a-f]{16}$/);
  assert.notStrictEqual(a, b);
});

test("the background sends the key as context, and nothing when there is none", () => {
  const src = fs.readFileSync(path.join(__dirname, "..", "background.js"), "utf8");
  const start = src.indexOf("function conversationContext");
  const end = src.indexOf("\n}\n", start) + 2;
  const ctx = {};
  vm.runInNewContext(src.slice(start, end) + "\nthis.f = conversationContext;", ctx);
  assert.strictEqual(ctx.f(undefined), undefined);
  assert.strictEqual(ctx.f({ conversation_key: "" }), undefined);
  assert.deepStrictEqual(JSON.parse(JSON.stringify(ctx.f({ conversation_key: "c1" }))), { conversation_key: "c1" });
  assert.deepStrictEqual(JSON.parse(JSON.stringify(ctx.f({ conversation_key: "c1", previous_key: "tab:x" }))),
    { conversation_key: "c1", previous_key: "tab:x" });
  assert.strictEqual(ctx.f({ conversation_key: "k".repeat(500) }).conversation_key.length, 200);
  assert.match(src, /context: conversationContext\(conv\)/);
});

test("the manifest loads conversation_key.js before content.js", () => {
  const m = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "manifest.json"), "utf8"));
  const js = m.content_scripts.find((c) => c.js.includes("content.js")).js;
  assert.ok(js.indexOf("conversation_key.js") > -1 && js.indexOf("conversation_key.js") < js.indexOf("content.js"));
});
