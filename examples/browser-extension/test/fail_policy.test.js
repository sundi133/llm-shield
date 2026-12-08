// node --test examples/browser-extension/test
// No verdict from Shield (timeout, network or HTTP error): held in enforce
// mode unless managed policy sets failOpen, sent with a note in monitor mode.
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const { failsOpen, unavailableVerdict, unavailableNotice, disconnectedVerdict } = require("../fail_policy.js");

const EXT = path.join(__dirname, "..");
const id = { userId: "", deviceId: "inst-1" };

test("enforce mode holds a prompt Shield could not check", () => {
  const v = unavailableVerdict({ mode: "enforce" }, "Failed to fetch", id);
  assert.strictEqual(v.block, true);
  assert.strictEqual(v.reason, "guardrails unavailable");
  assert.strictEqual(v.error, "Failed to fetch");
  const n = unavailableNotice(v, "");
  assert.strictEqual(n.allow, false);
  assert.strictEqual(n.kind, "block");
  assert.match(n.detail, /Shield could not be reached \(Failed to fetch\)/);
  assert.match(n.detail, /prompts/);
});

test("enforce mode with managed failOpen sends it with a note", () => {
  const v = unavailableVerdict({ mode: "enforce", failOpen: true }, "HTTP 503", id);
  assert.strictEqual(v.block, false);
  const n = unavailableNotice(v, "");
  assert.deepStrictEqual([n.allow, n.kind], [true, "warn"]);
  assert.strictEqual(n.detail, "Sent without screening (HTTP 503).");
});

test("monitor mode never blocks", () => {
  for (const failOpen of [undefined, false, true]) {
    const v = unavailableVerdict({ mode: "monitor", failOpen }, "timeout", id);
    assert.strictEqual(v.block, false);
    assert.strictEqual(unavailableNotice(v, "").allow, true);
  }
});

test("only an explicit true fails open in enforce mode", () => {
  for (const failOpen of [undefined, false, "true", 1, null]) {
    assert.strictEqual(failsOpen({ mode: "enforce", failOpen }), false, String(failOpen));
  }
  assert.strictEqual(failsOpen(null), false);
});

test("an attachment names the file", () => {
  const held = unavailableNotice(unavailableVerdict({ mode: "enforce" }, "HTTP 401", id), "kyc.csv");
  assert.strictEqual(held.allow, false);
  assert.match(held.detail, /^Attachment 'kyc.csv': Shield could not be reached \(HTTP 401\)/);
  assert.match(held.detail, /files/);
  const sent = unavailableNotice(unavailableVerdict({ mode: "monitor" }, "HTTP 401", id), "kyc.csv");
  assert.strictEqual(sent.detail, "Attachment 'kyc.csv' sent without screening (HTTP 401).");
});

// The wiring: the page decides with the same helper, before any other check
// lets a verdict with an error through, and every no-verdict path in the
// background goes through unavailableVerdict.
test("the page and the background use the policy for every no-verdict path", () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(EXT, "manifest.json"), "utf8"));
  const js = manifest.content_scripts[0].js;
  assert.ok(js.indexOf("fail_policy.js") > -1 && js.indexOf("fail_policy.js") < js.indexOf("content.js"));

  const bg = fs.readFileSync(path.join(EXT, "background.js"), "utf8");
  assert.ok(bg.includes('importScripts("fail_policy.js")'));
  assert.strictEqual((bg.match(/unavailableVerdict\(/g) || []).length, 6);
  assert.ok(!/block:\s*false[^}]*error:\s*("HTTP|String\(e\)|"no shieldUrl)/.test(bg),
    "a Shield error returns a hard-coded block: false");

  const content = fs.readFileSync(path.join(EXT, "content.js"), "utf8");
  const guard = content.slice(content.indexOf("async function guard("));
  const decide = guard.indexOf("unavailableNotice(v");
  // Shield's block (the agent's comes earlier: an agent verdict has no error).
  const shieldBlock = guard.indexOf("if (v.block) {\n      blockBanner(text, v);");
  assert.ok(shieldBlock > -1);
  assert.ok(decide > -1 && decide < shieldBlock &&
    decide < guard.indexOf("if (v.warn) banner(\"warn\", { title: \"Flagged by Shield.\""),
    "the prompt path must decide on an error before anything else sends it");
  assert.ok(!content.includes("// fail-open\n"), "the old unconditional fail-open is back");
});

// A tab that outlived the extension (updated, reloaded or replaced under it):
// the page gets no answer from the background worker. Before 1.6.10 the
// prompt or file went out unscreened with no banner, in enforce mode too.
test("enforce mode holds a prompt the extension could not answer and says to reload", () => {
  const v = disconnectedVerdict("enforce", false);
  assert.deepStrictEqual([v.block, v.disconnected, v.error], [true, true, "extension disconnected"]);
  const n = unavailableNotice(v, "");
  assert.deepStrictEqual([n.allow, n.kind, n.title], [false, "block", "Not sent."]);
  assert.strictEqual(n.detail,
    "This page lost contact with the VotalAI Guardrails extension, usually because the " +
    "extension was just updated. Reload the page, then send it again.");
  assert.ok(!/Shield could not be reached/.test(n.detail));
});

test("monitor mode or managed failOpen sends it, saying it was not screened", () => {
  for (const [mode, failOpen] of [["monitor", false], ["monitor", true], ["enforce", true]]) {
    const n = unavailableNotice(disconnectedVerdict(mode, failOpen), "");
    assert.deepStrictEqual([n.allow, n.kind, n.title], [true, "warn", "Not screened."], mode);
    assert.match(n.detail, /^Sent without screening: this page lost contact .* Reload the page to screen again\.$/);
  }
  // Only an explicit true fails open, as for Shield.
  for (const failOpen of [undefined, "true", 1, null]) {
    assert.strictEqual(disconnectedVerdict("enforce", failOpen).block, true, String(failOpen));
  }
});

test("a disconnected attachment names the file", () => {
  const held = unavailableNotice(disconnectedVerdict("enforce", false), "kyc.csv");
  assert.strictEqual(held.allow, false);
  assert.match(held.detail, /^Attachment 'kyc.csv': this page lost contact .* then attach it again\.$/);
  const sent = unavailableNotice(disconnectedVerdict("monitor", false), "kyc.csv");
  assert.match(sent.detail, /^Attachment 'kyc.csv' sent without screening: this page lost contact/);
});

test("the page uses disconnectedVerdict when the extension does not answer", () => {
  const content = fs.readFileSync(path.join(EXT, "content.js"), "utf8");
  assert.ok(!content.includes("resolve(r || { block: false })"), "no answer must not mean allow");
  assert.ok(!/resolve\(\{ block: false \}\);\s*\/\/ extension context gone/.test(content));
  const prompt = content.slice(content.indexOf("function screen(text)"));
  const file = content.slice(content.indexOf("async function screenOneFile("));
  for (const [name, body] of [["prompt", prompt], ["file", file]]) {
    const send = body.slice(0, body.indexOf("\n  }\n"));
    assert.strictEqual((send.match(/resolve\(r \|\| disconnected\(\)\)/g) || []).length, 1, name);
    assert.ok(/catch \(_\) \{\s*resolve\(disconnected\(\)\);/.test(send), name);
  }
  assert.ok(content.includes("return disconnectedVerdict(shieldMode, shieldFailOpen);"));
  // The cached settings include failOpen, managed first, and are set before
  // anything can be sent (declared above screen()).
  assert.ok(content.indexOf("let shieldFailOpen") < content.indexOf("function screen(text)"));
  assert.ok(content.includes('chrome.storage.managed.get(["mode", "failOpen"])'));
  assert.ok(content.includes('shieldFailOpen = pick("failOpen") === true;'));
});
