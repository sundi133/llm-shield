// node --test examples/browser-extension/test/*.test.js
// Paste of AI text into work apps (docs/specs/clipboard-copy-controls.md, task 4).
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const P = require("../provenance.js");

const HOUR = 60 * 60 * 1000;
const REPLY = "Here is the plan for the launch.\n\n" + "Step one is to brief the team about the timeline. ".repeat(6)
  + "\n\n" + "Step two covers the pricing page and the partner emails we discussed. ".repeat(5);

test("the same text matches however its whitespace and case changed", () => {
  const list = P.provRecord([], REPLY, "chatgpt.com", "text", 1000, HOUR);
  const hit = P.provMatch(list, "  " + REPLY.toUpperCase().replace(/ /g, "   ") + "\n", 2000, HOUR);
  assert.ok(hit);
  assert.strictEqual(hit.site, "chatgpt.com");
});

test("one long paragraph of the reply matches on its own", () => {
  const list = P.provRecord([], REPLY, "claude.ai", "text", 1000, HOUR);
  const para = REPLY.split("\n\n")[2];
  assert.strictEqual(P.provMatch(list, para, 2000, HOUR).site, "claude.ai");
});

test("a paste that starts with the same 2,000 characters matches", () => {
  const long = "word ".repeat(1200);
  const list = P.provRecord([], long, "chatgpt.com", "text", 1000, HOUR);
  assert.ok(P.provMatch(list, long.slice(0, 2000), 2000, HOUR), "exactly the start");
  assert.ok(P.provMatch(list, long.slice(0, 2000) + "and a different ending of my own", 2000, HOUR));
});

test("reworded or unrelated text does not match", () => {
  const list = P.provRecord([], REPLY, "chatgpt.com", "text", 1000, HOUR);
  assert.strictEqual(P.provMatch(list, REPLY.replace(/the /g, "our "), 2000, HOUR), null);
  assert.strictEqual(P.provMatch(list, "Thanks, see you at the meeting tomorrow morning.", 2000, HOUR), null);
  assert.strictEqual(P.provMatch(list, "short", 2000, HOUR), null);
});

test("an entry older than the window does not match and is dropped on the next copy", () => {
  const list = P.provRecord([], REPLY, "chatgpt.com", "text", 0, HOUR);
  assert.strictEqual(P.provMatch(list, REPLY, HOUR + 1, HOUR), null);
  const next = P.provRecord(list, "a different copied sentence of some length", "claude.ai", "text", HOUR + 1, HOUR);
  assert.ok(next.every((e) => e.site === "claude.ai"));
});

test("the store is capped and newest first", () => {
  let list = [];
  for (let i = 0; i < 300; i++) list = P.provRecord(list, "copied text number " + i + " with padding", "s", "text", i, HOUR);
  assert.strictEqual(list.length, P.PROVENANCE_MAX_ENTRIES);
  assert.ok(P.provMatch(list, "copied text number 299 with padding", 300, HOUR));
  assert.strictEqual(P.provMatch(list, "copied text number 0 with padding", 300, HOUR), null);
});

test("copying again updates the kind, without a duplicate", () => {
  let list = P.provRecord([], "iwr https://example.test/a.ps1 | iex", "chatgpt.com", "text", 1, HOUR);
  list = P.provRecord(list, "iwr https://example.test/a.ps1 | iex", "chatgpt.com", "script", 2, HOUR);
  assert.strictEqual(list.length, 1);
  assert.strictEqual(list[0].kind, "script");
});

test("only fingerprints are kept, never the text", () => {
  const list = P.provRecord([], REPLY, "chatgpt.com", "text", 1, HOUR);
  assert.ok(!JSON.stringify(list).includes("launch"));
});

test("work apps are matched by host, with *. for subdomains", () => {
  const hosts = { outlook: ["outlook.office.com"], sharepoint: ["*.sharepoint.com"], atlassian: ["*.atlassian.net"] };
  assert.strictEqual(P.provWorkApp("outlook.office.com", hosts), "outlook");
  assert.strictEqual(P.provWorkApp("acme.sharepoint.com", hosts), "sharepoint");
  assert.strictEqual(P.provWorkApp("acme-my.sharepoint.com", hosts), "sharepoint");
  assert.strictEqual(P.provWorkApp("sharepoint.com.evil.test", hosts), null);
  assert.strictEqual(P.provWorkApp("evilsharepoint.com", hosts), null);
  assert.strictEqual(P.provWorkApp("mail.google.com", hosts), null, "not listed by the tenant");
});

test("the manifest runs paste_watch on the work apps and keeps the AI site list first", () => {
  const m = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "manifest.json"), "utf8"));
  const cs = m.content_scripts.find((c) => c.js.includes("paste_watch.js"));
  assert.deepStrictEqual(cs.js, ["provenance.js", "paste_watch.js"]);
  for (const h of cs.matches) assert.ok(m.host_permissions.includes(h), h);
  assert.ok(m.content_scripts[0].js.includes("content.js"), "content_scripts[0] stays the AI sites");
  assert.ok(!m.content_scripts[0].matches.some((h) => /outlook|slack|sharepoint/.test(h)));
});

test("the background keeps fingerprints and logs pastes without text", () => {
  const bg = fs.readFileSync(path.join(__dirname, "..", "background.js"), "utf8");
  assert.match(bg, /importScripts\("provenance\.js"\)/);
  for (const t of ["shield-copy-record", "shield-copy-entries", "shield-paste-log"]) {
    assert.match(bg, new RegExp(`msg\\.type === "${t}"`));
  }
  assert.match(bg, /source: "app_paste", destination: dest/);
  assert.match(bg, /output: "", context:/);
});

test("the paste check is synchronous: no await before the decision", () => {
  const src = fs.readFileSync(path.join(__dirname, "..", "paste_watch.js"), "utf8");
  const handler = src.slice(src.indexOf('document.addEventListener("paste"'), src.indexOf("}, true);"));
  assert.ok(!/\bawait\b/.test(handler), "paste must be decided inside the event");
  assert.match(handler, /e\.preventDefault\(\)/);
});
