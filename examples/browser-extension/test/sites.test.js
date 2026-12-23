// node --test examples/browser-extension/test
// Supported sites: each host the content script runs on resolves to its own
// selectors in content.js. Microsoft Copilot moved from copilot.microsoft.com
// to copilot.com (301 since 2026-12), and siteConfig matches hosts by suffix,
// so copilot.com needs its own key and its own manifest match.
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const EXT = path.join(__dirname, "..");
const read = (f) => fs.readFileSync(path.join(EXT, f), "utf8");
const manifest = JSON.parse(read("manifest.json"));
const source = read("content.js");

// The real per-site table and siteConfig() from content.js, run for one host.
const start = source.indexOf("const GENERIC_COMPOSER");
const end = source.indexOf("const CFG = siteConfig();");
assert.ok(start > 0 && end > start, "content.js layout changed: update this test");
const block = source.slice(start, end);

function configFor(hostname) {
  const ctx = { location: { hostname } };
  vm.runInNewContext(block + "\nthis.out = JSON.stringify(siteConfig());", ctx);
  return JSON.parse(ctx.out); // plain arrays: no cross-realm compare
}

const GENERIC = configFor("example.com").composer;
// siteConfig() falls back to the hostname as its name, so a site counts as
// known only when its selectors are not just the generic fallbacks.
const known = (cfg) => JSON.stringify(cfg.composer) !== JSON.stringify(GENERIC);

const matches = manifest.content_scripts[0].matches;

test("copilot.com resolves to the Copilot selectors, same as the old host", () => {
  const now = configFor("copilot.com");
  const old = configFor("copilot.microsoft.com");
  assert.ok(known(now), "copilot.com has no SITES entry");
  assert.strictEqual(now.name, "copilot.com");
  assert.strictEqual(old.name, "copilot.microsoft.com");
  assert.ok(now.composer.includes("textarea#userInput"));
  assert.ok(now.send.includes('button[data-testid="submit-button"]'));
  assert.deepStrictEqual([now.composer, now.send], [old.composer, old.send]);
});

test("copilot.com is in the content-script matches and host permissions", () => {
  for (const host of ["https://copilot.com/*", "https://copilot.microsoft.com/*"]) {
    assert.ok(matches.includes(host), host + " missing from content_scripts matches");
    assert.ok(manifest.host_permissions.includes(host), host + " missing from host_permissions");
  }
});

test("perplexity.ai resolves to the Perplexity selectors on both hosts", () => {
  const www = configFor("www.perplexity.ai");
  const bare = configFor("perplexity.ai");
  assert.ok(known(www) && known(bare), "perplexity.ai has no SITES entry");
  assert.strictEqual(www.name, "www.perplexity.ai");
  assert.strictEqual(bare.name, "perplexity.ai");
  // The live composer is a Lexical contenteditable; send is "Submit".
  assert.ok(www.composer.includes('div[contenteditable="true"][data-lexical-editor="true"]'));
  assert.ok(www.send.includes('button[aria-label="Submit"]'));
  assert.deepStrictEqual([www.composer, www.send], [bare.composer, bare.send]);
  for (const host of ["https://www.perplexity.ai/*", "https://perplexity.ai/*"]) {
    assert.ok(matches.includes(host), host + " missing from content_scripts matches");
    assert.ok(manifest.host_permissions.includes(host), host + " missing from host_permissions");
  }
});

test("grok.com resolves to the Grok selectors, and x.com is not covered", () => {
  const g = configFor("grok.com");
  assert.ok(known(g), "grok.com has no SITES entry");
  assert.strictEqual(g.name, "grok.com");
  // The live composer is a ProseMirror contenteditable; a hidden textarea
  // must not win, so a contenteditable selector comes before "textarea".
  assert.ok(g.composer[0].includes("ProseMirror"));
  assert.ok(g.composer.indexOf("textarea") > g.composer.indexOf('div[contenteditable="true"]'));
  assert.ok(g.send.includes('button[aria-label="Send"]'));
  assert.ok(matches.includes("https://grok.com/*"));
  assert.ok(manifest.host_permissions.includes("https://grok.com/*"));
  for (const m of [...matches, ...manifest.host_permissions]) {
    assert.ok(!/x\.com\//.test(m), m + ": x.com would put the generic fallbacks on the post box");
  }
});

test("chat.deepseek.com resolves to DeepSeek selectors and catches role=button clicks", () => {
  const d = configFor("chat.deepseek.com");
  assert.ok(known(d), "chat.deepseek.com has no SITES entry");
  assert.strictEqual(d.name, "chat.deepseek.com");
  assert.ok(d.composer[0].startsWith("textarea"));
  // DeepSeek has no <button>: send is a div role=button, the filled circle.
  assert.ok(d.send[0].includes('[role="button"]') && d.send[0].includes("ds-button--circle"));
  assert.strictEqual(d.clickTargets, 'button, [role="button"]');
  assert.ok(matches.includes("https://chat.deepseek.com/*"));
  assert.ok(manifest.host_permissions.includes("https://chat.deepseek.com/*"));
});

test("only sites that opt in look at role=button clicks", () => {
  for (const host of ["chatgpt.com", "claude.ai", "grok.com", "www.perplexity.ai", "copilot.com", "example.com"]) {
    assert.strictEqual(configFor(host).clickTargets, "button", host);
  }
});

test("every content-script host has its own SITES entry", () => {
  for (const m of matches) {
    const host = /^https:\/\/([^/]+)\//.exec(m)[1];
    const cfg = configFor(host);
    assert.ok(known(cfg), m + " has no SITES entry");
    assert.strictEqual(cfg.name, host);
  }
});

test("an unknown host falls back to the generic selectors", () => {
  const cfg = configFor("example.com");
  assert.strictEqual(cfg.name, "example.com");
  assert.ok(!known(cfg));
  assert.deepStrictEqual(cfg.composer, ['div[contenteditable="true"]', "textarea"]);
});

// Microsoft 365 Copilot Chat (work account) moved to copilot.cloud.microsoft
// (seen 2026-12-23): a prompt there was not screened because the content
// script never ran on that host. Same Copilot selectors, its own key, and the
// same manifest lists as copilot.com.
test("copilot.cloud.microsoft resolves to the Copilot selectors", () => {
  const m365 = configFor("copilot.cloud.microsoft");
  const consumer = configFor("copilot.com");
  assert.ok(known(m365), "copilot.cloud.microsoft has no SITES entry");
  assert.strictEqual(m365.name, "copilot.cloud.microsoft");
  assert.deepStrictEqual([m365.composer, m365.send], [consumer.composer, consumer.send]);
  // Its composer is a contenteditable and its button says "Send".
  assert.ok(m365.composer.includes('div[contenteditable="true"]'));
  assert.ok(m365.send.includes('button[aria-label*="send" i]'));
});

test("copilot.cloud.microsoft is in every manifest list copilot.com is in", () => {
  const host = "https://copilot.cloud.microsoft/*";
  const lists = [manifest.host_permissions,
                 ...manifest.content_scripts.map((c) => c.matches),
                 ...(manifest.web_accessible_resources || []).map((w) => w.matches || [])];
  let n = 0;
  for (const list of lists) {
    if (list.includes("https://copilot.com/*")) {
      assert.ok(list.includes(host), host + " missing beside copilot.com");
      n += 1;
    }
  }
  assert.ok(n >= 3, "copilot.com lists changed: update this test");
  // Only Copilot on cloud.microsoft: no wildcard over Outlook, Teams or Office.
  for (const list of lists) {
    assert.ok(!list.some((h) => h.includes("*.cloud.microsoft")), "wildcard cloud.microsoft");
  }
});

test("copy and download watchers know copilot.cloud.microsoft", () => {
  for (const f of ["copy_watch.js", "download_watch.js"]) {
    assert.ok(read(f).includes('"copilot.cloud.microsoft"'), f);
  }
  assert.ok(read("download_watch.js").includes('"copilot.cloud.microsoft": "Copilot"'));
});
