// node --test examples/browser-extension/test
// Google Search AI Mode: which navigations are screened first, where the
// check page continues to, and that the pieces are wired into the build.
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const am = require("../ai_mode.js");

const EXT = path.join(__dirname, "..");
const read = (f) => fs.readFileSync(path.join(EXT, f), "utf8");
const manifest = JSON.parse(read("manifest.json"));
const CHECK = "chrome-extension://abcdefghijklmnopabcdefghijklmnop/ai_mode_check.html";

const AI_FROM_NEW_TAB = "https://www.google.com/search?q=My+Aadhaar+2345+6789+0123&sourceid=chrome&ie=UTF-8&udm=50";
const AI_FROM_HOME = "https://www.google.com/search?udm=50&q=hello&aep=48";
const AI_NO_PROMPT = "https://www.google.com/search?udm=50&sourceid=chrome";
const NORMAL = "https://www.google.com/search?q=My+Aadhaar+2345&sourceid=chrome&ie=UTF-8";
const IMAGES = "https://www.google.com/search?q=cats&udm=2";

// declarativeNetRequest runs RE2; these patterns use nothing RE2 and JS read differently.
const rules = am.aiModeRules(CHECK);
const allow = rules.find((r) => r.id === am.AI_MODE_ALLOW_RULE);
const redirect = rules.find((r) => r.id === am.AI_MODE_REDIRECT_RULE);
const matches = (rule, url) => new RegExp(rule.condition.regexFilter).test(url);
// What Chrome does with regexSubstitution: \1 is the first capture group.
const substitute = (url) =>
  url.replace(new RegExp(redirect.condition.regexFilter),
    redirect.action.redirect.regexSubstitution.replace(/\\(\d)/g, "$$$1"));

test("AI Mode navigations are sent to the check page, wherever they start", () => {
  for (const u of [AI_FROM_NEW_TAB, AI_FROM_HOME, AI_NO_PROMPT]) {
    assert.ok(matches(redirect, u), u);
    assert.ok(!matches(allow, u), u);
  }
});

test("normal and image searches are never redirected", () => {
  for (const u of [NORMAL, IMAGES, "https://www.google.com/", "https://gemini.google.com/app"]) {
    assert.ok(!matches(redirect, u), u);
  }
});

test("only top-level navigations, and the pass-through outranks the redirect", () => {
  for (const r of rules) assert.deepStrictEqual(r.condition.resourceTypes, ["main_frame"]);
  assert.ok(allow.priority > redirect.priority);
  const forwarded = am.forwardUrl(new URL(AI_FROM_NEW_TAB));
  assert.ok(matches(allow, forwarded) && matches(redirect, forwarded)); // allow wins
});

test("the redirect carries the whole original URL, and the check page reads it back", () => {
  const to = substitute(AI_FROM_NEW_TAB);
  assert.strictEqual(to, CHECK + "?u=" + AI_FROM_NEW_TAB);
  const at = new URL(to);
  const target = am.checkTarget(at.search, at.hash);
  assert.strictEqual(target.toString(), AI_FROM_NEW_TAB);
  assert.strictEqual(am.aiModePrompt(target), "My Aadhaar 2345 6789 0123");
});

test("a hash in the original URL survives the round trip", () => {
  const u = AI_FROM_HOME + "#fragment";
  const at = new URL(substitute(u));
  assert.strictEqual(am.checkTarget(at.search, at.hash).toString(), u);
});

test("the check page forwards only to Google AI Mode", () => {
  for (const bad of ["?u=https://evil.example/search?udm=50&q=x", "?u=" + NORMAL, "?u=javascript:alert(1)", "?x=1", ""]) {
    assert.strictEqual(am.checkTarget(bad, ""), null, bad);
  }
  assert.ok(am.checkTarget("?u=" + encodeURIComponent(AI_FROM_HOME), "")); // encoded form too
});

test("an AI Mode page with no prompt has nothing to screen", () => {
  assert.strictEqual(am.aiModePrompt(new URL(AI_NO_PROMPT)), "");
});

test("continuing adds the pass-through marker and keeps the prompt", () => {
  const next = new URL(am.forwardUrl(new URL(AI_FROM_NEW_TAB)));
  assert.strictEqual(next.searchParams.get(am.AI_MODE_PASS), "1");
  assert.strictEqual(next.searchParams.get("q"), "My Aadhaar 2345 6789 0123");
  assert.ok(am.isAiModeUrl(next));
});

test("verdicts: block, redact and justify hold; allow, warn and monitor-mode errors continue", () => {
  for (const v of [{ block: true }, { redact: true, text: "x" }, { justify: true }, { error: "down", block: true }]) {
    assert.strictEqual(am.aiModeDecision(v), "hold", JSON.stringify(v));
  }
  for (const v of [{ block: false }, { warn: true }, { error: "down" }, null, undefined]) {
    assert.strictEqual(am.aiModeDecision(v), "continue", JSON.stringify(v));
  }
});

test("isAiModeUrl needs google.com/search with udm=50 exactly", () => {
  assert.ok(am.isAiModeUrl(AI_FROM_HOME));
  for (const u of [NORMAL, IMAGES, "https://www.google.com/search?udm=500&q=x",
    "https://google.com/search?udm=50&q=x", "http://www.google.com/search?udm=50", "not a url"]) {
    assert.ok(!am.isAiModeUrl(u), u);
  }
});

test("manifest: Google AI Mode is wired in without widening the other sites", () => {
  assert.ok(manifest.permissions.includes("declarativeNetRequestWithHostAccess"));
  assert.ok(!manifest.permissions.includes("declarativeNetRequest")); // no access beyond host permissions
  assert.ok(manifest.host_permissions.includes("https://www.google.com/*"));
  const cs = manifest.content_scripts[0];
  assert.ok(cs.matches.includes("https://www.google.com/search*"));
  assert.ok(!cs.matches.includes("https://www.google.com/*")); // never the home page, Maps, etc.
  assert.ok(cs.js.indexOf("ai_mode.js") >= 0 && cs.js.indexOf("ai_mode.js") < cs.js.indexOf("content.js"));
  const war = manifest.web_accessible_resources || [];
  assert.deepStrictEqual(war[0], { resources: ["ai_mode_check.html"], matches: ["https://www.google.com/*"] });
  // The approved-AI block page (docs/specs/ai-access-allowlist.md) is the only
  // other one, reachable only from the sites the extension already runs on.
  assert.deepStrictEqual(war.slice(1).map((w) => w.resources), [["blocked.html"]]);
  assert.ok(war[1].matches.every((m) => manifest.host_permissions.includes(m)));
});

test("background, check page and content script load ai_mode.js", () => {
  assert.match(read("background.js"), /importScripts\("ai_mode\.js"\)/);
  const html = read("ai_mode_check.html");
  assert.ok(html.indexOf('src="ai_mode.js"') < html.indexOf('src="ai_mode_check.js"'));
  assert.match(read("content.js"), /isAiModeUrl\(location\.href\)/);
});

test("a held prompt offers an exception only for Shield's own verdicts", () => {
  assert.strictEqual(am.exceptionOffer({ block: true }), "ask");
  assert.strictEqual(am.exceptionOffer({ block: true, exception: { status: "pending" } }), "pending");
  assert.strictEqual(am.exceptionOffer({ block: true, exception: { status: "denied" } }), "denied");
  assert.strictEqual(am.exceptionOffer({ block: true, exception: { error: "new_violation" } }), "new_violation");
  assert.strictEqual(am.exceptionOffer({ block: true, source: "agent" }), "none"); // laptop rule
  assert.strictEqual(am.exceptionOffer({ block: true, error: "Shield unavailable" }), "none"); // no verdict
});

test("the check page uses the same exception messages as the in-page banner", () => {
  const page = read("ai_mode_check.js");
  for (const type of ["shield-screen", "shield-exception-request", "shield-exception-poll"]) {
    assert.ok(page.includes('"' + type + '"'), type);
    assert.ok(read("background.js").includes('"' + type + '"'), type);
  }
  assert.ok(read("ai_mode_check.html").includes('id="actions"'));
});
