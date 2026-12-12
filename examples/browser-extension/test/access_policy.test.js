// node --test examples/browser-extension/test
// Approved AI services only (docs/specs/ai-access-allowlist.md, task 4): the
// same precedence as the agent, the network rules, and the wiring.
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const ap = require("../access_policy.js");

const EXT = path.join(__dirname, "..");
const read = (f) => fs.readFileSync(path.join(EXT, f), "utf8");
const manifest = JSON.parse(read("manifest.json"));
const PAGE = "chrome-extension://abcdefghijklmnopabcdefghijklmnop/blocked.html";

const RAW = { ai_access: { mode: "allowlist",
  approved: ["chatgpt.com", "chat.openai.com", "auth.openai.com", "oaiusercontent.com"],
  approved_names: ["ChatGPT"], denied: ["claude.ai", "gemini.google.com", "openai.com", "poe.com", "perplexity.ai"],
  blocked: [], request_access: true } };
const P = ap.normalizeAccess(RAW);

test("approved beats a denied parent; an explicit block beats both", () => {
  const cases = { "https://claude.ai/new": "not_approved", "https://gemini.google.com/app": "not_approved",
    "platform.openai.com": "not_approved", "https://chatgpt.com/": null, "auth.openai.com": null,
    "https://notclaude.ai/": null, "https://www.google.com/search?q=x": null, "": null };
  for (const [u, want] of Object.entries(cases)) assert.strictEqual(ap.accessReason(P, u), want, u);
  const b = ap.normalizeAccess({ ai_access: { ...RAW.ai_access, blocked: ["chatgpt.com"] } });
  assert.strictEqual(ap.accessReason(b, "https://chatgpt.com/"), "blocked");
});

test("open, missing or malformed policies refuse nothing (but keep explicit blocks)", () => {
  for (const raw of [null, {}, { ai_access: { mode: "open" } }, { ai_access: { mode: "allowlist", denied: "x" } }, "junk"]) {
    assert.strictEqual(ap.accessReason(ap.normalizeAccess(raw), "https://claude.ai/"), null);
  }
  const open = ap.normalizeAccess({ ai_access: { mode: "open", blocked: ["grok.com"] } });
  assert.strictEqual(ap.accessReason(open, "https://grok.com/"), "blocked");
  assert.strictEqual(ap.accessReason(open, "https://claude.ai/"), null);
  // Junk hosts are dropped, never turned into a wildcard.
  const junk = ap.normalizeAccess({ ai_access: { mode: "allowlist", denied: ["", "*", "a b", "Claude.AI."] } });
  assert.deepStrictEqual(junk.denied, ["claude.ai"]);
});

test("the notice names the approved services", () => {
  assert.strictEqual(ap.accessNotice(P, "https://claude.ai/x"),
    "claude.ai is not an approved AI service at your company. Use ChatGPT instead.");
  const two = ap.normalizeAccess({ ai_access: { ...RAW.ai_access, approved_names: ["ChatGPT", "Copilot", "Gemini"] } });
  assert.match(ap.accessNotice(two, "claude.ai"), /Use ChatGPT, Copilot or Gemini instead\.$/);
});

test("a send on a non-approved site is refused in every mode, with no screening fields", () => {
  const v = ap.accessVerdict(P, "https://claude.ai");
  assert.deepStrictEqual({ block: v.block, access: v.access, mode: v.mode, request_access: v.request_access },
                         { block: true, access: "not_approved", mode: "enforce", request_access: true });
  assert.strictEqual(ap.accessVerdict(P, "https://chatgpt.com"), null);
  const noReq = ap.normalizeAccess({ ai_access: { ...RAW.ai_access, request_access: false } });
  assert.strictEqual(ap.accessVerdict(noReq, "https://claude.ai").request_access, false);
});

test("network rules: explicit blocks, approved allow, explained redirect, denied block, in priority order", () => {
  const hosts = ap.explainableHosts(manifest);
  assert.ok(hosts.includes("claude.ai") && hosts.includes("www.perplexity.ai") && !hosts.includes("127.0.0.1"));
  const rules = ap.accessRules(ap.normalizeAccess({ ai_access: { ...RAW.ai_access, blocked: ["grok.com"] } }), PAGE, hosts);
  const by = Object.fromEntries(rules.map((r) => [r.id, r]));
  assert.deepStrictEqual(rules.map((r) => r.priority), [5, 4, 3, 2]);
  assert.deepStrictEqual(by[ap.ACCESS_RULE_BLOCKED].condition.requestDomains, ["grok.com"]);
  assert.strictEqual(by[ap.ACCESS_RULE_APPROVED].action.type, "allow");
  assert.ok(by[ap.ACCESS_RULE_APPROVED].condition.requestDomains.includes("auth.openai.com"));
  // Only sites the extension can see are redirected (a redirect needs host access).
  const shown = by[ap.ACCESS_RULE_REDIRECT].condition.requestDomains;
  assert.ok(shown.includes("claude.ai") && shown.includes("gemini.google.com") && shown.includes("perplexity.ai"));
  assert.ok(!shown.includes("poe.com"));
  assert.deepStrictEqual(by[ap.ACCESS_RULE_REDIRECT].condition.resourceTypes, ["main_frame"]);
  assert.ok(by[ap.ACCESS_RULE_DENIED].condition.requestDomains.includes("poe.com"));
  assert.ok(by[ap.ACCESS_RULE_DENIED].condition.resourceTypes.includes("xmlhttprequest"));
  // What Chrome does with regexSubstitution: the host lands in ?h=.
  const r = by[ap.ACCESS_RULE_REDIRECT];
  const to = "https://claude.ai/new?x=1".replace(new RegExp(r.condition.regexFilter),
    r.action.redirect.regexSubstitution.replace(/\\(\d)/g, "$$$1"));
  assert.ok(to.startsWith(PAGE + "?h=claude.ai"));
  assert.ok(rules.every((x) => ap.ACCESS_RULE_IDS.includes(x.id)));
  assert.deepStrictEqual(ap.accessRules(ap.normalizeAccess(null), PAGE, hosts), []);
});

test("rule ids do not collide with the AI Mode rules", () => {
  const am = require("../ai_mode.js");
  assert.ok(!ap.ACCESS_RULE_IDS.includes(am.AI_MODE_ALLOW_RULE));
  assert.ok(!ap.ACCESS_RULE_IDS.includes(am.AI_MODE_REDIRECT_RULE));
});

test("wired into the build: manifest, background, banner, blocked page", () => {
  // No new permission warning: rules apply only on the hosts the extension
  // already has (declarativeNetRequestWithHostAccess); the agent covers the rest.
  assert.ok(!manifest.permissions.includes("declarativeNetRequest"));
  assert.ok(manifest.permissions.includes("alarms"));
  assert.ok(manifest.web_accessible_resources.some((w) => w.resources.includes("blocked.html")));
  const bg = read("background.js");
  assert.match(bg, /importScripts\("access_policy\.js"\)/);
  assert.match(bg, /accessVerdict\(await accessPolicy\(\), origin\)/);
  assert.match(bg, /accessVerdict\(await accessPolicy\(\), meta\.origin\)/);
  assert.match(bg, /\/v1\/local\/policy/);
  assert.match(bg, /\/v1\/edge\/ai-access\?fleet=/);
  assert.match(read("content.js"), /if \(v\.access\)/);
  const page = read("blocked.html");
  assert.match(page, /<script src="access_policy\.js"><\/script>/);
  assert.ok(!/<script>[^<]/.test(page), "no inline script (MV3 CSP)");
  assert.match(read("blocked.js"), /textContent/);
  assert.ok(!/innerHTML/.test(read("blocked.js")));
  const schema = JSON.parse(read("managed_schema.json"));
  assert.strictEqual(schema.properties.fleet.type, "string");
});
