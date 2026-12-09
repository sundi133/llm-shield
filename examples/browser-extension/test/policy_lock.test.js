// node --test examples/browser-extension/test
// Settings the organisation set by managed policy are shown locked on the
// Settings page and popup, with the same "is it set" rule background.js uses.
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const { setByPolicy, policyValue, lockIfManaged, POLICY_NOTE } = require("../policy_lock.js");

const EXT = path.join(__dirname, "..");

// Just enough of a document for lockIfManaged.
function fakeDoc(ids) {
  const els = {};
  for (const id of ids) {
    els[id] = { id, value: "local", disabled: false, title: "", placeholder: "", after: null,
                insertAdjacentElement(_where, node) { this.after = node; } };
  }
  return { els, getElementById: (id) => els[id] || null,
           createElement: () => ({ className: "", textContent: "" }) };
}

test("set means what background.js getConfig() means: not null, not empty", () => {
  const m = { mode: "enforce", failOpen: false, timeoutMs: 45000, shieldUrl: "", userId: null };
  assert.equal(setByPolicy(m, "mode"), true);
  assert.equal(setByPolicy(m, "failOpen"), true, "false is a value, it locks fail closed");
  assert.equal(setByPolicy(m, "timeoutMs"), true);
  assert.equal(setByPolicy(m, "shieldUrl"), false);
  assert.equal(setByPolicy(m, "userId"), false);
  assert.equal(setByPolicy(m, "tenantKey"), false);
  assert.equal(setByPolicy(undefined, "mode"), false);
});

test("a policy-set field shows the policy value, is disabled and says why", () => {
  const doc = fakeDoc(["failOpen", "timeoutMs", "mode", "shieldUrl"]);
  const m = { failOpen: false, timeoutMs: 45000, mode: "enforce" };
  for (const f of ["failOpen", "timeoutMs", "mode"]) assert.equal(lockIfManaged(doc, m, f), true, f);
  assert.equal(lockIfManaged(doc, m, "shieldUrl"), false);
  assert.equal(doc.els.failOpen.value, "false");
  assert.equal(doc.els.timeoutMs.value, "45000");
  assert.equal(doc.els.mode.value, "enforce");
  for (const f of ["failOpen", "timeoutMs", "mode"]) {
    assert.equal(doc.els[f].disabled, true);
    assert.equal(doc.els[f].after.textContent, POLICY_NOTE);
  }
  assert.equal(doc.els.shieldUrl.disabled, false);
  assert.equal(doc.els.shieldUrl.value, "local");
});

test("a policy-set key is locked but never shown", () => {
  const doc = fakeDoc(["tenantKey"]);
  assert.equal(lockIfManaged(doc, { tenantKey: "sk-secret" }, "tenantKey"), true);
  assert.equal(doc.els.tenantKey.value, "");
  assert.equal(doc.els.tenantKey.disabled, true);
  assert.equal(policyValue({ proxyToken: "t" }, "proxyToken"), "");
});

test("the options page and popup load the helper before using it, and never save a locked field", () => {
  for (const [html, js] of [["options.html", "options.js"], ["popup.html", "popup.js"]]) {
    const page = fs.readFileSync(path.join(EXT, html), "utf8");
    assert.ok(page.indexOf("policy_lock.js") > -1 && page.indexOf("policy_lock.js") < page.indexOf(js), html);
  }
  const opts = fs.readFileSync(path.join(EXT, "options.js"), "utf8");
  assert.match(opts, /if \(!locked\.has\(f\)\) out\[f\] = document\.getElementById\(f\)\.value\.trim\(\)/);
  assert.match(opts, /if \(!locked\.has\(f\)\) out\[f\] = document\.getElementById\(f\)\.value === "true"/);
});

test("every field the Settings page has is in managed_schema.json, so policy can lock it", () => {
  const schema = JSON.parse(fs.readFileSync(path.join(EXT, "managed_schema.json"), "utf8")).properties;
  for (const f of ["shieldUrl", "tenantKey", "proxyToken", "mode", "timeoutMs", "failOpen"]) {
    assert.ok(schema[f], f);
  }
});
