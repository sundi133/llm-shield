// Which settings the organisation set by managed policy (chrome.storage.managed).
// background.js uses a managed value whenever one is set, so the Settings page
// and popup show those values and lock them: a user cannot change them there.
// Same rule as getConfig() in background.js: null and "" mean "not set".

const POLICY_NOTE = "Set by your organisation. Change it in your browser policy, not here.";

function setByPolicy(managed, name) {
  const v = (managed || {})[name];
  return v != null && v !== "";
}

// Keys are not shown on the page, only that one is set.
const SECRET_FIELDS = ["tenantKey", "proxyToken"];

// The page's value for a policy-set field: booleans as the select's "true" /
// "false", everything else as text, and keys as nothing.
function policyValue(managed, name) {
  return SECRET_FIELDS.includes(name) ? "" : String(managed[name]);
}

async function readManaged() {
  try {
    return (await chrome.storage.managed.get(null)) || {};
  } catch (_) {
    return {}; // no managed policy (an unmanaged browser, or Firefox without policies.json)
  }
}

// Shows the policy value in the field with id `name`, disables it and adds the
// note after it. Returns true when the field is locked.
function lockIfManaged(doc, managed, name) {
  if (!setByPolicy(managed, name)) return false;
  const el = doc.getElementById(name);
  if (!el) return false;
  el.value = policyValue(managed, name);
  if (SECRET_FIELDS.includes(name)) el.placeholder = "set by your organisation";
  el.disabled = true;
  el.title = POLICY_NOTE;
  const note = doc.createElement("div");
  note.className = "hint locked";
  note.textContent = POLICY_NOTE;
  el.insertAdjacentElement("afterend", note);
  return true;
}

if (typeof module !== "undefined") {
  module.exports = { setByPolicy, policyValue, lockIfManaged, readManaged, POLICY_NOTE };
}
