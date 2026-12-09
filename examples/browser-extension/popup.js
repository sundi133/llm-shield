const modeSel = document.getElementById("mode");
const result = document.getElementById("result");

chrome.storage.local.get(["mode"]).then(async (c) => {
  modeSel.value = (c.mode === "enforce") ? "enforce" : "monitor";
  // A mode set by policy wins (background.js): show it, locked.
  lockIfManaged(document, await readManaged(), "mode");
});

modeSel.addEventListener("change", () =>
  chrome.storage.local.set({ mode: modeSel.value })
);

document.getElementById("opts").addEventListener("click", () =>
  chrome.runtime.openOptionsPage()
);

// Sites the user has withdrawn this extension's access to (site_access.js).
const accessBox = document.getElementById("access");
let accessState = null;
function renderAccess(state) {
  accessState = state;
  const lines = state ? accessLines(state, state.mode) : [];
  document.getElementById("access-text").textContent = lines.join("\n");
  accessBox.style.display = lines.length ? "block" : "none";
}
function loadAccess() {
  chrome.runtime.sendMessage({ type: "shield-site-access" }, (s) => renderAccess(s || null));
}
document.getElementById("access-fix").addEventListener("click", () => {
  const origins = originsToRequest(accessState);
  if (!origins.length) return;
  // A click is the user gesture both browsers need to ask again.
  chrome.permissions.request({ origins }, () => loadAccess());
});
loadAccess();

document.getElementById("test").addEventListener("click", () => {
  result.textContent = "Testing…";
  result.className = "";
  chrome.runtime.sendMessage({ type: "shield-test" }, (r) => {
    if (!r) { result.textContent = "No response."; result.className = "bad"; return; }
    const id = r.identity || {};
    const eff = r.effective || {};
    // Show what was actually in effect. A verdict without the timeout and mode
    // that produced it is not diagnosable.
    const effLine = eff.timeoutMs
      ? "\ntimeout: " + Math.round(eff.timeoutMs / 1000) + "s · mode: " + eff.mode +
        " · on error: " + (eff.failOpen ? "send unscreened" : "block")
      : "";
    const accessNote = r.access ? accessLines(r.access, r.access.mode) : [];
    if (r.access) renderAccess(r.access);
    const idLine = effLine +
      "\nas: " + (id.userId || "(no policy userId)") + "\ndevice: " + (id.deviceId || "(none)") +
      (accessNote.length ? "\n" + accessNote.join("\n") : "");
    if (r.error) {
      // r.block tells us what actually happened, rather than assuming.
      result.textContent = "✗ " + r.error +
        (r.block ? "\n(prompt would be BLOCKED: fail closed)"
                 : "\n(prompt would send UNSCREENED: fail open)") + idLine;
      result.className = "bad";
    } else {
      result.textContent =
        "✓ Reached Shield. mode=" + r.mode +
        (r.reason ? "\nguards: " + r.reason : "\nverdict: pass") + idLine;
      result.className = "ok";
    }
  });
});
