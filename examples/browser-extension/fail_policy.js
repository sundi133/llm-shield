// What the extension does when it cannot get a verdict from Shield: a
// timeout, a network error, an HTTP error (bad key, rate limit, outage) or no
// Shield URL. Pure functions; no chrome.* or fetch here. Loaded by the
// background worker (importScripts) and as a content script before content.js.
//
// A missing verdict is not an approval. In enforce mode the prompt or file is
// held, unless managed policy sets failOpen: true. Monitor mode never blocks,
// so it sends and says it was not checked.

function failsOpen(cfg) {
  return !!cfg && (cfg.failOpen === true || cfg.mode === "monitor");
}

// The verdict the background worker returns when Shield gave none.
function unavailableVerdict(cfg, error, identity) {
  const open = failsOpen(cfg);
  return {
    block: !open,
    warn: false,
    reason: open ? "" : "guardrails unavailable",
    error: String(error || "Shield unavailable"),
    mode: cfg ? cfg.mode : undefined,
    identity,
  };
}

// The verdict the PAGE uses when the extension itself did not answer: the tab
// outlived the extension that put its script there (updated, reloaded,
// replaced or turned off), so nothing can screen from this tab until it is
// reloaded. The same rule as a missing Shield verdict. Before 1.6.10 this
// sent the content unscreened with no banner, in enforce mode too. `mode` and
// `failOpen` are the page's cached copy of the settings in effect.
const DISCONNECTED = "extension disconnected";
function disconnectedVerdict(mode, failOpen) {
  const open = failOpen === true || mode !== "enforce";
  return {
    block: !open,
    warn: false,
    reason: open ? "" : "guardrails unavailable",
    error: DISCONNECTED,
    disconnected: true,
    mode,
  };
}

// What the page tells the user about such a verdict. `fileName` is set for
// an attachment and empty for a prompt.
function unavailableNotice(v, fileName) {
  const err = String((v && v.error) || "Shield unavailable");
  const what = fileName ? "Attachment '" + fileName + "'" : "";
  if (v && v.disconnected) {
    const lost = "lost contact with the VotalAI Guardrails extension, " +
      "usually because the extension was just updated.";
    if (v.block) {
      return {
        allow: false,
        kind: "block",
        title: "Not sent.",
        detail: (what ? what + ": this page " : "This page ") + lost +
          " Reload the page, then " + (what ? "attach it" : "send it") + " again.",
      };
    }
    return {
      allow: true,
      kind: "warn",
      title: "Not screened.",
      detail: (what ? what + " sent" : "Sent") + " without screening: this page " + lost +
        " Reload the page to screen again.",
    };
  }
  if (v && v.block) {
    return {
      allow: false,
      kind: "block",
      title: "Not sent.",
      detail: (what ? what + ": " : "") + "Shield could not be reached (" + err + "). " +
        "Your organisation does not send " + (what ? "files" : "prompts") +
        " to AI tools unchecked, so try again in a moment.",
    };
  }
  return {
    allow: true,
    kind: "warn",
    title: "Shield unreachable.",
    detail: (what ? what + " sent" : "Sent") + " without screening (" + err + ").",
  };
}

if (typeof module !== "undefined") {
  module.exports = { failsOpen, unavailableVerdict, unavailableNotice, disconnectedVerdict };
}
