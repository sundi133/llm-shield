// Google Search AI Mode (www.google.com/search?udm=50).
// Spec: docs/specs/extension-google-ai-mode.md
//
// AI Mode is a chat on www.google.com/search, told apart from normal search
// only by udm=50. Two paths reach it:
//   1. The FIRST prompt leaves as a navigation (google.com/search?udm=50&q=...)
//      from Chrome's New Tab page, the address bar or google.com's own box,
//      where no content script can run. The background installs two network
//      rules: AI Mode navigations go to ai_mode_check.html first, which screens
//      q and continues with vtl_ok=1, which the higher-priority allow rule
//      lets through.
//   2. FOLLOW-UP prompts are typed in the page; content.js screens them, but
//      only while the page is in AI Mode (Google switches without a reload).
// Normal searches match neither path.
//
// Loaded by background.js (importScripts / Firefox background scripts), as a
// content script before content.js, and by ai_mode_check.html; tested in node.

const AI_MODE_ORIGIN = "https://www.google.com";
const AI_MODE_PATH = "/search";
const AI_MODE_PASS = "vtl_ok";
const AI_MODE_ALLOW_RULE = 9100;
const AI_MODE_REDIRECT_RULE = 9101;

// True when a URL (string or URL) is a Google Search AI Mode page.
function isAiModeUrl(url) {
  let u;
  try { u = url instanceof URL ? url : new URL(String(url)); } catch (_) { return false; }
  return u.origin === AI_MODE_ORIGIN && u.pathname === AI_MODE_PATH &&
    u.searchParams.get("udm") === "50";
}

// The declarativeNetRequest rules. checkPage = runtime.getURL("ai_mode_check.html").
// RE2 has no lookahead, so the pass-through is its own rule with a higher
// priority. Only top-level navigations: Google's own in-page requests are untouched.
function aiModeRules(checkPage) {
  const host = String.raw`https://www\.google\.com/search\?`;
  return [
    { id: AI_MODE_ALLOW_RULE, priority: 2, action: { type: "allow" },
      condition: { regexFilter: "^" + host + ".*" + AI_MODE_PASS + "=1", resourceTypes: ["main_frame"] } },
    { id: AI_MODE_REDIRECT_RULE, priority: 1,
      action: { type: "redirect", redirect: { regexSubstitution: checkPage + "?u=" + String.raw`\1` } },
      condition: { regexFilter: "^(" + host + ".*udm=50.*)$", resourceTypes: ["main_frame"] } },
  ];
}

// The AI Mode URL the check page was sent from: everything after "?u=".
// The substitution inserts it raw (its own & and # included), so it is read
// from the full search + hash, not with URLSearchParams. null when it is not
// an AI Mode URL: the check page never forwards anywhere else.
function checkTarget(search, hash) {
  const s = String(search || "");
  if (!s.startsWith("?u=")) return null;
  const raw = s.slice(3) + String(hash || "");
  for (const candidate of [raw, safeDecode(raw)]) {
    try {
      const u = new URL(candidate);
      if (isAiModeUrl(u)) return u;
    } catch (_) {}
  }
  return null;
}

function safeDecode(s) {
  try { return decodeURIComponent(s); } catch (_) { return s; }
}

// The prompt the navigation carries (empty when AI Mode opens without one).
function aiModePrompt(u) {
  return ((u && u.searchParams.get("q")) || "").trim();
}

// Where to continue once allowed: the same URL plus the pass-through marker.
function forwardUrl(u) {
  const next = new URL(u.toString());
  next.searchParams.set(AI_MODE_PASS, "1");
  return next.toString();
}

// What the check page does with a background verdict (the shield-screen reply).
// A redaction cannot be applied to a URL the user already sent, so it holds
// like a block. No verdict follows fail_policy: background sets block in
// enforce mode, so a bare error (monitor mode) continues.
function aiModeDecision(v) {
  v = v || {};
  if (v.block || v.redact || v.justify) return "hold";
  return "continue";
}

// What a held prompt may offer, mirroring content.js blockBanner: exceptions
// exist only for Shield's verdicts (not the device agent's own rules, and not
// when there was no verdict). "ask" | "pending" | "denied" | "new_violation" | "none".
function exceptionOffer(v) {
  v = v || {};
  if (v.source === "agent" || v.error) return "none";
  const ex = v.exception || {};
  if (ex.error === "new_violation") return "new_violation";
  if (ex.status === "pending") return "pending";
  if (ex.status === "denied") return "denied";
  return "ask";
}

if (typeof module !== "undefined") {
  module.exports = { AI_MODE_PASS, AI_MODE_ALLOW_RULE, AI_MODE_REDIRECT_RULE, isAiModeUrl,
    aiModeRules, checkTarget, aiModePrompt, forwardUrl, aiModeDecision, exceptionOffer };
}
