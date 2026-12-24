// Copy and paste on AI sites (docs/specs/clipboard-copy-controls.md, task 3).
//
// Copy out of an AI site: text the user copies (selection with Ctrl/Cmd+C,
// cut, or the site's own Copy button, seen through copy_hook.js) is sent to
// Shield /guardrails/output as source "ai_copy". Shield checks it for risky
// scripts and the tenant's sensitive-data checks and answers copy_action:
//   block  the copy is refused: the clipboard keeps what it had, a banner says why
//   warn   the copy goes ahead, a banner warns
//   log    the copy goes ahead silently (Telemetry has the row)
// When the tenant blocks anything, a copy waits for the answer (at most
// 1.5 s, then the tenant's failOpen decides). Otherwise it goes ahead at once
// and is checked after.
//
// Paste into an AI site: with "check at paste" on, text pasted into the
// composer (40 characters or more) is checked at once, as the prompt check
// would check it, and a banner says if it would be blocked or warned when
// sent. The paste itself is never delayed; the check at send still applies.
//
// The tenant turns this on in the portal (Copy and paste). Settings come from
// the background (GET /v1/shield/extension-settings, cached 10 minutes).
// Logic is plain functions (exported for node tests); the DOM glue at the
// bottom only runs in a page.

const CopyWatch = (() => {
  "use strict";

  const MIN_COPY_CHARS = 12;
  const MIN_PASTE_CHARS = 40;
  const MAX_CHARS = 32000, HEAD_CHARS = 24000, TAIL_CHARS = 8000;
  const WAIT_MS = 1500;
  const CUT = "\n…\n";

  // The AI sites whose replies are copied from. Google only in AI Mode.
  const SITES = ["chatgpt.com", "chat.openai.com", "claude.ai", "gemini.google.com",
                 "copilot.microsoft.com", "copilot.com", "copilot.cloud.microsoft", "www.perplexity.ai", "perplexity.ai",
                 "grok.com", "chat.deepseek.com"];

  function siteFor(hostname, search) {
    const h = String(hostname || "").toLowerCase();
    if (SITES.includes(h)) return h;
    if (h === "www.google.com" && /(?:^|[?&])udm=50(?:&|$)/.test(String(search || ""))) return h;
    return null;
  }

  // The settings block that matters here, or null when copy controls are off.
  function controls(extSettings) {
    const c = extSettings && extSettings.copy_controls;
    return c && c.enabled === true ? c : null;
  }

  // "wait": a copy waits for Shield's answer. "after": it goes ahead at once.
  function copyMode(c) {
    if (!c) return "off";
    const a = c.copy_from_ai || {};
    return a.risky_scripts === "block" || a.sensitive === "block" ? "wait" : "after";
  }

  function prepare(text) {
    const t = String(text || "");
    if (t.length <= MAX_CHARS) return { text: t, truncated: false };
    return { text: t.slice(0, HEAD_CHARS) + CUT + t.slice(t.length - TAIL_CHARS), truncated: true };
  }

  // What to do with the copy, from Shield's answer (or its absence).
  //   allow   let it go, nothing to say
  //   warn    let it go, banner
  //   refuse  stop it, banner
  //   unchecked  let it go with a "could not be checked" note (failOpen)
  function decideCopy(resp, failOpen) {
    if (!resp || resp.error) return failOpen ? { kind: "unchecked" } : { kind: "refuse", reason: "" , unchecked: true };
    if (resp.inspection === "off") return { kind: "allow" };
    const a = resp.copy_action;
    if (a === "block") return { kind: "refuse", reason: resp.reason || "" };
    if (a === "warn") return { kind: "warn", reason: resp.reason || "" };
    return { kind: "allow" };
  }

  function wantsPasteCheck(c, text) {
    return !!c && (c.paste_into_ai || {}).check_at_paste !== false
      && String(text || "").trim().length >= MIN_PASTE_CHARS;
  }

  // The prompt check's verdict on pasted text, as a banner (or null).
  function pasteNotice(verdict) {
    if (!verdict || verdict.error) return null;
    if (verdict.block) return { kind: "block", reason: verdict.reason || "" };
    if (verdict.warn) return { kind: "warn", reason: verdict.reason || "" };
    return null;
  }

  function withTimeout(promise, ms) {
    return Promise.race([promise, new Promise((r) => setTimeout(() => r({ error: "timeout" }), ms))]);
  }

  return { SITES, MIN_COPY_CHARS, MIN_PASTE_CHARS, MAX_CHARS, HEAD_CHARS, TAIL_CHARS, WAIT_MS,
           siteFor, controls, copyMode, prepare, decideCopy, wantsPasteCheck, pasteNotice, withTimeout };
})();

if (typeof module !== "undefined") {
  module.exports = CopyWatch;
}

// ── in the page ──────────────────────────────────────────────────────────────
if (typeof document !== "undefined" && typeof chrome !== "undefined" && chrome.runtime
    && typeof location !== "undefined") {
  (() => {
    const CW = CopyWatch;
    const site = CW.siteFor(location.hostname, location.search);
    if (!site) return;

    let settings = null;                 // extension settings, refreshed every 10 minutes
    let failOpen = false;

    async function refresh() {
      try {
        const r = await chrome.runtime.sendMessage({ type: "shield-ext-settings" });
        settings = r && r.settings ? r.settings : null;
        failOpen = !!(r && r.failOpen);
      } catch (_) { settings = null; }
    }
    refresh();
    setInterval(refresh, 10 * 60 * 1000);

    function editable(node) {
      const el = node && (node.nodeType === 1 ? node : node.parentElement);
      return !!(el && el.closest && el.closest("input, textarea, [contenteditable=''], [contenteditable='true']"));
    }

    function banner(kind, title, detail) {
      let el = document.getElementById("votal-shield-copy-banner");
      if (!el) {
        el = document.createElement("div");
        el.id = "votal-shield-copy-banner";
        el.setAttribute("role", "status");
        document.documentElement.appendChild(el);
      }
      const block = kind === "block";
      el.style.cssText =
        "position:fixed;bottom:16px;left:50%;transform:translateX(-50%);z-index:2147483647;" +
        "max-width:720px;padding:10px 16px;border-radius:8px;font:13px/1.45 system-ui,sans-serif;" +
        "box-shadow:0 2px 10px rgba(0,0,0,.18);" +
        (block ? "background:#fdecea;color:#611a15;border:1px solid #f5c2c0;"
               : "background:#fff4e5;color:#5c3b00;border:1px solid #f0c36d;");
      el.replaceChildren();
      const t = document.createElement("strong");
      t.textContent = title;
      el.appendChild(t);
      if (detail) el.appendChild(document.createTextNode(" " + detail));
      clearTimeout(el._t);
      el._t = setTimeout(() => el.remove(), block ? 9000 : 6000);
    }

    async function ask(text) {
      const sent = CW.prepare(text);
      try {
        return await CW.withTimeout(chrome.runtime.sendMessage({
          type: "shield-screen-copy", text: sent.text, truncated: sent.truncated, origin: site,
        }), CW.WAIT_MS);
      } catch (_) {
        return { error: "extension unavailable" };
      }
    }

    function tell(d) {
      if (d.kind === "refuse") {
        banner("block", d.unchecked ? "Copy not allowed: it could not be checked."
                                    : "Copy blocked by your organisation's AI policy.", d.reason);
      } else if (d.kind === "warn") {
        banner("warn", "Check before you use this copied text.", d.reason);
      } else if (d.kind === "unchecked") {
        banner("warn", "Copied, but it could not be checked.", "");
      }
    }

    // Fingerprints of a copy that went ahead, so a paste into a work app can
    // be recognised (provenance.js, kept by the background; never the text).
    function record(text, kind) {
      try { chrome.runtime.sendMessage({ type: "shield-copy-record", text, site, kind: kind || "text" }); }
      catch (_) {}
    }

    // Decide a copy. Resolves to true when the copy may go ahead.
    async function decide(text) {
      const c = CW.controls(settings);
      const mode = CW.copyMode(c);
      if (mode === "off") return true;
      if (String(text || "").trim().length < CW.MIN_COPY_CHARS) { record(text); return true; }
      if (mode === "after") {
        record(text);
        ask(text).then((resp) => {
          tell(CW.decideCopy(resp, true));
          if (resp && resp.copy_kind && resp.copy_kind !== "text") record(text, resp.copy_kind);
        });
        return true;
      }
      const resp = await ask(text);
      const d = CW.decideCopy(resp, failOpen);
      tell(d);
      if (d.kind !== "refuse") record(text, resp && resp.copy_kind);
      return d.kind !== "refuse";
    }

    // Selection copy and cut, outside the composer.
    function onCopy(e) {
      const sel = window.getSelection && window.getSelection();
      if (!sel || editable(sel.anchorNode) || editable(e.target)) return;
      const text = sel.toString();
      const c = CW.controls(settings);
      if (CW.copyMode(c) !== "wait" || text.trim().length < CW.MIN_COPY_CHARS) {
        decide(text);
        return;
      }
      // Hold the copy: nothing reaches the clipboard until Shield answers.
      e.preventDefault();
      decide(text).then((ok) => {
        if (ok && navigator.clipboard) navigator.clipboard.writeText(text).catch(() => {});
      });
    }
    document.addEventListener("copy", onCopy, true);
    document.addEventListener("cut", onCopy, true);

    // The site's own Copy buttons, seen by copy_hook.js in the page.
    window.addEventListener("message", (e) => {
      const d = e.data;
      if (e.source !== window || !d || d.type !== "votal-copy-ask" || typeof d.id !== "string") return;
      decide(String(d.text || "")).then((allow) =>
        window.postMessage({ type: "votal-copy-answer", id: d.id, allow }, location.origin));
    });

    // Paste into the composer: checked at once, never delayed.
    document.addEventListener("paste", (e) => {
      if (!editable(e.target)) return;
      const text = e.clipboardData ? e.clipboardData.getData("text/plain") : "";
      if (!CW.wantsPasteCheck(CW.controls(settings), text)) return;
      chrome.runtime.sendMessage({ type: "shield-screen", text, origin: site }).then((v) => {
        const n = CW.pasteNotice(v);
        if (!n) return;
        banner(n.kind, n.kind === "block" ? "This pasted text will be blocked when you send it."
                                          : "Check this pasted text before you send it.", n.reason);
      }).catch(() => {});
    }, true);
  })();
}
