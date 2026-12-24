// Content script injected into supported public-AI sites (Claude, ChatGPT,
// Gemini, Copilot, Perplexity, Grok, DeepSeek). Intercepts the "send" action (Enter key + send button),
// screens the composer text through Shield (via the background worker), and
// blocks/warns/allows.
//
// NOTE: this is inherently brittle — it depends on each site's DOM. If a site
// changes its composer/send markup, update that site's entry in SITES below.
// This is a best-effort client-side control, NOT a security boundary (a user
// can disable the extension). See README.

(() => {
  "use strict";

  // ── per-site selectors ─────────────────────────────────────────────────────
  // Each site lists candidate selectors (first match wins); generic fallbacks
  // are appended so a minor markup change still has a chance of working.
  const GENERIC_COMPOSER = ['div[contenteditable="true"]', "textarea"];
  const GENERIC_SEND = ['button[aria-label*="send" i]', 'button[aria-label*="submit" i]'];

  const COPILOT = {
    composer: ['textarea#userInput', 'textarea[data-testid="composer-input"]', 'div[contenteditable="true"]', "textarea"],
    send: ['button[data-testid="submit-button"]', 'button[aria-label*="submit" i]', 'button[aria-label*="send" i]'],
  };

  const M365_COPILOT = {
    composer: ['span[role="textbox"][contenteditable="true"][aria-label*="Copilot" i]',
               '[role="textbox"][contenteditable="true"]', ...COPILOT.composer],
    send: ['button[aria-label="Send" i]', ...COPILOT.send],
  };

  const PERPLEXITY = {
    composer: ['div[contenteditable="true"][data-lexical-editor="true"]', 'div[role="textbox"][contenteditable="true"]', "textarea"],
    send: ['button[aria-label="Submit"]', 'button[aria-label*="submit" i]'],
  };

  const SITES = {
    "claude.ai": {
      composer: ['div.ProseMirror[contenteditable="true"]', 'div[contenteditable="true"]'],
      send: ['button[aria-label*="send" i]'],
    },
    "chatgpt.com": {
      composer: ['#prompt-textarea', 'div[contenteditable="true"]', "textarea"],
      send: ['button[data-testid="send-button"]', 'button[aria-label*="send" i]'],
    },
    "chat.openai.com": {
      composer: ['#prompt-textarea', 'div[contenteditable="true"]', "textarea"],
      send: ['button[data-testid="send-button"]', 'button[aria-label*="send" i]'],
    },
    "gemini.google.com": {
      composer: ['rich-textarea .ql-editor[contenteditable="true"]', 'div.ql-editor[contenteditable="true"]', 'div[contenteditable="true"]'],
      send: ['button[aria-label*="send" i]', "button.send-button"],
    },
    // Google Search AI Mode follow-ups (ai_mode.js). Only the "Ask anything"
    // box, never the search box or the feedback box, and only while the page
    // is in AI Mode (aiModeOff). No generic fallbacks here: on google.com any
    // textarea would include the search box.
    "www.google.com": {
      composer: ['textarea[aria-label="Ask anything"]'],
      send: ['button[aria-label="Send"]'],
      noGeneric: true,
    },
    "copilot.microsoft.com": COPILOT,
    // Consumer Copilot moved here (copilot.microsoft.com 301s to copilot.com
    // since 2026-12). Hosts match by suffix, so it needs its own key.
    "copilot.com": COPILOT,
    // Microsoft 365 Copilot Chat on the web (work account), moved to
    // copilot.cloud.microsoft (seen 2026-12-23). Its composer is NOT a div or a
    // textarea: measured on the live chat page it is
    //   <span role="textbox" contenteditable="true" aria-label="Message Copilot">
    // which no Copilot or generic selector matched, so Enter went unchecked
    // (1.11.1). Its own key, as hosts match by suffix.
    "copilot.cloud.microsoft": M365_COPILOT,
    // Perplexity: a Lexical contenteditable ("Ask anything…") and a "Submit"
    // button that appears once there is text. Served on www.; the bare host
    // gets its own key so each reports its own destination.
    "www.perplexity.ai": PERPLEXITY,
    "perplexity.ai": PERPLEXITY,
    // Grok: a TipTap/ProseMirror contenteditable ("Message Grok") in a form
    // with a type=submit "Send" button. The page also has a hidden
    // aria-hidden textarea, so the contenteditable comes first. Grok inside
    // x.com is not covered: generic fallbacks there would catch the post box.
    "grok.com": {
      composer: ['div.ProseMirror[contenteditable="true"][aria-label*="Grok" i]', 'div.ProseMirror[contenteditable="true"]', 'div[contenteditable="true"]'],
      send: ['form button[type="submit"][aria-label="Send"]', 'button[aria-label="Send"]'],
    },
    // DeepSeek: a plain textarea ("Message DeepSeek"). The page has no
    // <button> at all: every control is a <div role="button">, and send is
    // the filled circle (marked ds-button--disabled while the box is empty).
    // roleButtons lets the click interceptor see role=button elements here.
    "chat.deepseek.com": {
      composer: ['textarea[placeholder*="DeepSeek" i]', "textarea"],
      send: ['[role="button"].ds-button--primary.ds-button--filled.ds-button--circle'],
      roleButtons: true,
    },
  };

  function siteConfig() {
    const host = location.hostname;
    // match by suffix so www./app. subdomains still resolve
    const key = Object.keys(SITES).find((h) => host === h || host.endsWith("." + h));
    const cfg = key ? SITES[key] : {};
    return {
      name: key || host,
      composer: [...(cfg.composer || []), ...(cfg.noGeneric ? [] : GENERIC_COMPOSER)],
      send: [...(cfg.send || []), ...(cfg.noGeneric ? [] : GENERIC_SEND)],
      strict: !!cfg.noGeneric,
      // What a click can land on to count as a send control. Only sites that
      // opt in also look at role=button elements, so nothing changes elsewhere.
      clickTargets: cfg.roleButtons ? 'button, [role="button"]' : "button",
    };
  }

  const CFG = siteConfig();

  // When we approve a message we re-trigger the send; this flag tells our own
  // capturing handlers to let that one synthetic action pass through.
  let bypassNext = false;

  function firstMatch(selectors, root = document) {
    for (const sel of selectors) {
      try {
        const el = root.querySelector(sel);
        if (el) return el;
      } catch (_) {}
    }
    return null;
  }

  // On www.google.com only AI Mode is screened; checked per event because
  // Google switches between search and AI Mode without a reload.
  function aiModeOff() {
    return CFG.name === "www.google.com" && !isAiModeUrl(location.href);
  }

  function getComposer(from) {
    if (aiModeOff()) return null;
    if (CFG.strict && from && from.nodeType === 1) {
      // A strict site: Enter counts only inside its own composer.
      for (const sel of CFG.composer) {
        try {
          const el = from.closest(sel);
          if (el) return el;
        } catch (_) {}
      }
      if (!from.closest("button")) return null;
    }
    if (from && from.closest) {
      for (const sel of CFG.composer) {
        try {
          const el = from.closest(sel);
          if (el) return el;
        } catch (_) {}
      }
    }
    return firstMatch(CFG.composer);
  }

  function getText(el) {
    if (!el) return "";
    // textarea / input use .value; contenteditable uses innerText
    if ("value" in el && typeof el.value === "string") return el.value.trim();
    return (el.innerText || el.textContent || "").trim();
  }

  function isSendButton(btn) {
    if (!btn) return false;
    if (aiModeOff()) return false;
    for (const sel of CFG.send) {
      try {
        if (btn.matches(sel)) return true;
      } catch (_) {}
    }
    if (CFG.strict) return false; // only the site's own send button
    const label = (btn.getAttribute("aria-label") || "").toLowerCase();
    if (label.includes("send") || label.includes("submit")) return true;
    return btn.type === "submit" && !!btn.closest("form");
  }

  // The settings in effect, cached in the page: when the extension is updated
  // or reloaded under an open tab, this script keeps running but can no longer
  // reach the background worker or storage, and must still know whether to
  // hold (fail_policy.js, disconnectedVerdict). Managed policy wins over local,
  // like getConfig().
  let shieldMode = "monitor";
  let shieldFailOpen = false;
  async function refreshShieldMode() {
    try {
      let managed = {};
      try {
        managed = (await chrome.storage.managed.get(["mode", "failOpen"])) || {};
      } catch (_) {}
      const local = (await chrome.storage.local.get(["mode", "failOpen"])) || {};
      const pick = (k) => (managed[k] != null && managed[k] !== "" ? managed[k] : local[k]);
      shieldMode = pick("mode") === "enforce" ? "enforce" : "monitor";
      shieldFailOpen = pick("failOpen") === true;
    } catch (_) {}
  }
  refreshShieldMode();
  try { chrome.storage.onChanged.addListener(refreshShieldMode); } catch (_) {}

  // No answer from the extension itself (it was updated, reloaded or turned
  // off under this tab, or its worker did not answer): held in enforce mode
  // with a "reload the page" banner. Before 1.6.10 this sent unscreened.
  function disconnected() {
    return disconnectedVerdict(shieldMode, shieldFailOpen);
  }

  // Which chat this prompt belongs to (conversation_key.js, 1.7.1).
  const convTracker = typeof conversationTracker === "function" ? conversationTracker() : null;

  function screen(text) {
    let conv = null;
    try { conv = convTracker ? convTracker.next(location.pathname) : null; } catch (_) {}
    return new Promise((resolve) => {
      try {
        chrome.runtime.sendMessage({ type: "shield-screen", text, origin: CFG.name, conv }, (r) =>
          resolve(r || disconnected())
        );
      } catch (_) {
        resolve(disconnected()); // "Extension context invalidated"
      }
    });
  }

  // ── minimal in-page banner ────────────────────────────────────────────────
  // One banner for everything the extension tells the user, so every message
  // looks the same: an optional bold title, the detail, then any buttons.
  //   msg:  "text", or { title, detail }
  //   kind: "block" (red), "warn" (amber) or "ok" (green)
  //   opts.actions: [{ label, onClick, primary }]
  //   opts.sticky:  stay until the user acts or dismisses it
  const BANNER_KINDS = {
    block: { bg: "#fef2f2", fg: "#991b1b", line: "#ef4444", button: "#b91c1c" },
    warn: { bg: "#fffbeb", fg: "#92400e", line: "#f59e0b", button: "#b45309" },
    ok: { bg: "#f0fdf4", fg: "#166534", line: "#22c55e", button: "#15803d" },
  };
  const BANNER_FONT = "-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif";

  function banner(kind, msg, opts = {}) {
    const k = BANNER_KINDS[kind] || BANNER_KINDS.warn;
    let el = document.getElementById("shield-guard-banner");
    if (!el) {
      el = document.createElement("div");
      el.id = "shield-guard-banner";
      el.setAttribute("role", "status");
      document.documentElement.appendChild(el);
    }
    el.style.cssText =
      "position:fixed;top:0;left:0;right:0;z-index:2147483647;padding:10px 16px;" +
      "display:flex;flex-wrap:wrap;align-items:center;justify-content:center;gap:8px 14px;" +
      "font:400 13px/1.45 " + BANNER_FONT + ";box-shadow:0 2px 8px rgba(0,0,0,.12);transition:opacity .2s;" +
      `background:${k.bg};color:${k.fg};border-bottom:2px solid ${k.line};`;
    el.replaceChildren();
    const { title, detail } = typeof msg === "string" ? { title: "", detail: msg } : msg;
    // Text nodes only: the detail can contain the user's own words.
    const text = document.createElement("span");
    text.style.cssText = "max-width:920px;";
    if (title) {
      const t = document.createElement("strong");
      t.style.fontWeight = "600";
      t.textContent = title;
      text.appendChild(t);
      if (detail) text.appendChild(document.createTextNode(" "));
    }
    if (detail) text.appendChild(document.createTextNode(detail));
    el.appendChild(text);
    const actions = document.createElement("span");
    actions.style.cssText = "display:inline-flex;gap:8px;align-items:center;flex-wrap:wrap;";
    for (const a of opts.actions || []) actions.appendChild(bannerButton(a.label, a.onClick, a.primary, k));
    if (opts.sticky && !opts.noDismiss) actions.appendChild(bannerButton(opts.dismissLabel || "Dismiss", hideBanner, false, k));
    if (actions.childNodes.length) el.appendChild(actions);
    el.style.opacity = "1";
    el.style.pointerEvents = "auto";
    clearTimeout(el._t);
    if (opts.sticky) return el;
    // A block explains which policy and why: long enough to read.
    const len = String(title || "").length + String(detail || "").length;
    const ms = kind === "block" ? Math.min(20000, 6000 + 40 * len) : 4000;
    el._t = setTimeout(hideBanner, ms);
    return el;
  }

  function hideBanner() {
    const el = document.getElementById("shield-guard-banner");
    if (el) { el.style.opacity = "0"; el.style.pointerEvents = "none"; }
  }

  function bannerButton(label, onClick, primary, k) {
    const b = document.createElement("button");
    b.type = "button";
    b.textContent = label;
    b.style.cssText =
      "padding:4px 12px;border-radius:6px;font:600 12px/1.4 " + BANNER_FONT + ";cursor:pointer;" +
      (primary ? `background:${k.button};color:#fff;border:1px solid ${k.button};`
               : `background:transparent;color:${k.fg};border:1px solid ${k.line};`);
    b.addEventListener("click", (e) => { e.preventDefault(); e.stopPropagation(); onClick(); });
    return b;
  }

  // Our own banner's controls are never the site's composer or send button.
  function inBanner(el) {
    return !!(el && el.closest && el.closest("#shield-guard-banner"));
  }

  // Every detail ends as a sentence, whatever the server's message did.
  function sentence(t) {
    const s = String(t || "").trim();
    return !s || /[.!?]$/.test(s) ? s : s + ".";
  }

  // Values the device agent masked. With a token (agent 0.14.0 and the
  // tenant's redaction requests on), Request exception opens the agent's page
  // to pick the values to keep (docs/specs/redaction-exception-requests.md).
  function redactBanner(v) {
    const msg = v.reason || "Sensitive values were replaced before sending";
    if (!v.redaction_token) return banner("warn", msg);
    const ask = { label: "Request exception", primary: true, onClick: () => {
      hideBanner();
      try { chrome.runtime.sendMessage({ type: "shield-open-agent-redacted", token: v.redaction_token }); } catch (_) {}
    } };
    return banner("warn", msg, { sticky: true, actions: [ask] });
  }

  // ── exception requests (docs/specs/prompt-exception-requests.md) ─────────
  function excSend(msg) {
    return new Promise((resolve) => {
      try { chrome.runtime.sendMessage(msg, (r) => resolve(r)); } catch (_) { resolve(null); }
    });
  }

  // The block banner, with what the user can do next about this prompt, or
  // about this upload when `file` is given (docs/specs/extension-upload-exception.md).
  function blockBanner(text, v, file) {
    if (v.access) {
      // Not an approved AI service (docs/specs/ai-access-allowlist.md): the
      // site, not this prompt, is the problem, so no prompt exception.
      // Request access (task 6) opens the extension's own page for this site.
      const actions = v.request_access ? [{ label: "Request access", primary: true,
        onClick: () => excSend({ type: "shield-open-access", host: location.hostname }) }] : [];
      return banner("block", { title: "Not an approved AI service.", detail: sentence(v.reason || "") },
                    { sticky: true, actions });
    }
    const title = "Blocked by Shield.";
    const why = file
      ? "Attachment '" + file.name + "': " + sentence(v.reason || "policy violation")
      : sentence(v.reason || "This prompt breaks your organisation's AI policy");
    const ex = v.exception || {};
    // A block the device agent decided is asked about through the agent (its
    // token); one it decided with no token cannot be asked about (a rule in
    // the laptop's own policy, or requests off).
    const agentToken = v.source === "agent" ? v.exception_token || "" : null;
    if (agentToken === "") return banner("block", { title, detail: why }, { sticky: true });
    const ask = { label: "Request exception", primary: true, onClick: () => askForm(text, file, agentToken) };
    if (ex.error === "new_violation") {
      return banner("block", { title, detail: why + " Your approved exception does not cover this." }, { sticky: true });
    }
    if (ex.status === "pending") {
      return banner("block", { title, detail: why + " Your exception request is waiting for review." }, { sticky: true });
    }
    if (ex.status === "denied") {
      const note = ex.decision && ex.decision.reason ? ": " + ex.decision.reason : "";
      return banner("block", { title, detail: why + " Your earlier request was denied" + sentence(note || ".") },
                    { sticky: true, actions: [{ ...ask, label: "Ask again" }] });
    }
    return banner("block", { title, detail: why }, { sticky: true, actions: [ask] });
  }

  // The reason form, in the banner itself. For an upload, the request carries
  // the same bytes that were blocked, read again from the File the page holds.
  function askForm(text, file, agentToken) {
    const detail = file
      ? "Say why '" + file.name + "' should be uploaded. Reviewers will see the file's name, its text and your reason."
      : "Say why this prompt should be sent. Reviewers will see the prompt and your reason.";
    const el = banner("block", { title: "Request an exception.", detail },
                      { sticky: true, dismissLabel: "Cancel" });
    const k = BANNER_KINDS.block;
    const input = document.createElement("input");
    input.type = "text";
    input.maxLength = 500;
    input.placeholder = "For example: the partner is under NDA";
    input.setAttribute("aria-label", "Reason for the exception");
    input.style.cssText = `width:min(380px,70vw);padding:4px 10px;border-radius:6px;border:1px solid ${k.line};` +
      `font:400 13px/1.4 ${BANNER_FONT};color:#111827;background:#fff;outline:none;`;
    // The page's own Enter handling must not see keys typed here.
    input.addEventListener("keydown", (e) => { e.stopPropagation(); if (e.key === "Enter") submit(); }, true);
    const submit = async () => {
      const reason = input.value.trim();
      if (reason.length < 3) { input.focus(); input.style.borderColor = k.button; return; }
      banner("warn", { title: "Sending your request..." }, { sticky: true, noDismiss: true });
      let r;
      if (agentToken) {
        r = await excSend({ type: "shield-exception-request-agent", token: agentToken, origin: CFG.name, reason });
      } else if (file) {
        let dataB64 = "";
        try { dataB64 = await readAsB64(file); } catch (_) {}
        r = dataB64
          ? await excSend({ type: "shield-exception-request-file", origin: CFG.name, reason,
                            file: { name: file.name, mime: file.type, size: file.size, dataB64 } })
          : { ok: false, message: "The file could not be read again. Attach it again and retry" };
      } else {
        r = await excSend({ type: "shield-exception-request", text, origin: CFG.name, reason });
      }
      if (r && r.ok) {
        banner("warn", { title: "Request sent.",
                         detail: file
                           ? "You will see the answer here. You can also come back later and attach the same file again."
                           : "You will see the answer here. You can also come back later and send the same prompt again." },
               { sticky: true });
      } else {
        banner("block", { title: "Request not sent.", detail: sentence((r && r.message) || "Try again") },
               { sticky: true });
      }
    };
    const actions = el.lastChild;
    actions.insertBefore(bannerButton("Send request", submit, true, k), actions.firstChild);
    actions.insertBefore(input, actions.firstChild);
    setTimeout(() => input.focus(), 0);
  }

  // Answers arrive while the tab is open: ask when the page opens, then every
  // 30 seconds. The background only calls Shield when this site has a request
  // waiting. (Sending the prompt again also asks, so nobody waits for this.)
  const pollExceptions = async () => {
    if (aiModeOff()) return; // a normal Google search has no prompts to release
    const changes = await excSend({ type: "shield-exception-poll", origin: CFG.name });
    for (const c of changes || []) {
      if (c.status === "approved") {
        banner("ok", { title: "Exception approved.", detail: approvedDetail(c) }, { sticky: true });
      } else if (c.status === "denied") {
        const note = c.decision && c.decision.reason ? c.decision.reason : "No reason was given";
        banner("block", { title: "Exception denied.", detail: sentence(note) }, { sticky: true });
      } else if (c.status === "expired") {
        banner("block", { title: "Exception request expired.", detail: "Nobody reviewed it in time. You can ask again." },
               { sticky: true });
      }
    }
  };
  // What to do after an approval: send or attach again; once, or every time.
  function approvedDetail(c) {
    const always = !!(c.decision && c.decision.always);
    if (c.kind === "file") {
      return "Attach '" + (c.file_name || "the file") + "' again to upload it" +
        (always ? ". It is allowed every time from now on." : " once.");
    }
    return always ? "Send the same prompt again. It is allowed every time from now on."
                  : "Send the same prompt again to send it once.";
  }
  setTimeout(pollExceptions, 1500);
  setInterval(pollExceptions, 30000);

  // Replace the composer's text (the device agent's redaction). Returns whether
  // the page now holds exactly that text; if not, the caller blocks instead of
  // sending the unredacted prompt.
  function setText(el, text) {
    try {
      el.focus();
      if ("value" in el && typeof el.value === "string") {
        const proto = Object.getPrototypeOf(el);
        const setter = Object.getOwnPropertyDescriptor(proto, "value").set;
        setter.call(el, text);
        el.dispatchEvent(new Event("input", { bubbles: true }));
      } else {
        // Rich editors (ProseMirror, Quill) follow execCommand, not textContent.
        document.execCommand("selectAll", false, null);
        document.execCommand("insertText", false, text);
      }
    } catch (_) {
      return false;
    }
    return getText(el) === text.trim();
  }

  function justifyAsk(v) {
    return new Promise((resolve) => {
      const reason = window.prompt(
        (v.reason || "This looks like sensitive data.") +
          "\n\nTo send it anyway, say why (recorded with the decision):", "");
      if (!reason || reason.trim().length < 3) return resolve(false);
      try {
        chrome.runtime.sendMessage(
          { type: "shield-justify", prompt_sha256: v.prompt_sha256, destination: v.destination, reason },
          (r) => resolve(!!(r && r.granted)));
      } catch (_) {
        resolve(false);
      }
    });
  }

  // ── the interception core ─────────────────────────────────────────────────
  async function guard(getComposerEl) {
    const composer = getComposerEl();
    const text = getText(composer);
    if (!text) return { allow: true };
    const v = await screen(text);
    if (v.source === "agent") {
      // The device agent decided on this laptop.
      if (v.block) {
        // The same banner as Shield's own blocks: with a token, Request
        // exception goes through the agent (1.6.7; 1.6.5 showed the agent's
        // text only, with its 127.0.0.1 link and no button).
        blockBanner(text, v);
        return { allow: false };
      }
      if (v.redact) {
        if (typeof v.text === "string" && setText(composer, v.text)) {
          redactBanner(v);
          return { allow: true };
        }
        banner("block", "Blocked: sensitive values could not be removed from this prompt");
        return { allow: false };
      }
      if (v.justify) {
        const granted = await justifyAsk(v);
        if (!granted) banner("block", v.reason || "Not sent: a reason is needed");
        return { allow: granted };
      }
      if (v.warned) banner("warn", { title: "Sent, but flagged.", detail: sentence(v.reason || "Flagged by your company's AI data policy") });
      else if (v.warn) banner("warn", { title: "Flagged.", detail: sentence(v.reason || v.verdict || "Policy") + " Allowed because your policy is in monitor mode." });
      return { allow: true };
    }
    if (v.error) {
      // No verdict: held in enforce mode, sent with a note in monitor mode.
      const n = unavailableNotice(v, "");
      banner(n.kind, { title: n.title, detail: n.detail });
      return { allow: n.allow };
    }
    if (v.block) {
      blockBanner(text, v);
      return { allow: false };
    }
    if (v.exception && v.exception.released) {
      banner("ok", { title: "Sent with an approved exception.", detail: "It covered this prompt once." });
      return { allow: true };
    }
    if (v.warned) banner("warn", { title: "Sent, but flagged by your company's AI policy.", detail: sentence(v.reason || "Flagged") + " Take care with what you share." });
    else if (v.warn) banner("warn", { title: "Flagged by Shield.", detail: sentence(v.reason || "Flagged") + " Allowed because Shield is in monitor mode." });
    return { allow: true };
  }

  // Enter to send (not Shift+Enter, not during IME composition)
  document.addEventListener(
    "keydown",
    async (e) => {
      if (e.key !== "Enter" || e.shiftKey || e.isComposing) return;
      if (inBanner(e.target)) return;   // Enter in the exception reason field
      const composer = getComposer(e.target);
      if (!composer) return;
      if (bypassNext) { bypassNext = false; return; } // our approved replay
      e.preventDefault();
      e.stopImmediatePropagation();
      const { allow } = await guard(() => composer);
      if (!allow) return;
      bypassNext = true;
      composer.dispatchEvent(
        new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true })
      );
    },
    true // capture phase, so we run before the site's handler
  );

  // Clicking the send button
  document.addEventListener(
    "click",
    async (e) => {
      const btn = e.target && e.target.closest && e.target.closest(CFG.clickTargets);
      if (inBanner(btn) || !isSendButton(btn)) return;
      if (bypassNext) { bypassNext = false; return; }
      e.preventDefault();
      e.stopImmediatePropagation();
      const { allow } = await guard(() => getComposer());
      if (!allow) return;
      bypassNext = true;
      btn.click(); // approved replay
    },
    true
  );

  // ── file attachment screening ─────────────────────────────────────────────
  // Same capture-screen-replay idea as the send interceptors above, applied to
  // the three ways a file reaches the composer: picker (<input type=file>
  // change), drag-and-drop, and paste. When Shield gives no verdict the file
  // is held in enforce mode and sent with a note in monitor mode
  // (fail_policy.js); a file the extension itself cannot read is sent.

  const FILE_MAX_BYTES = 10 * 1024 * 1024; // mirror of background's cap

  // An approved replay is recognised by `replaying`, which is true only inside
  // the synchronous dispatchEvent of that replay (dispatchReplay), never across
  // an await. So an unrelated event of the same type can never consume the
  // approval while a screen is in flight.

  function readAsB64(file) {
    return new Promise((resolve, reject) => {
      const fr = new FileReader();
      fr.onerror = () => reject(fr.error || new Error("read failed"));
      fr.onload = () => {
        const s = String(fr.result || "");
        resolve(s.slice(s.indexOf(",") + 1)); // strip data:...;base64, prefix
      };
      fr.readAsDataURL(file);
    });
  }

  async function screenOneFile(file) {
    const oversizeArchive = file.size > FILE_MAX_BYTES && isArchiveFile(file.name, file.type);
    if (file.size > FILE_MAX_BYTES && !oversizeArchive) {
      // don't read 100MB into memory just to skip it
      return { block: false, note: "too large to screen" };
    }
    let dataB64 = "";
    try {
      // An archive over the cap is never read: Shield gets the name and size
      // only, with dataB64: "" (background.js sends X-Shield-Upload-Size).
      if (!oversizeArchive) dataB64 = await readAsB64(file);
    } catch (_) {
      return { block: false, error: "could not read file" };
    }
    return new Promise((resolve) => {
      try {
        chrome.runtime.sendMessage(
          { type: "shield-screen-file",
            file: { name: file.name, mime: file.type, size: file.size, dataB64, origin: CFG.name } },
          (r) => resolve(r || disconnected())
        );
      } catch (_) {
        resolve(disconnected()); // "Extension context invalidated"
      }
    });
  }

  // Screens all files concurrently; any block blocks the whole batch.
  async function guardFiles(files) {
    const list = Array.from(files || []);
    if (!list.length) return { allow: true };
    const verdicts = await Promise.all(list.map(screenOneFile));
    for (let i = 0; i < list.length; i++) {
      const f = list[i], v = verdicts[i];
      if (v.block && v.error) {
        const n = unavailableNotice(v, f.name);
        banner(n.kind, { title: n.title, detail: n.detail });
        return { allow: false };
      }
      if (v.block) {
        blockBanner("", v, f);
        return { allow: false };
      }
    }
    const released = list.filter((f, i) => verdicts[i].exception && verdicts[i].exception.released);
    if (released.length) {
      banner("ok", { title: "Uploaded with your approved exception.",
                     detail: released.map((f) => "'" + f.name + "'").join(", ") + "." });
    }
    for (let i = 0; i < list.length; i++) {
      const f = list[i], v = verdicts[i];
      if (v.error) {
        const n = unavailableNotice(v, f.name);
        banner(n.kind, { title: n.title, detail: n.detail });
      } else if (v.note === "too large to screen") {
        banner("warn", { title: "Attachment not screened.", detail: "'" + f.name + "' is too large to screen and was sent without screening." });
      } else if (v.note && !v.warn && v.kind === "image") {
        // Shield's image check could not run and the tenant lets such images through.
        banner("warn", { title: "Image not checked.", detail: "'" + f.name + "': " + sentence(v.note) + " It was sent without an image check." });
      } else if (v.note && !v.warn) {
        banner("warn", "Attachment '" + f.name + "': " + v.note + " (filename screened)");
      } else if (v.warned) {
        banner("warn", { title: "Uploaded, but flagged by your company's AI policy.", detail: "Attachment '" + f.name + "': " + sentence(v.reason || "flagged") + " Take care with what you share." });
      } else if (v.warn) {
        banner("warn", { title: "Flagged by Shield.", detail: "Attachment '" + f.name + "': " + sentence(v.reason || "flagged") + " Allowed because Shield is in monitor mode." });
      }
    }
    return { allow: true };
  }

  // Reads must happen synchronously in the event handler — DataTransfer is
  // neutered once the handler returns / awaits.
  function captureStringItems(dt) {
    const out = [];
    try {
      for (const type of dt.types || []) {
        if (type === "Files") continue;
        const v = dt.getData(type);
        if (v) out.push([type, v]);
      }
    } catch (_) {}
    return out;
  }

  // Firefox runs content scripts behind Xray wrappers: a DataTransfer or event
  // built here reaches the page's own handlers with its files hidden, so an
  // allowed drop or paste would arrive empty. There, build them with the
  // page's constructors (window.wrappedJSObject). Chrome and Edge have no
  // wrappedJSObject and take the plain path, as before.
  const pageWin = (typeof window.wrappedJSObject === "object" && window.wrappedJSObject) || null;
  // True while our own replay is being dispatched (dispatchEvent is
  // synchronous). In Firefox the event our listener sees is not the object we
  // made, so it is recognised by this flag rather than by identity.
  let replaying = false;

  function replayTransferEvent(ctorName, type, transferKey, files, stringItems) {
    const W = pageWin || window;
    const dt = new W.DataTransfer();
    for (const f of files) dt.items.add(f);
    for (const [t, value] of stringItems || []) {
      try { dt.setData(t, value); } catch (_) {}
    }
    const init = pageWin ? new pageWin.Object() : {};
    init.bubbles = true;
    init.cancelable = true;
    init[transferKey] = dt;
    return new W[ctorName](type, init);
  }

  function dispatchReplay(target, ev) {
    replaying = true;
    try { target.dispatchEvent(ev); } finally { replaying = false; }
  }

  // 1. File picker: <input type="file"> change
  document.addEventListener(
    "change",
    async (e) => {
      const input = e.target;
      if (!input || input.type !== "file" || !input.files || !input.files.length) return;
      if (aiModeOff()) return; // google.com outside AI Mode (Lens, image search)
      if (replaying) return; // our approved replay
      e.stopImmediatePropagation(); // hold the site's handler until screened
      const { allow } = await guardFiles(input.files);
      if (!allow) {
        input.value = ""; // clear the selection so the site never sees it
        return;
      }
      dispatchReplay(input, new Event("change", { bubbles: true }));
    },
    true
  );

  // 2. Drag-and-drop onto the page
  document.addEventListener(
    "drop",
    async (e) => {
      const files = e.dataTransfer && e.dataTransfer.files;
      if (!files || !files.length) return; // text drags pass through
      if (aiModeOff()) return;
      if (replaying) return; // our approved replay
      e.preventDefault();
      e.stopImmediatePropagation();
      const target = e.target;
      const kept = Array.from(files);
      const strings = captureStringItems(e.dataTransfer);
      const { allow } = await guardFiles(kept);
      if (!allow) return;
      try {
        dispatchReplay(target, replayTransferEvent("DragEvent", "drop", "dataTransfer", kept, strings));
      } catch (_) {
        banner("ok", { title: "Attachment allowed.", detail: "Drop it again to attach it." });
      }
    },
    true
  );

  // 3. Paste with files (screenshots, copied files)
  document.addEventListener(
    "paste",
    async (e) => {
      const files = e.clipboardData && e.clipboardData.files;
      if (!files || !files.length) return; // plain text paste passes through
      if (aiModeOff()) return;
      if (replaying) return; // our approved replay
      e.preventDefault();
      e.stopImmediatePropagation();
      const target = e.target;
      const kept = Array.from(files);
      const strings = captureStringItems(e.clipboardData);
      const { allow } = await guardFiles(kept);
      if (!allow) return;
      try {
        dispatchReplay(target, replayTransferEvent("ClipboardEvent", "paste", "clipboardData", kept, strings));
      } catch (_) {
        banner("ok", { title: "Attachment allowed.", detail: "Paste it again to attach it." });
      }
    },
    true
  );

  console.log("[VotalAI Guardrails] active on " + CFG.name);
})();
