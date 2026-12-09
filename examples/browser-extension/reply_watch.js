// AI reply inspection (docs/specs/ai-reply-inspection.md, task 3).
//
// Watches the replies an AI site shows the user (ChatGPT and Claude in 1.7.0),
// sends each finished reply to Shield through the background worker
// ("shield-screen-reply"), and applies the tenant's answer:
//   mask  the matched characters are covered in the page
//   hide  the whole reply is covered, with a short note
//   flag  nothing changes on the page (Shield records it in Telemetry)
//   pass / off  nothing changes
//
// The tenant turns this on in the portal (AI replies on public AI sites); until
// then Shield answers "inspection: off" and the background stops asking for
// 10 minutes. Like the prompt check, this is a client-side control, not a
// security boundary: a user who disables the extension sees unmasked replies.
//
// The logic is plain functions (exported for node tests); the DOM glue at the
// bottom only runs in a page.

const ReplyWatch = (() => {
  "use strict";

  // Where each site puts a reply, and how to tell it is still being written.
  const REPLY_SITES = {
    "chatgpt.com": {
      reply: ['[data-message-author-role="assistant"]'],
      // ChatGPT shows a stop button while it writes.
      streaming: ['button[data-testid="stop-button"]', 'button[aria-label*="Stop" i]'],
      streamingInside: null,
      conversation: /\/c\/([A-Za-z0-9-]+)/,
    },
    "claude.ai": {
      reply: ['[data-is-streaming] .font-claude-response', '[data-is-streaming] .font-claude-message',
              '.font-claude-response', '.font-claude-message'],
      streaming: [],
      // Claude marks the reply's container while it writes.
      streamingInside: '[data-is-streaming="true"]',
      conversation: /\/chat\/([A-Za-z0-9-]+)/,
    },
  };
  REPLY_SITES["chat.openai.com"] = REPLY_SITES["chatgpt.com"];

  const MIN_CHARS = 40;            // shorter replies are not sent
  const MAX_CHARS = 32000;         // longer ones: head and tail
  const HEAD_CHARS = 24000;
  const TAIL_CHARS = 8000;
  const CUT = "\n[…]\n";
  const QUIET_MS = 1500;           // no change for this long = finished
  const HARD_STOP_MS = 120000;     // stop waiting for a reply to finish

  function siteFor(hostname) {
    const key = Object.keys(REPLY_SITES).find((h) => hostname === h || hostname.endsWith("." + h));
    return key ? { name: key, ...REPLY_SITES[key] } : null;
  }

  function conversationId(site, pathname) {
    const m = site && site.conversation ? String(pathname || "").match(site.conversation) : null;
    return m ? m[1] : "";
  }

  // FNV-1a, 32 bit: "have we checked exactly this text already".
  function textHash(s) {
    let h = 0x811c9dc5;
    for (let i = 0; i < s.length; i++) {
      h ^= s.charCodeAt(i);
      h = Math.imul(h, 0x01000193) >>> 0;
    }
    return h.toString(16).padStart(8, "0");
  }

  // The text to send: the whole reply, or its head and tail when it is long.
  // `toOriginal` maps an offset in the sent text back to the reply, or -1
  // when it falls in the cut marker.
  function prepare(text, maxChars) {
    const max = maxChars || MAX_CHARS;
    if (text.length <= max) {
      return { text, truncated: false, toOriginal: (o) => (o >= 0 && o <= text.length ? o : -1) };
    }
    const head = text.slice(0, HEAD_CHARS);
    const tail = text.slice(text.length - TAIL_CHARS);
    const sent = head + CUT + tail;
    const tailStart = head.length + CUT.length;
    const toOriginal = (o) => {
      if (o >= 0 && o <= head.length) return o;
      if (o >= tailStart && o <= sent.length) return text.length - TAIL_CHARS + (o - tailStart);
      return -1;
    };
    return { text: sent, truncated: true, toOriginal };
  }

  // Match offsets (in the sent text) -> ranges inside each text node, given
  // each node's length in order. Null when any match cannot be placed: the
  // caller then hides the reply instead of masking part of it.
  function planMask(nodeLengths, matches, toOriginal) {
    const starts = [];
    let total = 0;
    for (const len of nodeLengths) { starts.push(total); total += len; }
    const plan = [];
    for (const m of matches || []) {
      const a = toOriginal ? toOriginal(m.start) : m.start;
      const b = toOriginal ? toOriginal(m.end) : m.end;
      if (!(Number.isInteger(a) && Number.isInteger(b)) || a < 0 || b <= a || b > total) return null;
      for (let i = 0; i < nodeLengths.length; i++) {
        const s = starts[i], e = s + nodeLengths[i];
        const from = Math.max(a, s), to = Math.min(b, e);
        if (to > from) plan.push({ node: i, start: from - s, end: to - s });
      }
    }
    // Per node, from the end backwards, so splitting one range does not move
    // the next one in the same node.
    plan.sort((x, y) => x.node - y.node || y.start - x.start);
    return plan;
  }

  // What the page should do with Shield's answer.
  function decide(resp) {
    if (!resp || resp.error) return { kind: "none", error: resp ? resp.error : "no answer" };
    if (resp.inspection === "off") return { kind: "off" };
    const a = resp.reply_action;
    if (a === "mask" || a === "hide" || a === "flag") return { kind: a, reason: resp.reason || "" };
    return { kind: "pass" };
  }

  return { REPLY_SITES, MIN_CHARS, MAX_CHARS, HEAD_CHARS, TAIL_CHARS, QUIET_MS, HARD_STOP_MS,
           siteFor, conversationId, textHash, prepare, planMask, decide };
})();

if (typeof module !== "undefined") {
  module.exports = ReplyWatch;
}

// ── in the page ──────────────────────────────────────────────────────────────
if (typeof document !== "undefined" && typeof chrome !== "undefined" && chrome.runtime
    && typeof location !== "undefined") {
  (() => {
    const RW = ReplyWatch;
    const site = RW.siteFor(location.hostname);
    if (!site) return;

    const MASK_CLASS = "votal-shield-mask";
    const HIDE_CLASS = "votal-shield-hidden-reply";
    const NOTE_CLASS = "votal-shield-reply-note";
    const state = new WeakMap();      // reply element -> { hash, first, timer }
    const verdicts = new Map();       // text hash -> decision (to re-apply after a re-render)
    let off = false;                  // Shield said inspection is off for this tenant

    function injectStyle() {
      if (document.getElementById("votal-shield-reply-style")) return;
      const st = document.createElement("style");
      st.id = "votal-shield-reply-style";
      st.textContent =
        `.${MASK_CLASS}{background:#111;color:transparent;border-radius:2px;user-select:none}` +
        `.${HIDE_CLASS}{filter:blur(7px);user-select:none;pointer-events:none}` +
        `.${NOTE_CLASS}{font:13px system-ui,sans-serif;margin:6px 0;padding:6px 10px;` +
        `border-radius:6px;background:#fff4e5;color:#5c3b00;border:1px solid #f0c36d}`;
      (document.head || document.documentElement).appendChild(st);
    }

    function first(selectors, root) {
      for (const s of selectors || []) {
        try { const el = (root || document).querySelector(s); if (el) return el; } catch (_) {}
      }
      return null;
    }

    function replies() {
      for (const s of site.reply) {
        try {
          const list = document.querySelectorAll(s);
          if (list.length) return [...list];
        } catch (_) {}
      }
      return [];
    }

    function streaming(el) {
      if (site.streamingInside && el.closest(site.streamingInside)) return true;
      return !!first(site.streaming);
    }

    function textNodes(el) {
      const out = [];
      const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT, {
        acceptNode: (n) => (n.parentElement && n.parentElement.closest(`.${NOTE_CLASS}`)
          ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT),
      });
      let n;
      while ((n = walker.nextNode())) out.push(n);
      return out;
    }

    function note(el, text) {
      let n = el.previousElementSibling;
      if (!(n && n.classList.contains(NOTE_CLASS))) {
        n = document.createElement("div");
        n.className = NOTE_CLASS;
        el.parentNode && el.parentNode.insertBefore(n, el);
      }
      n.textContent = text;
    }

    function hide(el, reason) {
      el.classList.add(HIDE_CLASS);
      el.setAttribute("aria-hidden", "true");
      note(el, "Votal Shield hid this reply under your organisation's AI policy."
        + (reason ? " " + reason + "." : ""));
    }

    function mask(el, nodes, plan, reason) {
      for (const p of plan) {
        const node = nodes[p.node];
        if (!node || !node.parentNode) continue;
        const after = node.splitText(p.end);
        const target = node.splitText(p.start);
        const span = document.createElement("span");
        span.className = MASK_CLASS;
        span.title = "Masked by your organisation's AI policy";
        span.textContent = "•".repeat(Math.min(target.length, 40));
        target.parentNode.replaceChild(span, target);
        void after;
      }
      note(el, "Votal Shield masked part of this reply under your organisation's AI policy."
        + (reason ? " " + reason + "." : ""));
    }

    function apply(el, decision, sent, nodes) {
      if (decision.kind === "hide") return hide(el, decision.reason);
      if (decision.kind !== "mask") return;
      const plan = RW.planMask(nodes.map((n) => n.nodeValue.length), decision.matches, sent.toOriginal);
      if (plan === null) return hide(el, decision.reason);   // cannot place a match: hide it all
      mask(el, nodes, plan, decision.reason);
    }

    async function check(el, st) {
      const nodes = textNodes(el);
      const text = nodes.map((n) => n.nodeValue).join("");
      if (text.trim().length < RW.MIN_CHARS) return;
      const hash = RW.textHash(text);
      if (st.hash === hash) return;            // this exact text was checked
      st.hash = hash;
      const known = verdicts.get(hash);
      const sent = RW.prepare(text);
      if (known) { apply(el, known, sent, nodes); return settle(el, st); }
      let resp;
      try {
        resp = await chrome.runtime.sendMessage({
          type: "shield-screen-reply", text: sent.text, truncated: sent.truncated,
          origin: site.name, session: RW.conversationId(site, location.pathname),
        });
      } catch (_) { return; }                 // extension reloaded: fail open
      const d = RW.decide(resp);
      if (d.kind === "off") { off = true; return; }
      if (d.kind === "none" || d.kind === "pass" || d.kind === "flag") return;
      d.matches = resp.matches || [];
      verdicts.set(hash, d);
      if (verdicts.size > 200) verdicts.delete(verdicts.keys().next().value);
      // The reply may have changed while Shield answered: only apply to the text it saw.
      const now = textNodes(el);
      if (RW.textHash(now.map((n) => n.nodeValue).join("")) !== hash) { st.hash = ""; return; }
      apply(el, d, sent, now);
      settle(el, st);
    }

    // After masking, the page text is ours: remember its hash so the change we
    // made is not sent back to Shield as a new reply.
    function settle(el, st) {
      st.hash = RW.textHash(textNodes(el).map((n) => n.nodeValue).join(""));
    }

    function schedule(el) {
      let st = state.get(el);
      if (!st) { st = { hash: "", first: Date.now(), timer: 0 }; state.set(el, st); }
      if (el.classList.contains(HIDE_CLASS)) return;
      clearTimeout(st.timer);
      st.timer = setTimeout(() => {
        if (streaming(el) && Date.now() - st.first < RW.HARD_STOP_MS) return schedule(el);
        check(el, st);
      }, RW.QUIET_MS);
    }

    function scan() {
      if (off) return;
      for (const el of replies()) schedule(el);
    }

    injectStyle();
    let pending = 0;
    new MutationObserver(() => {
      if (pending) return;
      pending = setTimeout(() => { pending = 0; scan(); }, 300);
    }).observe(document.documentElement, { childList: true, subtree: true, characterData: true });
    // A tenant that turns this on later is picked up when the page reloads or
    // after the background's 10-minute off cache expires.
    setInterval(() => { if (off) { off = false; scan(); } }, 10 * 60 * 1000);
    scan();
  })();
}
