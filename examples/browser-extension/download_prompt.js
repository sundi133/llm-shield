// Downloads from AI sites, the page side (docs/specs/ai-download-controls.md, task 2).
//
// Runs on AI sites. The background (download_watch.js) asks it to:
//   votal-download-read    read a blob: file the site made (only its own pages can)
//   votal-download-ask     show "Keep or Discard" for a paused download
//   votal-download-notice  say a download was stopped
// Also runs as the script of download_prompt.html, the small window used when
// no page of the site is open. The banner is in a shadow root so the site's
// styles cannot change it.

const DownloadPrompt = (() => {
  "use strict";

  function text(el, value) { el.textContent = String(value || ""); return el; }

  function message(m) {
    const who = m.site_label ? ` from ${m.site_label}` : "";
    const name = m.name ? `"${m.name}"` : "This file";
    return { title: m.type === "votal-download-notice" || m.mode === "notice"
                    ? `Download stopped: ${name}${who}`
                    : `Check this download: ${name}${who}`,
             body: m.reason || "" };
  }

  // A banner with Keep and Discard (ask) or Close (notice). Resolves with the choice.
  function banner(doc, m) {
    return new Promise((resolve) => {
      const host = doc.createElement("div");
      host.setAttribute("data-votal-download", "");
      const root = host.attachShadow ? host.attachShadow({ mode: "closed" }) : host;
      const box = doc.createElement("div");
      box.setAttribute("style", "position:fixed;z-index:2147483647;right:16px;bottom:16px;max-width:420px;" +
        "background:#fff;color:#111;border:1px solid #c33;border-radius:8px;padding:12px 14px;" +
        "font:13px/1.4 Arial,sans-serif;box-shadow:0 4px 16px rgba(0,0,0,.2);");
      const { title, body } = message(m);
      const h = text(doc.createElement("div"), title);
      h.setAttribute("style", "font-weight:bold;margin-bottom:4px;");
      box.appendChild(h);
      if (body) box.appendChild(text(doc.createElement("div"), body));
      const row = doc.createElement("div");
      row.setAttribute("style", "margin-top:10px;display:flex;gap:8px;justify-content:flex-end;");
      const asking = !(m.type === "votal-download-notice" || m.mode === "notice");
      const choices = asking ? [["discard", "Discard"], ["keep", "Keep"]] : [["close", "Close"]];
      for (const [value, label] of choices) {
        const b = text(doc.createElement("button"), label);
        b.setAttribute("data-choice", value);
        b.setAttribute("style", "font:13px Arial,sans-serif;padding:4px 12px;cursor:pointer;");
        b.addEventListener("click", () => { host.remove(); resolve(value); });
        row.appendChild(b);
      }
      box.appendChild(row);
      root.appendChild(box);
      (doc.body || doc.documentElement).appendChild(host);
    });
  }

  async function readBlob(url, max) {
    if (!String(url).startsWith("blob:" + location.origin + "/")) return null;   // its own files only
    const r = await fetch(url);
    const t = await r.text();
    return t.slice(0, Math.max(0, Number(max) || 1000000));
  }

  return { message, banner, readBlob };
})();

if (typeof module !== "undefined") {
  module.exports = DownloadPrompt;
} else if (typeof location !== "undefined" && location.protocol.endsWith("-extension:")) {
  // download_prompt.html: the window the background opens.
  const q = new URLSearchParams(location.search);
  const m = { mode: q.get("mode"), name: q.get("name"), reason: q.get("reason") };
  DownloadPrompt.banner(document, m).then((choice) => {
    const done = () => window.close();
    if (m.mode === "ask") {
      chrome.runtime.sendMessage({ type: "shield-download-choice", id: Number(q.get("id")), choice })
        .then(done, done);
    } else {
      done();
    }
  });
} else if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.onMessage) {
  chrome.runtime.onMessage.addListener((m, _sender, sendResponse) => {
    if (!m || typeof m.type !== "string" || !m.type.startsWith("votal-download-")) return false;
    if (m.type === "votal-download-read") {
      DownloadPrompt.readBlob(m.url, m.max).then((t) => sendResponse({ ok: t !== null, text: t || "" }),
                                                () => sendResponse({ ok: false }));
      return true;
    }
    if (m.type === "votal-download-ask" || m.type === "votal-download-notice") {
      DownloadPrompt.banner(document, m).then((choice) => sendResponse({ ok: true, choice }));
      return true;
    }
    return false;
  });
}
