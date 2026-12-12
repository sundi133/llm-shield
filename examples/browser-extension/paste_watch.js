// Paste of AI text into work apps (docs/specs/clipboard-copy-controls.md, task 4).
//
// Runs on the work apps the extension knows (Outlook, Teams, Gmail,
// SharePoint and OneDrive, Slack, Jira and Confluence). When the tenant lists
// this app in Copy and paste, a paste whose text matches something copied out
// of an AI site in the last window_min minutes (provenance.js) is:
//   log    let through, Telemetry row only
//   warn   let through, with a banner naming the AI site
//   block  refused, with a banner
// The decision is local and synchronous: no network wait on paste. The
// Telemetry row (no text) is sent afterwards, in the background.
//
// Settings and the fingerprints of recent copies are read from the background
// when the page loads and each time it gets focus (the copy usually happened
// in another tab just before).

if (typeof document !== "undefined" && typeof chrome !== "undefined" && chrome.runtime
    && typeof location !== "undefined") {
  (() => {
    let controls = null;      // copy_controls from the extension settings
    let entries = [];         // fingerprints of recent copies

    async function refresh() {
      try {
        const r = await chrome.runtime.sendMessage({ type: "shield-copy-entries" });
        const c = r && r.settings && r.settings.copy_controls;
        controls = c && c.enabled === true ? c : null;
        entries = (r && Array.isArray(r.entries)) ? r.entries : [];
      } catch (_) { controls = null; entries = []; }
    }
    refresh();
    window.addEventListener("focus", refresh);
    document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh(); });

    function banner(block, title, detail) {
      let el = document.getElementById("votal-shield-paste-banner");
      if (!el) {
        el = document.createElement("div");
        el.id = "votal-shield-paste-banner";
        el.setAttribute("role", "status");
        document.documentElement.appendChild(el);
      }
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

    document.addEventListener("paste", (e) => {
      if (!controls) return;
      const pia = controls.paste_into_apps || {};
      if (!provWorkApp(location.hostname, controls.app_hosts)) return;
      const text = e.clipboardData ? e.clipboardData.getData("text/plain") : "";
      const windowMs = Math.max(5, Number(pia.window_min) || 60) * 60 * 1000;
      const hit = provMatch(entries, text, Date.now(), windowMs);
      if (!hit) return;
      const action = pia.action === "block" || pia.action === "warn" ? pia.action : "log";
      if (action === "block") {
        e.preventDefault();
        e.stopImmediatePropagation();
        banner(true, "Paste blocked by your organisation's AI policy.",
               `This text was copied from ${hit.site || "an AI site"}.`);
      } else if (action === "warn") {
        banner(false, `This text was copied from ${hit.site || "an AI site"}.`,
               "Check it before you share it.");
      }
      try {
        chrome.runtime.sendMessage({ type: "shield-paste-log", destination: location.hostname,
                                     origin_site: hit.site, copy_kind: hit.kind, chars: text.length,
                                     paste_action: action });
      } catch (_) {}
    }, true);
  })();
}
