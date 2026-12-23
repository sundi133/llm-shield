// Downloads from AI sites (docs/specs/ai-download-controls.md, task 2).
//
// When the tenant turns download controls on (portal: Downloads from AI
// sites), every new download is looked at once:
//   1. Did it come from an AI site? The referrer, a blob: URL made by an AI
//      site, a known AI file host (ChatGPT and Claude file servers), or, for a
//      download with no referrer (data: and blob: URLs, the download
//      attribute), the active tab. Anything else is left alone.
//   2. Pause it at once, learn its name, and sort it (download_kind.js).
//   3. The tenant's action for that type: off (left alone), log, warn (paused
//      with Keep or Discard) or block (cancelled and removed).
//   4. Scripts, when the tenant checks script content: the text (up to 1 MB)
//      is read and sent to Shield /guardrails/output as source "ai_download".
//      A risky script is warned at least, with what it does ("This
//      PowerShell script came from ChatGPT and downloads and runs code.").
//      Reading and checking get 1.5 s together; after that the tenant's
//      failOpen decides: open lets the type's action stand, closed asks the
//      user (Keep or Discard) and says the script was not checked.
//   5. When it finishes: with the device agent and EDR hand-off on, the agent
//      hashes the file, asks Defender to scan it on Windows and writes the
//      Telemetry row. Without the agent, the extension writes the row itself
//      (no hash, scan "not_run"). Blocked and discarded downloads are written
//      at once. One row per download either way.
//
// The flow takes its browser and network calls as `deps`, so node tests run
// it with fakes. background.js wires the real ones.
//
// Loaded by background.js with importScripts; exported for node --test.

const DownloadWatch = (() => {
  "use strict";

  const K = typeof DownloadKind !== "undefined" ? DownloadKind : require("./download_kind.js");

  const AI_SITES = ["chatgpt.com", "chat.openai.com", "claude.ai", "gemini.google.com",
                    "copilot.microsoft.com", "copilot.com", "copilot.cloud.microsoft", "www.perplexity.ai", "perplexity.ai",
                    "grok.com", "chat.deepseek.com"];
  // File servers that only AI sites hand out links to.
  const FILE_HOSTS = [[/(^|\.)oaiusercontent\.com$/, "chatgpt.com"],
                      [/(^|\.)claudeusercontent\.com$/, "claude.ai"]];
  const WAIT_MS = 1500;
  const NAME_WAIT_MS = 1000;
  const MAX_SCRIPT_CHARS = 1000000;
  const ORDER = { off: 0, log: 1, warn: 2, block: 3 };

  function host(u) {
    try {
      const url = new URL(String(u || ""));
      if (url.protocol === "blob:") return new URL(url.pathname).hostname.toLowerCase();
      if (url.protocol !== "https:" && url.protocol !== "http:") return "";
      return url.hostname.toLowerCase();
    } catch (_) {
      return "";
    }
  }

  function aiHost(h) {
    if (AI_SITES.includes(h)) return h;
    for (const [re, site] of FILE_HOSTS) if (re.test(h)) return site;
    return null;
  }

  // Where a download came from: an AI site, or null. tabUrl is the active
  // tab's address, used only for a download that says nothing itself.
  function siteOf(item, tabUrl) {
    const ref = host(item && item.referrer);
    if (ref && AI_SITES.includes(ref)) return ref;
    for (const u of [item && item.url, item && item.finalUrl]) {
      const s = aiHost(host(u));
      if (s) return s;
    }
    if (tabUrl && !ref && opaque(item)) {
      const t = host(tabUrl);
      if (AI_SITES.includes(t)) return t;
    }
    return null;
  }

  // A download whose own address cannot say where it came from.
  function opaque(item) {
    const u = String((item && (item.finalUrl || item.url)) || "");
    return u.startsWith("data:") || u.startsWith("blob:") || !u;
  }

  function controls(extSettings) {
    const c = extSettings && extSettings.download_controls;
    return c && c.enabled === true ? c : null;
  }

  function worst(a, b) { return (ORDER[b] || 0) > (ORDER[a] || 0) ? b : a; }

  function nameFromUrl(u) {
    try {
      const url = new URL(String(u || ""));
      if (url.protocol === "data:" || url.protocol === "blob:") return "";
      const last = url.pathname.split("/").filter(Boolean).pop() || "";
      return decodeURIComponent(last);
    } catch (_) {
      return "";
    }
  }

  function withDeadline(ms, fn, sleep) {
    let done = false;
    return Promise.race([
      Promise.resolve().then(fn).then((v) => { done = true; return v; },
                                      (e) => { done = true; return { error: String(e) }; }),
      sleep(ms).then(() => (done ? undefined : { timeout: true })),
    ]);
  }

  // What the user sees when a download is stopped or held by type.
  function typeReason(kind, site) {
    const what = { executable: "program", script: "script", archive: "archive",
                   document: "document" }[kind] || "file";
    return `This ${what} came from ${siteLabel(site)}.`;
  }

  const LABELS = { "chatgpt.com": "ChatGPT", "chat.openai.com": "ChatGPT", "claude.ai": "Claude",
                   "gemini.google.com": "Gemini", "copilot.microsoft.com": "Copilot",
                   "copilot.com": "Copilot", "copilot.cloud.microsoft": "Copilot", "www.perplexity.ai": "Perplexity",
                   "perplexity.ai": "Perplexity", "grok.com": "Grok", "chat.deepseek.com": "DeepSeek" };
  function siteLabel(site) { return LABELS[site] || site || "an AI site"; }

  // The Telemetry record (no path, no content): what /guardrails/output keeps.
  function recordContext(rec, edr) {
    return {
      source: "ai_download", destination: rec.site, file_name: K.baseName(rec.name),
      mime: rec.mime || "", kind: rec.kind, size: Number(rec.size) || 0,
      download_action: rec.action, script_verdict: rec.script_verdict,
      user_choice: rec.user_choice || "", removed_after_completion: rec.removed_after_completion === true,
      edr: edr || { engine: "none", result: "not_run" }, reported_by: "extension",
    };
  }

  function create(deps) {
    const sleep = deps.sleep || ((ms) => new Promise((r) => setTimeout(r, ms)));
    const tracked = new Map();          // download id -> record, until it finishes
    const counters = { seen: 0, from_ai: 0, unknown_origin: 0, blocked: 0, warned: 0, script_checks: 0 };
    const dl = deps.downloads;

    async function quiet(p) { try { return await p; } catch (_) { return undefined; } }

    async function current(id) {
      const r = await quiet(dl.search({ id }));
      return (r && r[0]) || null;
    }

    async function resolveName(item) {
      if (item.filename) return K.baseName(item.filename);
      const until = Date.now() + NAME_WAIT_MS;
      while (Date.now() < until) {
        const now = await current(item.id);
        if (now && now.filename) return K.baseName(now.filename);
        await sleep(100);
      }
      return nameFromUrl(item.finalUrl || item.url);
    }

    async function remove(rec) {
      const now = await current(rec.id);
      if (now && now.state === "complete") {
        await quiet(dl.removeFile(rec.id));
        rec.removed_after_completion = true;
      } else {
        await quiet(dl.cancel(rec.id));
      }
      await quiet(dl.erase({ id: rec.id }));
    }

    async function finish(rec, item) {
      tracked.delete(rec.id);
      rec.size = (item && (item.fileSize || item.totalBytes)) || rec.size;
      if (rec.edr_handoff && item && item.filename && deps.handoff) {
        const ok = await quiet(deps.handoff(recordContext(rec), item.filename));
        if (ok) return "agent";
      }
      await quiet(deps.record(recordContext(rec)));
      return "extension";
    }

    async function checkScript(rec, item, failOpen) {
      counters.script_checks += 1;
      const r = await withDeadline(WAIT_MS, async () => {
        const text = await deps.readScript(item, rec.site);
        if (typeof text !== "string" || !text) return { unread: true };
        return deps.checkScript({ text: text.slice(0, MAX_SCRIPT_CHARS), site: rec.site,
                                  name: rec.name, mime: rec.mime, kind: rec.kind });
      }, sleep);
      if (r && r.unread) return;                      // nothing to read: the type's action stands
      if (!r || r.timeout || r.error) {
        rec.script_verdict = r && r.timeout ? "timeout" : "error";
        if (!failOpen) {
          rec.action = worst(rec.action, "warn");
          rec.reason = typeReason(rec.kind, rec.site) + " Shield could not check it in time.";
        }
        return;
      }
      if (r.inspection === "off") return;
      if (ORDER[r.download_action] !== undefined) rec.action = worst(rec.action, r.download_action);
      if (["risky", "clean", "not_checked"].includes(r.script_verdict)) rec.script_verdict = r.script_verdict;
      if (r.reason) rec.reason = String(r.reason);
    }

    async function onCreated(item) {
      if (!item || item.byExtensionId) return null;
      counters.seen += 1;
      const { settings, failOpen } = (await quiet(deps.settings())) || {};
      const c = controls(settings);
      if (!c) return null;
      let site = siteOf(item, null);
      if (!site && !host(item.referrer) && opaque(item) && deps.activeTabUrl) {
        site = siteOf(item, await quiet(deps.activeTabUrl()));
        if (!site) counters.unknown_origin += 1;
      }
      if (!site) return null;
      counters.from_ai += 1;
      await quiet(dl.pause(item.id));
      const name = await resolveName(item);
      const kind = K.classify(name, item.mime);
      const rec = { id: item.id, site, name, kind, mime: item.mime || "",
                    size: item.totalBytes || item.fileSize || 0, action: K.actionFor(c, kind),
                    script_verdict: "not_checked", user_choice: "", reason: "",
                    removed_after_completion: false, edr_handoff: c.edr_handoff !== false };
      if (rec.action === "off") {
        await quiet(dl.resume(item.id));
        return rec;
      }
      if (kind === "script" && c.check_script_content !== false) {
        await checkScript(rec, item, failOpen === true);
      }
      if (rec.action === "block") {
        counters.blocked += 1;
        await remove(rec);
        rec.reason = rec.reason || typeReason(kind, site) + " Your company does not allow it.";
        await quiet(deps.notify({ site, name: rec.name, kind, reason: rec.reason }));
        await quiet(deps.record(recordContext(rec)));
        return rec;
      }
      if (rec.action === "warn") {
        counters.warned += 1;
        rec.reason = rec.reason || typeReason(kind, site);
        const choice = await quiet(deps.ask({ id: rec.id, site, name: rec.name, kind, reason: rec.reason }));
        rec.user_choice = choice === "keep" ? "keep" : "discard";
        if (rec.user_choice === "discard") {
          await remove(rec);
          await quiet(deps.record(recordContext(rec)));
          return rec;
        }
      }
      tracked.set(rec.id, rec);
      await quiet(dl.resume(item.id));
      const now = await current(item.id);
      if (now && now.state === "complete" && tracked.has(rec.id)) await finish(rec, now);
      return rec;
    }

    async function onChanged(delta) {
      const rec = delta && tracked.get(delta.id);
      if (!rec || !delta.state) return null;
      const state = delta.state.current;
      if (state === "complete") return finish(rec, await current(delta.id));
      if (state === "interrupted") {
        tracked.delete(rec.id);
        await quiet(deps.record(recordContext(rec)));
        return "interrupted";
      }
      return null;
    }

    return { onCreated, onChanged, counters, tracked };
  }

  return { AI_SITES, FILE_HOSTS, WAIT_MS, MAX_SCRIPT_CHARS, host, siteOf, controls, nameFromUrl,
           recordContext, typeReason, siteLabel, create };
})();

if (typeof module !== "undefined") {
  module.exports = DownloadWatch;
}
