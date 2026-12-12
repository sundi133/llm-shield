// Runs in the AI site's own page (world "MAIN"), so the site's Copy buttons
// are seen (docs/specs/clipboard-copy-controls.md, task 3). It wraps
// navigator.clipboard.writeText and write, asks copy_watch.js (the extension's
// content script) whether the copy may go ahead, and then calls the real one.
//
// The question and answer travel as window messages. The page can read and
// send these too: this is a client-side control, like the rest of the
// extension, not a security boundary. With no answer in 2 s (the extension is
// not there, reloaded, or this site is not checked) the copy goes ahead.
(() => {
  "use strict";
  const clip = typeof navigator !== "undefined" && navigator.clipboard;
  if (!clip || clip.__votalCopyHook) return;
  const ASK = "votal-copy-ask", ANSWER = "votal-copy-answer", WAIT_MS = 2000;
  const pending = new Map();
  let seq = 0;

  window.addEventListener("message", (e) => {
    const d = e.data;
    if (e.source !== window || !d || d.type !== ANSWER || !pending.has(d.id)) return;
    const done = pending.get(d.id);
    pending.delete(d.id);
    done(d.allow !== false);
  });

  function ask(text) {
    return new Promise((resolve) => {
      const id = "c" + (++seq) + "-" + Date.now();
      const timer = setTimeout(() => { pending.delete(id); resolve(true); }, WAIT_MS);
      pending.set(id, (allow) => { clearTimeout(timer); resolve(allow); });
      window.postMessage({ type: ASK, id, text: String(text || "") }, location.origin);
    });
  }

  function refused() {
    return new DOMException("Copy blocked by your organisation's AI policy", "NotAllowedError");
  }

  const writeText = clip.writeText && clip.writeText.bind(clip);
  if (writeText) {
    clip.writeText = async function (text) {
      if (!(await ask(text))) throw refused();
      return writeText(text);
    };
  }
  const write = clip.write && clip.write.bind(clip);
  if (write) {
    clip.write = async function (items) {
      let text = "";
      try {
        for (const item of items || []) {
          if (item.types && item.types.includes("text/plain")) {
            text += await (await item.getType("text/plain")).text();
          }
        }
      } catch (_) {}
      if (text && !(await ask(text))) throw refused();
      return write(items);
    };
  }
  try { Object.defineProperty(clip, "__votalCopyHook", { value: true }); } catch (_) {}
})();
