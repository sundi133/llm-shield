// Where pasted text came from (docs/specs/clipboard-copy-controls.md, task 4).
//
// When text is copied out of an AI site, the background keeps fingerprints of
// it (never the text) for the tenant's window (60 minutes by default), at most
// MAX_ENTRIES, in chrome.storage.session: memory only, gone when the browser
// quits. A paste into a work app matches when any fingerprint of the pasted
// text equals one kept:
//   - the whole text, normalised (whitespace collapsed, lower case),
//   - its first 2,000 characters,
//   - each paragraph of 200 characters or more (up to 20 per copy),
// so a paste of part of a long reply still matches. Text that was reworded
// before pasting does not; that is the documented limit.
//
// The fingerprint is a 53-bit hash computed synchronously: a paste has to be
// decided inside the paste event, and crypto.subtle is asynchronous. It is
// only ever compared in this browser and never leaves it.
//
// Pure functions; loaded by the background worker (importScripts) and as a
// content script before paste_watch.js.

const PROVENANCE_MAX_ENTRIES = 200;
const PROVENANCE_PREFIX_CHARS = 2000;
const PROVENANCE_PARAGRAPH_MIN = 200;
const PROVENANCE_PARAGRAPHS_MAX = 20;
const PROVENANCE_MIN_CHARS = 20;

function provNormalize(text) {
  return String(text || "").replace(/\s+/g, " ").trim().toLowerCase();
}

// cyrb53: a fast, well-spread 53-bit string hash. Not cryptographic.
function provHash(str) {
  let h1 = 0xdeadbeef, h2 = 0x41c6ce57;
  for (let i = 0; i < str.length; i++) {
    const ch = str.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return (4294967296 * (2097151 & h2) + (h1 >>> 0)).toString(36);
}

// The fingerprints of one text: whole, first 2,000 characters, long paragraphs.
function provFingerprints(text) {
  const raw = String(text || "");
  const norm = provNormalize(raw);
  if (norm.length < PROVENANCE_MIN_CHARS) return [];
  const out = [provHash(norm)];
  if (norm.length > PROVENANCE_PREFIX_CHARS) out.push(provHash(norm.slice(0, PROVENANCE_PREFIX_CHARS).trim()));
  let n = 0;
  for (const para of raw.split(/\n\s*\n/)) {
    const p = provNormalize(para);
    if (p.length >= PROVENANCE_PARAGRAPH_MIN && p !== norm) {
      out.push(provHash(p));
      if (++n >= PROVENANCE_PARAGRAPHS_MAX) break;
    }
  }
  return [...new Set(out)];
}

// Entries kept after recording a copy: newest first, expired ones dropped, capped.
function provRecord(entries, text, site, kind, now, windowMs) {
  const fresh = (entries || []).filter((e) => e && now - e.ts < windowMs);
  const add = provFingerprints(text).map((h) => ({ h, site: String(site || ""), kind: kind || "text", ts: now }));
  const seen = new Set(add.map((e) => e.h));
  return add.concat(fresh.filter((e) => !seen.has(e.h))).slice(0, PROVENANCE_MAX_ENTRIES);
}

// The entry a pasted text matches, or null.
function provMatch(entries, text, now, windowMs) {
  const fps = provFingerprints(text);
  if (!fps.length) return null;
  const want = new Set(fps);
  for (const e of entries || []) {
    if (e && now - e.ts < windowMs && want.has(e.h)) return e;
  }
  return null;
}

// Is `host` one of the work apps the tenant listed? appHosts: {app: [hosts]},
// where a host may start with "*." for any subdomain. Returns the app name.
function provWorkApp(host, appHosts) {
  const h = String(host || "").toLowerCase();
  for (const [app, hosts] of Object.entries(appHosts || {})) {
    for (const pat of hosts || []) {
      const p = String(pat).toLowerCase();
      if (p.startsWith("*.") ? h.endsWith(p.slice(1)) && h.length > p.length - 1 : h === p) return app;
    }
  }
  return null;
}

if (typeof module !== "undefined") {
  module.exports = { PROVENANCE_MAX_ENTRIES, PROVENANCE_PREFIX_CHARS, PROVENANCE_PARAGRAPH_MIN,
                     provNormalize, provHash, provFingerprints, provRecord, provMatch, provWorkApp };
}
