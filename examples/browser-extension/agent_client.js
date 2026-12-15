// The Votal device agent, when this laptop has one (docs/specs/device-dlp-agent.md).
//
// The agent decides on the laptop: the prompt is never sent to Shield for
// inspection. The extension finds it through native messaging (the host hands
// over the loopback port and a per-install secret), then asks
// http://127.0.0.1:<port>/v1/local/check. No agent, or no answer in time:
// null, and the caller falls back to screening through Shield as before.
//
// Loaded by background.js with importScripts; exported for node --test.

const VOTAL_AGENT = {
  hostName: "ai.votal.device_agent",
  timeoutMs: 3000,        // rules take microseconds; the model at most model_timeout_ms
  retryAfterMs: 60000,    // how long to remember "no agent here"
  conn: null,             // {port, secret}
  missingUntil: 0,
};

function votalNow() { return Date.now(); }

function agentHello(force) {
  if (VOTAL_AGENT.conn && !force) return Promise.resolve(VOTAL_AGENT.conn);
  if (!force && votalNow() < VOTAL_AGENT.missingUntil) return Promise.resolve(null);
  return new Promise((resolve) => {
    try {
      chrome.runtime.sendNativeMessage(VOTAL_AGENT.hostName, { type: "hello" }, (r) => {
        const err = chrome.runtime.lastError;
        if (err || !r || !r.ok || !r.port || !r.secret) {
          VOTAL_AGENT.conn = null;
          VOTAL_AGENT.missingUntil = votalNow() + VOTAL_AGENT.retryAfterMs;
          return resolve(null);
        }
        VOTAL_AGENT.conn = { port: r.port, secret: r.secret };
        resolve(VOTAL_AGENT.conn);
      });
    } catch (_) {
      VOTAL_AGENT.missingUntil = votalNow() + VOTAL_AGENT.retryAfterMs;
      resolve(null);
    }
  });
}

async function agentCall(path, body, retried) {
  const conn = await agentHello(false);
  if (!conn) return null;
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), VOTAL_AGENT.timeoutMs);
  try {
    const resp = await fetch(`http://127.0.0.1:${conn.port}${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Votal-Local-Secret": conn.secret },
      body: JSON.stringify(body),
      signal: ctrl.signal,
    });
    if (resp.status === 401 && !retried) {
      // The agent was reinstalled and has a new secret.
      await agentHello(true);
      return agentCall(path, body, true);
    }
    if (!resp.ok && resp.status !== 409) return null;
    return await resp.json();
  } catch (_) {
    VOTAL_AGENT.conn = null;   // agent stopped: look again next time
    return null;
  } finally {
    clearTimeout(t);
  }
}

// The agent's one-time tokens (secrets.token_urlsafe(18)).
const REDACTION_TOKEN = /^[A-Za-z0-9_-]{16,64}$/;

// The agent's page for masked values it kept a token for, or null without an
// agent. The page itself needs no secret: the token is the capability.
async function agentRedactedUrl(token) {
  if (!REDACTION_TOKEN.test(String(token || ""))) return null;
  const conn = await agentHello();
  return conn ? `http://127.0.0.1:${conn.port}/redacted/${token}` : null;
}

// The agent's decision in the shape content.js understands, or null.
async function agentScreen(text, destination) {
  const d = await agentCall("/v1/local/check", { text, destination, app: "browser" });
  if (!d || !d.action) return null;
  let notice = d.notice || d.reason || "";
  // The agent's notice ends with its own request page for apps that have no
  // banner; here the banner's Request exception button does that.
  if (d.exception_token) notice = notice.replace(/\s*Ask for an exception at \S+\s*$/, "");
  // Masked values the person may ask to keep (agent 0.14.0,
  // docs/specs/redaction-exception-requests.md): the banner's button opens the
  // agent's page for them, so its link is left out of the text too.
  const redactionToken = REDACTION_TOKEN.test(d.redaction_token || "") ? d.redaction_token : "";
  if (redactionToken) notice = notice.replace(/\s*To keep some of them, ask at \S+\s*$/, "");
  const base = {
    source: "agent", mode: d.enforced ? "enforce" : "monitor", reason: notice,
    verdict: d.verdict, prompt_sha256: d.prompt_sha256, destination: d.destination,
    // A block the person may ask about: the request goes through the agent,
    // under the laptop's identity (docs/specs/agent-extension-one-upload-check.md).
    exception_token: d.exception_token || "",
    redaction_token: redactionToken,
  };
  if (d.action === "block") return { ...base, block: true, warn: false };
  if (d.action === "justify") return { ...base, block: false, warn: false, justify: true };
  if (d.action === "redact") return { ...base, block: false, warn: false, redact: true, text: d.text };
  // A guardrail set to warn flagged it and it is sent (AG-40).
  if (d.warned) return { ...base, block: false, warn: true, warned: true };
  // allow: in monitor mode say what would have happened
  const flagged = !d.enforced && ["block", "justify", "redact"].includes(d.verdict);
  return { ...base, block: false, warn: flagged || d.verdict === "monitor" };
}

// Whether the agent checks uploads made on this site. true: the extension
// leaves them to it, so a file is checked once, under one identity. false or
// null (no agent, an old agent, an error): the extension checks them itself.
// Remembered per site for a minute.
const UPLOAD_ANSWERS = new Map();
const UPLOAD_ANSWER_MS = 60000;

async function agentScreensUploads(destination) {
  const hit = UPLOAD_ANSWERS.get(destination);
  if (hit && hit.until > votalNow()) return hit.screens;
  const r = await agentCall("/v1/local/uploads", { destination });
  const screens = r && typeof r.screens === "boolean" ? r.screens : null;
  if (screens !== null) UPLOAD_ANSWERS.set(destination, { screens, until: votalNow() + UPLOAD_ANSWER_MS });
  return screens;
}

// Ask for (with a reason) or look up an exception for a block the agent
// decided. Returns { status, always, answer } or { status, message } (refused),
// or null when the agent no longer knows the block or cannot be reached.
async function agentException(token, reason) {
  const body = reason === undefined ? { token } : { token, reason };
  const r = await agentCall("/v1/local/exception", body);
  return r && typeof r.status === "string" ? r : null;
}

async function agentJustify(prompt_sha256, destination, reason) {
  const r = await agentCall("/v1/local/justify", { prompt_sha256, destination, reason });
  return !!(r && r.granted);
}

if (typeof module !== "undefined") {
  module.exports = { VOTAL_AGENT, agentHello, agentScreen, agentJustify, agentScreensUploads,
                     agentException, agentRedactedUrl, UPLOAD_ANSWERS };
}
