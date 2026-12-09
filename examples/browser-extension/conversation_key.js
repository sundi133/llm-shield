// Which chat a prompt belongs to (docs/specs/conversation-memory.md, task 3).
// Sent with each prompt as context.conversation_key, so a tenant with
// conversation memory on can check a turn together with the chat's earlier
// turns. Pure logic; no chrome.* here. Loaded as a content script before
// content.js.
//
// The chat id comes from the page URL. A new chat has no id until its first
// reply, so its turns go under a key for this page ("tab:<random>"). Prompts
// sent once the real id is in the URL also name that page key as
// previous_key, and Shield moves those turns under the real id.

const CONV_ID_PATHS = [
  /^\/c\/([0-9A-Za-z_-]{6,100})(?:\/|$)/,         // chatgpt.com/c/<id>
  /^\/g\/[^/]+\/c\/([0-9A-Za-z_-]{6,100})(?:\/|$)/, // chatgpt.com custom GPT chats
  /^\/chat\/([0-9A-Za-z_-]{6,100})(?:\/|$)/,      // claude.ai/chat/<id>, grok.com/chat/<id>
  /^\/app\/([0-9A-Za-z_-]{6,100})(?:\/|$)/,       // gemini.google.com/app/<id>
];

function chatIdFromPath(pathname) {
  const p = String(pathname || "");
  for (const re of CONV_ID_PATHS) {
    const m = p.match(re);
    if (m) return m[1];
  }
  return "";
}

function randomId() {
  try {
    const a = new Uint8Array(8);
    crypto.getRandomValues(a);
    return Array.from(a, (b) => b.toString(16).padStart(2, "0")).join("");
  } catch (_) {
    return Math.random().toString(16).slice(2, 18);
  }
}

// One tracker per page. next(pathname) -> { conversation_key, previous_key? }
// previous_key is repeated for that chat while the page stays on it: a blocked
// prompt is not stored, so the move happens with the next prompt that is sent.
// Once moved, Shield ignores it.
function conversationTracker(makeId = randomId) {
  let pageKey = "tab:" + makeId();
  let pageKeyUsed = false;   // a turn went out under pageKey
  let handedTo = "";         // the chat id pageKey's turns belong to
  let lastId = "";
  return {
    next(pathname) {
      const id = chatIdFromPath(pathname);
      if (!id) {
        // Back on a page with no chat id after being in a chat: a new chat.
        if (lastId) { pageKey = "tab:" + makeId(); pageKeyUsed = false; handedTo = ""; lastId = ""; }
        pageKeyUsed = true;
        return { conversation_key: pageKey };
      }
      lastId = id;
      if (pageKeyUsed && !handedTo) handedTo = id;
      if (handedTo === id) return { conversation_key: id, previous_key: pageKey };
      return { conversation_key: id };
    },
  };
}

if (typeof module !== "undefined") {
  module.exports = { chatIdFromPath, conversationTracker };
}
