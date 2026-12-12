// The page a refused AI site's page load is sent to (access_policy.js,
// rule ACCESS_RULE_REDIRECT). The host comes from ?h=; the wording from the
// last approved-AI policy the background stored. Text only: nothing from the
// URL is put into the page as HTML.
(async function () {
  const host = accessHostOf(new URLSearchParams(location.search).get("h") || "");
  let policy = null;
  try { policy = normalizeAccess((await chrome.storage.local.get("accessPolicy")).accessPolicy); } catch (_) {}
  const reason = policy ? accessReason(policy, host) : null;
  if (host) document.getElementById("notice").textContent =
    reason ? accessNotice(policy, host) : `${host} is not an approved AI service at your company.`;
  if (reason === "blocked") document.getElementById("title").textContent = "Blocked by your company's AI policy";
  // Request access (docs/specs/ai-access-allowlist.md, task 6).
  if (reason !== "not_approved" || !policy.request_access) return;
  const form = document.getElementById("ask");
  const msg = document.getElementById("ask-msg");
  form.hidden = false;
  form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const text = document.getElementById("reason").value.trim();
    if (text.length < 3) { msg.textContent = "Say why you need it (at least 3 characters)."; return; }
    document.getElementById("send").disabled = true;
    chrome.runtime.sendMessage({ type: "shield-access-request", host, reason: text }, (r) => {
      if (r && r.ok) {
        msg.textContent = "Request sent. If your security team approves it, this site opens within a few minutes.";
        return;
      }
      document.getElementById("send").disabled = false;
      msg.textContent = (r && r.message) || "The request could not be sent.";
    });
  });
})();
