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
})();
