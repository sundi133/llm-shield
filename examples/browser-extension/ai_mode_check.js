// The page AI Mode navigations pass through (ai_mode.js, rule 9101): screens
// the prompt in q with the same verdict path as content.js (shield-screen:
// the device agent first, then Shield), then continues to Google or holds it.
(function () {
  const api = chrome; // callback form, which Firefox's chrome.* also takes
  const title = document.getElementById("title");
  const detail = document.getElementById("detail");

  const target = checkTarget(location.search, location.hash);
  if (!target) {
    title.textContent = "Nothing to check.";
    return;
  }
  const go = () => location.replace(forwardUrl(target));
  const prompt = aiModePrompt(target);
  if (!prompt) return go();

  api.runtime.sendMessage({ type: "shield-screen", text: prompt, origin: "www.google.com" }, (v) => {
    if (aiModeDecision(v) === "continue") return go();
    document.title = "Not sent to Google AI Mode";
    title.textContent = "Not sent to Google AI Mode";
    detail.className = "hold";
    const reason = (v && (v.reason || v.error)) || "Blocked by your company's AI data policy";
    detail.textContent = reason + ". Your prompt was not sent. Remove the sensitive details and try again.";
    const back = document.createElement("button");
    back.textContent = "Back";
    back.addEventListener("click", () => history.back());
    document.body.appendChild(back);
  });
})();
