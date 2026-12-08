// The page AI Mode navigations pass through (ai_mode.js, rule 9101): screens
// the prompt in q with the same verdict path as content.js (shield-screen:
// the device agent first, then Shield), then continues to Google or holds it.
// A held prompt offers the same exception request as the in-page banner
// (content.js blockBanner/askForm) when Shield made the decision.
(function () {
  const api = chrome; // callback form, which Firefox's chrome.* also takes
  const ORIGIN = "www.google.com";
  const title = document.getElementById("title");
  const detail = document.getElementById("detail");
  const actions = document.getElementById("actions");

  const send = (msg) => new Promise((resolve) => {
    try { api.runtime.sendMessage(msg, (r) => resolve(r)); } catch (_) { resolve(null); }
  });
  const sentence = (t) => { t = String(t || "").trim(); return t && !/[.!?]$/.test(t) ? t + "." : t; };
  function button(label, onClick, primary) {
    const b = document.createElement("button");
    b.textContent = label;
    if (primary) b.className = "primary";
    b.addEventListener("click", onClick);
    actions.appendChild(b);
    return b;
  }
  function show(kind, head, text) {
    title.textContent = head;
    detail.className = kind;
    detail.textContent = text;
    actions.textContent = "";
  }

  const target = checkTarget(location.search, location.hash);
  if (!target) { title.textContent = "Nothing to check."; return; }
  const go = () => location.replace(forwardUrl(target));
  const prompt = aiModePrompt(target);
  if (!prompt) return go();

  send({ type: "shield-screen", text: prompt, origin: ORIGIN }).then((v) => {
    if (aiModeDecision(v) === "continue") return go();
    hold(v || {});
  });

  function hold(v) {
    document.title = "Not sent to Google AI Mode";
    const why = sentence(v.reason || v.error || "Blocked by your company's AI data policy");
    const back = () => button("Back", () => history.back(), false);
    const offer = exceptionOffer(v);
    if (offer === "pending") {
      show("hold", "Not sent to Google AI Mode", why + " Your exception request is waiting for review.");
      back();
      return watch();
    }
    if (offer === "new_violation") {
      show("hold", "Not sent to Google AI Mode", why + " Your approved exception does not cover this.");
      return back();
    }
    let text = why + " Your prompt was not sent. Remove the sensitive details and try again.";
    if (offer === "denied") {
      const note = v.exception.decision && v.exception.decision.reason;
      text = why + " Your earlier request was denied" + sentence(note ? ": " + note : ".");
    }
    show("hold", "Not sent to Google AI Mode", text);
    if (offer !== "none") button(offer === "denied" ? "Ask again" : "Request exception", askForm, true);
    back();
  }

  function askForm() {
    show("hold", "Request an exception",
      "Say why this prompt should be sent. Reviewers will see the prompt and your reason.");
    const input = document.createElement("input");
    input.type = "text";
    input.maxLength = 500;
    input.placeholder = "For example: the partner is under NDA";
    input.setAttribute("aria-label", "Reason for the exception");
    actions.appendChild(input);
    const submit = async () => {
      const reason = input.value.trim();
      if (reason.length < 3) { input.focus(); input.classList.add("bad"); return; }
      show("wait", "Sending your request...", "");
      const r = await send({ type: "shield-exception-request", text: prompt, origin: ORIGIN, reason });
      if (r && r.ok) {
        show("wait", "Request sent",
          "You will see the answer here. You can also come back later and send the same prompt again.");
        button("Back", () => history.back(), false);
        watch();
      } else {
        show("hold", "Request not sent", sentence((r && r.message) || "Try again"));
        button("Try again", askForm, true);
      }
    };
    input.addEventListener("keydown", (e) => { if (e.key === "Enter") submit(); });
    button("Send request", submit, true);
    button("Cancel", () => location.reload(), false);
    setTimeout(() => input.focus(), 0);
  }

  // While this page is open, poll for the reviewer's answer (as content.js does).
  let watching = false;
  function watch() {
    if (watching) return;
    watching = true;
    const tick = async () => {
      const changes = (await send({ type: "shield-exception-poll", origin: ORIGIN })) || [];
      for (const c of changes) {
        if (c.status === "approved") {
          show("ok", "Exception approved", "It covers this prompt once.");
          button("Send it now", () => location.reload(), true); // re-screens; the grant releases it
          return;
        }
        if (c.status === "denied") {
          const note = c.decision && c.decision.reason ? c.decision.reason : "No reason was given";
          show("hold", "Exception denied", sentence(note));
          return button("Back", () => history.back(), false);
        }
        if (c.status === "expired") {
          show("hold", "Exception request expired", "Nobody reviewed it in time. You can ask again.");
          return button("Ask again", askForm, true);
        }
      }
      setTimeout(tick, 15000);
    };
    setTimeout(tick, 15000);
  }
})();
