# Spec: Google Search AI Mode in the VotalAI Guardrails browser extension

Status: **proposed 2026-12-02**, for review with the implementation in the same PR (a client found the gap during the NDML POC; a test build was checked by hand on Chrome before this PR).

Builds on `examples/browser-extension` (MV3, version 1.5.0) and its fail-closed rule (`fail_policy.js`). Ships as **1.6.0**.

## 1. Problem and outcome

Prompts typed into **Google Search AI Mode** (`www.google.com/search?udm=50`) are not screened. The extension runs only on claude.ai, chatgpt.com, chat.openai.com, gemini.google.com and copilot.microsoft.com, and the device agent does not intercept `www.google.com` (not in `ai_hosts`). A client tested AI Mode with a sensitive prompt and nothing was blocked.

AI Mode has two entry paths, and both must be covered:

| Path | Where the prompt is typed | How it leaves |
| --- | --- | --- |
| First prompt | Chrome's New Tab page, the address bar, or google.com's box, then "AI Mode" | A **navigation** to `google.com/search?udm=50&q=<prompt>` |
| Follow-up prompts | The "Ask anything" box on the AI Mode page | In-page request |

Chrome lets no extension run inside its New Tab page or address bar, so a content script alone can only cover follow-ups.

**Outcome:** both paths are screened with the extension's existing verdict path (`shield-screen`: the device agent first, then Shield), honouring enforce and monitor mode. Normal Google searches, image searches and every other Google page behave exactly as before.

Non-goals: AI Overviews (a search, not a typed prompt), Gemini in Gmail, Docs or Chrome's side panel, and the device agent.

## 2. Plane and latency contract

Client-side only: the browser extension. No change to the data plane (`core/app.py`), the admin plane (`admin_app.py`), `Dockerfile.admin`, or Shield's API. The guard path (`/guardrails/*`, `cap/mint`, `tools/call`) is untouched: the extension calls the same `/guardrails/input` it already calls, once per AI Mode prompt.

## 3. Design

- **`ai_mode.js`** (new module): `isAiModeUrl`, the two `declarativeNetRequest` rules, `checkTarget`, `forwardUrl` and `aiModeDecision`. Loaded by the background (both builds), as a content script, and by the check page, the same pattern as `site_access.js`.
- **First prompt:** the background installs two dynamic rules (dynamic because the check page URL carries the install's ID):
  - 9101 redirect, priority 1: a top-level navigation matching `^(https://www\.google\.com/search\?.*udm=50.*)$` goes to `ai_mode_check.html?u=\1`.
  - 9100 allow, priority 2: the same URL with `vtl_ok=1` passes, so the forwarded navigation is not caught again.
  
  `ai_mode_check.html` screens `q`. Block, redact or justify hold the prompt and show "Not sent to Google AI Mode" (a redaction cannot be applied to a prompt already in the URL). Allow, flag, or no verdict in monitor mode continue to the same URL plus `vtl_ok=1`. No verdict in enforce mode holds, because the background's fail policy sets `block`. The page forwards only to a Google AI Mode URL (`checkTarget` returns null otherwise). A prompt held by Shield offers the same exception flow as the in-page banner (`shield-exception-request`, then `shield-exception-poll` while the page is open; an approved grant releases the prompt once on "Send it now"). Holds from the device agent's own rules or with no verdict offer none, as on the other sites (`exceptionOffer`).
- **Follow-ups:** `content.js` gets a `www.google.com` site entry: only `textarea[aria-label="Ask anything"]` and `button[aria-label="Send"]`, no generic fallbacks (on google.com any textarea would include the search box), and every handler (Enter, send click, file picker, drop, paste, exception poll) returns early unless the page is in AI Mode, checked per event because Google switches without a reload.

## 4. Permissions

| Change | Why | Effect for users |
| --- | --- | --- |
| `host_permissions` + `https://www.google.com/*` | Content script on `/search*`; redirect needs host access | A new permission. Force-installed copies (rollout kit policy) get it silently; manually installed copies are disabled until the user accepts it |
| `declarativeNetRequestWithHostAccess` | The two rules | No extra prompt: limited to hosts already granted |
| `web_accessible_resources`: `ai_mode_check.html` for `www.google.com` | A navigation from Google may be redirected to the page | None |
| Content script `matches` + `https://www.google.com/search*` | Follow-ups | Never the home page, Maps, Gmail |

## 5. Security and backward compatibility

- Only the prompt text is sent for screening, exactly as on other sites; the URL's other parameters are not.
- The check page never forwards anywhere but `https://www.google.com/search?…udm=50`, so it cannot be used as an open redirect.
- Normal search, image search and all other Google pages are unaffected; tests guard this.
- Behaviour change for existing tenants: AI Mode prompts start being screened, and blocked in enforce mode. That is the point of the change; tenants in monitor mode only see flags. No escape-hatch flag: a tenant that does not want AI Mode screened can set the extension to monitor mode.

## 6. Packaging and deploy

No Python or pip changes. New files ship automatically: `scripts/pack_extension.py` copies every file, and the Firefox background list is read from `background.js`'s `importScripts`, which now includes `ai_mode.js`. Release: build and sign 1.6.0, upload the CRX and `update.xml`; force-installed laptops update on Chrome's next check.

## 7. Failure modes

| Case | Behaviour |
| --- | --- |
| Shield or the agent gives no verdict | Enforce: held (fail policy). Monitor: continues |
| Browser without `declarativeNetRequest` | Rules skipped with a warning; follow-ups still screened, first prompt not |
| Google changes the AI Mode markup | Follow-up selectors stop matching (same risk as every site). The first-prompt path depends only on `udm=50` |
| Google drops `udm=50` | Both paths stop; tests name the assumption |
| AI Mode opened with no prompt | Check page continues at once |
| User withdraws site access to google.com | Rules and content script stop, and the existing site-access badge reports it |

## 8. Test plan

- [x] `test/ai_mode.test.js` (12 tests): the redirect matches AI Mode from the New Tab page, the homepage and with no prompt, and never normal, image or other Google URLs; allow outranks redirect; the substitution round-trips the whole URL (a hash too); the check page refuses non-AI-Mode targets; verdict to hold or continue; manifest, background, check page and content script wiring.
- [x] All 60 extension unit tests pass (`node --test examples/browser-extension/test/*.test.js`).
- [x] `tests/test_pack_extension.py` and `tests/test_build_extension_mdm.py` pass (one Windows-only permission test fails on `main` too).
- [x] Firefox build: background scripts include `ai_mode.js`; `web-ext lint` 0 errors, 0 warnings.
- [x] Manual, Chrome (test builds 1.5.1 to 1.5.3): follow-ups on the AI Mode page are screened; a prompt sent from the New Tab page's AI Mode button is redirected to the check page before Google (1.5.2 lost the URL in the substitution; fixed in 1.5.3, which the tester confirmed).
- [ ] Manual on 1.6.0 before release: tests 1 to 5 in the PR description, Chrome and Edge.
