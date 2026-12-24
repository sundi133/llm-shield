# Spec: exception requests for prompts blocked in coding agents

Status: APPROVED 2026-12-17 ("do request exception for desktop apps like claude, codex, for both windows and mac"); built on spec/hook-prompt-exceptions.

Builds on:
- `docs/specs/prompt-exception-requests.md`: requests, review, one-time grants.
- `docs/specs/prompt-exception-always.md`: standing exceptions, requests from the device agent.
- `docs/specs/agent-hooks-prompt-check.md`: the `UserPromptSubmit` check.

## 1. Problem & outcome

A person typed a prompt in the **Code** tab of the Claude desktop app (Claude Code). The device agent's hook sent it to Shield, a Malaffi policy blocked it, and the app showed "A hook blocked your prompt" with the reason. Nothing offered a way to ask for an exception.

The same prompt in the **Chat** tab, in a browser with the extension, or in another desktop app the agent inspects can be asked about. The hook path was never wired in, for three reasons:

1. **Nothing records the block.**
   - `api/routes_hooks.py` `_user_prompt_submit` returns `{"decision": "block", "reason": ...}` and remembers nothing.
   - The agent (`Agent.coding_agent_hook`) passes Shield's answer through unchanged and keeps no block, token or link.
2. **Approvals do not apply there.**
   - Standing exceptions (`prompt_exception_rules.match`) and one-time grants are checked only on `/guardrails/input` and `/guardrails/file`.
   - The hook's own check (`hook_policies.check_prompt`) runs the tenant's input policies but never consults them.
3. **The app draws its own card.** Claude Code shows the hook's reason text, "View details" and "Edit prompt". A hook cannot add a button.

**Outcome.** With exception requests on, a prompt blocked by the hook check in Claude Code, Codex or GitHub Copilot ends its reason with a link to the agent's existing exception page:

> Blocked by Votal Shield: Malaffi: Identifiable patient health information: ... Ask for an exception at http://127.0.0.1:47823/exception/AbC...

The person opens it, says why, and the request goes to Policy Exceptions like any other. An approval works on the hook path:
- **This prompt, every time:** the same prompt passes the hook for that laptop and that coding agent from then on.
- **Anything this policy blocks, every time:** the same, for any prompt the policy blocks.
- **Once:** the next submit of that prompt passes.

Observable success: in the Code tab, ask, approve as an admin, then submit the same prompt again. It goes through, the Telemetry row shows the exception, and a different blocked prompt is still blocked.

**Non-goals**
- Tool calls (`PreToolUse`) and tool results (`PostToolUse`). Their blocks come from Tool Registry rules and runtime profiles, which have their own allow lists. Prompts only.
- Hooks installed without the device agent (the hooks plugin with a tenant key, `docs/specs/hooks-plugin-production.md`). There is no loopback page to open, so their reason stays as it is today.
- A button inside the Claude, Codex or Copilot apps. None of them offer one to hooks.
- Blocks the hook makes because Shield was unreachable (`on_unreachable: deny`). There is no policy to ask about.

## 2. Plane & latency contract

- **Data plane:** the hook route (`api/routes_hooks.py`, `core/runtime_policy/hook_policies.py`). The exception request route (`api/routes_exceptions.py`) is unchanged.
- **Admin plane:** no change. Requests appear on Policy Exceptions with the coding agent as the "AI site", for example `claude-code`.
- **Guard path:** the hook routes `/v1/shield/hooks/*` are guarded traffic, so the budget is stated here.
  - **A prompt that passes** does no new work.
  - **A blocked prompt** adds:
    - one standing-exception lookup, which is `prompt_exception_rules.match`, cached per process for 15 s, so at most one store read per tenant per worker;
    - a one-time grant check, only when the agent sent one;
    - a background write of the block, which the answer does not wait for.

  That is the same cost `/guardrails/input` already pays for a block. Budget: under 5 ms p50 added to a blocked prompt, nothing added to a pass.
- **Device agent:** keeping the block and adding the link are in-memory, after Shield answers.

## 3. Data model

No new keys. The existing ones are used with the coding agent as the destination:

| Key | Use here |
|---|---|
| `prompt_exc_block:{tenant}:{user}:{destination}:{sha}` (`pe.remember_block`, 1 hour TTL) | The hook route remembers a block. `user` is `device:{device_id}` from the verified device key (`pe.requester`). `destination` is the coding agent: `claude-code`, `codex` or `copilot`. |
| `prompt_exc:*` requests, indexes and counters | Unchanged. The request's `destination` is the coding agent. |
| Standing exception rules (`prompt_exception_rules`) | Matched with the same user and destination, so an approval for `claude-code` never releases `chatgpt.com`, or the reverse. |

Destination names are fixed by the hook route from its own target (`TARGET_*`), never from the hook's input.

**Tenant scoping.** The tenant comes from the device key's device record, as the hook route resolves it today. Every key above starts with that tenant id.

## 4. API / interface

### Shield, `UserPromptSubmit` on `/v1/shield/hooks/{claude-code,codex,copilot}`

After `check_prompt` returns BLOCK, in this order:

1. **One-time grant.** If the request carries `X-Shield-Exception-Grant`, it is checked as `/guardrails/input` checks it, against this prompt's hash, the user and the destination. A valid unused grant releases the block, and the grant is spent.
2. **Standing exception.** `prompt_exception_rules.match(tenant, user, destination, prompt, result)`. A match releases the block and records a use.
3. **Still blocked.** `pe.remember_block(...)` runs in the background, and the answer is unchanged: `{"decision": "block", "reason": "Blocked by Votal Shield: ..."}`.

`check_prompt` keeps the pipeline's results (`guardrail_results`, in `/guardrails/input` shape) on the `PromptDecision`, so `pe.blocking_results` and `prompt_exception_rules.match` can read them. Today it keeps only names and a reason.

A released prompt answers `{}`, as an allowed prompt does today. The runtime event records `prompt_check_exception: {request_id or rule_id, scope}`, so Telemetry shows it went through by exception.

Monitor mode, warnings and passes are unchanged.

### Shield, `POST /v1/shield/exceptions`

No change. The agent submits `{prompt, reason, destination: "claude-code"}` with its device key. `pe.recent_block` finds the block the hook route remembered. Without one (more than an hour later), the route re-screens with `/guardrails/input`. That is the tenant's full input policy, which the hook check is a subset of, so a prompt the hook blocked is blocked there too.

**Gap noted.** If a tenant's hook settings check a policy that `/guardrails/input` does not, the re-screen could answer `not_blocked`. Within an hour the remembered block is used, so this only affects a request made later. Accepted; the person sees "This prompt is not blocked by the current policy. Send it again."

### Device agent 0.15.0

`Agent.coding_agent_hook`, for `UserPromptSubmit` only, when Shield answers `decision: block`:
- Keeps the block in `Exceptions.note_block("prompt", destination, reason, text=prompt)`, which is in memory for an hour. The destination is `claude-code`, `codex` or `copilot`.
- Appends `" Ask for an exception at http://127.0.0.1:{port}/exception/{token}"` to the reason, only when `note_block` returns a token (requests on).
- Before forwarding a prompt, adds `X-Shield-Exception-Grant` when `Exceptions.grant_for(prompt_sha, destination)` holds an approved one-time grant.
- Copilot's prompt hook (`userPromptSubmitted`) gets the same treatment.

The `/exception/{token}` page, `/blocked` list, polling and the request to Shield are the existing ones. A desktop notification is not added: the app already shows the reason with the link.

## 5. Security & backward compatibility

- **Off unless exception requests are on.** That is the tenant's existing switch, off by default. With it off, `note_block` returns no token, nothing is appended, and Shield's answer is byte-identical to today.
- **What changes when it is on.** Hook-blocked prompts gain a link, and approvals made for a coding agent apply to its hook. Approvals made before this change were all for browser or desktop-app destinations, so none of them start applying to hooks. No escape-hatch flag is needed: the change is reached only through a new request and a new approval. Turning exception requests off pauses all of them, as today.
- **Identity.** Always `device:{device_id}` from the verified device key, never `X-Shield-User`. A person cannot ask, or be released, as someone else on another laptop.
- **What the admin sees.** The blocked prompt, as for any prompt request. In this example that includes the patient's Emirates ID and MRN, which is the point of review. The prompt goes to Shield only when the person submits the form, as on the other paths.
- **Hard rules.** `non_appealable` guardrails are refused as today, both for requests and for release.
- **The link.** It is a loopback address with a one-time token. The page refuses framing and accepts its form only from its own origin (existing `_exception_submit` checks).

## 6. Packaging & deploy

- No new modules, so `Dockerfile.admin` is unchanged. No new dependencies.
- **Data plane image:** rebuild for the hook route change.
- **Device agent 0.15.0:** bump `_version.py` and `core/dlp/kits.py` `DEFAULT_AGENT_VERSION` together, then tag `device-agent-v0.15.0` after merge.
- **Older agents:** they keep sending hook prompts without a grant and without keeping the block. Shield still honours standing exceptions for them once the server change ships, but they have no link to ask from.

## 7. Failure modes & edge cases

| Case | Behaviour |
|---|---|
| Exception store unreadable during the standing-exception lookup | The block stands (fail closed), as on `/guardrails/input`. |
| `remember_block` write fails | Ignored. A later request re-screens. |
| Grant invalid, spent, for another prompt, or expired | The block stands. |
| A huge prompt (over `max_output_chars`, judged by Sigma only) | Same as today. The request route accepts at most `PROMPT_MAX` characters and says so. |
| Prompt edited after the block | A different hash: a "this prompt" approval does not cover it; "anything this policy blocks" does. |
| Agent restarted between block and request | The in-memory block is gone and the page says "This block is no longer kept"; the person submits again. |
| Claude Code does not make the link clickable | It is plain text the person copies into a browser. Task 0 checks this in the desktop app, the CLI and VS Code. |
| Monitor mode | Nothing is blocked, so there is no link and no lookup. |
| Several laptops for one person | Each laptop is its own identity, as for desktop-app requests today. |

## 8. Test plan (Definition of Done)

**Server (`tests/test_hook_prompt_exceptions.py`):**
- A blocked prompt is remembered under `device:{id}` and the coding agent.
- A "this prompt, every time" approval for `claude-code` releases the same prompt on the hook. A different prompt and `codex` stay blocked.
- A "this policy" approval releases another prompt blocked by the same policy, but not one blocked by another policy.
- A one-time grant releases the prompt once; a second submit is blocked again.
- A broken store keeps the block.
- Hard rules are never released.
- Monitor mode and passes do no lookup (call-count guard).
- A request for a hook-blocked prompt is accepted via the remembered block, and via re-screen after the hour.

**Agent (`tests/test_device_agent_hook_exceptions.py`, the forwarder with a real `Exceptions`; the Shield side is the server file above):**
- A Claude Code, Codex or Copilot block keeps the prompt under that coding agent and ends with the link.
- With requests off, the answer is unchanged byte for byte.
- An approved once-grant is sent on the next hook call only.
- Unreachable-Shield blocks never get a link.

**Regression:** the existing hook, prompt-exception and device-agent suites pass unchanged.

**Full suite green in a clean venv; CI `pytest` passes.**

## Tasks

0. **Check the link (no code).** In the Claude desktop Code tab, the Claude Code CLI and VS Code, confirm what a URL at the end of a hook's block reason looks like: clickable, selectable, or cut off. If it is cut off, put the link first in the reason.
1. **Server.**
   - `check_prompt` keeps its results.
   - The hook route honours grants and standing exceptions and remembers blocks.
   - The runtime event field; tests.
2. **Device agent 0.15.0.** Keep hook-blocked prompts, append the link, send grants; kits pin 0.15.0; tests.
3. **Docs.**
   - The runbook's exception section names coding agents.
   - `docs/device-dlp-agent.md` covers what a developer sees.
   - The hooks guide notes that requests need the device agent.
