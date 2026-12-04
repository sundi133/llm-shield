---
title: "Spec: Signing in to an AI service works with the device agent on"
layout: default
nav_exclude: true
permalink: /specs/device-agent-sign-in/
description: The device agent no longer runs redact rules on an AI service's own sign-in requests, which rewrote the account email, Google token or phone number and broke the sign-in.
---

# Spec: Signing in to an AI service works with the device agent on

> Status: **DRAFT 2026-12-04, built with the fix for review** (bug report:
> "sign in was not working when agent is on"). Plane: the **device agent**
> package only; the rollout kits pin the new version.

## 1. Problem & outcome

**Found on a Mac (bankco fleet mac-test, agent 0.7.4, 2026-12-04).** Signing
in to AI services failed while the agent was running. The agent intercepts
every POST to an AI host and runs the policy's rules on its body. The bankco
policy has redact rules for emails (`email-mask`, `pii_email`,
`personal_email`), JWTs (`jwt`) and phone numbers (`pii_phone`). Run through
the agent's own `screen_http` with that policy:

| Request | Agent 0.7.4 sent |
|---|---|
| `auth.openai.com/api/accounts/authorize/continue` (ChatGPT, Codex email step) | `{"username":{"value":"<email redacted by Shield>",...}}` |
| `claude.ai/api/auth/send_magic_link` | `{"email_address":"<email redacted by Shield>",...}` |
| `claude.ai/api/auth/verify_google` (Sign in with Google) | `{"credential":"[REDACTED_SECRET]"}` |
| `auth.openai.com/api/accounts/passwordless/send-otp` | `{"phone_number":"[REDACTED_PHONE]"}` |

The service gets a placeholder instead of the account, so sign-in fails. The
email was also recorded in the agent's audit and Shield telemetry as a
"prompt".

**Outcome:** a sign-in request to an AI host is passed untouched, not recorded
and not sent to Shield. Prompts on the same hosts are screened as before.

**Non-goals:** not intercepting sign-in hosts at all (claude.ai and
chatgpt.com serve sign-in and chat from the same host, so the body check is
needed anyway); a policy setting for it.

## 2. Plane & latency contract

Device agent only. Off the guard path: a sign-in request now skips the rules
and Shield, so it is faster. One string check per intercepted POST.

## 3. Data model

None. A counter `sign_in_passed` in the agent's counters.

## 4. Interface

`capture.is_sign_in(host, path)`: true when the host's first label is `auth`,
`auth0`, `login`, `accounts` or `sso` (with at least two dots, so a
registrable name such as `auth.ai` is not one), or a segment of the URL path
(not the query) is `auth`, `oauth`, `oauth2`, `login`, `log-in`, `signin`,
`sign-in`, `signup`, `sign-up`, `logout` or `sso`. Covers ChatGPT and Codex
(`auth.openai.com`, `chatgpt.com/api/auth/...`), Claude
(`claude.ai/api/auth/...`), Claude Code (`console.anthropic.com/v1/oauth/token`),
Perplexity (`/api/auth/...`), DeepSeek (`/api/v0/users/login`) and Mistral
(`auth.mistral.ai`). Chat paths (`/backend-api/conversation`,
`.../completion`, `/v1/messages`, `/v1/chat/completions`, `/v1/responses`)
have none of these segments.

`screen_http` returns `pass` with reason `sign-in request: not screened` for
one, before the size check, the rules and Shield.

## 5. Security & backward compatibility

What is no longer screened: POST bodies to an AI vendor's sign-in endpoints.
They carry the user's own credentials to the vendor that issued them; they do
not reach a model. Someone could post other text to such a path, but the
vendor only answers it with an error, so it is no channel to a model, and it
is no different from posting to any site the agent does not route.

Behavior-changing default with an escape hatch: `VOTAL_SCREEN_SIGN_IN=on` in
the agent's environment screens sign-in requests again, as before 0.7.5.
Migration note in docs/device-dlp-runbook.md.

## 6. Packaging & deploy

Agent 0.7.5; `core/dlp/kits.py` pins it. Tag `device-agent-v0.7.5` after merge.

## 7. Failure modes & edge cases

- A future chat endpoint with an `auth`/`login` path segment would skip
  screening. Tests pin the current chat paths of each covered service as
  screened.
- A sign-in endpoint with none of these markers is still screened (as today):
  add its marker when one is reported.

## 8. Tests

`tests/test_device_agent_sign_in.py`: the ten sign-in shapes pass untouched,
unrecorded, unsent; with the escape hatch the same rules rewrite them (proof
they were broken); chat paths stay screened, including an email in a ChatGPT
prompt; edge cases of the matcher and the env values.

## 9. Tasks

1. The fix, tests, version 0.7.5, kits pin, runbook (one PR).
