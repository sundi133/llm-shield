"""Coding-agent hooks: POST /v1/shield/hooks/claude-code (data plane only).

Claude Code's PreToolUse hook posts each tool call here before it runs; the
answer allows ({}), denies or asks, in Claude Code's own format. Spec:
docs/specs/agent-hook-adapter.md.

PostToolUse checks a tool's result (docs/specs/agent-hooks-tool-policies.md);
UserPromptSubmit checks the prompt itself, before the agent sees it
(docs/specs/agent-hooks-prompt-check.md). Both are off unless the agent's
profile turns them on.

A decision path for the agent, like /v1/shield/runtime/check, which it reuses:
deterministic, cached profile, no model call. The runtime event (audit for
deny and ask, telemetry for every call) is written after the answer.
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
import logging
from typing import Optional

import os
import re

from fastapi import APIRouter, BackgroundTasks, HTTPException, Request, Response
from starlette.concurrency import run_in_threadpool

from api.routes_tool import _shield_hosts
from core.auth import get_tenant_from_request
from core.pipeline import screening
from core.policy_learning import hook_observe
from core.runtime_policy import agent_formats
from core.runtime_policy import check as runtime_check
from core.runtime_policy import events as rt_events
from core.runtime_policy import hook_limits, hook_policies, hook_seen, hook_unchecked, hooks

router = APIRouter(prefix="/v1/shield/hooks", tags=["runtime"])
logger = logging.getLogger("votal.routes_hooks")

MAX_BODY = 4 * 1024 * 1024   # a Write carries the whole file; only its path is read


async def _payload(request: Request) -> dict:
    raw = await request.body()
    if len(raw) > MAX_BODY:
        raise HTTPException(status_code=413, detail=f"hook input larger than {MAX_BODY} bytes")
    try:
        body = json.loads(raw or b"{}")
    except ValueError:
        raise HTTPException(status_code=422, detail="body: Claude Code's PreToolUse JSON")
    if not isinstance(body, dict):
        raise HTTPException(status_code=422, detail="body: a JSON object")
    return body


@router.post("/claude-code")
async def claude_code_pre_tool_use(request: Request, background: BackgroundTasks,
                                   response: Response):
    """Claude Code's PreToolUse and PostToolUse hooks."""
    return await _handle(request, background, TARGET_CLAUDE_CODE, response)


@router.post("/codex")
async def codex_hook(request: Request, background: BackgroundTasks, response: Response):
    """Codex's PreToolUse and PostToolUse hooks (command hooks; Codex has no
    HTTP hooks, so `claude_code_hook.sh --target codex` posts here).
    docs/specs/agent-hooks-tool-policies.md section 4.2."""
    return await _handle(request, background, TARGET_CODEX, response)


TARGET_CLAUDE_CODE, TARGET_CODEX, TARGET_COPILOT = "claude-code", "codex", "copilot"
TARGET_OPENCODE = "opencode"
#: Coding agents whose hooks answer in Copilot's top-level fields: Copilot
#: itself, and Shield's own OpenCode plugin (docs/specs/opencode-agent-hooks.md
#: section 4.3), which speaks the same wire format.
CAMEL_TARGETS = (TARGET_COPILOT, TARGET_OPENCODE)
_AGENT_LABEL = {TARGET_COPILOT: "Copilot", TARGET_OPENCODE: "OpenCode"}


# ── GitHub Copilot (VS Code agent mode, Copilot CLI) ──────────────────────
# docs/specs/copilot-agent-hooks.md section 4.1. Copilot runs the tool when a
# hook answers something that is not JSON or does not answer in time (task 0,
# V3 and V7), so this route always answers JSON, before its own deadline, and
# in Copilot's top-level fields (camelCase hooks ignore hookSpecificOutput).

COPILOT_ENV = "SHIELD_HOOK_COPILOT"
COPILOT_DEADLINE_ENV = "SHIELD_HOOK_COPILOT_DEADLINE_S"
COPILOT_DEADLINE_S = 20.0           # below the kit's timeoutSec (30)


def _copilot_on() -> bool:
    return os.environ.get(COPILOT_ENV, "1").strip().lower() not in ("0", "off", "false", "no")


def _copilot_deadline() -> float:
    try:
        v = float(os.environ.get(COPILOT_DEADLINE_ENV, "") or COPILOT_DEADLINE_S)
    except ValueError:
        return COPILOT_DEADLINE_S
    return v if 0 < v <= 60 else COPILOT_DEADLINE_S


def _copilot_refuse(event: Optional[str], reason: str) -> dict:
    """Copilot's "no" for this event. An unknown event gets both forms: a
    tool call reads permissionDecision, a prompt or a result reads decision."""
    text = f"Blocked by Votal Shield: {reason}"
    if event == agent_formats.PRE:
        return {"permissionDecision": "deny", "permissionDecisionReason": text}
    if event in (agent_formats.POST, agent_formats.PROMPT):
        return {"decision": "block", "reason": text}
    return {"permissionDecision": "deny", "permissionDecisionReason": text,
            "decision": "block", "reason": text}


@router.post("/copilot")
async def copilot_hook(request: Request, background: BackgroundTasks, response: Response):
    """GitHub Copilot's hooks (preToolUse, postToolUse, userPromptSubmitted,
    camelCase or the PascalCase alias). The hook URL names the event
    (`?event=preToolUse`), since a camelCase body does not."""
    if not _copilot_on():
        return {}
    return await _camel_hook(request, background, response, TARGET_COPILOT,
                             agent_formats.normalise_copilot)


# ── OpenCode (docs/specs/opencode-agent-hooks.md) ─────────────────────────
# Shield's own OpenCode plugin posts Copilot's camelCase shape with OpenCode's
# tool names; the answers are Copilot's top-level fields, which the plugin
# turns into a thrown error (deny), a replaced result or a rewritten prompt.

OPENCODE_ENV = "SHIELD_HOOK_OPENCODE"


def _opencode_on() -> bool:
    return os.environ.get(OPENCODE_ENV, "1").strip().lower() not in ("0", "off", "false", "no")


@router.post("/opencode")
async def opencode_hook(request: Request, background: BackgroundTasks, response: Response):
    """OpenCode's tool calls, tool results and prompts, from Shield's plugin
    (`?event=preToolUse|postToolUse|userPromptSubmitted`)."""
    if not _opencode_on():
        return {}
    return await _camel_hook(request, background, response, TARGET_OPENCODE,
                             agent_formats.normalise_opencode)


async def _camel_hook(request: Request, background: BackgroundTasks, response: Response,
                      target: str, normalise) -> dict:
    """The shared body of the Copilot and OpenCode routes: always JSON, always
    before the deadline, refusals in the agent's own fields."""
    try:
        body = await _payload(request)
    except HTTPException as e:
        return _copilot_refuse(None, str(e.detail))
    call = normalise(body, request.query_params.get("event", ""))
    state: dict = {}
    try:
        return await asyncio.wait_for(
            _copilot(request, background, response, call, state, target), _copilot_deadline())
    except HTTPException as e:
        # A refusal (bad key, wrong agent) is a deny Copilot shows, not an
        # HTTP error the user cannot read.
        return _copilot_refuse(call.event, str(e.detail))
    except asyncio.TimeoutError:
        if state.get("on_unreachable") == "allow":
            return {}
        return _copilot_refuse(call.event, "Shield could not finish checking this in time, so "
                                           "it is not allowed")
    except Exception as e:      # noqa: BLE001 - never an answer that is not JSON
        logger.exception("%s hook failed: %s", target, type(e).__name__)
        return _copilot_refuse(call.event, "Shield could not check this, so it is not allowed")


_RANK = {"allow": 0, "ask": 1, "deny": 2}


async def _copilot(request: Request, background: BackgroundTasks, response: Response,
                   call: agent_formats.Call, state: dict, target: str = TARGET_COPILOT) -> dict:
    caller = _caller(request, target, response)
    if caller is None or call.event is None:
        return {}
    state["on_unreachable"] = caller.on_unreachable
    tenant_id, agent = caller.tenant_id, caller.agent
    monitor = caller.mode == "monitor"
    cp = runtime_check.profile_for(tenant_id, agent)
    user = (request.headers.get("x-shield-user") or "").strip()
    no_profile = (f"agent '{agent}' has no runtime profile, and this tenant requires one"
                  if cp is None and _requires_profile(request, tenant_id) else "")
    common = dict(tenant_id=tenant_id, agent=agent, cp=cp, user=user,
                  device_id=caller.device_id, fleet=caller.fleet, monitor=monitor)
    if no_profile and call.event != agent_formats.POST:
        return {} if monitor else _copilot_refuse(call.event, no_profile)
    if call.event == agent_formats.PROMPT:
        return await _user_prompt_submit(request, background, payload=call.payload,
                                         target=target, **common)
    if call.event == agent_formats.POST:
        return await _copilot_post(request, background, call, **common)
    return await _copilot_pre(request, background, call, target=target, **common)


async def _copilot_pre(request: Request, background: BackgroundTasks, call: agent_formats.Call,
                       *, tenant_id: str, agent: str, cp, user: str, device_id: str,
                       fleet: str, monitor: bool, target: str = TARGET_COPILOT) -> dict:
    """The Claude Code decision path on every reading of the call; the most
    restrictive answer wins. `ask` becomes deny: nobody answers it in an
    unattended session."""
    payload = call.payload
    if call.unchecked or not call.payloads:
        decision = hooks.Decision("allow", "", call.tool_original,
                                  "not checked by the hook adapter", checked=False)
    else:
        decision = None
        for p in call.payloads:
            d = hooks.decide(cp, p, _shield_hosts(request))
            if decision is None or _RANK[d.decision] > _RANK[decision.decision]:
                decision, payload = d, p
            if d.decision == "deny":
                break
    if cp is not None and cp.raw.get("limits") and decision.decision != "deny" \
            and any(hooks.file_changes(payload)):
        over = await run_in_threadpool(hook_limits.check, tenant_id, cp, payload, decision)
        if over:
            decision = hooks.Decision("deny", decision.kind or "file", decision.value, over,
                                      op=decision.op)
    policy_check = None
    settings = hook_policies.settings_for(cp)
    if settings is not None and settings.before_call and decision.decision != "deny" \
            and call.payloads:
        checks = await asyncio.gather(*(
            hook_policies.check_call(tenant_id, p["tool_name"], p.get("tool_input"), settings)
            for p in call.payloads))
        policy_check = next((c for c in checks if c.action == hook_policies.DENY), checks[0])
        if policy_check.action == hook_policies.DENY:
            decision = hooks.Decision("deny", "tool", payload.get("tool_name") or "",
                                      policy_check.reason)
    if cp is not None and not call.unchecked:
        background.add_task(hook_observe.record, tenant_id, profile=cp.name,
                            target=target, payload=payload,
                            decision=decision.decision, monitor=monitor, device=device_id,
                            user=user, fleet=fleet)
    if decision.decision == "ask":
        decision = hooks.Decision("deny", decision.kind, decision.value,
                                  f"{decision.reason} (needs a person's confirmation, which "
                                  f"{_AGENT_LABEL.get(target, 'Copilot')} hooks cannot ask for)",
                                  op=decision.op)
    tool = payload.get("tool_name") or call.tool_original
    background.add_task(hook_seen.record, tenant_id, agent=agent, user=user, device=device_id,
                        decision=decision.decision, tool=tool,
                        profile=cp.name if cp else None, session_id=payload.get("session_id") or "",
                        fleet=fleet, monitor=monitor, **_hook_client(request))
    if call.unchecked:
        # Listed in the portal: "Copilot tools Shield does not check".
        background.add_task(hook_unchecked.record, tenant_id, tool=call.tool_original,
                            agent=agent, device=device_id, user=user, agent_format=target)
    try:
        raw_ev = hooks.runtime_event(decision, payload, agent_id=agent, profile=cp, user=user,
                                     device_id=device_id, fleet=fleet, monitor=monitor)
        raw_ev["detail"].update(_copilot_detail(call, target))
        if policy_check is not None:
            raw_ev["detail"].update(policy_check.event_fields())
        background.add_task(rt_events.ingest, tenant_id, [rt_events.normalize(raw_ev)],
                            source_ip=request.client.host if request.client else "")
    except rt_events.EventError:
        pass
    if monitor or decision.decision == "allow":
        return {}
    return {"permissionDecision": "deny",
            "permissionDecisionReason": f"Blocked by Votal Shield: {decision.reason}"}


def _copilot_detail(call: agent_formats.Call, target: str = TARGET_COPILOT) -> dict:
    """What the audit keeps about the Copilot (or OpenCode) call itself."""
    out = {"agent_format": target}
    if call.tool_original and call.tool_original != call.payload.get("tool_name"):
        out["tool_original"] = call.tool_original[:200]
    if call.unchecked:
        out["unchecked"] = True
    return out


_RESULT_RANK = {hook_policies.ALLOW: 0, hook_policies.REDACT: 1, hook_policies.WITHHOLD: 2}


async def _copilot_post(request: Request, background: BackgroundTasks, call: agent_formats.Call,
                        *, tenant_id: str, agent: str, cp, user: str, device_id: str,
                        fleet: str, monitor: bool) -> dict:
    """The result rules on what the tool returned. Redacted: modifiedResult
    replaces it. Withheld: decision block (the model sees "Tool result
    blocked: <reason>"). Both verified in task 0 (V4)."""
    settings = hook_policies.settings_for(cp)
    if settings is None or not settings.after_call:
        return {}
    readings = call.payloads or [call.payload]
    text = call.payload.get("tool_response") or ""
    found = await asyncio.gather(*(
        hook_policies.check_result(tenant_id, p.get("tool_name") or "", text, settings)
        for p in readings))
    i = max(range(len(found)), key=lambda k: _RESULT_RANK.get(found[k].action, 0))
    d, payload = found[i], readings[i]
    background.add_task(_record_result_event, request, tenant_id, agent, cp, payload, d,
                        user=user, device_id=device_id, fleet=fleet, monitor=monitor)
    if monitor or d.action == hook_policies.ALLOW:
        return {}
    if d.action == hook_policies.REDACT:
        return {"modifiedResult": {"resultType": call.result_type or "success",
                                   "textResultForLlm": d.sanitized or ""},
                "additionalContext": "Votal Shield redacted sensitive data from this result "
                                     "under your organization's policy."}
    return {"decision": "block", "reason": hook_policies.withheld_text(d)}


ADMIN_KEY_ENV = "SHIELD_HOOKS_ALLOW_ADMIN_KEY"
UNSCOPED_WARNING = ('299 votal "this key is unscoped: give laptops a runtime key bound to '
                    'their agent (docs: claude-code-production-rollout)"')
_VERSION_RE = re.compile(r"^[0-9A-Za-z.+-]{1,32}$")


def _laptop_key_agent(request: Request, header_agent: str, response: Optional[Response]) -> str:
    """The agent a tenant key's hook call is for (docs/specs/hooks-plugin-
    production.md section 5). An admin-scoped key is refused: on a laptop it
    could change the tenant's policy. A key bound to an agent uses that agent,
    and refuses a call that names another."""
    from core.auth import caller_key_scope
    from storage.tenant_store import _hash_key, key_bound_agent_by_hash

    scope, _ = caller_key_scope(request)
    if scope == "admin" and os.environ.get(ADMIN_KEY_ENV, "").strip().lower() \
            not in ("1", "true", "yes", "on"):
        raise HTTPException(status_code=403, detail=(
            "this is an admin-scoped key, which can change the tenant's policy; give "
            f"laptops a runtime key ({ADMIN_KEY_ENV}=1 allows admin keys here for now)"))
    if scope is None and response is not None:
        response.headers["Warning"] = UNSCOPED_WARNING
    key_hash = getattr(getattr(request, "state", None), "api_key_hash", "") or ""
    if not key_hash:
        raw = (request.headers.get("x-api-key") or "").strip()
        key_hash = _hash_key(raw) if raw else ""
    bound = key_bound_agent_by_hash(key_hash)
    if bound:
        if header_agent and header_agent != bound:
            raise HTTPException(status_code=403, detail=(
                f"this key is bound to agent '{bound}', not '{header_agent}'"))
        return bound
    return header_agent


def _requires_profile(request: Request, tenant_id: str) -> bool:
    """The tenant's hooks.require_profile: an agent with no runtime profile is
    denied instead of allowed. Off unless set."""
    config = getattr(getattr(request, "state", None), "tenant_config", None)
    if not isinstance(config, dict):
        try:
            from storage.tenant_store import get_tenant
            config = get_tenant(tenant_id) or {}
        except Exception:       # noqa: BLE001 - unreadable reads as unset
            config = {}
    hooks_cfg = config.get("hooks") if isinstance(config.get("hooks"), dict) else {}
    return hooks_cfg.get("require_profile") is True


def _hook_client(request: Request) -> dict:
    """What the hook script says about itself, for coverage. Labels only:
    anything unexpected is recorded as unknown, never refused."""
    h = request.headers
    version = (h.get("x-votal-hook-version") or "").strip()
    mode = (h.get("x-votal-hook-mode") or "").strip()
    os_name = (h.get("x-votal-hook-os") or "").strip()
    return {"version": version if _VERSION_RE.match(version) else "unknown",
            "mode": mode if mode in ("managed", "user") else "unknown",
            "os_name": os_name if os_name in ("darwin", "linux", "windows") else "unknown"}


@dataclasses.dataclass
class _Caller:
    tenant_id: str
    device_id: str
    fleet: str
    mode: str                   # enforce or monitor (off never gets here)
    agent: str
    on_unreachable: str = "deny"


#: Route target -> the coding agent in the fleet's agent_hooks setting.
_CODING_AGENT = {"claude-code": "claude_code", "codex": "codex", "copilot": "copilot",
                 "opencode": "opencode"}


def _caller(request: Request, target: str, response: Optional[Response]) -> Optional[_Caller]:
    """Who is asking, and for which agent; None when the device's fleet has
    this coding agent off (the route then answers {})."""
    from core.dlp import agent_hooks
    from core.dlp import devices as dv

    try:
        device = dv.caller_device_cached(request)
    except dv.DeviceError as e:
        raise HTTPException(status_code=e.status, detail=str(e))
    if device:
        tenant_id, device_id, record = device
        fleet = str(record.get("fleet") or "")
        # The fleet's setting for this coding agent (docs/specs/rmm-kit-codex-hooks.md):
        # off when the tenant does not cover it.
        setting = agent_hooks.setting_for(tenant_id, fleet, _CODING_AGENT[target])
        if setting["mode"] == "off":
            return None
        return _Caller(tenant_id, device_id, fleet, setting["mode"], setting["agent"],
                       setting.get("on_unreachable") or "allow")
    tenant_id = get_tenant_from_request(request)
    device_id = (request.headers.get("x-device-id") or "").strip()
    agent = (request.headers.get("x-agent-key") or "").strip()[:200]
    agent = _laptop_key_agent(request, agent, response)
    if not agent:
        raise HTTPException(status_code=400, detail="X-Agent-Key: the agent id whose "
                            "runtime profile applies (for example claude-code)")
    return _Caller(tenant_id, device_id, "", "enforce", agent)


async def _handle(request: Request, background: BackgroundTasks, target: str,
                  response: Optional[Response] = None):
    """Two kinds of caller:

    * A tenant key (managed settings or the standalone hook): X-Agent-Key names
      the agent whose runtime profile applies; X-Shield-User and X-Device-Id
      are self-reported, for attribution only.
    * A Votal device agent's key (docs/specs/claude-code-fleet-rollout.md):
      tenant, device and fleet come from the device record; the agent and the
      mode (off, monitor, enforce) from the fleet's agent_hooks setting for
      claude_code or codex (the route's target).
      X-Agent-Key and X-Device-Id are ignored.
    """
    caller = _caller(request, target, response)
    if caller is None:
        return {}
    tenant_id, device_id, fleet, mode, agent = (caller.tenant_id, caller.device_id,
                                                caller.fleet, caller.mode, caller.agent)
    payload = await _payload(request)
    cp = runtime_check.profile_for(tenant_id, agent)
    user = (request.headers.get("x-shield-user") or "").strip()
    monitor = mode == "monitor"
    # One route for both events (docs/specs/agent-hooks-tool-policies.md).
    # A body without hook_event_name is a PreToolUse, as before.
    event = payload.get("hook_event_name") or "PreToolUse"
    # hooks.require_profile: no profile means denied, not "nothing to check"
    # (docs/specs/hooks-plugin-production.md section 5, F2).
    no_profile = (f"agent '{agent}' has no runtime profile, and this tenant requires one"
                  if cp is None and _requires_profile(request, tenant_id) else "")
    if no_profile and event == "UserPromptSubmit":
        return {} if monitor else {"decision": "block",
                                   "reason": f"Blocked by Votal Shield: {no_profile}"}
    if event == "PostToolUse":
        return await _post_tool_use(request, background, tenant_id=tenant_id, agent=agent,
                                    cp=cp, payload=payload, user=user, device_id=device_id,
                                    fleet=fleet, monitor=monitor, target=target)
    if event == "UserPromptSubmit":
        return await _user_prompt_submit(request, background, tenant_id=tenant_id, agent=agent,
                                         cp=cp, payload=payload, user=user,
                                         device_id=device_id, fleet=fleet, monitor=monitor,
                                         target=target)
    if event != "PreToolUse":
        return {}
    decision = hooks.decide(cp, payload, _shield_hosts(request))
    if no_profile:
        decision = hooks.Decision("deny", "tool", "", no_profile)
    if cp is not None and cp.raw.get("limits") and decision.decision != "deny" \
            and any(hooks.file_changes(payload)):
        # One store round trip, only for a write or delete under a profile
        # with limits; off the event loop.
        over = await run_in_threadpool(hook_limits.check, tenant_id, cp, payload, decision)
        if over:
            decision = hooks.Decision("deny", decision.kind or "file", decision.value, over,
                                      op=decision.op)
    session = payload.get("session_id") if isinstance(payload.get("session_id"), str) else ""
    tool = payload.get("tool_name") if isinstance(payload.get("tool_name"), str) else ""
    # The Tool Registry "Tool calls" rules, after the runtime profile, which
    # needs no model: a call it already denies never reaches the model.
    policy_check = None
    settings = hook_policies.settings_for(cp)
    if settings is not None and settings.before_call and decision.decision != "deny":
        policy_check = await hook_policies.check_call(tenant_id, tool, payload.get("tool_input"),
                                                      settings)
        if policy_check.action == hook_policies.DENY:
            decision = hooks.Decision("deny", "tool", tool, policy_check.reason)
    if cp is not None:
        # Policy learning (docs/specs/coding-agent-policy-from-purpose.md): the
        # decision before Codex turns ask into deny, after the answer is sent.
        background.add_task(hook_observe.record, tenant_id, profile=cp.name, target=target,
                            payload=payload, decision=decision.decision, monitor=monitor,
                            device=device_id, user=user, fleet=fleet)
    if target == TARGET_CODEX and decision.decision == "ask":
        # Codex treats "ask" as a failed hook and runs the tool, so an action
        # that needs a person's confirmation is denied there instead.
        decision = hooks.Decision("deny", decision.kind, decision.value,
                                  f"{decision.reason} (needs a person's confirmation, which "
                                  f"Codex hooks cannot ask for)", op=decision.op)
    background.add_task(hook_seen.record, tenant_id, agent=agent, user=user, device=device_id,
                        decision=decision.decision, tool=tool,
                        profile=cp.name if cp else None, session_id=session, fleet=fleet,
                        monitor=monitor, **_hook_client(request))
    try:
        raw_ev = hooks.runtime_event(
            decision, payload, agent_id=agent, profile=cp, user=user, device_id=device_id,
            fleet=fleet, monitor=monitor)
        if policy_check is not None:
            raw_ev["detail"].update(policy_check.event_fields())
        ev = rt_events.normalize(raw_ev)
        source_ip = request.client.host if request.client else ""
        background.add_task(rt_events.ingest, tenant_id, [ev], source_ip=source_ip)
    except rt_events.EventError:
        pass
    # Monitor: the decision is recorded above as what enforce would have done,
    # and the call goes through.
    return {} if monitor else hooks.hook_response(decision)


async def _post_tool_use(request: Request, background: BackgroundTasks, *, tenant_id: str,
                         agent: str, cp, payload: dict, user: str, device_id: str, fleet: str,
                         monitor: bool, target: str = TARGET_CLAUDE_CODE) -> dict:
    """PostToolUse: the Tool Registry "Tool results" rules and Secrets patterns
    on what the tool returned, before Claude sees it.

    Redacted: `updatedToolOutput` replaces the result. Withheld: it is replaced
    by a note naming the rule. Not `decision: "block"`, which ends Claude's
    turn. Off unless the agent's profile turns `after_call` on.
    """
    settings = hook_policies.settings_for(cp)
    if settings is None or not settings.after_call:
        return {}
    tool = payload.get("tool_name") if isinstance(payload.get("tool_name"), str) else ""
    original = payload.get("tool_response")
    d = await hook_policies.check_result(tenant_id, tool, original, settings)
    replacement = None
    if target == TARGET_CLAUDE_CODE and d.action == hook_policies.REDACT:
        # Claude Code drops a replacement that is not in the tool's own shape
        # and shows the original, so one that cannot be built is a withhold.
        replacement = hook_policies.redacted_output(original, d.sanitized or "")
        if replacement is None:
            d = dataclasses.replace(d, action=hook_policies.WITHHOLD, sanitized=None,
                                    reason="the redacted result no longer fit the tool's format")
    background.add_task(_record_result_event, request, tenant_id, agent, cp, payload, d,
                        user=user, device_id=device_id, fleet=fleet, monitor=monitor)
    if monitor or d.action == hook_policies.ALLOW:
        return {}
    if target == TARGET_CODEX:
        # Codex cannot rewrite a result, but a PostToolUse "block" replaces
        # the result with the hook's reason (verified in task 0). So the
        # reason IS the result the model sees.
        if d.action == hook_policies.REDACT:
            return {"decision": "block",
                    "reason": "Votal Shield redacted sensitive data from this result under your "
                              "organization's policy. Result:\n" + (d.sanitized or "")}
        return {"decision": "block", "reason": hook_policies.withheld_text(d)}
    if d.action == hook_policies.REDACT:
        return {"hookSpecificOutput": {
            "hookEventName": "PostToolUse", "updatedToolOutput": replacement,
            "additionalContext": "Votal Shield redacted sensitive data from this result "
                                 "under your organization's policy."}}
    return {"hookSpecificOutput": {
        "hookEventName": "PostToolUse",
        "updatedToolOutput": hook_policies.withheld_output(original, hook_policies.withheld_text(d)),
        "additionalContext": "Votal Shield withheld this result under your organization's "
                             "policy. Do not try to obtain it another way."}}


async def _user_prompt_submit(request: Request, background: BackgroundTasks, *, tenant_id: str,
                              agent: str, cp, payload: dict, user: str, device_id: str,
                              fleet: str, monitor: bool, target: str) -> dict:
    """UserPromptSubmit: the tenant's input policies on the prompt itself,
    before the agent sees it (docs/specs/agent-hooks-prompt-check.md). Off
    unless the agent's profile sets `tool_policies.before_prompt`.

    Blocked: `{"decision": "block", "reason": ...}`, the same in both agents;
    the prompt is refused before the model runs. Warned: Claude Code gets a
    note naming the policy; Codex gets nothing (unverified there, spec 9.1).
    """
    settings = hook_policies.settings_for(cp)
    if settings is None or not settings.before_prompt:
        return {}
    # The middleware already loaded the tenant for a tenant key; a device key
    # resolves the tenant from its device record, so load it here.
    tenant_config = getattr(request.state, "tenant_config", None)
    config_error = False
    if not isinstance(tenant_config, dict) or getattr(request.state, "tenant_id", None) != tenant_id:
        try:
            from storage.tenant_store import get_tenant
            tenant_config = await run_in_threadpool(get_tenant, tenant_id)
        except Exception as e:      # noqa: BLE001 - store down: the fail setting decides
            logger.warning("prompt check: tenant config unavailable (%s)", type(e).__name__)
            tenant_config, config_error = None, True
    async def _check():
        return await hook_policies.check_prompt(tenant_id, payload.get("prompt"), tenant_config,
                                                settings, config_error=config_error)

    with screening() as run:
        d = await _check()
        if not monitor and d.action == hook_policies.BLOCK:
            d = await _prompt_exception(request, background, tenant_id, target, payload, d,
                                        run, _check)
    background.add_task(_record_prompt_event, request, tenant_id, agent, cp, payload, d,
                        user=user, device_id=device_id, fleet=fleet, monitor=monitor)
    if monitor or d.action == hook_policies.ALLOW:
        return {}
    if d.action == hook_policies.BLOCK:
        return {"decision": "block", "reason": f"Blocked by Votal Shield: {d.reason}"}
    if target == TARGET_CODEX:
        return {}
    names = ", ".join(d.policies) or "a policy"
    if target in CAMEL_TARGETS:
        # Copilot reads top-level fields only (docs/specs/copilot-agent-hooks.md 9.1 V5);
        # Shield's OpenCode plugin reads the same.
        return {"additionalContext": f"Votal Shield: this request falls under your "
                                     f"organization's policy ({names}). Follow that policy."}
    return {"hookSpecificOutput": {
        "hookEventName": "UserPromptSubmit",
        "additionalContext": f"Votal Shield: this request falls under your organization's "
                             f"policy ({names}). Follow that policy."}}


def _standing_exception(tenant_id: str, user_id: str, destination: str, prompt: str,
                        result: dict) -> Optional[dict]:
    from core import prompt_exception_rules as pxr
    return pxr.match(tenant_id, user_id, destination, prompt, result)


def _prompt_exception_sync(tenant_id: str, user_id: str, destination: str, prompt: str,
                            result: dict, grant: str) -> Optional[dict]:
    """The approval that releases this blocked prompt: a one-time grant the
    agent sent, else a standing exception. None: still blocked. Raises when
    the store cannot be read (the caller keeps the block)."""
    from core import prompt_exception_rules as pxr
    from core import prompt_exceptions as pe
    if grant:
        rec, _why = pe.redeem(grant, tenant_id=tenant_id, user_id=user_id,
                              destination=destination, message=prompt, result=result)
        if rec is not None:
            return {"request_id": rec["request_id"], "scope": "once"}
    rule = _standing_exception(tenant_id, user_id, destination, prompt, result)
    if rule is None:
        return None
    try:
        pxr.record_use(tenant_id, rule["rule_id"])
    except Exception:       # noqa: BLE001 - a missed count never undoes the release
        pass
    return {"rule_id": rule["rule_id"], "request_id": rule.get("request_id", ""),
            "scope": rule.get("scope", "")}


async def _prompt_exception(request: Request, background: BackgroundTasks, tenant_id: str,
                            target: str, payload: dict, d, run, recheck):
    """A prompt the hook check blocked (docs/specs/hook-prompt-exceptions.md):
    released by an approved exception for this laptop and coding agent, or
    remembered so the person can ask for one. The destination is the coding
    agent (claude-code, codex, copilot), never something the caller sent.
    An exception covers only the guardrails it names, so when the block stopped
    the checks early (`run`, a core.pipeline.Screening), `recheck` first runs
    the ones that are left. Fails closed: a store error, or checks that could
    not finish, keep the block."""
    from core import prompt_exceptions as pe
    prompt = payload.get("prompt")
    result = d.blocked_result()
    if not isinstance(prompt, str) or not pe.blocking_results(result):
        return d
    user_id, _device = pe.requester(request)
    if not user_id:
        return d
    grant = (request.headers.get(pe.GRANT_HEADER) or "").strip()
    try:
        if run.stopped_early and (grant or await run_in_threadpool(
                _standing_exception, tenant_id, user_id, target, prompt, result)):
            run.all_tiers = True
            full = await recheck()
            if not full.results:
                raise RuntimeError("the remaining checks did not finish")
            d, result = full, full.blocked_result()
        released = await run_in_threadpool(_prompt_exception_sync, tenant_id, user_id, target,
                                           prompt, result, grant)
    except Exception as e:      # noqa: BLE001 - store down: the block stands
        logger.warning("prompt exception check failed (%s)", type(e).__name__)
        released = None
    if released:
        return dataclasses.replace(d, action=hook_policies.ALLOW, exception=released)
    background.add_task(run_in_threadpool, pe.remember_block, tenant_id, user_id, target,
                        prompt, pe.blocking_results(result))
    return d


async def _record_prompt_event(request: Request, tenant_id: str, agent: str, cp, payload: dict,
                               d, *, user: str, device_id: str, fleet: str,
                               monitor: bool) -> None:
    """Runtime event for a checked prompt: kind dlp; a block is a deny, a warn
    an audit. Never the prompt: its sha256 and length only (spec section 5)."""
    decision = {hook_policies.BLOCK: "deny", hook_policies.WARN: "audit"}.get(d.action, "allow")
    verdict = "block" if d.action == hook_policies.BLOCK else (
        "uncertain" if d.unjudged else "allow")
    if d.monitor:                   # the tenant's policy_mode is monitor
        decision, verdict = "audit", "monitor"
    detail = {"hook": "UserPromptSubmit", "user": user[:200], "device_id": device_id[:200],
              **hook_policies.prompt_fingerprint(payload.get("prompt")), **d.event_fields(),
              "verdict": verdict}
    for key in ("prompt_id", "turn_id"):      # Claude Code and Codex ids for this prompt
        value = payload.get(key)
        if isinstance(value, (str, int)) and str(value):
            detail[key] = str(value)[:200]
    if fleet:
        detail["fleet"] = fleet[:64]
    if monitor and decision != "allow":     # the fleet's agent_hooks mode is monitor
        detail["monitor"], detail["would_decide"], detail["verdict"] = True, decision, "monitor"
        decision = "audit"
    try:
        ev = rt_events.normalize({
            "source": hooks.SOURCE, "kind": "dlp", "decision": decision,
            "severity": "medium" if decision == "deny" else "info",
            "agent_id": agent[:200], "agent_instance_id": device_id[:200],
            "session_id": str(payload.get("session_id") or "")[:512],
            "profile": cp.name if cp else "", "profile_hash": cp.hash if cp else "",
            "detail": detail})
        await rt_events.ingest(tenant_id, [ev],
                               source_ip=request.client.host if request.client else "")
    except Exception as e:      # noqa: BLE001 - the hook has already answered
        logger.warning("UserPromptSubmit event not recorded: %s", e)


async def _record_result_event(request: Request, tenant_id: str, agent: str, cp, payload: dict,
                               d, *, user: str, device_id: str, fleet: str,
                               monitor: bool) -> None:
    """Runtime event for a checked result: kind dlp; redact is an audit,
    withhold a deny. Never the result itself. Async because `ingest` is: a
    sync caller only created the coroutine, and no event was ever written."""
    decision = {hook_policies.ALLOW: "allow", hook_policies.REDACT: "audit",
                hook_policies.WITHHOLD: "deny"}.get(d.action, "allow")
    detail = {"tool": (payload.get("tool_name") or "")[:200] if isinstance(payload.get("tool_name"), str) else "",
              "hook": "PostToolUse", "user": user[:200], "device_id": device_id[:200],
              "tool_use_id": str(payload.get("tool_use_id") or "")[:200], **d.event_fields(),
              # dlp events carry a verdict (core/runtime_policy/events.py DLP_VERDICTS)
              "verdict": {hook_policies.REDACT: "redact",
                          hook_policies.WITHHOLD: "block"}.get(d.action, "allow")}
    if fleet:
        detail["fleet"] = fleet[:64]
    if monitor and decision != "allow":
        detail["monitor"], detail["would_decide"] = True, decision
        detail["verdict"] = "monitor"
        decision = "audit"
    try:
        ev = rt_events.normalize({
            "source": hooks.SOURCE, "kind": "dlp", "decision": decision,
            "severity": "medium" if decision == "deny" else "info",
            "agent_id": agent[:200], "agent_instance_id": device_id[:200],
            "session_id": str(payload.get("session_id") or "")[:512],
            "profile": cp.name if cp else "", "profile_hash": cp.hash if cp else "",
            "detail": detail})
        await rt_events.ingest(tenant_id, [ev],
                               source_ip=request.client.host if request.client else "")
    except Exception as e:      # noqa: BLE001 - the hook has already answered
        logger.warning("PostToolUse event not recorded: %s", e)

