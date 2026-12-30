"""Shield middleware for enriching requests with agent/tenant context and rate limiting."""

import json
import logging
import os
import time
import threading
from typing import Optional
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from core.rbac import enforcer
from guardrails.base import _request_tenant
from core.dlp.devices import path_allowed as _device_path_allowed
from storage.tenant_store import DEVICE_KEY_PREFIX, resolve_tenant_by_api_key, get_tenant
# Top level, not in dispatch: an image missing it fails at start, not per request.
from core.signup.trial import refusal as _trial_refusal
from storage.rate_limiter import check_and_increment
from storage.tenant_models import effective_quota
from core.feature_flags import CERT_IDENTITY_ENABLED
from core import identity_guard, identity_scopes, policy_scopes

logger = logging.getLogger(__name__)

LITELLM_GUARDRAIL_PATH = "/beta/litellm_basic_guardrail_api"

# In-memory cache for tenant lookups to reduce Redis hits
_tenant_cache: dict[str, tuple[Optional[str], Optional[dict], float]] = {}
_CACHE_TTL_SECONDS = 60  # Cache tenant data for 1 minute

# ── Shadow Agent Discovery ──────────────────────────────────────────
# Buffers shadow agent sightings in-memory and flushes to Redis
# periodically to avoid adding latency to every request.
_shadow_buffer: dict[str, dict] = {}  # key = "tenant_id::agent_key"
_shadow_lock = threading.Lock()
_shadow_last_flush = 0.0
_SHADOW_FLUSH_INTERVAL = 30  # seconds

# In-memory cache of registered agents per tenant (avoids Redis on every req)
_registry_cache: dict[str, tuple[dict[str, str], float]] = {}
_REGISTRY_CACHE_TTL = 120  # seconds


def _get_registered_agents(tenant_id: str) -> dict[str, str]:
    """Get registered agents for a tenant as {agent_key: status} (cached).

    A registry entry without a status field (legacy) counts as "active".
    Membership tests (``agent_key in registered``) behave the same as the
    previous set-based cache.
    """
    now = time.time()
    if tenant_id in _registry_cache:
        agents, ts = _registry_cache[tenant_id]
        if now - ts < _REGISTRY_CACHE_TTL:
            return agents
    try:
        from storage.tenant_store import _get_redis, _fallback_store
        r = _get_redis()
        raw = r.get(f"agents:{tenant_id}") if r else None
        if not raw:
            raw = _fallback_store.get(f"agents:{tenant_id}")
        if raw:
            data = json.loads(raw) if isinstance(raw, str) else raw
            if isinstance(data, dict):
                agents = {
                    k: (v.get("status", "active") if isinstance(v, dict) else "active")
                    for k, v in data.items()
                }
                _registry_cache[tenant_id] = (agents, now)
                return agents
    except Exception:
        pass
    _registry_cache[tenant_id] = ({}, now)
    return {}


def _identity_requirement(request, tenant_id: str, agent_key: str) -> Optional[str]:
    """Why this request may not claim agent_key (its identity.require is not
    met), or None. Guarded import: a slim image without the module behaves as
    before rather than 500ing every request."""
    try:
        from core.cert_identity import enforce_requirement
    except ImportError:
        return None
    return enforce_requirement(request, tenant_id, agent_key, "guard_path")


def _request_trust(request, agent_key, tenant_id: str, cert_fingerprint) -> dict:
    """core.cert_identity.request_trust, guarded like _identity_requirement: a
    slim image without the module labels by the self-asserted key alone, and a
    certificate header identifies nobody."""
    try:
        from core.cert_identity import request_trust
    except ImportError:
        return {"agent_key": agent_key, "trust_level": "medium" if agent_key else "low",
                "identity_method": "string_key" if agent_key else "anonymous",
                "verified_by": None}
    return request_trust(request, agent_key, tenant_id=tenant_id,
                         cert_fingerprint=cert_fingerprint)


def invalidate_registry_cache(tenant_id: str) -> None:
    """Drop the cached registry for a tenant (call after registry writes).

    Makes portal toggles (enable/disable agent) take effect immediately in
    this process instead of waiting out _REGISTRY_CACHE_TTL.
    """
    _registry_cache.pop(tenant_id, None)


def _record_shadow_agent(tenant_id: str, agent_key: str, endpoint: str,
                         user_role: str | None):
    """Buffer a shadow agent sighting (non-blocking, in-memory).

    Fires a ``shadow_agent_detected`` webhook on the *first* sighting
    of each unique agent_key so the SOC team gets an immediate alert.
    """
    buf_key = f"{tenant_id}::{agent_key}"
    now = int(time.time())
    first_sighting = False
    with _shadow_lock:
        if buf_key in _shadow_buffer:
            entry = _shadow_buffer[buf_key]
            entry["last_seen"] = now
            entry["call_count"] += 1
            entry["endpoints"].add(endpoint)
            if user_role:
                entry["roles"].add(user_role)
        else:
            first_sighting = True
            _shadow_buffer[buf_key] = {
                "tenant_id": tenant_id,
                "agent_key": agent_key,
                "first_seen": now,
                "last_seen": now,
                "call_count": 1,
                "endpoints": {endpoint},
                "roles": {user_role} if user_role else set(),
            }
    _maybe_flush_shadows()

    # Fire webhook only on first sighting to avoid flooding the SOC
    if first_sighting:
        _dispatch_shadow_webhook(tenant_id, agent_key, endpoint, user_role)


def _dispatch_shadow_webhook(tenant_id: str, agent_key: str,
                              endpoint: str, user_role: str | None):
    """Send shadow_agent_detected webhook asynchronously."""
    try:
        import asyncio
        from core.webhook_dispatcher import dispatch_event
        payload = {
            "agent_key": agent_key,
            "endpoint": endpoint,
            "user_role": user_role or "",
            "severity": "high",
            "message": f"Unregistered agent '{agent_key}' detected making requests. "
                       f"This agent is not in the tenant's agent registry.",
        }
        # Fire-and-forget — get or create an event loop
        try:
            loop = asyncio.get_running_loop()
            loop.create_task(dispatch_event(tenant_id, "shadow_agent_detected", payload))
        except RuntimeError:
            # No running loop (sync context) — skip webhook
            pass
    except Exception:
        pass  # Never block the request for a webhook failure


def _maybe_flush_shadows():
    """Flush the buffer to Redis if enough time has passed."""
    global _shadow_last_flush
    now = time.time()
    if now - _shadow_last_flush < _SHADOW_FLUSH_INTERVAL:
        return
    _shadow_last_flush = now
    threading.Thread(target=_flush_shadows_to_redis, daemon=True).start()


def _flush_shadows_to_redis():
    """Write buffered shadow agent sightings to Redis (runs in background thread)."""
    with _shadow_lock:
        if not _shadow_buffer:
            return
        batch = dict(_shadow_buffer)
        _shadow_buffer.clear()

    try:
        from storage.tenant_store import _get_redis
        r = _get_redis()
        if not r:
            return

        per_tenant: dict[str, list] = {}
        for entry in batch.values():
            tid = entry["tenant_id"]
            per_tenant.setdefault(tid, []).append(entry)

        for tid, entries in per_tenant.items():
            key = f"unregistered:{tid}"
            raw = r.get(key)
            store = json.loads(raw) if raw and isinstance(raw, str) else {}
            if not isinstance(store, dict):
                store = {}
            agents_map = store.get("agents", {})

            for e in entries:
                aid = e["agent_key"]
                if aid in agents_map:
                    existing = agents_map[aid]
                    existing["last_seen"] = e["last_seen"]
                    existing["call_count"] = existing.get("call_count", 0) + e["call_count"]
                    prev_ep = set(existing.get("endpoints", []))
                    existing["endpoints"] = sorted(prev_ep | e["endpoints"])
                    prev_roles = set(existing.get("roles", []))
                    existing["roles"] = sorted(prev_roles | e["roles"])
                else:
                    agents_map[aid] = {
                        "first_seen": e["first_seen"],
                        "last_seen": e["last_seen"],
                        "call_count": e["call_count"],
                        "endpoints": sorted(e["endpoints"]),
                        "roles": sorted(e["roles"]),
                        "source": "middleware_discovery",
                    }

            store["agents"] = agents_map
            r.set(key, json.dumps(store))
    except Exception:
        pass


def _get_cached_tenant(api_key: str) -> tuple[Optional[str], Optional[dict]]:
    """Get tenant data from cache or fetch from Redis if expired."""
    now = time.time()

    # Check cache first
    if api_key in _tenant_cache:
        tenant_id, tenant_config, cache_time = _tenant_cache[api_key]
        if now - cache_time < _CACHE_TTL_SECONDS:
            return tenant_id, tenant_config

    # Cache miss or expired - fetch from Redis
    tenant_id = resolve_tenant_by_api_key(api_key)
    tenant_config = None
    if tenant_id:
        tenant_config = get_tenant(tenant_id)

    # Cache the result
    _tenant_cache[api_key] = (tenant_id, tenant_config, now)

    # Cleanup old entries periodically (simple approach)
    if len(_tenant_cache) > 1000:  # Prevent unbounded growth
        cutoff = now - _CACHE_TTL_SECONDS * 2
        _tenant_cache.clear()  # Simple cleanup - could be more sophisticated

    return tenant_id, tenant_config


class ShieldMiddleware(BaseHTTPMiddleware):
    """Intercepts requests to /v1/shield/* and /v1/tenant/* endpoints.

    1. Resolves agent identity and RBAC role from headers
    2. Resolves tenant from API key (via Redis)
    3. Enforces per-tenant rate limits / quotas
    4. Attaches context to request.state for downstream handlers
    """

    _SKIP_PATHS = {"/health", "/health/ready", "/ping", "/docs", "/redoc", "/openapi.json"}
    _GUARDED_PREFIXES = (
        "/v1/shield",
        "/v1/tenant",
        "/v1/agents",
        "/v1/data-policies",
        # /v1/edge/* resolves its tenant through get_tenant_from_request, which
        # reads request.state.tenant_id -- and only this middleware sets that.
        # Without the prefix the endpoint answered 401 to every caller,
        # including a valid tenant key, so the edge fast-path bundle could not
        # be fetched by the browser extension or the ICAP adapter at all.
        # Enrichment only: it is deliberately NOT in _REQUIRE_TENANT_KEY, so
        # rejection behaviour is unchanged and the route's own dependency
        # remains what refuses an anonymous caller.
        "/v1/edge",
        # The DLP agent's heartbeat resolves its tenant the same way.
        "/v1/devices",
        # AI agent detection's portal and API routes resolve their tenant the
        # same way (docs/specs/agent-impersonation-defense.md, rev 8). Without
        # the prefix they answered 401 to a valid tenant key whenever API-key
        # auth was off. Enrichment only, like /v1/edge: the routes themselves
        # refuse an anonymous caller, and the feed checks its own token.
        "/v1/agent-detection",
    )
    _GUARDED_EXACT = {"/classify", "/classify_output", "/guardrails/input", "/guardrails/output", "/guardrails/file", "/v1/chat/completions",
                      # LiteLLM's Generic Guardrail API: an adapter over the two
                      # routes above, so it needs the same tenant enrichment.
                      "/beta/litellm_basic_guardrail_api"}

    # Routes where a policy scope swaps in a team's merged view of the tenant
    # config (docs/specs/policy-scopes.md). Narrower than everything guarded on
    # purpose: only routes that RUN the input/output pipelines get the merged
    # view. Config, tool and portal routes keep the tenant's own config, so a
    # team's view can never reach a save, and tools/call / cap/mint are
    # untouched. The LiteLLM adapter calls the /guardrails/input handler with
    # this same request, so it is covered by being listed here.
    _POLICY_SCOPE_PATHS = frozenset({
        "/guardrails/input", "/guardrails/output", "/guardrails/file",
        "/classify", "/classify_output",
        "/v1/chat/completions",              # OpenAI-compatible proxy
        "/v1/shield/chat/completions",       # gateway proxy
        "/v1/shield/chat/agent",             # agent chat
        LITELLM_GUARDRAIL_PATH,
    })

    # Paths that must carry a resolvable tenant key when
    # SHIELD_GUARD_REQUIRE_KEY is enforcing.
    #
    # An explicit list, not "everything guarded". This middleware ENRICHES a
    # wide set of paths and rejects on almost none of them, and two of the
    # exemptions are load-bearing rather than oversights:
    #
    #   /v1/shield/cap/verify   unauthenticated BY DESIGN. Tool servers verify
    #                           capabilities on behalf of agents, and the cap
    #                           token is itself the bearer credential. Requiring
    #                           a tenant key here breaks every tool-side
    #                           verification, which is the enforcement point the
    #                           whole capability model rests on.
    #   /v1/shield/ssf/events   carries its own credential
    #                           (SHIELD_SSF_RECEIVER_TOKEN, closed by default,
    #                           constant-time compared).
    #
    # /v1/shield/agent/goal, /agent/budget, /memory/cleanup and /tool/taint are
    # not here either: they always refuse a caller with no credential
    # (core/auth.py stored_state_tenant), and unlike this check they accept an
    # admin identity and a trusted proxy.
    #
    # /v1/shield/cap/mint already refuses without a verified agent token, and
    # /v1/tenant/* already refuses in _require_tenant, so neither needs to be
    # here. Adding a path is a deliberate act; a new route is NOT covered until
    # someone puts it in this set.
    _REQUIRE_TENANT_KEY = {
        "/guardrails/input", "/guardrails/output", "/guardrails/file",
        "/classify", "/classify_output",
        "/v1/shield/tool/check", "/v1/shield/tool/output",
        "/v1/shield/agent/check", "/v1/shield/memory/check", "/v1/shield/tool/confirm",
        "/v1/chat/completions",
        "/beta/litellm_basic_guardrail_api",
    }

    async def dispatch(self, request: Request, call_next) -> Response:
        path = request.url.path

        # A laptop's DLP agent key reaches its bundle, heartbeat and event
        # ingest, nothing else (docs/specs/device-dlp-agent.md §5.2). Decided
        # from the key's prefix alone: no store read, so every other request,
        # the guard path included, pays one string comparison.
        _presented = _extract_api_key(request)
        if _presented and _presented.startswith(DEVICE_KEY_PREFIX) \
                and not _device_path_allowed(request.method, path):
            return JSONResponse(status_code=403, content={
                "error": "device_key_scope",
                "detail": "A device key may only fetch its DLP bundle, send heartbeats, "
                          "renew its CA, post runtime events, ask the coding-agent "
                          "hook routes, check a prompt on /guardrails/input and "
                          "check an upload on /guardrails/file and ask for an "
                          "exception to a block."})

        # Skip enrichment for non-guarded paths
        if path in self._SKIP_PATHS or path.startswith("/v1/admin"):
            return await call_next(request)

        is_guarded = (
            any(path.startswith(p) for p in self._GUARDED_PREFIXES)
            or path in self._GUARDED_EXACT
        )
        if is_guarded:
            # Extract agent key from header or query param
            agent_key = request.headers.get("X-Agent-Key")
            if not agent_key:
                agent_key = request.query_params.get("api_key")

            # Who this request is, and how sure: a certificate verified through
            # the trusted proxy, a verified agent token, or a self-asserted key.
            # "high" only from something a caller cannot send without holding a
            # key (docs/specs/agent-cert-identity.md, task 1).
            cert_fingerprint = request.headers.get("X-Client-Cert-Fingerprint") if CERT_IDENTITY_ENABLED else None
            tenant_id_for_cert = None
            if cert_fingerprint:
                tenant_id_for_cert = getattr(request.state, "tenant_id", None)
                if not tenant_id_for_cert:
                    _api_key = _extract_api_key(request)
                    if _api_key:
                        tenant_id_for_cert, _ = _get_cached_tenant(_api_key)
            trust = _request_trust(request, agent_key, tenant_id_for_cert or "", cert_fingerprint)
            agent_key = trust["agent_key"]
            request.state.trust_level = trust["trust_level"]
            request.state.identity_method = trust["identity_method"]
            request.state.identity_verified_by = trust["verified_by"]

            request.state.agent_key = agent_key

            # Resolve role if agent key is present
            # Shadow-agent attribution rather than authorization, but it goes
            # through the same seam so the source is consistent everywhere.
            # Guarded on purpose. This runs on every request, and an
            # unguarded import of a module absent from a slim image (the admin
            # allowlist) turns a missing file into a 500 on every route,
            # including login. Fall back to the previous behaviour and say so.
            try:
                from core.identity_resolution import resolve_identity
                user_role = resolve_identity(request).user_role or None
            except ImportError:
                logger.warning(
                    "core.identity_resolution unavailable in this image — "
                    "falling back to the raw X-User-Role header. Add it to the "
                    "Dockerfile COPY allowlist."
                )
                user_role = request.headers.get("X-User-Role")
            if agent_key:
                role = enforcer.resolve_role(agent_key)
                request.state.role = role
                request.state.role_name = role.name if role else None
            else:
                request.state.role = None
                request.state.role_name = None

            # Resolve tenant from API key with caching
            # Cleared first so nothing from an earlier request on this context
            # can ever be read as this request's tenant.
            _request_tenant.set(None)
            request.state.tenant_id = None
            request.state.tenant_config = None
            request.state.policy_scope = None
            store_degraded = False
            api_key = _extract_api_key(request)
            if api_key:
                try:
                    tenant_id, tenant_config = _get_cached_tenant(api_key)
                except Exception:
                    # The store is unreachable. A caller who DID present a key
                    # must not be refused for our outage — see the fail-open
                    # decision in the spec.
                    tenant_id, tenant_config = None, None
                    store_degraded = True
                    logger.warning(
                        "tenant lookup failed; guard-path key enforcement "
                        "degraded to fail-open for this request")
                if tenant_id and tenant_config:
                    request.state.tenant_id = tenant_id
                    request.state.tenant_config = tenant_config
                    _request_tenant.set(tenant_id)

                    # A self-serve trial that ended, or that an operator
                    # suspended: its keys stop here. In memory, on the config
                    # already loaded (docs/specs/self-serve-signup.md task 5).
                    _trial_stop = _trial_refusal(tenant_config)
                    if _trial_stop:
                        return JSONResponse(status_code=_trial_stop[0], content=_trial_stop[1])

                    # Shadow agent discovery + enforcement
                    if agent_key:
                        # Check explicit blocklist first (works regardless of registration)
                        blocked_agents = tenant_config.get("blocked_agents", [])
                        if agent_key in blocked_agents:
                            _record_shadow_agent(tenant_id, agent_key, path, user_role)
                            return JSONResponse(
                                status_code=403,
                                content={
                                    "error": "agent_blocked",
                                    "detail": f"Agent '{agent_key}' is explicitly blocked. "
                                              f"Remove it from blocked_agents to allow access.",
                                    "agent_key": agent_key,
                                },
                            )

                        registered = _get_registered_agents(tenant_id)

                        # Registry agents must be explicitly "active" to act —
                        # any other state (disabled, inactive, tampered value)
                        # fails closed. Cached up to _REGISTRY_CACHE_TTL
                        # seconds; registry writes invalidate the cache.
                        _agent_status = registered.get(agent_key)
                        if _agent_status is not None and _agent_status != "active":
                            return JSONResponse(
                                status_code=403,
                                content={
                                    "error": "agent_disabled",
                                    "detail": f"Agent '{agent_key}' is not active "
                                              f"(status: {_agent_status}). Re-enable it "
                                              f"in the Agent Registry to allow access.",
                                    "agent_key": agent_key,
                                    "agent_status": _agent_status,
                                },
                            )

                        # An agent whose registry entry sets identity.require
                        # may only be claimed by a request that proves it: a
                        # proxy-verified certificate and/or a verified agent
                        # token. Default "any" changes nothing.
                        # Spec: docs/specs/agent-cert-identity.md, task 4.
                        _id_fail = _identity_requirement(request, tenant_id, agent_key)
                        if _id_fail:
                            return JSONResponse(
                                status_code=401,
                                content={"error": "identity_required", "detail": _id_fail,
                                         "agent_key": agent_key},
                            )

                        if registered and agent_key not in registered:
                            request.state.shadow_agent = True
                            _record_shadow_agent(
                                tenant_id, agent_key, path, user_role,
                            )
                            # Block ALL unregistered agents if tenant opted in
                            if tenant_config.get("block_unregistered_agents", False):
                                return JSONResponse(
                                    status_code=403,
                                    content={
                                        "error": "unregistered_agent",
                                        "detail": f"Agent '{agent_key}' is not registered. "
                                                  f"Register it in the Agent Registry to allow access.",
                                        "agent_key": agent_key,
                                    },
                                )
                        else:
                            request.state.shadow_agent = False

                    # Policy scopes: the team's view of the policy, picked
                    # from a request header. Before the quota, so a refused
                    # request does not spend it; after the agent checks, so a
                    # refused caller is still recorded.
                    # Identity policy layers (docs/specs/identity-policy-
                    # layers.md): a laptop's call runs the signed-in user's
                    # layered policy instead of header selection. Behind a
                    # server flag and a tenant setting; anything else costs
                    # one string comparison.
                    _identity_done = False
                    if path in identity_guard.PATHS and api_key \
                            and api_key.startswith(DEVICE_KEY_PREFIX) \
                            and identity_scopes.flag_on():
                        _id_res = await identity_guard.resolve(request, tenant_id, tenant_config, api_key)
                        if _id_res is not None:
                            request.state.tenant_config, request.state.policy_scope = _id_res
                            tenant_config = _id_res[0]
                            _identity_done = True
                    if path in self._POLICY_SCOPE_PATHS and not _identity_done:
                        # LiteLLM sends the caller's headers in the body, so a
                        # team header may only be there (spec section 10). The
                        # body is read only for tenants that select by header.
                        forwarded = None
                        if path == LITELLM_GUARDRAIL_PATH \
                                and policy_scopes.selects_by_header(tenant_config) \
                                and policy_scopes.body_headers_enabled():
                            forwarded = await _forwarded_headers(request)
                        _scope_stop = _apply_policy_scope(request, tenant_id, tenant_config, api_key,
                                                          forwarded)
                        if _scope_stop is not None:
                            return _scope_stop

                    # Per-tenant rate limiting based on quota
                    quota = effective_quota(tenant_config.get("quota"))
                    max_per_min = quota["max_requests_per_minute"]
                    max_per_day = quota.get("max_requests_per_day", 100_000)
                    max_tokens = quota.get("max_tokens_per_day", 0)

                    allowed, err = check_and_increment(
                        tenant_id=tenant_id,
                        max_per_minute=max_per_min,
                        max_per_day=max_per_day,
                        max_tokens_per_day=max_tokens,
                    )
                    if not allowed:
                        return JSONResponse(
                            status_code=429,
                            content={"error": err, "tenant_id": tenant_id},
                            headers={"Retry-After": "60"},
                        )

            # ── Guard-path key enforcement ───────────────────────────────
            #
            # Last, deliberately: everything above enriches, and a refusal here
            # must not skip the shadow-agent recording that a blocked caller
            # should still appear in.
            #
            # Cheaper than the status quo in the refusal case - it returns
            # before the guardrail pipeline rather than after 800ms of
            # inference. It adds a dict lookup on the allowed path.
            if path in self._REQUIRE_TENANT_KEY and request.state.tenant_id is None:
                if not store_degraded:
                    refusal = _guard_key_refusal(path, bool(api_key), request)
                    if refusal is not None:
                        return refusal

        response = await call_next(request)
        _scope = getattr(request.state, "policy_scope", None)
        if _scope is not None:
            # On every scoped route, including the chat proxies whose bodies
            # are the model's and can't carry a field of ours.
            response.headers["X-Shield-Policy-Scope"] = _scope.rule
        return response


async def _forwarded_headers(request: Request) -> Optional[dict]:
    """LiteLLM's ``request_headers`` from the body, or None.

    Starlette keeps the body it read here and hands it to the route, which
    parses it itself; a body that isn't a JSON object reads as no headers and
    the route returns its own 400.
    """
    try:
        body = json.loads(await request.body() or b"null")
    except Exception:       # noqa: BLE001
        return None
    headers = body.get("request_headers") if isinstance(body, dict) else None
    return headers if isinstance(headers, dict) else None


def _apply_policy_scope(request: Request, tenant_id: str, tenant_config: dict,
                        api_key: Optional[str],
                        forwarded: Optional[dict] = None) -> Optional[JSONResponse]:
    """Swap ``request.state.tenant_config`` for the team's merged view.

    Costs one dict lookup for a tenant without policy scopes. With scopes, the
    selection and merge are memoized per cached config object, so a known
    header value is a couple more lookups (spec section 2). Selection errors
    resolve to the global policy inside ``resolve``; this never raises.

    Returns a 403 when the tenant requires the header and it is missing, or
    when a key bound to some teams claims another. The body names the header
    or the normalized value, never a rule's policy.

    ``forwarded`` is the headers a gateway put in the body (LiteLLM route
    only); a real header still wins over it.
    """
    from storage.tenant_store import _KEY_PREFIX_LEN
    resolution = policy_scopes.resolve(
        tenant_config, policy_scopes.with_forwarded_headers(request.headers.getlist, forwarded),
        key_prefix=api_key[:_KEY_PREFIX_LEN] if api_key else None)
    decision = resolution.decision
    if decision is None:
        return None
    if not decision.degraded:
        # Discovery: every value seen, refused ones included, so an admin can
        # write rules for values they didn't know in advance. In-process; a
        # background thread flushes it.
        from storage.policy_scopes_store import record_seen
        record_seen(tenant_id, decision.value, decision.header)
    if decision.outcome == policy_scopes.REJECT_MISSING:
        headers = policy_scopes.selector_headers(tenant_config)
        return JSONResponse(status_code=403, content={
            "error": "policy_scope_required",
            "detail": "This tenant requires a team header on guarded requests: "
                      + ", ".join(headers) + ".",
            "headers": headers})
    if decision.outcome == policy_scopes.REJECT_BINDING:
        return JSONResponse(status_code=403, content={
            "error": "policy_scope_not_allowed",
            "detail": f"This API key may not use policy scope '{decision.value}'.",
            "value": decision.value})
    request.state.tenant_config = resolution.config
    request.state.policy_scope = decision
    return None


GUARD_KEY_OFF, GUARD_KEY_WARN, GUARD_KEY_ENFORCE = "off", "warn", "enforce"
_GUARD_KEY_MODES = (GUARD_KEY_OFF, GUARD_KEY_WARN, GUARD_KEY_ENFORCE)


def guard_key_mode() -> str:
    """off | warn | enforce - default off.

    Same ladder as SHIELD_REGISTRY_WRITE_SCOPE, and for the same reason: the
    rung that matters is `warn`. Anonymous guard traffic may exist today in a
    demo, an example or an internal script, and going straight to enforce would
    break it silently and get blamed on the guardrails rather than on the
    missing key. warn records who would break while breaking nobody.

    An unrecognised value reads as `off` - a typo must not silently start
    refusing production traffic.
    """
    v = os.environ.get("SHIELD_GUARD_REQUIRE_KEY", GUARD_KEY_OFF).strip().lower()
    return v if v in _GUARD_KEY_MODES else GUARD_KEY_OFF


def _guard_key_refusal(path: str, key_presented: bool, request: Request):
    """A 401 for an unauthenticated guard call, or None to allow it through.

    Two distinct errors because they lead to different fixes: "you sent
    nothing" is a wiring problem, "you sent something wrong" is a credential
    problem, and an integrator staring at a single generic 401 cannot tell
    which. Neither body names a tenant - a refusal must not become an oracle
    for which keys exist.
    """
    mode = guard_key_mode()
    if mode == GUARD_KEY_OFF:
        return None

    client = getattr(getattr(request, "client", None), "host", "") or "unknown"
    if mode == GUARD_KEY_WARN:
        # The whole point of this rung: say who would break, break nobody.
        logger.warning(
            "guard-path call without a resolvable tenant key: path=%s "
            "key_presented=%s client=%s - would be refused under "
            "SHIELD_GUARD_REQUIRE_KEY=enforce", path, key_presented, client)
        return None

    if key_presented:
        return JSONResponse(
            status_code=401,
            content={"error": "invalid_tenant_key",
                     "detail": "The API key presented does not identify a tenant."},
        )
    return JSONResponse(
        status_code=401,
        content={"error": "missing_tenant_key",
                 "detail": "This endpoint requires a tenant API key in X-API-Key."},
    )


def _extract_api_key(request: Request) -> str | None:
    """Extract tenant API key from request headers.

    Priority order (prefers X-API-Key to avoid collision with upstream
    proxies like RunPod which also use Authorization: Bearer):
      1. X-API-Key header
      2. X-Tenant-Key header
      3. Authorization: Bearer <key>
    """
    api_key = request.headers.get("X-API-Key")
    if api_key:
        return api_key.strip()
    tenant_key = request.headers.get("X-Tenant-Key")
    if tenant_key:
        return tenant_key.strip()
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header[7:].strip()
    return None
