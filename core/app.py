import os
import hmac
import logging

import httpx
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from config.schema import load_config
from core.auth import AuthMiddleware
from core.middleware import ShieldMiddleware
from core.agent_identity_middleware import AgentIdentityMiddleware
from core.telemetry_middleware import TelemetryMiddleware

try:
    from core.security_headers import (
        HTTPSRedirectMiddleware,
        SecurityHeadersMiddleware,
    )
except ImportError:
    HTTPSRedirectMiddleware = None
    SecurityHeadersMiddleware = None
from api.routes_health import router as health_router
from api.routes_classify import router as classify_router
from api.routes_gateway import router as gateway_router
from api.routes_openai_compat import (
    router as openai_compat_router,
    OPENAI_COMPAT_ENABLED,
)
from api.routes_config import router as config_router
from api.routes_audit import router as audit_router
from api.routes_guardrail_metrics import router as guardrail_metrics_router
from api.routes_mcp import router as mcp_router
from api.routes_action import router as action_router
from api.routes_topic import router as topic_router
from api.routes_classify_output import router as classify_output_router
from api.routes_litellm_guardrail import router as litellm_guardrail_router
from api.routes_tool import router as tool_router
from api.routes_memory import router as memory_router
from api.routes_agent import router as agent_router
from api.routes_tenant import router as tenant_router, global_router as tenant_audit_router
from api.routes_tenant_self import router as tenant_self_router
from api.routes_policy_scopes import (
    tenant_router as policy_scopes_router, admin_router as admin_policy_scopes_router)
from api.routes_agentic_control_plane import router as tenant_agentic_router
from api.routes_flow_control import router as flow_control_router
from api.routes_runtime_policy import router as runtime_profiles_router, edge_router as runtime_bundle_router
from api.routes_embodied import router as embodied_profiles_router, edge_router as embodied_bundle_router
from api.routes_embodied_check import router as embodied_check_router
from api.routes_device_dlp import router as device_dlp_router, edge_router as device_dlp_bundle_router
from api.routes_ai_reply_settings import router as ai_reply_settings_router
from api.routes_conversation_memory_settings import router as conversation_memory_settings_router
from api.routes_copy_controls import router as copy_controls_router, edge_router as extension_settings_router
from api.routes_copy_controls import download_router as download_controls_router
from api.routes_dlp_rules import router as dlp_rules_router
from api.routes_policy_history import router as policy_history_router
from api.routes_exceptions import router as exceptions_router
from api.routes_exception_review import tenant_router as exceptions_tenant_router
from api.routes_hooks_portal import router as hooks_portal_router
from api.routes_devices import router as device_agent_router, tenant_router as devices_router
from api.routes_directory import router as directory_router
from api.routes_agent_cert_identity import router as agent_cert_identity_router
from api.routes_runtime import router as runtime_events_router
from api.routes_hooks import router as agent_hooks_router
from api.routes_custom_policies import router as custom_policies_router
from api.routes_policy_templates import router as policy_templates_router
from api.routes_policy import router as policy_router
from api.routes_agent_policy import router as agent_policy_router
from api.routes_data_policies import router as data_policies_router
from api.routes_agents_registry import router as agents_registry_router
from api.routes_governance import router as governance_router
from api.routes_edge import router as edge_router
from api.routes_rbac_test import router as rbac_test_router
from api.routes_agent_chat import router as agent_chat_router
from api.routes_killswitch import router as killswitch_router
from api.routes_discovery_ingest import router as discovery_ingest_router
from api.routes_decisions import router as decisions_router
from api.routes_webhooks import router as webhooks_router
from api.routes_agent_identity import router as agent_identity_router
from api.routes_agent_auth import router as agent_auth_router, tenant_router as agent_auth_tenant_router
from api.routes_mcp_server import router as mcp_server_router
from api.routes_mcp_gateway import router as mcp_gateway_config_router
from api.routes_mcp_gateway_server import router as mcp_gateway_server_router
from api.routes_mcp_gateway_server import wellknown_router as mcp_gateway_wellknown_router
from api.routes_openapi_mcp import router as openapi_mcp_router
from api.routes_ssf import router as ssf_router
from api.routes_oauth import router as oauth_router
from api.routes_oauth_registration import router as oauth_registration_router
from api.routes_oidc_admin import router as oidc_admin_router
from api.routes_a2a import router as a2a_router
from storage.audit_log import audit_logger

# Conditional SaaS imports - only load if saas module exists
try:
    from saas.api.routes_teams import router as saas_teams_router
    from saas.api.routes_chat import router as saas_chat_router
    SAAS_AVAILABLE = True
except ImportError:
    SAAS_AVAILABLE = False
    saas_teams_router = None
    saas_chat_router = None


def create_app() -> FastAPI:
    """Create and configure the FastAPI application."""
    # Load configuration (sets module-level singleton in config.schema)
    load_config()

    app = FastAPI(title="LLM Shield")
    # ClickHouse telemetry reads: store down -> 503, bad query -> 400 (no silent fallback).
    from storage.telemetry_queries import register_error_handlers
    register_error_handlers(app)

    # Middleware order: Starlette runs them bottom-to-top,
    # so Auth is added last but runs first.
    if SecurityHeadersMiddleware is not None:
        app.add_middleware(SecurityHeadersMiddleware)  # runs last (sets response headers)
    app.add_middleware(TelemetryMiddleware)  # captures response telemetry
    app.add_middleware(ShieldMiddleware)
    app.add_middleware(AgentIdentityMiddleware)  # populates request.state.identity from X-Agent-Token

    # Optional middleware for workload identity (on-prem friendly)
    from core.mtls_middleware import MTLSMiddleware
    from core.oauth.spiffe_middleware import SPIFFEMiddleware
    app.add_middleware(SPIFFEMiddleware)     # populates request.state.spiffe_identity
    app.add_middleware(MTLSMiddleware)       # populates request.state.mtls_identity

    app.add_middleware(AuthMiddleware)       # runs first

    # Added last → outermost → runs first on the request path: redirect
    # insecure HTTP→HTTPS before any auth/processing. Gated by FORCE_HTTPS.
    if HTTPSRedirectMiddleware is not None:
        app.add_middleware(HTTPSRedirectMiddleware)

    # Include routers
    app.include_router(health_router)
    app.include_router(classify_router)
    app.include_router(classify_output_router)
    app.include_router(litellm_guardrail_router)
    app.include_router(gateway_router)
    app.include_router(config_router)
    app.include_router(audit_router)
    # Guardrail effectiveness metrics — also mounted on the admin plane. The data
    # plane (this app) must serve it too, else portal/CLI metrics calls against
    # the data-plane host 404 (QA tel-004). Read-only, off the guard path.
    app.include_router(guardrail_metrics_router)
    # ClickHouse telemetry status (operator, /v1/admin/*), on both planes.
    from api.routes_telemetry_admin import router as telemetry_admin_router
    app.include_router(telemetry_admin_router)
    app.include_router(mcp_router)
    app.include_router(action_router)
    app.include_router(tool_router)
    app.include_router(memory_router)
    app.include_router(agent_router)
    app.include_router(topic_router)
    app.include_router(tenant_router)
    app.include_router(tenant_audit_router)
    app.include_router(tenant_self_router)
    app.include_router(policy_scopes_router)        # /v1/tenant/me/policy-scopes
    app.include_router(admin_policy_scopes_router)  # /v1/admin/tenants/{id}/policy-scopes
    app.include_router(tenant_agentic_router)
    app.include_router(flow_control_router)
    app.include_router(runtime_profiles_router)
    app.include_router(runtime_bundle_router)
    app.include_router(embodied_profiles_router)
    app.include_router(embodied_bundle_router)
    app.include_router(embodied_check_router)   # data plane only
    app.include_router(device_dlp_router)
    app.include_router(ai_reply_settings_router)
    app.include_router(conversation_memory_settings_router)
    app.include_router(copy_controls_router)
    app.include_router(dlp_rules_router)
    app.include_router(extension_settings_router)   # data plane only
    app.include_router(download_controls_router)
    app.include_router(policy_history_router)
    app.include_router(exceptions_router)          # ask and poll: data plane only
    app.include_router(exceptions_tenant_router)   # /v1/tenant/me/exceptions
    app.include_router(hooks_portal_router)        # /v1/tenant/me/hooks/claude-code
    app.include_router(device_dlp_bundle_router)   # data plane only: laptops poll it
    app.include_router(device_agent_router)        # data plane only: enroll, heartbeat
    app.include_router(devices_router)
    app.include_router(directory_router)             # /v1/tenant/me/directory/*
    app.include_router(agent_cert_identity_router)   # /v1/tenant/me/agent-identity/*
    app.include_router(runtime_events_router)
    app.include_router(agent_hooks_router)       # coding-agent hooks: data plane only
    app.include_router(custom_policies_router)
    app.include_router(policy_templates_router)
    app.include_router(policy_router)
    app.include_router(agent_policy_router)
    app.include_router(data_policies_router)
    app.include_router(agents_registry_router)
    app.include_router(governance_router)
    app.include_router(edge_router)
    app.include_router(rbac_test_router)
    app.include_router(agent_chat_router)
    app.include_router(killswitch_router)
    app.include_router(discovery_ingest_router)   # /v1/shield/discovery/* (AI inventory ingest)
    app.include_router(decisions_router)
    app.include_router(webhooks_router)
    app.include_router(agent_identity_router)
    app.include_router(agent_auth_router)
    app.include_router(agent_auth_tenant_router)
    app.include_router(mcp_server_router)
    # MCP gateway: front unmodified upstream MCP servers (config API + JSON-RPC server)
    app.include_router(mcp_gateway_config_router)
    app.include_router(mcp_gateway_server_router)
    app.include_router(mcp_gateway_wellknown_router)   # per-route RFC 9728 metadata
    app.include_router(openapi_mcp_router)
    app.include_router(ssf_router)
    app.include_router(oauth_router)
    app.include_router(oauth_registration_router)
    app.include_router(oidc_admin_router)
    app.include_router(a2a_router)

    # OpenAI-compatible drop-in proxy (POST /v1/chat/completions). Additive;
    # off by default only when SHIELD_OPENAI_COMPAT_ENABLED is set to 0/false.
    if OPENAI_COMPAT_ENABLED:
        app.include_router(openai_compat_router)

    # Include SaaS routes only if available
    if SAAS_AVAILABLE:
        app.include_router(saas_teams_router)
        app.include_router(saas_chat_router)
        logging.info("✅ SaaS features enabled - Small teams endpoints available")
    else:
        logging.info("ℹ️  SaaS features disabled - Enterprise-only mode")

    # Serve playground
    _static_dir = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "static"
    )

    @app.get("/playground")
    async def playground():
        return FileResponse(os.path.join(_static_dir, "playground.html"))

    @app.get("/admin")
    async def admin_portal(request: Request):
        admin_key = os.environ.get("SHIELD_ADMIN_KEY", "")
        if not admin_key:
            raise HTTPException(
                status_code=500,
                detail="SHIELD_ADMIN_KEY not configured — admin endpoints disabled",
            )
        provided = request.headers.get("X-Admin-Key", "").strip()
        if not provided:
            raise HTTPException(
                status_code=401,
                detail="Missing admin key. Use X-Admin-Key header for /admin.",
            )
        if not hmac.compare_digest(provided, admin_key):
            raise HTTPException(status_code=403, detail="Invalid admin key")
        return FileResponse(os.path.join(_static_dir, "admin.html"))

    @app.get("/tenant")
    async def tenant_portal():
        return FileResponse(os.path.join(_static_dir, "tenant.html"))

    @app.get("/telemetry")
    async def telemetry_portal():
        return FileResponse(os.path.join(_static_dir, "telemetry.html"))

    # ── hCaptcha ──────────────────────────────────────────────
    @app.get("/captcha-config")
    async def captcha_config():
        site_key = os.environ.get("HCAPTCHA_SITE_KEY", "")
        return {"enabled": bool(site_key), "site_key": site_key}

    @app.post("/verify-captcha")
    async def verify_captcha(request: Request):
        body = await request.json()
        token = body.get("token", "")
        secret = os.environ.get("HCAPTCHA_SECRET_KEY", "")
        if not secret:
            return {"success": True}  # captcha not configured, skip
        if not token:
            return JSONResponse({"success": False, "error": "Missing captcha token"}, status_code=400)
        async with httpx.AsyncClient() as client:
            resp = await client.post(
                "https://api.hcaptcha.com/siteverify",
                data={"secret": secret, "response": token},
            )
            result = resp.json()
        if result.get("success"):
            return {"success": True}
        return JSONResponse({"success": False, "error": "Captcha verification failed"}, status_code=403)

    app.mount("/static", StaticFiles(directory=_static_dir), name="static")

    @app.on_event("startup")
    async def startup_event():
        # M1: refuse to start with >1 worker and no shared Redis store —
        # nonces/rate-limits/revocation would be per-worker, breaking
        # security guarantees. Override with SHIELD_ALLOW_INMEMORY_MULTIWORKER=1.
        try:
            from core.agent_auth_safety import verify_storage_is_multiworker_safe
            verify_storage_is_multiworker_safe()
        except Exception as e:
            # Re-raise to actually refuse the boot.
            raise
        # A delegation depth limit set without parent proof bounds nothing:
        # the depth is derived from a caller-asserted parent. Say so at boot
        # rather than let an operator believe they have a control they do not.
        # M2: drain the durable audit outbox in the background (opt-out via
        # SHIELD_AUDIT_OUTBOX_WORKER=off). Decisions are written to the outbox on
        # the guard path; this ships them to the tamper-evident chain with retry.
        try:
            from storage.audit_outbox import start_worker
            start_worker()
        except Exception:
            pass
        # Unknown AI discovery's classifier (docs/specs/unknown-ai-sites.md):
        # a daemon thread, once per process, nothing unless a tenant turned it on.
        try:
            from core.discovery.classify import start_worker as _start_unknown_ai
            _start_unknown_ai()
        except Exception:
            pass
        try:
            from core.agent_tokens import warn_if_depth_limit_is_unenforceable
            warn_if_depth_limit_is_unenforceable()
        except Exception:
            pass
        try:
            from core.agent_tokens import warn_if_allow_unbound_is_inert
            warn_if_allow_unbound_is_inert()
        except Exception:
            pass
        # Audit logging now uses Redis — no init needed
        # Initialize telemetry (ES, Splunk, OTLP, file)
        import asyncio
        from core.telemetry import init_telemetry, flush_loop
        import config.schema as _cfg
        init_telemetry(_cfg.config.telemetry if _cfg.config else None)
        asyncio.create_task(flush_loop())
        # LLM backend (vLLM or LiteLLM) is started by the container entrypoint
        # as a separate process; the Shield app only talks to it over HTTP.
        # Cloud model backends (Azure, Bedrock, Google) are checked here: a missing endpoint,
        # model or key fails the container now, not every guardrail call later.
        from core.llm_backend import backend_config_errors, describe_backend
        _model_errors = backend_config_errors()
        if _model_errors:
            raise RuntimeError("model backend is not configured: " + "; ".join(_model_errors))
        print(describe_backend())

    @app.on_event("shutdown")
    async def shutdown_event():
        from core.telemetry import shutdown_telemetry
        from core.llm_backend import _close_shared_clients
        await shutdown_telemetry()
        await _close_shared_clients()

    return app
