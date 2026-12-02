"""FastAPI middleware that records all inbound/outbound traffic to telemetry."""

import asyncio
import json
import time
import uuid
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response, StreamingResponse

from storage import clickhouse_sink, telemetry_context
from core.telemetry import (
    record_event,
    build_request_event,
    build_response_event,
    build_guardrail_event,
    build_tool_execution_event,
    emit_span,
)


async def _record_request_async(
    trace_id: str, endpoint: str, method: str, agent_key: str, tenant_id: str,
    session_id: str, role_name: str, source_ip: str, user_agent: str,
    input_text: str, body: dict, headers: dict
):
    """Record request telemetry asynchronously."""
    try:
        record_event(build_request_event(
            trace_id=trace_id,
            endpoint=endpoint,
            method=method,
            agent_key=agent_key,
            tenant_id=tenant_id,
            session_id=session_id,
            role_name=role_name,
            source_ip=source_ip,
            user_agent=user_agent,
            input_text=input_text,
            body=body,
            headers=headers,
        ))
    except Exception:
        # Don't let telemetry errors affect the main request
        pass


async def _process_response_telemetry_async(
    trace_id: str, endpoint: str, status_code: int, latency_ms: float,
    response_dict: dict, agent_key: str, tenant_id: str, session_id: str,
    role_name: str, source_ip: str, input_text: str, body_dict: dict
):
    """Process response telemetry asynchronously."""
    try:
        rd = response_dict or {}
        bd = body_dict or {}
        guardrail_results = rd.get("guardrail_results", [])

        # Extract conversation history and prompt chain for SIEM
        conversation_history = None
        prompt_chain = None

        # Get conversation history from request body
        if "conversation_history" in bd:
            conversation_history = bd["conversation_history"]
        elif "messages" in bd and isinstance(bd["messages"], list):
            # Build conversation history from messages (exclude system messages)
            conversation_history = [
                msg for msg in bd["messages"]
                if isinstance(msg, dict) and msg.get("role") in ("user", "assistant")
            ]

        # Build prompt chain (full message sequence including system messages)
        if "messages" in bd and isinstance(bd["messages"], list):
            prompt_chain = bd["messages"]

        # Extract blocked guardrails and attack type
        blocked_guardrails = []
        attack_type = ""
        for gr in guardrail_results:
            if not gr.get("passed") and gr.get("action") == "block":
                blocked_guardrails.append(gr.get("guardrail", ""))
                # Extract attack_type from adversarial detection details
                details = gr.get("details") or {}
                if details.get("attack_type") and details["attack_type"] != "none":
                    attack_type = details["attack_type"]

        # Record individual guardrail events (one per guardrail for SIEM alerting)
        for gr in guardrail_results:
            record_event(build_guardrail_event(
                trace_id=trace_id,
                guardrail_name=gr.get("guardrail", "unknown"),
                passed=gr.get("passed", True),
                action=gr.get("action", "pass"),
                message=gr.get("message", ""),
                latency_ms=gr.get("latency_ms", 0),
                details=gr.get("details"),
                agent_key=agent_key,
                tenant_id=tenant_id,
                source_ip=source_ip,
                input_text=input_text if not gr.get("passed") else "",
            ))

        # Record response event
        record_event(build_response_event(
            trace_id=trace_id,
            endpoint=endpoint,
            status_code=status_code,
            latency_ms=latency_ms,
            action=rd.get("action", ""),
            safe=rd.get("safe") if "safe" in rd else rd.get("allowed"),
            agent_key=agent_key,
            tenant_id=tenant_id,
            session_id=session_id,
            role_name=role_name,
            source_ip=source_ip,
            input_text=input_text,
            conversation_history=conversation_history,
            prompt_chain=prompt_chain,
            attack_type=attack_type,
            blocked_guardrails=blocked_guardrails,
            guardrail_results=guardrail_results,
            body=response_dict,
        ))
    except Exception:
        # Don't let telemetry errors affect the main request
        pass


# Request path prefix -> envelope `source` for ClickHouse rows.
_SOURCES = (("/v1/shield/hooks", "coding_agent_hook"), ("/v1/shield/mcp", "mcp_gateway"),
            ("/mcp", "mcp_gateway"), ("/a2a", "a2a"), ("/v1/shield/chat/agent", "chat_proxy"),
            ("/v1/shield/chat/completions", "llm_gateway"), ("/v1/chat/completions", "llm_gateway"),
            ("/v1/shield/runtime", "runtime"), ("/v1/agent", "agent_auth"))


#: Text fields of a guardrail result that say what it is and what it did.
_RESULT_KEEP = ("guardrail", "action", "verdict", "category", "status")
#: The text fields a request body may carry its prompt in (see _dispatch).
_TEXT_FIELDS = ("message", "input_text", "output", "chain_of_thought", "memory_value",
                "tool_output")


def _device_capture(request: Request):
    """'hash', 'excerpt' or 'full' for a laptop's device-key call (docs/specs/
    device-remote-model.md section 3, device-full-prompt-capture.md), None for
    everyone else. The agent sends X-Shield-Capture: excerpt or full only when
    its tenant turned that on. A prefix test and a header read, no I/O."""
    try:
        from core.auth import _extract_api_key
        from storage.tenant_store import DEVICE_KEY_PREFIX
        if not (_extract_api_key(request) or "").startswith(DEVICE_KEY_PREFIX):
            return None
    except Exception:
        return None
    capture = (request.headers.get("x-shield-capture") or "").strip().lower()
    return capture if capture in ("excerpt", "full") else "hash"


def _scrub_for_device(mode: str, input_text: str, body: dict, response: dict = None):
    """What telemetry may keep of a device's prompt: all of it (up to 8,000
    characters) with the full prompt on, the first 200 with excerpts on, else
    nothing but the SHA-256 and length. Guardrail messages (a model can quote
    the prompt) go too, unless the tenant keeps text."""
    import hashlib
    keep = {"full": 8000, "excerpt": 200}.get(mode, 0)
    body_in = body
    body = dict(body or {})
    for f in _TEXT_FIELDS:
        v = body.get(f)
        if isinstance(v, str) and v:
            body[f] = v[:keep]
            body[f + "_sha256"] = hashlib.sha256(v.encode("utf-8", "replace")).hexdigest()
            body[f + "_len"] = len(v)
    if response is not None and mode not in ("excerpt", "full"):
        texts = [v for f in _TEXT_FIELDS for v in [(body_in or {}).get(f)]
                 if isinstance(v, str) and v]
        if input_text:
            texts.append(input_text)

        def quotes(v) -> bool:
            return isinstance(v, str) and any(
                t in v or (len(t) >= 20 and t[:20] in v) for t in texts)

        response = {k: ("" if quotes(v) else v) for k, v in response.items()}
        # Guardrail results keep what they are and what they did, not what they
        # said: a model's explanation can quote the prompt.
        response["guardrail_results"] = [
            {k: v for k, v in g.items() if not isinstance(v, str) or k in _RESULT_KEEP}
            if isinstance(g, dict) else g
            for g in (response.get("guardrail_results") or [])]
    return (input_text or "")[:keep], body, response


def _bind_telemetry_context(request: Request):
    """Only with ClickHouse configured: one ContextVar set so rows written during
    this request (decisions, audit) carry its trace, span, user and device.
    Returns a token to reset, or None. docs/specs/clickhouse-telemetry.md"""
    if not clickhouse_sink.write_enabled():
        return None
    path = request.url.path
    source = next((s for prefix, s in _SOURCES if path.startswith(prefix)), "guardrail_api")
    tp = telemetry_context.parse_traceparent(request.headers.get("traceparent"))
    return telemetry_context.bind(
        state=request.state, span_id=uuid.uuid4().hex[:16],
        traceparent=tp if tp[0] else None, source=source,
        environment=telemetry_context.environment(request.headers.get("x-shield-environment")),
        user_id=telemetry_context.clean(request.headers.get("x-shield-user")),
        device_id=telemetry_context.clean(request.headers.get("x-device-id")),
        agent_instance_id=telemetry_context.clean(request.headers.get("x-agent-instance-id")),
    )


class TelemetryMiddleware(BaseHTTPMiddleware):
    """Capture every request and response as telemetry events."""

    _SKIP_PATHS = {"/health", "/health/ready", "/ping", "/docs", "/redoc", "/openapi.json"}

    async def dispatch(self, request: Request, call_next):
        if request.url.path in self._SKIP_PATHS:
            return await call_next(request)
        token = _bind_telemetry_context(request)
        try:
            return await self._dispatch(request, call_next)
        finally:
            if token is not None:
                telemetry_context.reset(token)

    async def _dispatch(self, request: Request, call_next):

        trace_id = request.headers.get("x-trace-id", uuid.uuid4().hex[:16])
        start = time.perf_counter()
        start_ns = time.time_ns()

        # Extract client info
        source_ip = request.client.host if request.client else ""
        user_agent = request.headers.get("user-agent", "")

        # Efficiently parse request body once. Multipart uploads (file
        # screening) are skipped entirely: buffering a 10MB attachment here
        # would double its memory footprint and json.loads can never succeed
        # on multipart bytes anyway.
        body_dict = None
        input_text = ""
        is_multipart = "multipart/form-data" in request.headers.get("content-type", "")
        try:
            body_bytes = b"" if is_multipart else await request.body()
            if body_bytes:
                parsed = json.loads(body_bytes)
                # A JSON array or scalar body carries none of these fields. It
                # used to crash the middleware (500) on every endpoint; the
                # route itself now answers it (typically 422).
                body_dict = parsed if isinstance(parsed, dict) else {}
                # Extract input text efficiently in one pass
                bd = body_dict
                input_text = (
                    bd.get("message", "")
                    or bd.get("input_text", "")
                    or bd.get("output", "")
                    or bd.get("chain_of_thought", "")
                    or bd.get("memory_value", "")
                    or bd.get("tool_output", "")
                    or ""
                )
                # For chat completions, get last user message
                if not input_text and "messages" in bd:
                    msgs = bd["messages"]
                    if isinstance(msgs, list):
                        for m in reversed(msgs):
                            if isinstance(m, dict) and m.get("role") == "user":
                                input_text = m.get("content", "")
                                break
        except (json.JSONDecodeError, UnicodeDecodeError):
            body_dict = {}

        _device_mode = _device_capture(request)
        _device_raw = input_text          # only to spot it in the response copy below
        if _device_mode:
            input_text, body_dict, _ = _scrub_for_device(_device_mode, input_text, body_dict)
        bd = body_dict or {}
        agent_key = request.headers.get("x-agent-key", "") or bd.get("agent_key", "")
        session_id = bd.get("session_id", "")
        telemetry_context.annotate(agent_id=agent_key, session_id=session_id)

        # Get role and tenant_id from request state (set by ShieldMiddleware)
        role_name = getattr(request.state, "role_name", "") or ""
        tenant_id = getattr(request.state, "tenant_id", "") or ""

        # Record inbound request asynchronously (non-blocking)
        asyncio.create_task(
            _record_request_async(
                trace_id, request.url.path, request.method, agent_key, tenant_id,
                session_id, role_name, source_ip, user_agent, input_text,
                body_dict, dict(request.headers)
            )
        )

        # Execute the request
        response = await call_next(request)
        latency_ms = (time.perf_counter() - start) * 1000

        content_type = response.headers.get("content-type", "")
        is_streaming = (
            isinstance(response, StreamingResponse)
            or content_type.startswith("text/event-stream")
        )

        if is_streaming:
            asyncio.create_task(
                _process_response_telemetry_async(
                    trace_id, request.url.path, response.status_code, latency_ms,
                    {"action": "stream"}, agent_key, tenant_id, session_id, role_name,
                    source_ip, input_text, body_dict
                )
            )
            response.headers["x-trace-id"] = trace_id
            response.headers["x-latency-ms"] = str(round(latency_ms, 2))
            _rid = getattr(request.state, "run_id", "") if hasattr(request, "state") else ""
            if _rid:
                response.headers["X-Shield-Run-Id"] = _rid
                _sc = getattr(response, "status_code", 200)
                emit_span(
                    run_id=_rid, name=request.url.path,
                    start_ns=start_ns, end_ns=time.time_ns(),
                    status="ERROR" if _sc >= 400 else "OK",
                    attributes={"http.route": request.url.path, "http.status_code": _sc,
                                "agent.key": agent_key, "tenant.id": tenant_id,
                                "session.id": session_id, "latency_ms": round(latency_ms, 2),
                                "streaming": True},
                    traceparent=request.headers.get("traceparent"),
                    span_id=telemetry_context.current().get("span_id"),
                )
            return response

        # Efficiently read and parse response body
        response_body = b""
        response_dict = None
        try:
            async for chunk in response.body_iterator:
                response_body += chunk if isinstance(chunk, bytes) else chunk.encode()
            if response_body:
                response_dict = json.loads(response_body)
        except (json.JSONDecodeError, UnicodeDecodeError):
            response_dict = {}

        # Process telemetry asynchronously to not block response
        _telemetry_response = response_dict
        if _device_mode and isinstance(response_dict, dict):
            _, _, _telemetry_response = _scrub_for_device(_device_mode, _device_raw, {},
                                                          response_dict)
        asyncio.create_task(
            _process_response_telemetry_async(
                trace_id, request.url.path, response.status_code, latency_ms,
                _telemetry_response, agent_key, tenant_id, session_id, role_name,
                source_ip, input_text, body_dict
            )
        )

        # Add trace headers to response efficiently
        response.headers["x-trace-id"] = trace_id
        response.headers["x-latency-ms"] = str(round(latency_ms, 2))
        _rid = getattr(request.state, "run_id", "") if hasattr(request, "state") else ""
        if _rid:
            response.headers["X-Shield-Run-Id"] = _rid
            emit_span(
                run_id=_rid, name=request.url.path,
                start_ns=start_ns, end_ns=time.time_ns(),
                status="ERROR" if response.status_code >= 400 else "OK",
                attributes={"http.route": request.url.path,
                            "http.status_code": response.status_code,
                            "agent.key": agent_key, "tenant.id": tenant_id,
                            "session.id": session_id, "latency_ms": round(latency_ms, 2)},
                traceparent=request.headers.get("traceparent"),
                span_id=telemetry_context.current().get("span_id"),
            )

        # Return response with updated body
        return Response(
            content=response_body,
            status_code=response.status_code,
            headers=response.headers,
            media_type=response.media_type,
        )
