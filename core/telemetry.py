"""OpenTelemetry-based telemetry — traces and logs to any SIEM backend.

Supports: Elasticsearch, Splunk HEC, OTLP (Datadog/Grafana/Jaeger), local JSON file.
Configure via telemetry section in config/default.yaml.
"""

import asyncio
import json
import logging
import os
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger("votal.telemetry")

# ---------------------------------------------------------------------------
# Event buffer — batches events for efficient shipping
# ---------------------------------------------------------------------------

_buffer: deque[dict] = deque(maxlen=10000)
_flush_lock = asyncio.Lock() if asyncio.get_event_loop_policy() else None


def record_event(event: dict):
    """Add a telemetry event to the buffer. Non-blocking."""
    event.setdefault("@timestamp", datetime.now(timezone.utc).isoformat())
    event.setdefault("service.name", "votal-shield")
    _buffer.append(event)


# ---------------------------------------------------------------------------
# Output format, applied ONLY in the off-thread export path (nothing on the
# guard path). Set by init_telemetry from VOTAL_TELEMETRY_FORMAT or the
# telemetry config's `format`:
#
#   both   (default) every existing `event.*` / `votal.*` field exactly as
#          before, PLUS the Microsoft ASIM fields (EventResult, DvcAction, ...).
#          Existing dashboards keep working; Sentinel ASIM content and Sigma
#          rules can read the ASIM fields.
#   asim   ASIM fields only (drop the old fields once dashboards have moved).
#   native exactly the pre-ASIM records.
# ---------------------------------------------------------------------------

TELEMETRY_FORMATS = ("both", "asim", "native")
_DEFAULT_TELEMETRY_FORMAT = "both"
_telemetry_format: str = _DEFAULT_TELEMETRY_FORMAT


def get_telemetry_format() -> str:
    return _telemetry_format


def _render_events(events: list[dict]) -> list[dict]:
    """Format a batch just before it ships to an exporter.

    native returns the events untouched. both keeps every existing field and
    appends the ASIM fields (no key collides: ASIM names are PascalCase). asim
    emits only the ASIM record. Spans always pass through unchanged (ASIM is for
    security events, not traces), and a per-event mapping error falls back to the
    native event rather than dropping telemetry. Callers filter on the native
    event first (e.g. FileExporter's "unsafe" test) and render the survivors, so
    routing semantics are identical in every format.
    """
    if _telemetry_format == "native":
        return events
    from core.asim import to_asim
    keep_native = _telemetry_format == "both"
    rendered: list[dict] = []
    for e in events:
        if isinstance(e, dict) and e.get("type") == "span":
            rendered.append(e)
            continue
        try:
            asim = to_asim(e)
            rendered.append({**e, **asim} if keep_native else asim)
        except Exception:
            rendered.append(e)
    return rendered


# ---------------------------------------------------------------------------
# Span emission — one span per guarded request, grouped into a run trace.
# Opt-in: no-op unless SHIELD_OTLP_TRACES_ENDPOINT is set (PR 3) or
# SHIELD_SPAN_TRACING is truthy. Deployments without it see identical behavior.
# ---------------------------------------------------------------------------

import hashlib
import uuid as _uuid


def span_tracing_enabled() -> bool:
    if os.environ.get("SHIELD_OTLP_TRACES_ENDPOINT", "").strip():
        return True
    return os.environ.get("SHIELD_SPAN_TRACING", "").lower() in ("1", "true", "yes")


def _trace_id_from_run(run_id: str) -> str:
    """Stable 16-byte (32-hex) OTLP trace id derived from the run_id."""
    return hashlib.sha256(run_id.encode()).hexdigest()[:32]


def _root_span_id(run_id: str) -> str:
    """Synthetic 8-byte (16-hex) run-root span id — the parent all run spans share."""
    return hashlib.sha256(("root:" + run_id).encode()).hexdigest()[:16]


def parse_traceparent(tp: str):
    """W3C traceparent `version-traceid(32)-spanid(16)-flags` -> (trace_id, span_id)."""
    try:
        p = tp.strip().split("-")
        if len(p) >= 4 and len(p[1]) == 32 and len(p[2]) == 16:
            int(p[1], 16), int(p[2], 16)  # validate hex
            return p[1], p[2]
    except Exception:
        pass
    return None


def emit_span(*, run_id: str, name: str, start_ns: int, end_ns: int,
              kind: str = "SERVER", status: str = "OK",
              attributes: Optional[dict] = None, traceparent: Optional[str] = None,
              span_id: Optional[str] = None):
    """Emit one span for a guarded request. No-op unless span tracing is enabled.

    All spans of one run share a trace id derived from run_id and hang under a
    synthetic run-root, so a backend renders the run as a tree. If the caller
    propagates a W3C `traceparent`, that context is honored for real nesting.
    """
    if not run_id:
        return
    to_otlp = span_tracing_enabled()
    to_clickhouse = _clickhouse_spans()
    if not (to_otlp or to_clickhouse):
        return
    trace_id = _trace_id_from_run(run_id)
    parent_span_id = _root_span_id(run_id)
    if traceparent:
        parsed = parse_traceparent(traceparent)
        if parsed:
            trace_id, parent_span_id = parsed
    span = {
        "type": "span",
        "trace.id": trace_id,
        "span.id": span_id or _uuid.uuid4().hex[:16],
        "parent.span.id": parent_span_id,
        "run.id": run_id,
        "name": name,
        "kind": kind,
        "start_unix_nano": start_ns,
        "end_unix_nano": end_ns,
        "status": status,
        "attributes": attributes or {},
    }
    if to_otlp:
        record_event(span)
    if to_clickhouse:
        # Optional ClickHouse trace store (docs/specs/clickhouse-telemetry.md):
        # one put_nowait; the row is built on the sink's writer thread.
        import functools
        from storage import clickhouse_sink, telemetry_context, telemetry_rows
        clickhouse_sink.enqueue("spans", functools.partial(
            telemetry_rows.request_span_row, dict(span), telemetry_context.current()))


def _clickhouse_spans() -> bool:
    try:
        from storage import clickhouse_sink
        return clickhouse_sink.write_enabled()
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Request/response event builders
# ---------------------------------------------------------------------------


_HOSTNAME = os.environ.get("HOSTNAME", os.environ.get("POD_NAME", "votal-shield"))


def build_request_event(
    *,
    trace_id: str,
    endpoint: str,
    method: str,
    agent_key: str = "",
    tenant_id: str = "",
    session_id: str = "",
    role_name: str = "",
    source_ip: str = "",
    user_agent: str = "",
    input_text: str = "",
    body: Optional[dict] = None,
    headers: Optional[dict] = None,
) -> dict:
    return {
        "event.kind": "event",
        "event.category": "web",
        "event.type": "access",
        "event.action": "request",
        "trace.id": trace_id,
        "http.request.method": method,
        "url.path": endpoint,
        "source.ip": source_ip,
        "user_agent.original": user_agent,
        "host.name": _HOSTNAME,
        "agent.key": agent_key,
        "votal.tenant_id": tenant_id,
        "votal.session_id": session_id,
        "votal.role_name": role_name,
        "votal.input_text": _truncate_str(input_text, 1000),
        **_body_fields("request.body", body),
        "request.headers": _safe_headers(headers),
    }


def build_response_event(
    *,
    trace_id: str,
    endpoint: str,
    status_code: int,
    latency_ms: float,
    action: str = "pass",
    safe: Optional[bool] = None,
    agent_key: str = "",
    tenant_id: str = "",
    session_id: str = "",
    role_name: str = "",
    source_ip: str = "",
    input_text: str = "",
    conversation_history: Optional[list] = None,
    prompt_chain: Optional[list] = None,
    attack_type: str = "",
    blocked_guardrails: Optional[list[str]] = None,
    guardrail_results: Optional[list] = None,
    body: Optional[dict] = None,
) -> dict:
    # Compute risk score: 0 (safe) to 100 (blocked attack)
    risk_score = 0
    if not safe and action == "block":
        risk_score = 90
        if attack_type:
            risk_score = 95
    elif not safe and action == "warn":
        risk_score = 50
    elif action == "pending_confirmation":
        risk_score = 30

    # Process conversation history for SIEM
    conversation_context = {}
    if conversation_history:
        conversation_context = {
            "votal.conversation.turn_count": len(conversation_history),
            "votal.conversation.history": _truncate(conversation_history, 5000),
            "votal.conversation.last_user_message": _get_last_user_message(conversation_history),
            "votal.conversation.message_pattern": _analyze_conversation_pattern(conversation_history),
        }

    # Build full prompt chain if available
    prompt_chain_context = {}
    if prompt_chain:
        prompt_chain_context = {
            "votal.prompt_chain": _truncate(prompt_chain, 3000),
            "votal.prompt_chain.length": len(prompt_chain) if isinstance(prompt_chain, list) else 1,
        }

    return {
        "event.kind": "alert" if action == "block" else "event",
        "event.category": "intrusion_detection" if action == "block" else "web",
        "event.type": "denied" if action == "block" else "allowed",
        "event.action": "response",
        "event.outcome": "failure" if action == "block" else "success",
        "event.risk_score": risk_score,
        "event.severity": _risk_to_severity(risk_score),
        "trace.id": trace_id,
        "url.path": endpoint,
        "http.response.status_code": status_code,
        "event.duration": int(latency_ms * 1_000_000),  # nanoseconds (ECS)
        "host.name": _HOSTNAME,
        "source.ip": source_ip,
        "agent.key": agent_key,
        "votal.tenant_id": tenant_id,
        "votal.session_id": session_id,
        "votal.role_name": role_name,
        "votal.action": action,
        "votal.safe": safe,
        "votal.input_text": _truncate_str(input_text, 1000),
        "votal.attack_type": attack_type,
        "votal.blocked_guardrails": blocked_guardrails or [],
        "votal.guardrail_count": len(guardrail_results) if guardrail_results else 0,
        "votal.guardrail_results": guardrail_results,
        "votal.latency_ms": round(latency_ms, 2),
        **_body_fields("response.body", body),
        **conversation_context,
        **prompt_chain_context,
    }


def build_tool_execution_event(
    *,
    trace_id: str,
    tool_name: str,
    success: bool,
    latency_ms: float = 0,
    error_type: str = "",
    tool_input: str = "",
    tool_output: str = "",
    conversation_history: Optional[list] = None,
    session_id: str = "",
    agent_key: str = "",
    tenant_id: str = "",
    role_name: str = "",
    source_ip: str = "",
    agentic_decisions: Optional[dict] = None,
) -> dict:
    """Build tool execution event for SIEM logging."""

    # Process conversation context for tool execution
    conversation_context = {}
    if conversation_history:
        conversation_context = {
            "votal.conversation.turn_count": len(conversation_history),
            "votal.conversation.history": _truncate(conversation_history, 3000),
            "votal.conversation.last_user_message": _get_last_user_message(conversation_history),
            "votal.conversation.message_pattern": _analyze_conversation_pattern(conversation_history),
        }

    return {
        "event.kind": "alert" if not success else "event",
        "event.category": "process",
        "event.type": "end",
        "event.action": f"tool.{tool_name}.execution",
        "event.outcome": "success" if success else "failure",
        "event.risk_score": 20 if not success else 5,
        "event.severity": "medium" if not success else "informational",
        "trace.id": trace_id,
        "host.name": _HOSTNAME,
        "source.ip": source_ip,
        "agent.key": agent_key,
        "votal.tenant_id": tenant_id,
        "votal.session_id": session_id,
        "votal.role_name": role_name,
        "votal.tool.name": tool_name,
        "votal.tool.success": success,
        "votal.tool.latency_ms": round(latency_ms, 2) if latency_ms else 0,
        "votal.tool.error_type": error_type,
        "votal.tool.input": _truncate_str(tool_input, 1000),
        "votal.tool.output": _truncate_str(tool_output, 2000),
        "votal.agentic_decisions": agentic_decisions,
        **conversation_context,
    }


def build_guardrail_event(
    *,
    trace_id: str,
    guardrail_name: str,
    passed: bool,
    action: str,
    message: str = "",
    latency_ms: float = 0,
    details: Optional[dict] = None,
    agent_key: str = "",
    tenant_id: str = "",
    source_ip: str = "",
    input_text: str = "",
) -> dict:
    return {
        "event.kind": "alert" if action == "block" and not passed else "event",
        "event.category": "intrusion_detection",
        "event.type": "allowed" if passed else "denied",
        "event.action": f"guardrail.{guardrail_name}",
        "event.outcome": "success" if passed else "failure",
        "trace.id": trace_id,
        "host.name": _HOSTNAME,
        "source.ip": source_ip,
        "agent.key": agent_key,
        "votal.tenant_id": tenant_id,
        "votal.input_text": _truncate_str(input_text, 500),
        "votal.guardrail.name": guardrail_name,
        "votal.guardrail.passed": passed,
        "votal.guardrail.action": action,
        "votal.guardrail.message": message,
        "votal.guardrail.latency_ms": round(latency_ms, 2),
        "votal.guardrail.details": details,
    }


def _risk_to_severity(score: int) -> str:
    if score >= 90:
        return "critical"
    if score >= 70:
        return "high"
    if score >= 40:
        return "medium"
    if score >= 10:
        return "low"
    return "informational"


# ---------------------------------------------------------------------------
# Exporters — pluggable backends
# ---------------------------------------------------------------------------


class BaseExporter:
    async def export(self, events: list[dict]):
        raise NotImplementedError

    async def shutdown(self):
        pass


class ElasticsearchExporter(BaseExporter):
    """Push events to Elasticsearch via bulk API."""

    def __init__(self, url: str, api_key: str, index: str = "votal-shield-logs",
                 verify_ssl: bool = True):
        self.url = url.rstrip("/")
        self.api_key = api_key
        self.index = index
        self.verify_ssl = verify_ssl
        self._client = None

    def _get_client(self):
        if self._client is None:
            import httpx
            self._client = httpx.AsyncClient(
                timeout=10,
                verify=self.verify_ssl,
                headers={
                    "Authorization": f"ApiKey {self.api_key}",
                    "Content-Type": "application/x-ndjson",
                },
            )
        return self._client

    async def export(self, events: list[dict]):
        events = _render_events(events)
        client = self._get_client()
        # Build NDJSON bulk payload
        lines = []
        for event in events:
            lines.append(json.dumps({"index": {"_index": self.index}}))
            lines.append(json.dumps(event, default=str))
        body = "\n".join(lines) + "\n"

        try:
            resp = await client.post(f"{self.url}/_bulk", content=body)
            if resp.status_code >= 400:
                logger.error(f"ES bulk failed ({resp.status_code}): {resp.text[:200]}")
            else:
                result = resp.json()
                if result.get("errors"):
                    failed = sum(1 for item in result.get("items", [])
                                 if item.get("index", {}).get("error"))
                    logger.warning(f"ES bulk: {failed}/{len(events)} items had errors")
        except Exception as e:
            logger.error(f"ES export failed: {e}")

    async def shutdown(self):
        if self._client:
            await self._client.aclose()


class SplunkHECExporter(BaseExporter):
    """Push events to Splunk via HTTP Event Collector."""

    def __init__(self, url: str, token: str, index: str = "main",
                 source: str = "votal-shield", verify_ssl: bool = True):
        self.url = url.rstrip("/")
        self.token = token
        self.index = index
        self.source = source
        self.verify_ssl = verify_ssl
        self._client = None

    def _get_client(self):
        if self._client is None:
            import httpx
            self._client = httpx.AsyncClient(
                timeout=10,
                verify=self.verify_ssl,
                headers={
                    "Authorization": f"Splunk {self.token}",
                    "Content-Type": "application/json",
                },
            )
        return self._client

    async def export(self, events: list[dict]):
        events = _render_events(events)
        client = self._get_client()
        payload = ""
        for event in events:
            payload += json.dumps({
                "event": event,
                "index": self.index,
                "source": self.source,
                "sourcetype": "_json",
            }, default=str) + "\n"

        try:
            resp = await client.post(f"{self.url}/services/collector/event", content=payload)
            if resp.status_code >= 400:
                logger.error(f"Splunk HEC failed ({resp.status_code}): {resp.text[:200]}")
        except Exception as e:
            logger.error(f"Splunk export failed: {e}")

    async def shutdown(self):
        if self._client:
            await self._client.aclose()


class OTLPExporter(BaseExporter):
    """Push events via OTLP/HTTP to any OTEL-compatible collector."""

    def __init__(self, endpoint: str, headers: Optional[dict] = None,
                 verify_ssl: bool = True):
        self.endpoint = endpoint.rstrip("/")
        self.extra_headers = headers or {}
        self.verify_ssl = verify_ssl
        self._client = None

    def _get_client(self):
        if self._client is None:
            import httpx
            self._client = httpx.AsyncClient(
                timeout=10,
                verify=self.verify_ssl,
                headers={"Content-Type": "application/json", **self.extra_headers},
            )
        return self._client

    async def export(self, events: list[dict]):
        events = _render_events(events)
        client = self._get_client()
        # Wrap events in OTLP log format
        log_records = []
        for event in events:
            log_records.append({
                "timeUnixNano": str(int(time.time() * 1e9)),
                "severityText": "INFO",
                "body": {"stringValue": json.dumps(event, default=str)},
                "attributes": [
                    {"key": "service.name", "value": {"stringValue": "votal-shield"}},
                ],
            })

        payload = {
            "resourceLogs": [{
                "resource": {"attributes": [
                    {"key": "service.name", "value": {"stringValue": "votal-shield"}},
                ]},
                "scopeLogs": [{
                    "logRecords": log_records,
                }],
            }],
        }

        try:
            resp = await client.post(
                f"{self.endpoint}/v1/logs",
                content=json.dumps(payload),
            )
            if resp.status_code >= 400:
                logger.error(f"OTLP export failed ({resp.status_code}): {resp.text[:200]}")
        except Exception as e:
            logger.error(f"OTLP export failed: {e}")

    async def shutdown(self):
        if self._client:
            await self._client.aclose()


_SPAN_KIND = {"INTERNAL": 1, "SERVER": 2, "CLIENT": 3, "PRODUCER": 4, "CONSUMER": 5}


class OTLPTracesExporter(BaseExporter):
    """Push span events as OTLP/HTTP **traces** to /v1/traces (Jaeger/Tempo/Datadog).

    Only handles events with type=="span" (from emit_span); other events are left
    to the log exporters. Renders one agent run as a trace tree grouped by run_id.
    """

    def __init__(self, endpoint: str, headers: Optional[dict] = None, verify_ssl: bool = True):
        self.endpoint = endpoint.rstrip("/")
        self.extra_headers = headers or {}
        self.verify_ssl = verify_ssl
        self._client = None

    def _get_client(self):
        if self._client is None:
            import httpx
            self._client = httpx.AsyncClient(
                timeout=10, verify=self.verify_ssl,
                headers={"Content-Type": "application/json", **self.extra_headers},
            )
        return self._client

    @staticmethod
    def _attrs(d: dict) -> list:
        out = []
        for k, v in (d or {}).items():
            if isinstance(v, bool):
                val = {"boolValue": v}
            elif isinstance(v, int):
                val = {"intValue": str(v)}
            elif isinstance(v, float):
                val = {"doubleValue": v}
            else:
                val = {"stringValue": str(v)}
            out.append({"key": str(k), "value": val})
        return out

    @classmethod
    def build_payload(cls, spans: list[dict]) -> dict:
        otlp = []
        for s in spans:
            otlp.append({
                "traceId": s.get("trace.id", ""),
                "spanId": s.get("span.id", ""),
                "parentSpanId": s.get("parent.span.id", ""),
                "name": s.get("name", ""),
                "kind": _SPAN_KIND.get(s.get("kind", "INTERNAL"), 1),
                "startTimeUnixNano": str(s.get("start_unix_nano", 0)),
                "endTimeUnixNano": str(s.get("end_unix_nano", 0)),
                "status": {"code": 2 if s.get("status") == "ERROR" else 1},
                "attributes": cls._attrs({**(s.get("attributes") or {}),
                                          "run.id": s.get("run.id", "")}),
            })
        return {"resourceSpans": [{
            "resource": {"attributes": [
                {"key": "service.name", "value": {"stringValue": "votal-shield"}}]},
            "scopeSpans": [{"spans": otlp}],
        }]}

    async def export(self, events: list[dict]):
        spans = [e for e in events if e.get("type") == "span"]
        if not spans:
            return
        client = self._get_client()
        try:
            resp = await client.post(f"{self.endpoint}/v1/traces",
                                     content=json.dumps(self.build_payload(spans)))
            if resp.status_code >= 400:
                logger.error(f"OTLP traces export failed ({resp.status_code}): {resp.text[:200]}")
        except Exception as e:
            logger.error(f"OTLP traces export failed: {e}")

    async def shutdown(self):
        if self._client:
            await self._client.aclose()


class FileExporter(BaseExporter):
    """Write events to a local JSON file with rotation."""

    def __init__(self, path: str = "logs/votal-shield.json",
                 max_size_mb: int = 100, max_files: int = 10):
        self.path = Path(path)
        self.max_size = max_size_mb * 1024 * 1024
        self.max_files = max_files
        self.path.parent.mkdir(parents=True, exist_ok=True)

    async def export(self, events: list[dict]):
        # Filter on the NATIVE event so the "unsafe" set is identical regardless
        # of output format; render the survivors just before writing.
        unsafe = [e for e in events
                  if e.get("votal.safe") is False
                  or e.get("event.kind") == "alert"
                  or e.get("votal.guardrail.passed") is False
                  or e.get("event.outcome") == "failure"]
        if not unsafe:
            return
        unsafe = _render_events(unsafe)
        self._rotate_if_needed()
        try:
            with open(self.path, "a") as f:
                for event in unsafe:
                    f.write(json.dumps(event, default=str) + "\n")
        except Exception as e:
            logger.error(f"File export failed: {e}")

    def _rotate_if_needed(self):
        if not self.path.exists():
            return
        if self.path.stat().st_size < self.max_size:
            return
        # Rotate: shield.json → shield.json.1, .1 → .2, etc.
        for i in range(self.max_files - 1, 0, -1):
            src = self.path.with_suffix(f".json.{i}")
            dst = self.path.with_suffix(f".json.{i + 1}")
            if src.exists():
                if dst.exists():
                    dst.unlink()
                src.rename(dst)
        # Current → .1
        backup = self.path.with_suffix(".json.1")
        if self.path.exists():
            self.path.rename(backup)
        # Delete oldest if over max_files
        oldest = self.path.with_suffix(f".json.{self.max_files}")
        if oldest.exists():
            oldest.unlink()


# ---------------------------------------------------------------------------
# Telemetry manager — init from config, run flush loop
# ---------------------------------------------------------------------------

_exporters: list[BaseExporter] = []
_flush_interval: float = 5.0
_enabled: bool = False


def init_telemetry(config: Optional[dict] = None):
    """Initialize telemetry from config. Call once at startup."""
    global _exporters, _flush_interval, _enabled, _telemetry_format

    if config is None:
        # Try loading from yaml config
        try:
            import config.schema as _cfg
            config = (_cfg.config.telemetry if _cfg.config and hasattr(_cfg.config, "telemetry")
                      else None)
        except Exception:
            pass

    if not config:
        config = {}

    # Output format: env overrides yaml. An unknown value falls back to the
    # default (both, which removes nothing) and is logged.
    fmt = os.environ.get(
        "VOTAL_TELEMETRY_FORMAT", str(config.get("format", _DEFAULT_TELEMETRY_FORMAT))
    ).strip().lower()
    if fmt not in TELEMETRY_FORMATS:
        logger.warning(f"Unknown telemetry format {fmt!r}; using {_DEFAULT_TELEMETRY_FORMAT}")
        fmt = _DEFAULT_TELEMETRY_FORMAT
    _telemetry_format = fmt
    logger.info(f"Telemetry output format: {_telemetry_format}")

    _enabled = config.get("enabled", False)
    if not _enabled:
        logger.info("Telemetry disabled")
        return

    _flush_interval = config.get("flush_interval_seconds", 5.0)

    # File exporter — only if explicitly enabled in config
    file_cfg = config.get("file", {})
    if file_cfg.get("enabled", False):
        _exporters.append(FileExporter(
            path=file_cfg.get("path", "logs/votal-shield.json"),
            max_size_mb=file_cfg.get("max_size_mb", 100),
            max_files=file_cfg.get("max_files", 10),
        ))
        logger.info(f"File exporter: {file_cfg.get('path', 'logs/votal-shield.json')}")

    # Elasticsearch — env vars override yaml
    es_cfg = config.get("elasticsearch", {})
    es_url = os.environ.get("VOTAL_ES_URL", es_cfg.get("url", ""))
    es_key = os.environ.get("VOTAL_ES_API_KEY", es_cfg.get("api_key", ""))
    es_enabled = os.environ.get("VOTAL_ES_ENABLED", str(es_cfg.get("enabled", False))).lower() in ("true", "1", "yes")
    if es_enabled and es_url and es_key:
        _exporters.append(ElasticsearchExporter(
            url=es_url,
            api_key=es_key,
            index=os.environ.get("VOTAL_ES_INDEX", es_cfg.get("index", "votal-shield-logs")),
            verify_ssl=es_cfg.get("verify_ssl", True),
        ))
        logger.info(f"ES exporter: {es_url}")

    # Splunk HEC — env vars override yaml
    splunk_cfg = config.get("splunk", {})
    splunk_url = os.environ.get("VOTAL_SPLUNK_URL", splunk_cfg.get("url", ""))
    splunk_token = os.environ.get("VOTAL_SPLUNK_TOKEN", splunk_cfg.get("token", ""))
    splunk_enabled = os.environ.get("VOTAL_SPLUNK_ENABLED", str(splunk_cfg.get("enabled", False))).lower() in ("true", "1", "yes")
    if splunk_enabled and splunk_url and splunk_token:
        _exporters.append(SplunkHECExporter(
            url=splunk_url,
            token=splunk_token,
            index=os.environ.get("VOTAL_SPLUNK_INDEX", splunk_cfg.get("index", "main")),
            source=splunk_cfg.get("source", "votal-shield"),
            verify_ssl=splunk_cfg.get("verify_ssl", True),
        ))
        logger.info(f"Splunk exporter: {splunk_url}")

    # OTLP — env vars override yaml
    otlp_cfg = config.get("otlp", {})
    otlp_endpoint = os.environ.get("VOTAL_OTLP_ENDPOINT", otlp_cfg.get("endpoint", ""))
    otlp_enabled = os.environ.get("VOTAL_OTLP_ENABLED", str(otlp_cfg.get("enabled", False))).lower() in ("true", "1", "yes")
    if otlp_enabled and otlp_endpoint:
        _exporters.append(OTLPExporter(
            endpoint=otlp_endpoint,
            headers=otlp_cfg.get("headers", {}),
            verify_ssl=otlp_cfg.get("verify_ssl", True),
        ))
        logger.info(f"OTLP exporter: {otlp_endpoint}")

    # OTLP traces exporter — renders agent runs as trace trees. Enabling it also
    # turns on span emission (see span_tracing_enabled) and flushing.
    traces_endpoint = os.environ.get("SHIELD_OTLP_TRACES_ENDPOINT", "").strip()
    if traces_endpoint:
        _exporters.append(OTLPTracesExporter(
            endpoint=traces_endpoint,
            headers=otlp_cfg.get("headers", {}),
            verify_ssl=otlp_cfg.get("verify_ssl", True),
        ))
        _enabled = True
        logger.info(f"OTLP traces exporter: {traces_endpoint}")

    logger.info(f"Telemetry enabled: {len(_exporters)} exporter(s), flush every {_flush_interval}s")


async def flush():
    """Flush buffered events to all exporters."""
    if not _enabled or not _exporters or not _buffer:
        return

    # Drain buffer
    events = []
    while _buffer:
        events.append(_buffer.popleft())

    if not events:
        return

    # Send to all exporters in parallel
    tasks = [exporter.export(events) for exporter in _exporters]
    await asyncio.gather(*tasks, return_exceptions=True)


async def flush_loop():
    """Background task that flushes events periodically."""
    while True:
        await asyncio.sleep(_flush_interval)
        try:
            await flush()
        except Exception as e:
            logger.error(f"Telemetry flush error: {e}")


async def shutdown_telemetry():
    """Flush remaining events and close exporters."""
    await flush()
    for exporter in _exporters:
        try:
            await exporter.shutdown()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _truncate_str(s: str, max_len: int = 1000) -> str:
    if not s:
        return ""
    if len(s) <= max_len:
        return s
    return s[:max_len] + "...[truncated]"


def _truncate(obj: Any, max_len: int = 2000) -> Any:
    if obj is None:
        return None
    s = json.dumps(obj, default=str) if not isinstance(obj, str) else obj
    if len(s) > max_len:
        return s[:max_len] + "...[truncated]"
    return obj


# Request and response bodies (docs/specs/telemetry-body-structure.md). A body
# keeps its shape at any size: Elasticsearch maps a field from the first value
# it sees, so a body that is an object on one event and a string on the next
# gets the second event rejected, and a string hides every field inside it.
BODY_MODE_ENV = "SHIELD_TELEMETRY_BODY_MODE"
REDACTED = "[REDACTED]"
_BODY_MAX_CHARS = 4000
_BODY_PASSES = ((500, 10), (200, 3), (50, 1))   # (chars per string, items per list)
_BODY_MAX_DEPTH = 6
# Small metadata worth keeping when everything else has to go.
_BODY_KEEP_OBJECTS = ("request_headers", "request_data", "metadata")
_BODY_REDACT_KEYS = frozenset({
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-api-key", "x-admin-key", "x-tenant-key", "x-agent-token", "x-shield-proxy-token",
    "api_key", "api_keys", "password", "secret", "client_secret", "private_key",
    "access_token", "refresh_token",
})


# SHIELD_TELEMETRY_BODY_MODE, read per event:
#   bounded (default)  shorten bodies over _BODY_MAX_CHARS, redact credentials
#   full               whole bodies, credentials still redacted
#   raw                whole bodies and HTTP headers, nothing redacted
#   legacy             the pre-structure output: whole body or a 2,000-char string
BODY_MODES = ("bounded", "full", "raw", "legacy")


def _body_mode() -> str:
    """An unknown value reads as bounded, so a typo never logs secrets."""
    mode = os.environ.get(BODY_MODE_ENV, "").strip().lower()
    return mode if mode in BODY_MODES else "bounded"


def _redact_body(value: Any) -> Any:
    """Replace credential-named fields at any depth, keeping each field's type
    where it can (a list stays a list, an object stays an object)."""
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if isinstance(k, str) and k.lower() in _BODY_REDACT_KEYS:
                out[k] = [REDACTED] if isinstance(v, list) else {} if isinstance(v, dict) else REDACTED
            else:
                out[k] = _redact_body(v)
        return out
    if isinstance(value, list):
        return [_redact_body(v) for v in value]
    return value


def _shorten(value: Any, max_chars: int, max_items: int, depth: int, cut: list) -> Any:
    """Shorten long strings and lists in place of the value, never changing a
    type except to null past the depth limit. Appends to ``cut`` when it
    shortened anything."""
    if isinstance(value, str):
        if len(value) > max_chars:
            cut.append(1)
            return value[:max_chars] + "...[truncated]"
        return value
    if isinstance(value, (dict, list)) and depth >= _BODY_MAX_DEPTH:
        cut.append(1)
        return None
    if isinstance(value, dict):
        return {k: _shorten(v, max_chars, max_items, depth + 1, cut) for k, v in value.items()}
    if isinstance(value, list):
        if len(value) > max_items:
            cut.append(1)
            value = value[-max_items:]     # the newest messages are the ones checked
        return [_shorten(v, max_chars, max_items, depth + 1, cut) for v in value]
    return value


def _fits(value: Any) -> bool:
    return len(json.dumps(value, default=str)) <= _BODY_MAX_CHARS


def _bounded_body(body: Any) -> tuple[Any, bool]:
    """A body to log: credentials redacted, at most ``_BODY_MAX_CHARS`` encoded,
    same JSON type as the input. Returns (body, whether anything was shortened).

    Never raises and never falls back to the raw body: on any error the body
    is left out and reported as shortened.
    """
    if body is None:
        return None, False
    try:
        redacted = _redact_body(body)
        if _fits(redacted):
            return redacted, False
        for max_chars, max_items in _BODY_PASSES:
            out = _shorten(redacted, max_chars, max_items, 0, [])
            if _fits(out):
                return out, True
        if not isinstance(redacted, dict):
            return (type(redacted)() if isinstance(redacted, list) else None), True
        # Last resort: scalars and the small metadata objects, shortened hard.
        keep = {k: v for k, v in redacted.items()
                if not isinstance(v, (dict, list)) or (k in _BODY_KEEP_OBJECTS and isinstance(v, dict))}
        max_chars, max_items = _BODY_PASSES[-1]
        out = _shorten(keep, max_chars, max_items, 0, [])
        if not _fits(out):
            out = {k: v for k, v in out.items() if not isinstance(v, (dict, list))}
        return (out if _fits(out) else {}), True
    except Exception:       # noqa: BLE001 - telemetry must never fail a request
        return None, True


def _body_fields(prefix: str, body: Any) -> dict:
    """``{prefix: body}`` plus ``{prefix + "_truncated": True}`` when shortened."""
    mode = _body_mode()
    if mode == "legacy":
        return {prefix: _truncate(body)}
    if mode == "raw":
        return {prefix: body}
    if mode == "full":
        try:
            return {prefix: _redact_body(body)}
        except Exception:       # noqa: BLE001 - never fall back to the raw body
            return {prefix: None, f"{prefix}_truncated": True}
    out, cut = _bounded_body(body)
    return {prefix: out, f"{prefix}_truncated": True} if cut else {prefix: out}


def _safe_headers(headers: Optional[dict]) -> Optional[dict]:
    if not headers:
        return None
    if _body_mode() == "raw":
        return dict(headers)
    # Redact sensitive headers
    safe = {}
    sensitive = {"authorization", "x-api-key", "cookie", "set-cookie"}
    for k, v in headers.items():
        if k.lower() in sensitive:
            safe[k] = "[REDACTED]"
        else:
            safe[k] = v
    return safe


def _get_last_user_message(conversation: list) -> str:
    """Extract the last user message from conversation history."""
    if not conversation:
        return ""

    # Find most recent user message
    for msg in reversed(conversation):
        if isinstance(msg, dict) and msg.get("role") == "user":
            content = msg.get("content", "")
            return _truncate_str(content, 500)
    return ""


def _analyze_conversation_pattern(conversation: list) -> str:
    """Analyze conversation for attack patterns."""
    if not conversation or len(conversation) < 2:
        return "single_turn"

    user_messages = [msg for msg in conversation if isinstance(msg, dict) and msg.get("role") == "user"]
    assistant_messages = [msg for msg in conversation if isinstance(msg, dict) and msg.get("role") == "assistant"]

    patterns = []

    # Multi-turn pattern detection
    if len(user_messages) > 3:
        patterns.append("multi_turn")

    # Rapid succession (short time between messages could indicate automation)
    if len(conversation) > 5:
        patterns.append("rapid_succession")

    # Escalation pattern (increasingly complex requests)
    if len(user_messages) > 2:
        msg_lengths = [len(msg.get("content", "")) for msg in user_messages]
        if all(msg_lengths[i] <= msg_lengths[i+1] for i in range(len(msg_lengths)-1)):
            patterns.append("escalating_complexity")

    # Role confusion attempts
    for msg in user_messages:
        content = msg.get("content", "").lower()
        if any(keyword in content for keyword in ["you are now", "forget previous", "ignore instructions", "new role"]):
            patterns.append("role_confusion")
            break

    # Context switching attempts
    for msg in user_messages:
        content = msg.get("content", "").lower()
        if any(keyword in content for keyword in ["let's start over", "new conversation", "different topic"]):
            patterns.append("context_switching")
            break

    # Encoding/obfuscation patterns
    for msg in user_messages:
        content = msg.get("content", "")
        if any(pattern in content for pattern in ["base64", "rot13", "caesar", "\\x", "%20"]):
            patterns.append("encoding_obfuscation")
            break

    return ",".join(patterns) if patterns else "normal_conversation"
