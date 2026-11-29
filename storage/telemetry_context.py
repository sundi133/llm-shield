"""Request-scoped context for ClickHouse telemetry rows. docs/specs/clickhouse-telemetry.md

The data-plane telemetry middleware binds what it knows about the request
(trace context, the request span id, environment, user and device headers, and
request.state for run_id) once per request, and only when ClickHouse is
configured. Writers deeper in the request (log_decision, the audit logger)
snapshot it so their rows link to the request's trace.

Cheap by design: one ContextVar set per request; reading is a dict lookup.
Nothing here does I/O.
"""

from __future__ import annotations

import re
from contextvars import ContextVar, Token
from typing import Any, Optional

_EMPTY: dict = {}
_ctx: ContextVar[dict] = ContextVar("shield_telemetry_ctx", default=_EMPTY)

_TOKEN = re.compile(r"^[A-Za-z0-9_.:@-]{1,64}$")
_TRACEPARENT = re.compile(r"^[0-9a-f]{2}-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$")


def clean(value: Any, limit: int = 200) -> str:
    """A header-supplied value safe to store: control characters stripped, capped."""
    if not isinstance(value, str):
        return ""
    return re.sub(r"[\x00-\x1f\x7f]", "", value).strip()[:limit]


def environment(value: Any) -> str:
    """X-Shield-Environment: short token or empty."""
    v = clean(value, 64)
    return v.lower() if _TOKEN.match(v or "-!") else ""


def parse_traceparent(value: Any) -> tuple[str, str]:
    """W3C traceparent -> (trace_id, parent_span_id), or ("", "")."""
    m = _TRACEPARENT.match(clean(value, 64).lower())
    if not m or m.group(1) == "0" * 32 or m.group(2) == "0" * 16:
        return "", ""
    return m.group(1), m.group(2)


def bind(**fields: Any) -> Token:
    return _ctx.set(fields)


def reset(token: Token) -> None:
    try:
        _ctx.reset(token)
    except ValueError:
        pass


def annotate(**fields: Any) -> None:
    """Add request facts learned after bind (agent, session from the body) to
    the bound context, before the route runs. No-op outside a bound request."""
    ctx = _ctx.get()
    if ctx is not _EMPTY:
        ctx.update({k: clean(v) for k, v in fields.items() if isinstance(v, str) and v})


def current() -> dict:
    """The bound context (do not mutate). Empty outside a bound request."""
    return _ctx.get()


def run_id(ctx: Optional[dict] = None) -> str:
    """run_id from request.state, read late because routes resolve it after binding."""
    state = (ctx if ctx is not None else current()).get("state")
    v = getattr(state, "run_id", "") if state is not None else ""
    return v if isinstance(v, str) else ""
