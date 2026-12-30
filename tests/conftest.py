"""Shared test fixtures for LLM Shield tests."""

import sys
from pathlib import Path

import pytest
from unittest.mock import patch

# Standalone pip packages under packages/ use a src layout. Put their src dirs on
# sys.path so their tests (tests/test_shield_mcp_*.py, tests/test_mcp_registry_*.py)
# run under the repo's `pytest tests` gate without a separate install step.
_PACKAGE_ROOT = Path(__file__).resolve().parent.parent / "packages"
for _pkg in ("shield-mcp", "mcp-registry"):
    _src = _PACKAGE_ROOT / _pkg / "src"
    if _src.is_dir() and str(_src) not in sys.path:
        sys.path.insert(0, str(_src))

from config.schema import (
    ShieldConfig,
    GuardrailConfig,
    RBACConfig,
    RBACRole,
    PipelineConfig,
)


@pytest.fixture(autouse=True)
def _sigma_time_limits_wide_enough_for_a_slow_machine(monkeypatch):
    """Sigma rules run under wall-clock limits, 250 ms a rule and 500 ms a stage
    by default. When the test machine pauses for longer, a correct rule reads as
    "did not match" and an unrelated test fails. Tests check verdicts, so they
    get limits a pause cannot reach. A test about the limits passes or sets its
    own, or removes these two to run with the shipped ones."""
    monkeypatch.setenv("SHIELD_SIGMA_EVAL_TIMEOUT_MS", "30000")
    monkeypatch.setenv("SHIELD_SIGMA_STAGE_BUDGET_MS", "120000")


@pytest.fixture
def mock_config():
    """Provide a mock ShieldConfig with test values and patch it into config.schema.config."""
    test_config = ShieldConfig(
        guardrails={
            "keyword_blocklist": GuardrailConfig(
                enabled=True,
                action="block",
                settings={
                    "keywords": ["hack", "exploit", "malware"],
                    "case_insensitive": True,
                },
            ),
            "length_limit": GuardrailConfig(
                enabled=True,
                action="block",
                settings={
                    "max_chars": 100,
                    "max_tokens": 50,
                    "encoding": "cl100k_base",
                },
            ),
            "regex_pattern": GuardrailConfig(
                enabled=True,
                action="block",
                settings={
                    "patterns": [
                        {
                            "pattern": r"\b\d{3}-\d{2}-\d{4}\b",
                            "description": "SSN pattern",
                            "action": "block",
                        },
                        {
                            "pattern": r"password\s*=\s*\S+",
                            "description": "Password in text",
                            "action": "warn",
                        },
                    ],
                },
            ),
            "rate_limiter": GuardrailConfig(
                enabled=True,
                action="block",
                settings={
                    "max_requests": 3,
                    "window_seconds": 60,
                },
            ),
            "action_guard": GuardrailConfig(
                enabled=True,
                action="block",
                settings={
                    "max_actions_per_type": {
                        "delete": 2,
                        "modify": 5,
                    },
                    "sensitive_actions": ["delete", "modify_permissions"],
                    "require_approval_for": ["delete_account", "bulk_export"],
                },
            ),
            "rbac_guard": GuardrailConfig(
                enabled=True,
                action="block",
                settings={},
            ),
        },
        rbac=RBACConfig(
            roles={
                "viewer": RBACRole(
                    name="viewer",
                    allowed_tools=["search", "read"],
                    denied_tools=["execute_sql"],
                    max_tokens_per_request=1024,
                    rate_limit="10/min",
                    data_clearance="public",
                    allowed_data_scopes=["public_docs"],
                    denied_data_scopes=["financials"],
                ),
                "admin": RBACRole(
                    name="admin",
                    allowed_tools=[],
                    denied_tools=[],
                    max_tokens_per_request=8192,
                    rate_limit="300/min",
                    data_clearance="restricted",
                    allowed_data_scopes=[],
                    denied_data_scopes=[],
                ),
            },
            agents={
                "agent-viewer": "viewer",
                "agent-admin": "admin",
            },
        ),
        pipeline=PipelineConfig(fast_timeout_ms=500, slow_timeout_ms=5000),
    )

    with patch("config.schema.config", test_config):
        yield test_config


@pytest.fixture(autouse=True)
def _deterministic_guardrail_metrics(monkeypatch):
    """Record guardrail metrics inline for the whole suite.

    record_results_batch_bg moved the metrics write off the request path onto a
    worker thread (docs/spec-metrics-off-hot-path.md), which made metrics
    EVENTUALLY consistent. Any test that makes a request and then asserts on
    guardrail:metrics:* is racing that thread.

    The race is invisible locally - the write wins on a fast idle machine - and
    lost in CI, where tests/test_file_guard.py::test_audit_and_metrics_side_effects
    failed with "metrics hash should be written" while passing 8/8 here. A test
    that only fails on someone else's machine is worse than one that always
    fails.

    SHIELD_METRICS_INLINE=1 is the documented escape hatch for exactly this, so
    the suite takes it by default. tests/test_metrics_off_hot_path.py unsets it
    per-test to exercise the async path it is there to verify.
    """
    monkeypatch.setenv("SHIELD_METRICS_INLINE", "1")


@pytest.fixture(autouse=True)
def _fresh_rate_limiter_guardrail_window():
    """Start every test with an empty rate_limiter guardrail window.

    The guardrail counts requests per client in a module-level store, and a
    request with no agent key counts as "anonymous". The whole suite runs
    inside one 60 second window, so once it made more than 100 such requests
    the tests that happened to run last were blocked by the guardrail: adding a
    test file anywhere failed unrelated tests elsewhere.
    """
    try:
        from guardrails.input.rate_limiter import _state_store
        # The counters are sliding windows, which keys() does not list.
        with _state_store._lock:
            for key in [k for k in _state_store._windows if k.startswith("rate_limit:")]:
                del _state_store._windows[key]
    except Exception:
        pass
    yield
