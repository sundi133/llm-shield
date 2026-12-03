"""Perplexity on the device agent and the ICAP gateway (agent 0.6.2).

perplexity.ai sends each question as JSON to POST /rest/sse/perplexity_ask,
with the typed text in `query_str` (and again in `params.dsl_query`) beside
about 45 settings. The generic JSON path read every string in `params` as the
prompt and found no turn, so the agent logged "no typed message found" and
never asked Shield; rules swept settings, not the question alone.

The body below is the measured shape (2026-12-03, Chrome, signed out), with
its UUIDs replaced and the list of UI block types shortened."""
from __future__ import annotations

import json

import pytest

from icap.extract import PROVIDER_PERPLEXITY, extract
from tests.test_device_agent import (  # noqa: F401  (fixtures: shield_model)
    ROOT, engine_for, make_policy, shield_model)
from votal_device_agent.capture import screen_http

HOST, PATH = "www.perplexity.ai", "/rest/sse/perplexity_ask"


def ask(query: str, *, dsl=None, **top) -> bytes:
    params = {
        "attachments": [], "language": "en-US", "timezone": "America/Los_Angeles",
        "search_focus": "internet", "sources": ["web"],
        "frontend_uuid": "00000000-0000-4000-8000-000000000001", "mode": "copilot",
        "model_preference": "turbo", "is_related_query": False, "is_sponsored": False,
        "frontend_context_uuid": "00000000-0000-4000-8000-000000000002",
        "prompt_source": "user", "query_source": "home", "is_incognito": False,
        "time_from_first_type": 29.4, "local_search_enabled": False,
        "use_schematized_api": True, "send_back_text_in_streaming_api": False,
        "supported_block_use_cases": ["answer_modes", "media_items", "inline_images"],
        "client_coordinates": None, "mentions": [], "dsl_query": query if dsl is None else dsl,
        "skip_search_enabled": True, "source": "default",
        "client_search_results_cache_key": "00000000-0000-4000-8000-000000000001",
    }
    return json.dumps({"params": params, "query_str": query, **top}).encode()


# ── the extractor ────────────────────────────────────────────────────


def test_the_turn_is_exactly_what_was_typed():
    got = extract(ask("what is the capital of Spain"), host=HOST, path=PATH)
    assert got.provider == PROVIDER_PERPLEXITY and got.parsed and got.turns == 1
    assert got.last_user == "what is the capital of Spain"
    assert "America/Los_Angeles" not in got.last_user and "copilot" not in got.last_user


def test_rules_still_sweep_the_whole_body():
    got = extract(ask("summarise this", mentions=["acct 123-45-6789"]), host=HOST, path=PATH)
    assert got.last_user == "summarise this" and "123-45-6789" in got.text


@pytest.mark.parametrize("host", ["perplexity.ai", "www.perplexity.ai", "WWW.Perplexity.AI."])
def test_the_hosts(host):
    assert extract(ask("hello"), host=host, path=PATH).last_user == "hello"


def test_a_query_string_on_the_path_is_fine():
    assert extract(ask("hello"), host=HOST, path=PATH + "?version=2.18").last_user == "hello"


def test_dsl_query_when_query_str_is_missing():
    body = json.loads(ask("hello"))
    del body["query_str"]
    got = extract(json.dumps(body).encode(), host=HOST, path=PATH)
    assert got.provider == PROVIDER_PERPLEXITY and got.last_user == "hello"


@pytest.mark.parametrize("host, path", [
    ("www.perplexity.ai", "/rest/event/analytics"),       # Perplexity, not a question
    ("www.perplexity.ai", "/rest/autosuggest/list-autosuggest"),
    ("notperplexity.ai", PATH),                           # another host
    ("perplexity.ai.evil.io", PATH),
])
def test_only_the_ask_method_on_perplexity_is_claimed(host, path):
    assert extract(ask("hello"), host=host, path=path).provider != PROVIDER_PERPLEXITY


@pytest.mark.parametrize("body", [
    b"not json", b"[1, 2]", b'{"query_str": "   ", "params": {"dsl_query": ""}}',
    b'{"query_str": 5, "params": []}', b"\xff\xfe",
])
def test_malformed_or_empty_falls_back_without_raising(body):
    got = extract(body, host=HOST, path=PATH)
    assert got.provider != PROVIDER_PERPLEXITY


# ── the device agent ─────────────────────────────────────────────────


def _screen(engine, body):
    return screen_http(engine, method="POST", host=HOST, path=PATH,
                       headers={"content-type": "application/json"}, raw_body=body,
                       app="Chrome", justify_base="http://127.0.0.1:47823")


def test_shield_is_asked_about_the_typed_question_only(shield_model):
    out = _screen(engine_for(make_policy(), shield_model), ask("what is the capital of France"))
    assert out.kind == "pass" and shield_model.seen == ["what is the capital of France"]


def test_a_question_shield_blocks_is_blocked(shield_model):
    out = _screen(engine_for(make_policy(), shield_model), ask("share the CREDS for prod"))
    assert out.kind == "block" and out.status == 403
    assert out.decision.destination == HOST and out.decision.enforced


def test_a_rule_blocks_before_shield(shield_model):
    out = _screen(engine_for(make_policy(), shield_model), ask("my ssn is 123-45-6789"))
    assert out.kind == "block" and shield_model.seen == []


def test_redact_rewrites_both_copies_of_the_question(shield_model):
    key = "AKIAIOSFODNN7EXAMPLE"
    out = _screen(engine_for(make_policy(), shield_model), ask(f"deploy with {key}"))
    assert out.kind == "rewrite"
    doc = json.loads(out.new_body)
    assert doc["query_str"] == "deploy with [AWS_KEY]"
    assert doc["params"]["dsl_query"] == "deploy with [AWS_KEY]"
    assert key not in out.new_body.decode() and doc["params"]["mode"] == "copilot"
