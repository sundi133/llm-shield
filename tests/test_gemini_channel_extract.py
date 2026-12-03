"""Task 3 of docs/specs/device-agent-web-app-readers.md: Gemini's prompts on
its WebChannel (agent 0.6.3).

Gemini no longer posts prompts to gemini.google.com StreamGenerate. Measured
2026-12-03 (first prompt and follow-up, signed out):

    POST https://geminiweb-pa.clients6.google.com/v1/processSession?VER=8&...
    count=2&ofs=0&req0___data__=<base64 protobuf>&req1___data__=<base64 protobuf>

req0 is session data; the typed text is at protobuf path 2 -> 9 -> 1 of req1
("and of Spain" = 12 12 08 01 4a 0e 0a 0c "and of Spain"). The bodies below are
built to that shape, with the session data's ids and token replaced."""
from __future__ import annotations

import base64
import json
from urllib.parse import quote

import pytest

from icap.extract import PROVIDER_GOOGLE, extract
from tests.test_device_agent import (  # noqa: F401  (fixtures: shield_model)
    ROOT, engine_for, make_policy, shield_model)
from votal_device_agent.capture import screen_http

HOST = "geminiweb-pa.clients6.google.com"
PATH = "/v1/processSession?VER=8&gsessionid=abc&SID=def&RID=87801&AID=0&zx=x&t=1"


def _varint(n: int) -> bytes:
    out = b""
    while True:
        b, n = n & 0x7F, n >> 7
        out += bytes([b | (0x80 if n else 0)])
        if not n:
            return out


def _len(field: int, payload: bytes) -> bytes:
    return bytes([field << 3 | 2]) + _varint(len(payload)) + payload


def _session() -> bytes:
    inner = (b"\x08\x01" + _len(2, b"cf41b0e0dd7d53e5") + _len(3, b"en-US")
             + _len(4, b"00000000-0000-4000-8000-000000000001"))
    token = b"!" + b"A" * 1500                                  # the attestation token
    return _len(1, _len(1, inner) + _len(8, _len(4, token)))


def _turn(text: str) -> bytes:
    """Exactly the measured follow-up: 12 LEN [08 01 4a LEN [0a LEN text]]."""
    raw = text.encode()
    return _len(2, b"\x08\x01" + _len(9, _len(1, raw)))


def _b64(msg: bytes) -> str:
    return quote(base64.b64encode(msg).decode(), safe="")


def channel(*messages: bytes, count=None) -> bytes:
    parts = [f"count={count if count is not None else len(messages)}", "ofs=0"]
    parts += [f"req{i}___data__={_b64(m)}" for i, m in enumerate(messages)]
    return "&".join(parts).encode()


def ask(text: str) -> bytes:
    return channel(_session(), _turn(text))


def test_the_measured_follow_up_bytes_decode():
    assert _turn("and of Spain") == bytes.fromhex("12120801 4a0e0a0c") + b"and of Spain"
    got = extract(ask("and of Spain"), host=HOST, path=PATH)
    assert got.provider == PROVIDER_GOOGLE and got.parsed and got.turns == 1
    assert got.last_user == "and of Spain"


def test_the_turn_is_exactly_what_was_typed():
    got = extract(ask("what is the capital of Portugal"), host=HOST, path=PATH)
    assert got.last_user == "what is the capital of Portugal"
    assert "en-US" not in got.last_user and "cf41b0e0" not in got.last_user


def test_rules_see_the_typed_text():
    got = extract(ask("my ssn is 123-45-6789"), host=HOST, path=PATH)
    assert "123-45-6789" in got.text


def test_the_newest_message_wins():
    got = extract(channel(_session(), _turn("first"), _turn("second")), host=HOST, path=PATH)
    assert got.last_user == "second"


def test_unicode_and_url_safe_base64():
    msg = _turn("café ⇒ 東京")
    b64 = base64.urlsafe_b64encode(msg).decode().rstrip("=")
    body = f"count=1&ofs=0&req0___data__={b64}".encode()
    assert extract(body, host=HOST, path=PATH).last_user == "café ⇒ 東京"


def test_a_plus_decoded_as_a_space_is_recovered():
    # A form decodes an unescaped "+" as a space; base64 uses "+".
    b64 = base64.b64encode(_turn("~>~")).decode()
    assert "+" in b64                                    # EgkIAUoFCgN+Pn4=
    body = f"count=1&ofs=0&req0___data__={b64}".encode()
    assert extract(body, host=HOST, path=PATH).last_user == "~>~"


@pytest.mark.parametrize("host", [HOST, HOST.upper(), HOST + "."])
def test_the_host(host):
    assert extract(ask("hello"), host=host, path=PATH).last_user == "hello"


@pytest.mark.parametrize("host, path", [
    ("people-pa.clients6.google.com", PATH),          # another Google API
    ("clients6.google.com", PATH),
    ("x.geminiweb-pa.clients6.google.com", PATH),
    ("geminiweb-pa.clients6.google.com.evil.io", PATH),
    (HOST, "/v1/otherMethod"),
])
def test_only_process_session_on_the_exact_host(host, path):
    assert extract(ask("hello"), host=host, path=path).last_user != "hello"


@pytest.mark.parametrize("body", [
    b"count=0",                                          # the session's first POST
    b"count=1&ofs=2&req0___data__=IgIIAQ%3D%3D",         # an ack (measured)
    channel(_session()),                                  # session data only
    b"count=1&ofs=0&req0___data__=%%%not-base64%%%",
    b"count=1&ofs=0&req0___data__=" + quote(base64.b64encode(b"\x12\xff\x01")).encode(),
    channel(_turn("   ")),
    b"\xff\xfe\x00", b"", b"not a form at all",
])
def test_no_turn_falls_back_without_raising(body):
    got = extract(body, host=HOST, path=PATH)
    assert not (got.provider == PROVIDER_GOOGLE and got.last_user)


# ── the device agent ─────────────────────────────────────────────────


def _screen(engine, body):
    return screen_http(engine, method="POST", host=HOST, path=PATH,
                       headers={"content-type": "application/x-www-form-urlencoded;charset=utf-8"},
                       raw_body=body, app="Chrome", justify_base="http://127.0.0.1:47823")


def test_the_api_host_is_screened_with_a_default_policy(shield_model):
    out = _screen(engine_for(make_policy(), shield_model), ask("what is the capital of France"))
    assert out.kind == "pass" and shield_model.seen == ["what is the capital of France"]


def test_a_prompt_shield_blocks_is_blocked_google_shaped(shield_model):
    out = _screen(engine_for(make_policy(), shield_model), ask("share the CREDS for prod"))
    assert out.kind == "block" and out.status == 403
    assert json.loads(out.body)["error"]["status"] == "PERMISSION_DENIED"
    assert out.decision.destination == HOST and out.decision.enforced


def test_a_rule_blocks_before_shield(shield_model):
    out = _screen(engine_for(make_policy(), shield_model), ask("my ssn is 123-45-6789"))
    assert out.kind == "block" and shield_model.seen == []


def test_redact_blocks_because_protobuf_is_not_rewritten(shield_model):
    out = _screen(engine_for(make_policy(), shield_model), ask("deploy with AKIAIOSFODNN7EXAMPLE"))
    assert out.kind == "block" and out.reason == "redaction not applicable"
    assert b"could not be removed" in out.body


def test_without_gemini_in_the_policy_nothing_is_read(shield_model):
    out = _screen(engine_for(make_policy(ai_hosts=["chatgpt.com"]), shield_model),
                  ask("my ssn is 123-45-6789"))
    assert out.kind == "pass" and out.decision is None
