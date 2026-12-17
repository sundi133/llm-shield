"""Reproduction: an exception approved in the browser is still blocked by the
device agent on the same laptop.

When the extension cannot reach the agent (native messaging hello fails:
Firefox, an extension id the host does not list, a stopped agent), it screens
and asks Shield directly, as `X-Agent-Key: <user>`. The approval is bound to
that user. The browser then sends the prompt, the agent's proxy checks it
with the laptop's device key (`device:dev_1`), and no approval matches.
"""
import pytest

from tests.test_exception_device_keys import (  # noqa: F401  (fixtures)
    DEV, _fresh_rules, device)
from tests.test_prompt_exceptions import (  # noqa: F401  (fixtures)
    ASK, KEY, PROMPT, REVIEW, app, client, enabled)

EXT = {**KEY, "x-agent-key": "ana@co.com", "x-device-id": "ext-7f3a",
       "x-shield-destination": "chatgpt.com"}


def _extension_asks_and_is_approved(client, scope="prompt"):
    assert client.post("/guardrails/input", json={"message": PROMPT}, headers=EXT) \
        .json()["action"] == "block"
    r = client.post(ASK, json={"prompt": PROMPT, "destination": "chatgpt.com",
                               "reason": "Customer asked for it"}, headers=EXT)
    assert r.status_code == 201, r.text
    rid = r.json()["request_id"]
    r = client.post(f"{REVIEW}/{rid}/approve", headers=KEY,
                    json={"reason": "Customer asked for it", "always": {"scope": scope}})
    assert r.status_code == 200, r.text


def test_the_extension_check_passes_after_approval(client, enabled, device):
    _extension_asks_and_is_approved(client)
    assert client.post("/guardrails/input", json={"message": PROMPT}, headers=EXT) \
        .json()["action"] == "pass"


@pytest.mark.xfail(strict=True, reason="the gap: approval bound to the extension's user, "
                                       "the agent checks as device:dev_1")
def test_the_agent_check_of_the_same_send_is_released(client, enabled, device):
    _extension_asks_and_is_approved(client)
    out = client.post("/guardrails/input", json={"message": PROMPT}, headers=DEV).json()
    assert out["action"] == "pass"
