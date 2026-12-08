"""The browser extension's upload exception requests must match the server.

docs/specs/extension-upload-exception.md. The extension is plain JS shipped
outside this repo's Python; nothing else notices when a field name, a path or
the grant header drifts from the routes it calls.
"""

import hashlib
import json
import inspect
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXT = os.path.join(ROOT, "examples", "browser-extension")


def _read(name):
    with open(os.path.join(EXT, name)) as f:
        return f.read()


CLIENT = _read("exception_client.js")
BACKGROUND = _read("background.js")


def _request_file_body():
    start = CLIENT.index("async function requestFileException")
    return CLIENT[start:CLIENT.index("\n}\n", start)]


def test_the_multipart_fields_are_the_ones_the_route_reads():
    from api.routes_exceptions import request_file_exception

    accepted = set(inspect.signature(request_file_exception).parameters) - {"request"}
    sent = set(re.findall(r'form\.append\("([a-z_]+)"', _request_file_body()))
    assert sent == accepted == {"file", "reason", "destination"}


def test_the_path_is_a_shipped_route():
    from api.routes_exceptions import router

    served = {(m, r.path) for r in router.routes for m in r.methods}
    assert ("POST", "/v1/shield/exceptions/file") in served
    assert '"/v1/shield/exceptions/file"' in _request_file_body()


def test_the_grant_header_is_the_one_the_guard_reads():
    from core import prompt_exceptions as pe

    sent = re.search(r'const GRANT_HEADER = "([^"]+)"', CLIENT).group(1)
    assert sent.lower() == pe.GRANT_HEADER
    # The file screen attaches it, as the prompt screen does.
    screen_file = BACKGROUND[BACKGROUND.index("async function screenFile"):]
    screen_file = screen_file[:screen_file.index("\n}\n")]
    assert "headers[GRANT_HEADER] = exc.grant" in screen_file
    assert "grantForHash(deps, hash" in screen_file
    assert "afterSendHash(deps, hash" in screen_file


def test_the_file_hash_matches_the_servers():
    """The same vector the node test checks against bytesHash."""
    assert hashlib.sha256(b"abc").hexdigest() == \
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert 'crypto.subtle.digest("SHA-256", bytes)' in CLIENT


def test_the_request_and_the_screen_carry_the_same_identity():
    """A grant and a standing exception bind to who asked; the screen must
    present the same headers or the approval never matches."""
    screen_file = BACKGROUND[BACKGROUND.index("async function screenFile"):]
    assert "const headers = shieldHeaders(cfg, identity, meta.origin);" in screen_file
    handler = BACKGROUND[BACKGROUND.index('"shield-exception-request-file"'):]
    assert "await excDeps(msg.origin)" in handler[:handler.index("return true;")]


# ── docs/specs/agent-extension-one-upload-check.md: the extension <-> agent contract ──

AGENT_CLIENT = _read("agent_client.js")
LOCAL_API = open(os.path.join(ROOT, "packages", "votal-device-agent", "votal_device_agent",
                              "local_api.py")).read()


def test_the_routes_the_extension_calls_are_the_agents():
    for path in ("/v1/local/uploads", "/v1/local/exception", "/v1/local/check"):
        assert f'agentCall("{path}"' in AGENT_CLIENT, path
        assert f'self.path == "{path}"' in LOCAL_API, path
    # The fields each route reads are the ones sent.
    assert 'agentCall("/v1/local/uploads", { destination })' in AGENT_CLIENT
    assert 'dest = body.get("destination")' in LOCAL_API
    assert "{ token, reason }" in AGENT_CLIENT and "{ token }" in AGENT_CLIENT
    assert 'token, reason = body.get("token"), body.get("reason")' in LOCAL_API


def test_uploads_are_left_to_the_agent_only_on_its_yes_and_can_be_opted_out():
    screen_file = BACKGROUND[BACKGROUND.index("async function screenFile"):]
    head = screen_file[:screen_file.index("if (!cfg.shieldUrl)")]
    assert "(await agentScreensUploads(meta.origin)) === true" in head
    assert "deferUploadsToAgent !== false" in head
    schema = json.load(open(os.path.join(EXT, "managed_schema.json")))
    assert schema["properties"]["deferUploadsToAgent"]["type"] == "boolean"

