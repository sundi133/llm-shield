"""AI replies in the ChatGPT and Claude desktop apps, monitor only
(docs/specs/ai-reply-inspection.md, task 5).

The browser extension checks replies on the page. Desktop apps have no page,
so the agent reads the reply as it streams through its proxy:

- the stream is passed on chunk by chunk, byte for byte unchanged; the tee
  only copies the reply text aside (at most ``max_chars``), never the raw
  stream;
- when the stream ends, the text goes to Shield's /guardrails/output with
  ``source: ai_reply``, off the proxy's event loop; a flagged reply gives a
  desktop notification and Shield writes the Telemetry row;
- nothing is ever held, rewritten or blocked: the reply is already on screen.

Off unless the signed bundle carries ``ai_reply`` (the tenant turned AI reply
inspection on). Browsers are left to the extension.

Formats read:
- ChatGPT (POST /backend-api/conversation and /backend-api/f/conversation):
  the full-message events (``message.content.parts``) and the delta events
  (``{"p": "/message/content/parts/0", "o": "append", "v": "..."}``, a bare
  ``{"v": "..."}`` continuing the last append, and ``"o": "patch"`` lists);
- Claude (POST /api/organizations/<org>/chat_conversations/<id>/completion
  and retry_completion): ``content_block_delta`` text deltas and the older
  ``{"completion": "..."}``.
Anything else leaves the text as it was; a reply with no text is not sent.
"""
from __future__ import annotations

import json
import os
import re
from typing import Callable, Optional

STREAM_ENV = "VOTAL_STREAM_REPLIES"     # "off": AI replies buffered again (before 0.9.2)
MIN_CHARS = 40                          # shorter replies are not sent (spec §7)
DEFAULT_MAX_CHARS = 32000
MAX_LINE = 1024 * 1024                  # one SSE line longer than this is skipped

_CHATGPT_HOSTS = ("chatgpt.com", "chat.openai.com")
_CHATGPT_PATH = re.compile(r"^/backend-api/(?:f/)?conversation/?(?:\?.*)?$")
_CLAUDE_PATH = re.compile(r"^/api/organizations/[0-9a-fA-F-]{8,}/chat_conversations/"
                          r"([0-9a-fA-F-]{8,})/(?:retry_)?completion/?(?:\?.*)?$")
_PARTS = re.compile(r"^/message/content/parts/\d+$")


def streaming_on(env=os.environ) -> bool:
    return str(env.get(STREAM_ENV, "")).strip().lower() not in ("off", "0", "false", "no")


def settings(policy: Optional[dict]) -> Optional[dict]:
    """The bundle's reply section when the tenant turned inspection on."""
    s = (policy or {}).get("ai_reply")
    return s if isinstance(s, dict) and s.get("enabled") is True else None


def _host_in(host: str, hosts) -> bool:
    h = (host or "").lower().rstrip(".")
    return any(h == x or h.endswith("." + x) for x in hosts)


def endpoint(method: str, host: str, path: str) -> Optional[str]:
    """"chatgpt" or "claude" for a reply stream request, else None."""
    if (method or "").upper() != "POST":
        return None
    if _host_in(host, _CHATGPT_HOSTS) and _CHATGPT_PATH.match(path or ""):
        return "chatgpt"
    if _host_in(host, ("claude.ai",)) and _CLAUDE_PATH.match(path or ""):
        return "claude"
    return None


def claude_conversation(path: str) -> str:
    m = _CLAUDE_PATH.match(path or "")
    return m.group(1) if m else ""


def is_desktop_app(user_agent: str) -> bool:
    """The ChatGPT app sends "ChatGPT/<version> (...)", the Claude app an
    Electron user agent naming "Claude/". A browser (Mozilla/..., no
    Electron) is the extension's to check."""
    ua = user_agent or ""
    if "Electron/" in ua or ua.startswith("ChatGPT/") or re.search(r"\bClaude/\d", ua):
        return True
    return not ua.startswith("Mozilla/")


def is_event_stream(content_type: str) -> bool:
    return (content_type or "").split(";")[0].strip().lower() == "text/event-stream"


class ReplyText:
    """The reply's text, built up one SSE line at a time. Never raises."""

    def __init__(self, kind: str, max_chars: int = DEFAULT_MAX_CHARS):
        self.kind, self.max_chars = kind, max(1, int(max_chars))
        self.text = ""
        self.truncated = False
        self.failed = 0                  # lines that were not readable
        self._partial = b""
        self._last_path = ""
        self._last_op = ""
        self._skip_line = False

    # -- the stream --------------------------------------------------------

    def feed(self, data: bytes) -> None:
        if not data:
            return
        buf = self._partial + data
        lines = buf.split(b"\n")
        partial = lines.pop()
        for raw in lines:
            if self._skip_line:              # the rest of a line that was too long
                self._skip_line = False
                continue
            self._line(raw.rstrip(b"\r"))
        if len(partial) > MAX_LINE:
            if not self._skip_line:
                self.failed += 1
            partial, self._skip_line = b"", True
        self._partial = partial

    def finish(self) -> str:
        if self._partial and not self._skip_line:
            self._line(self._partial.rstrip(b"\r"))
        self._partial = b""
        return self.text

    # -- one line ----------------------------------------------------------

    def _line(self, raw: bytes) -> None:
        if not raw.startswith(b"data:"):
            return
        payload = raw[5:].strip()
        if not payload or payload == b"[DONE]" or payload[:1] not in (b"{", b"["):
            return
        try:
            obj = json.loads(payload)
        except ValueError:
            self.failed += 1
            return
        try:
            if self.kind == "claude":
                self._claude(obj)
            else:
                self._chatgpt(obj)
        except Exception:
            self.failed += 1

    def _set(self, text: str) -> None:
        if len(text) > self.max_chars:
            text, self.truncated = text[:self.max_chars], True
        self.text = text

    def _append(self, more: str) -> None:
        if not isinstance(more, str) or not more:
            return
        room = self.max_chars - len(self.text)
        if room <= 0:
            self.truncated = True
            return
        if len(more) > room:
            more, self.truncated = more[:room], True
        self.text += more

    def _claude(self, obj) -> None:
        if not isinstance(obj, dict):
            return
        if obj.get("type") == "content_block_delta":
            delta = obj.get("delta") or {}
            if delta.get("type") in ("text_delta", None):
                self._append(delta.get("text") or "")
        elif isinstance(obj.get("completion"), str):
            self._append(obj["completion"])

    def _chatgpt(self, obj) -> None:
        if not isinstance(obj, dict):
            return
        msg = obj.get("message")
        if msg is None and obj.get("o") == "add" and isinstance(obj.get("v"), dict):
            msg = obj["v"].get("message")
        if isinstance(msg, dict):
            self._snapshot(msg)
            return
        if "v" not in obj and "o" not in obj:
            return
        if obj.get("o") == "patch" and isinstance(obj.get("v"), list):
            for op in obj["v"]:
                if isinstance(op, dict):
                    self._op(op)
            return
        self._op(obj)

    def _snapshot(self, msg: dict) -> None:
        role = ((msg.get("author") or {}).get("role")) or ""
        content = msg.get("content") or {}
        if role != "assistant" or content.get("content_type") not in ("text", "multimodal_text", None):
            return
        parts = [p for p in content.get("parts") or [] if isinstance(p, str)]
        if parts:
            self._set("\n".join(parts))

    def _op(self, op: dict) -> None:
        path = op.get("p", self._last_path)
        kind = op.get("o", self._last_op if "p" not in op else "replace")
        self._last_path, self._last_op = path, kind
        if not isinstance(path, str) or not _PARTS.match(path):
            return
        if kind == "append":
            self._append(op.get("v"))
        elif kind == "replace" and isinstance(op.get("v"), str):
            self._set(op["v"])


class Tee:
    """mitmproxy's ``flow.response.stream`` callable: returns every chunk as
    it came, copies the reply text aside, and calls ``on_end(reply)`` once
    when the stream ends (mitmproxy passes b"" then). Never raises."""

    def __init__(self, kind: str, on_end: Callable[["ReplyText"], None],
                 max_chars: int = DEFAULT_MAX_CHARS):
        self.reply = ReplyText(kind, max_chars)
        self.on_end = on_end
        self.ended = False

    def __call__(self, data: bytes) -> bytes:
        if data:
            try:
                self.reply.feed(data)
            except Exception:
                self.reply.failed += 1
            return data
        if not self.ended:
            self.ended = True
            try:
                self.reply.finish()
                self.on_end(self.reply)
            except Exception:
                pass
        return data
