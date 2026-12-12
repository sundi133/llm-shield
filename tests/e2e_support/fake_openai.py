"""A scripted stand-in for an OpenAI-compatible chat model, to drive the real
GitHub Copilot CLI in tests without a model or an account
(COPILOT_PROVIDER_BASE_URL points at ``url + "/v1"``, COPILOT_OFFLINE=true).

``steps`` is the script: each step is {"tool": name, "args": {...}} or
{"text": "..."}. The step played is the number of tool results already in
the conversation, so each tool call is followed by the next step. When the
script runs out, the answer is a final text. Every request is kept in
``seen``; ``tool_results()`` is what the hooks let the model read. Streaming
(SSE) and plain JSON are both answered. The same protocol as task 0's
examples/agent-hooks/copilot-task0/model_stub.py, in-process.
"""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def _text(content) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return " ".join(p.get("text", "") for p in content if isinstance(p, dict))
    return ""


class FakeOpenAI:
    def __init__(self, steps: list[dict]):
        self.steps, self.seen = list(steps), []
        self._srv = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self.url = f"http://127.0.0.1:{self._srv.server_address[1]}"

    def __enter__(self):
        threading.Thread(target=self._srv.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc):
        self._srv.shutdown()

    def tool_results(self) -> list[str]:
        out = []
        for req in self.seen:
            for m in req.get("messages") or []:
                if m.get("role") == "tool":
                    out.append(_text(m.get("content")))
        return out

    def asked_with_tools(self) -> int:
        """Requests that offered the model tools (a real turn, not a title)."""
        return sum(1 for r in self.seen if r.get("tools"))

    def _handler(self):
        fake = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _json(self, code, obj):
                body = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                self._json(200, {"object": "list", "data": [{"id": "e2e", "object": "model"}]})

            def do_POST(self):
                try:
                    req = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
                except ValueError:
                    return self._json(400, {"error": "bad json"})
                fake.seen.append(req)
                msgs = req.get("messages") or []
                done = sum(1 for m in msgs if m.get("role") == "tool")
                step = fake.steps[done] if done < len(fake.steps) else None
                if step and "tool" in step and req.get("tools"):
                    call = {"index": 0, "id": f"call_e2e_{done}", "type": "function",
                            "function": {"name": step["tool"],
                                         "arguments": json.dumps(step.get("args", {}))}}
                    return self._answer(req, None, call)
                text = (step or {}).get("text") or f"E2E-FINAL tool_results={done}"
                return self._answer(req, text, None)

            def _answer(self, req, text, call):
                model = req.get("model", "e2e")
                finish = "tool_calls" if call else "stop"
                usage = {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
                if not req.get("stream"):
                    msg = {"role": "assistant", "content": text}
                    if call:
                        msg["tool_calls"] = [{k: v for k, v in call.items() if k != "index"}]
                    return self._json(200, {
                        "id": "chatcmpl-e2e", "object": "chat.completion",
                        "created": int(time.time()), "model": model, "usage": usage,
                        "choices": [{"index": 0, "message": msg, "finish_reason": finish}]})
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.end_headers()

                def chunk(delta, fin=None, use=None):
                    obj = {"id": "chatcmpl-e2e", "object": "chat.completion.chunk",
                           "created": int(time.time()), "model": model,
                           "choices": [{"index": 0, "delta": delta, "finish_reason": fin}]}
                    if use:
                        obj["usage"] = use
                    self.wfile.write(f"data: {json.dumps(obj)}\n\n".encode())
                    self.wfile.flush()

                delta = {"role": "assistant"}
                if text is not None:
                    delta["content"] = text
                if call:
                    delta["tool_calls"] = [call]
                chunk(delta)
                chunk({}, finish, usage)
                self.wfile.write(b"data: [DONE]\n\n")
                self.wfile.flush()
        return H
