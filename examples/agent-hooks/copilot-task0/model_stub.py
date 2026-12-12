"""Scripted OpenAI-compatible model for task 0 (no real model, no network).

POST /v1/chat/completions: logs the request to requests.jsonl, then answers
from script.json: a list of steps, each {"tool": name, "args": {...}} or
{"text": "..."}. The step is the number of tool results already in the
conversation, so each tool call is followed by the next step. When the
script runs out it answers with a final text that quotes what the model saw
last (the last tool result and any hook context), so the run's output shows
it. Streams (SSE) when the request asks to.

Usage: python3 -I model_stub.py <dir> <port>
"""
import json
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DIR, PORT = sys.argv[1], int(sys.argv[2])


def load_script():
    try:
        with open(f"{DIR}/script.json", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return []


def text_of(content):
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return " ".join(p.get("text", "") for p in content if isinstance(p, dict))
    return ""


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
        self._json(200, {"object": "list", "data": [{"id": "task0", "object": "model"}]})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n)
        try:
            req = json.loads(raw)
        except ValueError:
            return self._json(400, {"error": "bad json"})
        with open(f"{DIR}/requests.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps({"ts": time.time(), "path": self.path, "body": req}) + "\n")
        msgs = req.get("messages") or []
        done = sum(1 for m in msgs if m.get("role") == "tool")
        script = load_script()
        step = script[done] if done < len(script) else None
        if step and "tool" in step:
            call = {"index": 0, "id": f"call_task0_{done}", "type": "function",
                    "function": {"name": step["tool"], "arguments": json.dumps(step.get("args", {}))}}
            return self._answer(req, None, call)
        if step and "text" in step:
            return self._answer(req, step["text"], None)
        last_tool = next((text_of(m.get("content")) for m in reversed(msgs) if m.get("role") == "tool"), "")
        last_user = next((text_of(m.get("content")) for m in reversed(msgs) if m.get("role") == "user"), "")
        summary = f"TASK0-FINAL tool_results={done} last_tool={last_tool[:400]!r} last_user={last_user[-400:]!r}"
        return self._answer(req, summary, None)

    def _answer(self, req, text, call):
        model = req.get("model", "task0")
        finish = "tool_calls" if call else "stop"
        if not req.get("stream"):
            msg = {"role": "assistant", "content": text}
            if call:
                msg["tool_calls"] = [{k: v for k, v in call.items() if k != "index"}]
            return self._json(200, {"id": "chatcmpl-task0", "object": "chat.completion",
                                    "created": int(time.time()), "model": model,
                                    "choices": [{"index": 0, "message": msg, "finish_reason": finish}],
                                    "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}})
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()

        def chunk(delta, fin=None, usage=None):
            obj = {"id": "chatcmpl-task0", "object": "chat.completion.chunk", "created": int(time.time()),
                   "model": model, "choices": [{"index": 0, "delta": delta, "finish_reason": fin}]}
            if usage:
                obj["usage"] = usage
            self.wfile.write(f"data: {json.dumps(obj)}\n\n".encode())
            self.wfile.flush()

        delta = {"role": "assistant"}
        if text is not None:
            delta["content"] = text
        if call:
            delta["tool_calls"] = [call]
        chunk(delta)
        chunk({}, finish, {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15})
        self.wfile.write(b"data: [DONE]\n\n")
        self.wfile.flush()


ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
