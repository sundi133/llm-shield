"""HTTP hook endpoint for task 0. Logs method, path, selected headers and
body to http_calls.jsonl; answers per <dir>/http.mode: allow | deny | 500 |
sleep | badjson. Usage: python3 -I http_hook_stub.py <dir> <port>"""
import json
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DIR, PORT = sys.argv[1], int(sys.argv[2])


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        try:
            mode = open(f"{DIR}/http.mode").read().strip()
        except OSError:
            mode = "allow"
        hdrs = {k: v for k, v in self.headers.items()
                if k.lower() in ("content-type", "user-agent", "x-api-key", "x-agent-key", "x-task0")}
        if "x-api-key" in {k.lower() for k in hdrs}:
            hdrs = {k: ("<present>" if k.lower() == "x-api-key" else v) for k, v in hdrs.items()}
        with open(f"{DIR}/http_calls.jsonl", "a") as f:
            f.write(json.dumps({"ts": time.time(), "path": self.path, "mode": mode, "headers": hdrs,
                                "body": raw.decode("utf-8", "replace")}) + "\n")
        if mode == "sleep":
            time.sleep(60)
        if mode == "500":
            self.send_response(500); self.end_headers(); return
        body = {"allow": "{}", "badjson": "not json",
                "deny": json.dumps({"permissionDecision": "deny",
                                    "permissionDecisionReason": "TASK0 http deny"})}.get(mode, "{}")
        b = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
