"""Serve an ASGI app (Shield's real app) on a loopback port for a real client
such as the Copilot CLI, without uvicorn: each request is handed to
Starlette's TestClient. Requests are served one at a time, which is how a
coding agent's hooks arrive. Every request is kept in ``seen``."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

_HOP = {"connection", "keep-alive", "transfer-encoding", "content-length", "host"}


class AsgiBridge:
    def __init__(self, app):
        from starlette.testclient import TestClient
        self.client = TestClient(app, raise_server_exceptions=False)
        self.seen: list[dict] = []
        self._lock = threading.Lock()
        bridge = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _forward(self, method):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                headers = {k: v for k, v in self.headers.items() if k.lower() not in _HOP}
                with bridge._lock:
                    r = bridge.client.request(method, self.path, content=body, headers=headers)
                    bridge.seen.append({"method": method, "path": self.path, "body": body,
                                        "headers": {k.lower(): v for k, v in headers.items()},
                                        "status": r.status_code, "answer": r.content})
                self.send_response(r.status_code)
                for k, v in r.headers.items():
                    if k.lower() not in _HOP:
                        self.send_header(k, v)
                self.send_header("Content-Length", str(len(r.content)))
                self.end_headers()
                self.wfile.write(r.content)

            def do_POST(self):
                self._forward("POST")

            def do_GET(self):
                self._forward("GET")

        self._srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self._srv.server_address[1]}"

    def __enter__(self):
        threading.Thread(target=self._srv.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc):
        self._srv.shutdown()
        self.client.close()
