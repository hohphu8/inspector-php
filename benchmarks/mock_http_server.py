#!/usr/bin/env python3
"""Local controllable HTTP/1.1 mock server for CK14 outbound cURL tests.

Endpoints:
  GET/POST /v1/...        Optional query params: delay_ms, size, status
  GET      /v1/redirect   302 -> /v1/redirect-step2 -> 302 -> /v1/final
  GET      /v1/slow       Sleeps delay_ms (default 250ms) for timeout tests
  GET      /v1/404        HTTP 404
  GET      /v1/500        HTTP 500
"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse
import json
import signal
import socket
import sys
import time


class MockHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def log_message(self, format, *args):
        return

    def _handle(self, method: str):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)

        content_len = int(self.headers.get("Content-Length", "0") or "0")
        body_in = self.rfile.read(content_len) if content_len > 0 else b""

        delay_ms = int(qs.get("delay_ms", ["0"])[0])
        if parsed.path == "/v1/slow" and delay_ms == 0:
            delay_ms = 250
        if delay_ms > 0:
            time.sleep(delay_ms / 1000.0)

        if parsed.path == "/v1/redirect":
            self.send_response(302)
            self.send_header("Location", "/v1/redirect-step2")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if parsed.path == "/v1/redirect-step2":
            self.send_response(302)
            self.send_header("Location", "/v1/final")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        status = int(qs.get("status", ["200"])[0])
        if parsed.path == "/v1/404":
            status = 404
        elif parsed.path == "/v1/500":
            status = 500

        req_size = int(qs.get("size", ["0"])[0])
        if req_size > 0:
            payload = (b"x" * req_size)
            ctype = "application/octet-stream"
        else:
            payload = json.dumps({
                "ok": status < 400,
                "method": method,
                "path": parsed.path,
                "received_bytes": len(body_in),
            }).encode("utf-8")
            ctype = "application/json"

        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if method != "HEAD":
            self.wfile.write(payload)

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def do_PUT(self):
        self._handle("PUT")

    def do_DELETE(self):
        self._handle("DELETE")


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    server = ThreadingHTTPServer(("127.0.0.1", port), MockHandler)
    actual_port = server.server_address[1]

    def stop_handler(_signum, _frame):
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, stop_handler)
    signal.signal(signal.SIGINT, stop_handler)

    print(f"READY 127.0.0.1:{actual_port}", flush=True)
    try:
        server.serve_forever(poll_interval=0.1)
    except (KeyboardInterrupt, SystemExit):
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
