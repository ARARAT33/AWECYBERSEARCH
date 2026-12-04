"""Loopback-only controller API for enrolled agents to retrieve signed policies.

Expose this service remotely only behind a separately configured TLS reverse proxy.
"""
from __future__ import annotations

import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from .fleet_store import FleetError, FleetStore


def create_controller_server(store: FleetStore, host: str = "127.0.0.1", port: int = 8766) -> ThreadingHTTPServer:
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("controller API must bind to loopback; use a TLS reverse proxy for remote access")
    if not 0 <= port <= 65535:
        raise ValueError("port must be between 0 and 65535")

    class Handler(BaseHTTPRequestHandler):
        server_version = "AWECYBERSEARCH-CONTROLLER/0.1"
        sys_version = ""

        def log_message(self, format: str, *args: object) -> None:
            return

        def _send(self, status: int, payload: bytes, content_type: str = "application/json") -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'none'")
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self) -> None:
            host_header = self.headers.get("Host", "").lower()
            allowed_hosts = {"localhost", "127.0.0.1", f"localhost:{self.server.server_port}",
                             f"127.0.0.1:{self.server.server_port}"}
            if host_header not in allowed_hosts:
                self._send(403, b'{"error":"host_not_allowed"}')
                return
            path = urlsplit(self.path).path
            match = re.fullmatch(r"/v1/agent/([A-Za-z0-9._:-]{1,128})/policy", path)
            if not match:
                self._send(404, b'{"error":"not_found"}')
                return
            authorization = self.headers.get("Authorization", "")
            if not authorization.startswith("Bearer ") or len(authorization) > 520:
                self._send(401, b'{"error":"unauthorized"}')
                return
            token = authorization[7:]
            try:
                envelope = store.get_policy(match.group(1), token)
            except PermissionError:
                self._send(401, b'{"error":"unauthorized"}')
                return
            except FleetError:
                self._send(404, b'{"error":"policy_unavailable"}')
                return
            self._send(200, json.dumps(envelope, separators=(",", ":")).encode("utf-8"))

        def do_POST(self) -> None:
            self._send(405, b'{"error":"method_not_allowed"}')

        def do_PUT(self) -> None:
            self._send(405, b'{"error":"method_not_allowed"}')

        def do_DELETE(self) -> None:
            self._send(405, b'{"error":"method_not_allowed"}')

    return ThreadingHTTPServer((host, port), Handler)
