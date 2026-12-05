#!/usr/bin/env python3
"""Disposable loopback fixture for the Codex plugin helper tests."""

from __future__ import annotations

import argparse
import json
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class FixtureHandler(BaseHTTPRequestHandler):
    server_version = "ModelWardenStatusFixture/1"
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:  # noqa: N802 - stdlib handler API
        mode = os.environ.get("MODELWARDEN_FIXTURE_MODE", "normal")
        if mode == "timeout":
            time.sleep(5)

        if self.path == "/health":
            status = 503 if mode == "non200" else 302 if mode == "redirect" else 200
            payload = {"status": "down" if status == 503 else "ok"}
        elif self.path == "/v1/models":
            expected_auth = os.environ.get("MODELWARDEN_FIXTURE_EXPECTED_AUTH", "")
            if mode == "reflection" and (
                not expected_auth or self.headers.get("Authorization") != expected_auth
            ):
                self.send_response(401)
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
                return
            status = 200
            if mode == "malformed":
                payload = {"object": "list", "data": [{"name": "missing-id"}]}
            else:
                payload = {
                    "object": "list",
                    "data": [
                        {"id": "fixture-secret-do-not-print" if mode == "reflection" else "general", "owned_by": "fixture", "reasoning": True},
                        {"id": "deep", "owned_by": "fixture", "reasoning": True},
                    ],
                }
        else:
            status = 404
            payload = {"error": "not_found"}

        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format: str, *_args: object) -> None:
        return


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ready-file", required=True, type=Path)
    args = parser.parse_args()

    server = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
    args.ready_file.write_text(str(server.server_address[1]), encoding="ascii")
    try:
        server.serve_forever(poll_interval=0.05)
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
