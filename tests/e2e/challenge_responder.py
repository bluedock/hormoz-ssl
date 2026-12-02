#!/usr/bin/env python3
"""Minimal HTTP-01 challenge responder used by the Hormoz SSL e2e test.

Serves the key authorization for a challenge token at
/.well-known/acme-challenge/<token>. The token->key mapping is written by the
test process into a JSON file that this responder polls.
"""
import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

STATE_FILE = sys.argv[1] if len(sys.argv) > 1 else "/tmp/hz-challenges.json"
BIND = sys.argv[2] if len(sys.argv) > 2 else "127.0.0.1"
PORT = int(sys.argv[3]) if len(sys.argv) > 3 else 80


def load():
    try:
        with open(STATE_FILE) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/.well-known/acme-challenge/"):
            token = self.path.rsplit("/", 1)[-1]
            value = load().get(token)
            if value:
                body = value.encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer((BIND, PORT), Handler).serve_forever()
