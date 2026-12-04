#!/usr/bin/env python3
"""HTTP-01 challenge responder for the Hormoz SSL platform.

step-ca validates an HTTP-01 challenge by fetching

    http://<domain>/.well-known/acme-challenge/<token>

For a private CA platform that issues certificates on behalf of its own
infrastructure, the platform itself knows the key authorization for every
token it created. This responder serves exactly those tokens from the
platform database.

It is deployed as an internal-only container: it is never published on the
host, so it does not compete with any service that already owns port 80.
step-ca resolves the validation target through Docker's embedded DNS, which
is why the responder is attached to the same network and given the
HORMOZ_TEST_DOMAIN alias.
"""
import json
import os
import re
import sys
import urllib.error
import urllib.request

API = os.environ.get("API_BASE", "http://api:8080").rstrip("/")
PORT = int(os.environ.get("PORT", "80"))
TIMEOUT = float(os.environ.get("TIMEOUT", "10"))
# Optional directory with externally created challenge files, for example the
# webroot of an ACME client that writes the token itself.
WEBROOT = os.environ.get("WEBROOT", "")
# Optional JSON file with {"<token>": "<key authorization>"} entries.
STATE_FILE = os.environ.get("STATE_FILE", "")


def serve(port=PORT, handler=None):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            if self.path == "/healthz":
                body = b"ok\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)
                return
            prefix = "/.well-known/acme-challenge/"
            if not self.path.startswith(prefix):
                self.send_error(404)
                return
            token = self.path[len(prefix):].split("?")[0]
            # ACME tokens are base64url strings. Rejecting everything else
            # prevents ../ traversal into files outside the webroot.
            if not token or len(token) > 255 or not re.fullmatch(r"[A-Za-z0-9_-]+", token):
                self.send_error(404)
                return
            if STATE_FILE:
                try:
                    with open(STATE_FILE) as fh:
                        value = json.load(fh).get(token)
                except (OSError, ValueError):
                    value = None
                if value:
                    body = value.encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                    return
            if WEBROOT:
                candidates = [
                    os.path.join(WEBROOT, token),
                    os.path.join(WEBROOT, ".well-known", "acme-challenge", token),
                ]
                root = os.path.realpath(WEBROOT)
                candidate = next(
                    (c for c in candidates
                     if os.path.isfile(c) and os.path.realpath(c).startswith(root + os.sep)),
                    None,
                )
                if candidate:
                    with open(candidate, "rb") as fh:
                        body = fh.read()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                    return
            try:
                req = urllib.request.Request(
                    f"{API}/.well-known/acme-challenge/{token}",
                    headers={"Accept": "text/plain"},
                )
                with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
                    body = resp.read()
            except urllib.error.HTTPError:
                self.send_error(404)
                return
            except Exception:
                self.send_error(502)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt, *args):
            sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))
            sys.stderr.flush()

    httpd = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    httpd.daemon_threads = True
    sys.stderr.write(f"challenge responder listening on :{port}, api={API}\n")
    sys.stderr.flush()
    httpd.serve_forever()


if __name__ == "__main__":
    serve()