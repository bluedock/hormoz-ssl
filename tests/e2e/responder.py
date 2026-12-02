import http.server, json, sys

STATE = sys.argv[1] if len(sys.argv) > 1 else "/challenges.json"


class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/.well-known/acme-challenge/"):
            try:
                d = json.load(open(STATE))
            except Exception:
                d = {}
            v = d.get(self.path.rsplit("/", 1)[-1])
            if v:
                b = v.encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)
                return
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *a):
        pass


http.server.ThreadingHTTPServer(("0.0.0.0", 80), H).serve_forever()
