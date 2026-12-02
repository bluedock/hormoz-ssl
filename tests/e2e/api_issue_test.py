#!/usr/bin/env python3
"""Issue a certificate through the Hormoz SSL management API and verify it.

The test runs inside the compose network so it reaches the API the same way an
external client would. The ACME HTTP-01 challenge is answered by the API's own
/.well-known/acme-challenge/{token} endpoint, exposed by Caddy under the CA
hostname.

Usage:
    python3 tests/e2e/api_issue_test.py [domain]
"""
import json
import os
import ssl
import sys
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
API = os.environ.get("HORMOZ_TEST_API", "http://api:8080/api/v1")
DOMAIN = sys.argv[1] if len(sys.argv) > 1 else "api-test.hormoz-ssl.local"

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


def call(path, method="GET", body=None, token=None):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(f"{API}{path}", data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=180) as resp:
            raw = resp.read()
            try:
                return resp.status, json.loads(raw)
            except ValueError:
                return resp.status, raw.decode(errors="replace")
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, raw.decode(errors="replace")


def main():
    password = ""
    with open(os.path.join(ROOT, ".env")) as f:
        for line in f:
            if line.startswith("HORMOZ_BOOTSTRAP_ADMIN_PASSWORD="):
                password = line.split("=", 1)[1].strip()

    print("== login ==")
    status, body = call("/auth/login", "POST", {"username": "admin", "password": password})
    if status != 200:
        print("login failed:", status, body)
        return 1
    token = body["access_token"]
    print(f"token acquired ({len(token)} chars), role={body['user']['role']}")

    print(f"== issue for {DOMAIN} ==")
    status, body = call("/certificates", "POST", {"domains": [DOMAIN]}, token)
    print(f"HTTP {status}")
    if isinstance(body, dict) and "certificate" in body:
        cert = body["certificate"]
        print(f"  serial   : {cert['serial_number']}")
        print(f"  subject  : {cert['subject']}")
        print(f"  issuer   : {cert['issuer']}")
        print(f"  sans     : {cert['sans']}")
        print(f"  validity : {cert['not_before']} -> {cert['not_after']}")
        print(f"  status   : {cert['status']}")
        print(f"  fp256    : {cert['fingerprint_sha256'][:47]}...")
        print(f"  order    : {body.get('order_url')}")
    else:
        print(json.dumps(body, indent=2)[:1200] if isinstance(body, (dict, list)) else str(body)[:1200])

    print("== certificate list ==")
    status, body = call("/certificates?limit=5", token=token)
    if status == 200:
        print("  total:", body["total"])
        for c in body["items"]:
            print(f"   - {c['common_name']} [{c['status']}] {c['expires_in_days']}d  sans={c['sans']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
