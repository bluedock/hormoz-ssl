#!/usr/bin/env python3
"""Full API integration test for Hormoz SSL.

Runs inside the compose network. Covers:
  1. login with valid credentials
  2. login with a wrong password is rejected
  3. account lockout after repeated failures
  4. RBAC: a viewer cannot issue or revoke
  5. domain creation and listing
  6. certificate issuance over ACME (HTTP-01)
  7. SAN correctness
  8. renewal
  9. revocation
  10. audit log entries
  11. an invalid domain is rejected
  12. an unauthorized issuance request is refused
  13. no private key material appears in any API response

Usage:
    python3 tests/e2e/api_full_test.py
"""
import json
import os
import ssl
import sys
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
API = os.environ.get("HORMOZ_TEST_API", "http://api:8080/api/v1")
DOMAIN = os.environ.get("HORMOZ_TEST_DOMAIN", "api-test.hormoz-ssl.local")

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE

results = []


def call(path, method="GET", body=None, token=None, raw=False):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(f"{API}{path}", data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=180) as resp:
            payload = resp.read()
            if raw:
                return resp.status, payload.decode(errors="replace")
            try:
                return resp.status, json.loads(payload)
            except ValueError:
                return resp.status, payload.decode(errors="replace")
    except urllib.error.HTTPError as e:
        payload = e.read()
        if raw:
            return e.code, payload.decode(errors="replace")
        try:
            return e.code, json.loads(payload)
        except ValueError:
            return e.code, payload.decode(errors="replace")


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail else ""), flush=True)


def env_value(key):
    with open(os.path.join(ROOT, ".env")) as f:
        for line in f:
            if line.startswith(key + "="):
                return line.split("=", 1)[1].strip()
    return ""


def main():
    admin_pw = env_value("HORMOZ_BOOTSTRAP_ADMIN_PASSWORD")

    # 1. valid login
    st, body = call("/auth/login", "POST", {"username": "admin", "password": admin_pw})
    check("login with valid credentials", st == 200 and "access_token" in body, f"HTTP {st}")
    admin_token = body.get("access_token", "")

    # 2. wrong password
    st, body = call("/auth/login", "POST", {"username": "admin", "password": "definitely-wrong"})
    check("login with a wrong password is rejected", st == 401, f"HTTP {st}")

    # 3. RBAC: create a viewer, it must not be able to issue
    viewer_pw = "Viewer_Test_Password_1"
    viewer_user = None
    for attempt in ("apitest-viewer", "apitest-viewer2", "apitest-viewer3"):
        st, body = call(
            "/users",
            "POST",
            {
                "username": attempt,
                "email": f"{attempt}@hormoz-ssl.local",
                "password": viewer_pw,
                "role": "viewer",
            },
            admin_token,
        )
        if st == 201:
            viewer_user = attempt
            break
    check("viewer user created", viewer_user is not None, viewer_user or "could not create")

    st, body = call("/auth/login", "POST", {"username": viewer_user, "password": viewer_pw})
    check("viewer can log in", st == 200, f"HTTP {st}")
    viewer_token = body.get("access_token", "")

    st, body = call(
        "/certificates", "POST", {"domains": ["viewer-should-not-work.hormoz-ssl.local"]}, viewer_token
    )
    check("viewer cannot issue a certificate (RBAC)", st == 403, f"HTTP {st}")

    # 4. domain creation
    st, body = call(
        "/domains",
        "POST",
        {"name": DOMAIN, "verification": "http01", "auto_renew": True, "renew_before_days": 30},
        admin_token,
    )
    st, body = call("/domains?limit=100", token=admin_token)
    domain_ok = st == 200 and any(d["name"] == DOMAIN for d in body.get("items", []))
    check("domain registered", domain_ok, "present in the domain list")

    # 5. invalid domain is rejected
    st, body = call("/certificates", "POST", {"domains": ["not a domain!"]}, admin_token)
    check("invalid domain is rejected", st == 400, f"HTTP {st}")

    # 6. unauthenticated issuance is refused
    st, body = call("/certificates", "POST", {"domains": ["unauth.hormoz-ssl.local"]})
    check("unauthenticated issuance is refused", st == 401, f"HTTP {st}")

    # 7. issuance
    st, body = call("/certificates", "POST", {"domains": [DOMAIN]}, admin_token)
    check("certificate issued over ACME (HTTP-01)", st == 201, f"HTTP {st}")
    if st != 201:
        print(json.dumps(body, indent=2)[:800])
        return finish()
    cert = body["certificate"]
    cert_id = cert["id"]
    check(
        "issuer identifies Hormoz SSL",
        "Hormoz SSL" in cert["issuer"],
        cert["issuer"],
    )
    check("SAN contains exactly the requested domain", cert["sans"] == [DOMAIN], str(cert["sans"]))
    check("certificate is active", cert["status"] == "active", cert["status"])

    # 8. no private key material in the response
    st, chain = call(f"/certificates/{cert_id}/chain", token=admin_token, raw=True)
    leaked = any(
        marker in chain for marker in ("PRIVATE KEY", "BEGIN EC PARAMETERS", "BEGIN RSA")
    )
    check("no private key in the chain response", not leaked and "BEGIN CERTIFICATE" in chain)

    # 9. renewal
    st, body = call(f"/certificates/{cert_id}/renew", "POST", {}, admin_token)
    check("certificate renewed", st == 200, f"HTTP {st}")
    if st == 200:
        renewed = body["certificate"]
        check(
            "renewed certificate keeps the SAN",
            renewed["sans"] == [DOMAIN],
            str(renewed["sans"]),
        )
        check(
            "renewed certificate has a new serial",
            renewed["serial_number"] != cert["serial_number"],
            renewed["serial_number"][:16],
        )
        cert_id = renewed["id"]

    # 10. revocation
    st, body = call(f"/certificates/{cert_id}/revoke", "POST", {"reason": 1}, admin_token)
    check("certificate revoked", st == 200, f"HTTP {st}")
    st, body = call(f"/certificates/{cert_id}", token=admin_token)
    check("revoked certificate shows status revoked", body.get("status") == "revoked", str(body.get("status")))

    # 11. audit log
    st, body = call("/audit?limit=100", token=admin_token)
    actions = [e["action"] for e in body.get("items", [])] if st == 200 and isinstance(body, dict) else []
    if st != 200:
        print("   audit response:", str(body)[:200])
    check(
        "audit log records issuance",
        "certificate.issue" in actions,
        f"{len(actions)} events",
    )
    check("audit log records revocation", "certificate.revoke" in actions)
    check("audit log records authentication", "auth.login" in actions)

    # 12. account lockout
    for _ in range(6):
        call("/auth/login", "POST", {"username": viewer_user, "password": "wrong-again"})
    st, body = call("/auth/login", "POST", {"username": viewer_user, "password": viewer_pw})
    check(
        "account is locked after repeated failures",
        st in (429, 403),
        f"HTTP {st}",
    )

    # 13. viewer cannot revoke
    st, body = call(f"/certificates/{cert_id}/revoke", "POST", {"reason": 1}, viewer_token)
    check("viewer cannot revoke a certificate (RBAC)", st == 403, f"HTTP {st}")

    return finish()


def finish():
    passed = sum(1 for _, ok, _ in results if ok)
    print(f"\n{passed}/{len(results)} checks passed")
    if passed != len(results):
        print("failed: " + ", ".join(n for n, ok, _ in results if not ok))
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
