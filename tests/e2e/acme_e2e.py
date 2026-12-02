#!/usr/bin/env python3
"""End-to-end ACME test for Hormoz SSL.

Registers an ACME account, creates an order for a test domain, solves the
HTTP-01 challenge with a local responder, finalizes the order, verifies the
issued certificate against the Hormoz SSL Root CA, checks the SAN list and the
issuer identity, and finally revokes the certificate through ACME.

The ACME protocol implementation here uses only the Python standard library
plus `cryptography` for ECDSA signing, so the test has no third-party ACME
dependency.

Usage:
  python3 tests/e2e/acme_e2e.py --ca-url https://127.0.0.1:9443 \\
      --provisioner acme --root ca/certs/root_ca.crt --domain acme-test.local
"""
import argparse
import base64
import hashlib
import http.server
import json
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def jwk_of(key) -> dict:
    n = key.public_key().public_numbers()
    return {
        "crv": "P-256",
        "kty": "EC",
        "x": b64u(n.x.to_bytes(32, "big")),
        "y": b64u(n.y.to_bytes(32, "big")),
    }


def jwk_thumbprint(key) -> str:
    canonical = json.dumps(jwk_of(key), separators=(",", ":"), sort_keys=True).encode()
    return b64u(hashlib.sha256(canonical).digest())


class AcmeClient:
    """Minimal RFC 8555 client."""

    def __init__(self, ca_url: str, provisioner: str):
        self.base = f"{ca_url.rstrip('/')}/acme/{provisioner}"
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.kid = None
        self.nonces = set()
        self.directory = self._fetch_directory()

    def _fetch_directory(self) -> dict:
        url = f"{self.base}/directory"
        with urllib.request.urlopen(url, context=CTX, timeout=30) as resp:
            nonce = resp.headers.get("Replay-Nonce")
            if nonce:
                self.nonces.add(nonce)
            return json.loads(resp.read())

    def _take_nonce(self) -> str:
        if self.nonces:
            return self.nonces.pop()
        url = self.directory["newNonce"]
        req = urllib.request.Request(url, method="HEAD")
        with urllib.request.urlopen(req, context=CTX, timeout=30) as resp:
            nonce = resp.headers.get("Replay-Nonce")
            if not nonce:
                raise RuntimeError("the CA did not return a Replay-Nonce")
            return nonce

    def _signed_request(self, url: str, payload: bytes, use_kid: bool = True):
        nonce = self._take_nonce()
        protected = {"alg": "ES256", "nonce": nonce, "url": url}
        if use_kid and self.kid:
            protected["kid"] = self.kid
        else:
            protected["jwk"] = jwk_of(self.key)
        protected_b64 = b64u(json.dumps(protected).encode())
        payload_b64 = b64u(payload)
        signing_input = f"{protected_b64}.{payload_b64}".encode()
        der = self.key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        jws = json.dumps(
            {"protected": protected_b64, "payload": payload_b64, "signature": b64u(raw)}
        ).encode()
        req = urllib.request.Request(
            url, data=jws, method="POST", headers={"Content-Type": "application/jose+json"}
        )
        try:
            with urllib.request.urlopen(req, context=CTX, timeout=90) as resp:
                nonce = resp.headers.get("Replay-Nonce")
                if nonce:
                    self.nonces.add(nonce)
                return resp.status, dict(resp.headers), resp.read()
        except urllib.error.HTTPError as e:
            nonce = e.headers.get("Replay-Nonce")
            if nonce:
                self.nonces.add(nonce)
            return e.code, dict(e.headers), e.read()

    def register(self, email):
        payload = json.dumps(
            {"termsOfServiceAgreed": True, "contact": [f"mailto:{email}"]}
        ).encode()
        status, headers, body = self._signed_request(
            self.directory["newAccount"], payload, use_kid=False
        )
        if status not in (200, 201):
            raise RuntimeError(f"account registration failed: {status} {body[:300]!r}")
        self.kid = headers["Location"]
        return self.kid

    def new_order(self, identifiers):
        payload = json.dumps({"identifiers": identifiers}).encode()
        status, headers, body = self._signed_request(self.directory["newOrder"], payload)
        if status != 201:
            raise RuntimeError(f"new order failed: {status} {body[:300]!r}")
        return headers["Location"], json.loads(body)

    def post_as_get(self, url):
        status, _, body = self._signed_request(url, b"")
        return status, json.loads(body)

    def post_challenge(self, url):
        status, _, body = self._signed_request(url, b"")
        return status, json.loads(body)

    def finalize(self, url, csr_der):
        payload = json.dumps({"csr": b64u(csr_der)}).encode()
        return self._signed_request(url, payload)

    def revoke(self, cert_der, reason=1):
        payload = json.dumps({"certificate": b64u(cert_der), "reason": reason}).encode()
        status, _, body = self._signed_request(self.directory["revokeCert"], payload)
        return status, body


class ChallengeHandler(http.server.BaseHTTPRequestHandler):
    """In-process responder used when no external responder is configured."""

    tokens = {}
    state_file = ""

    def do_GET(self):
        if self.path.startswith("/.well-known/acme-challenge/"):
            token = self.path.rsplit("/", 1)[-1]
            value = ChallengeHandler.tokens.get(token)
            if value is None and ChallengeHandler.state_file:
                try:
                    with open(ChallengeHandler.state_file) as f:
                        value = json.load(f).get(token)
                except (OSError, ValueError):
                    value = None
            if value is not None:
                body = value.encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
        self.send_response(404)
        self.end_headers()

    def log_message(self, *args):
        pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ca-url", default="https://127.0.0.1:9443")
    ap.add_argument("--provisioner", default="acme")
    ap.add_argument("--root", default="ca/certs/root_ca.crt")
    ap.add_argument("--intermediate", default="ca/certs/intermediate_ca.crt")
    ap.add_argument("--domain", default="acme-test.local")
    ap.add_argument("--email", default="e2e@hormoz-ssl.local")
    ap.add_argument("--http-port", type=int, default=80)
    ap.add_argument(
        "--state-file",
        default="",
        help="JSON file shared with an external challenge responder (the responder serves it)",
    )
    ap.add_argument(
        "--external-responder",
        action="store_true",
        help="Do not start a local responder; assume one is already serving --state-file",
    )
    args = ap.parse_args()

    failures = []
    results = []

    def check(name, ok, detail=""):
        results.append((name, ok, detail))
        print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail else ""), flush=True)
        if not ok:
            failures.append(name)

    client = AcmeClient(args.ca_url, args.provisioner)
    check("ACME directory reachable", "newOrder" in client.directory, args.provisioner)

    kid = client.register(args.email)
    check("ACME account registered", bool(kid), kid)

    order_url, order = client.new_order([{"type": "dns", "value": args.domain}])
    check("ACME order created", order.get("status") == "pending", order.get("status", ""))

    authz_url = order["authorizations"][0]
    _, authz = client.post_as_get(authz_url)
    chal = next(c for c in authz["challenges"] if c["type"] == "http-01")
    key_auth = f"{chal['token']}.{jwk_thumbprint(client.key)}"
    ChallengeHandler.tokens[chal["token"]] = key_auth
    if args.state_file:
        with open(args.state_file, "w") as f:
            json.dump({chal["token"]: key_auth}, f)
        print(f"challenge token published to {args.state_file}", flush=True)

    server = None
    ChallengeHandler.state_file = args.state_file
    if not args.external_responder:
        server = http.server.ThreadingHTTPServer(("0.0.0.0", args.http_port), ChallengeHandler)
        threading.Thread(target=server.serve_forever, daemon=True).start()

    client.post_challenge(chal["url"])
    deadline = time.time() + 60
    status = ""
    while time.time() < deadline:
        _, authz = client.post_as_get(authz_url)
        status = authz.get("status", "")
        if status in ("valid", "invalid"):
            break
        time.sleep(2)
    if server is not None:
        server.shutdown()
    check("HTTP-01 validation succeeded", status == "valid", f"authz status={status}")

    if status != "valid":
        _, order = client.post_as_get(order_url)
        print(json.dumps(order, indent=2)[:2000])
        report(results)
        return 1

    key = ec.generate_private_key(ec.SECP256R1())
    builder = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, args.domain)]))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(args.domain)]), critical=False)
    )
    csr = builder.sign(key, hashes.SHA256())
    client.finalize(order["finalize"], csr.public_bytes(serialization.Encoding.DER))

    deadline = time.time() + 60
    cert_url = order.get("certificate")
    while time.time() < deadline:
        _, order = client.post_as_get(order_url)
        if order.get("status") == "valid" and order.get("certificate"):
            cert_url = order["certificate"]
            break
        if order.get("status") == "invalid":
            break
        time.sleep(2)
    check("ACME order finalized", order.get("status") == "valid", order.get("status", ""))

    # The certificate endpoint returns PEM (RFC 8555 requires PEM for the
    # application/pem-certificate-chain media type), so it is not JSON.
    status, _, body = client._signed_request(cert_url, b"")
    if status != 200:
        raise RuntimeError(f"certificate download failed: {status} {body[:200]!r}")
    cert_pem = body.decode()
    if "-----BEGIN CERTIFICATE-----" not in cert_pem:
        cert_pem = ssl.DER_cert_to_PEM(body)
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
        f.write(cert_pem)
        cert_path = f.name
    check("certificate downloaded", os.path.getsize(cert_path) > 0, cert_path)

    # Verify the full chain: the leaf is signed by the online Intermediate CA,
    # which in turn chains to the offline Root CA.
    chain_path = cert_path + ".chain.pem"
    with open(chain_path, "w") as f:
        f.write(cert_pem)
        if args.intermediate:
            with open(args.intermediate) as g:
                f.write(g.read())
    res = subprocess.run(
        ["openssl", "verify", "-CAfile", args.root, "-untrusted", args.intermediate, cert_path],
        capture_output=True,
        text=True,
    ) if args.intermediate else subprocess.run(
        ["openssl", "verify", "-CAfile", args.root, cert_path],
        capture_output=True,
        text=True,
    )
    check(
        "certificate verifies against the Hormoz SSL Root CA",
        res.returncode == 0,
        (res.stdout + res.stderr).strip()[:300],
    )

    out = subprocess.run(
        ["openssl", "x509", "-in", cert_path, "-noout", "-ext", "subjectAltName"],
        capture_output=True,
        text=True,
    )
    check(
        "SAN contains the requested domain",
        args.domain in out.stdout,
        out.stdout.strip().replace("\n", " ")[:160],
    )

    out = subprocess.run(
        ["openssl", "x509", "-in", cert_path, "-noout", "-issuer", "-subject"],
        capture_output=True,
        text=True,
    )
    check(
        "issuer identifies Hormoz SSL (not another CA)",
        "Hormoz SSL" in out.stdout and "Let" not in out.stdout,
        out.stdout.strip().replace("\n", " | ")[:160],
    )

    # Extract the leaf certificate only (the file may contain the full chain).
    with open(cert_path) as f:
        pem = f.read()
    leaf_pem = pem.split("-----END CERTIFICATE-----")[0] + "-----END CERTIFICATE-----\n"
    der = ssl.PEM_cert_to_DER_cert(leaf_pem)
    status, body = client.revoke(der, reason=1)
    check(
        "certificate revoked through ACME",
        status in (200, 204),
        f"status={status} body={body[:200]!r}",
    )

    os.unlink(cert_path)
    report(results)
    return 1 if failures else 0


def report(results):
    passed = sum(1 for _, ok, _ in results if ok)
    print(f"\n{passed}/{len(results)} checks passed")
    if passed != len(results):
        print("failed: " + ", ".join(n for n, ok, _ in results if not ok))


if __name__ == "__main__":
    sys.exit(main())
