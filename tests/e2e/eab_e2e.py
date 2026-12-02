#!/usr/bin/env python3
"""End-to-end test of the external account binding of Hormoz SSL.

Registers an ACME account against the provisioner that asks for a binding,
with a binding that the platform issued, and then tries again without one
and with a wrong secret. The first request has to succeed and the other
two have to be refused.
"""
import argparse
import base64
import hashlib
import hmac
import json
import ssl
import sys
import urllib.error
import urllib.request

from cryptography.hazmat.primitives.asymmetric import ec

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


def sign_es256(key, signing_input: bytes) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    der = key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def make_binding(kid: str, secret: str, url: str, jwk: dict) -> dict:
    protected = {"alg": "HS256", "kid": kid, "url": url}
    protected_b64 = b64u(json.dumps(protected).encode())
    payload_b64 = b64u(json.dumps(jwk).encode())
    mac = hmac.new(secret.encode(), f"{protected_b64}.{payload_b64}".encode(), hashlib.sha256)
    return {
        "protected": protected_b64,
        "payload": payload_b64,
        "signature": b64u(mac.digest()),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ca-url", default="https://127.0.0.1:9443")
    parser.add_argument("--provisioner", default="acme-eab")
    parser.add_argument("--kid", required=True)
    parser.add_argument("--secret", required=True)
    args = parser.parse_args()

    base = f"{args.ca_url.rstrip('/')}/acme/{args.provisioner}"

    # the directory of the provisioner
    with urllib.request.urlopen(f"{base}/directory", context=CTX, timeout=30) as resp:
        directory = json.loads(resp.read())

    # a nonce
    req = urllib.request.Request(directory["newNonce"], method="HEAD")
    with urllib.request.urlopen(req, context=CTX, timeout=30) as resp:
        nonce = resp.headers["Replay-Nonce"]

    def register(binding, secret_override=None):
        key = ec.generate_private_key(ec.SECP256R1())
        jwk = jwk_of(key)
        url = directory["newAccount"]
        protected = {"alg": "ES256", "nonce": nonce, "url": url, "jwk": jwk}
        protected_b64 = b64u(json.dumps(protected).encode())
        payload = {"termsOfServiceAgreed": True, "contact": ["mailto:eab-test@example.com"]}
        if binding is not None:
            payload["externalAccountBinding"] = binding
        payload_b64 = b64u(json.dumps(payload).encode())
        signature = b64u(sign_es256(key, f"{protected_b64}.{payload_b64}".encode()))
        jws = json.dumps({"protected": protected_b64, "payload": payload_b64, "signature": signature})
        req = urllib.request.Request(
            url, data=jws.encode(), method="POST", headers={"Content-Type": "application/jose+json"}
        )
        try:
            with urllib.request.urlopen(req, context=CTX, timeout=60) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as err:
            return err.code, err.read()

    failures = 0

    # 1. with a good binding
    binding = make_binding(args.kid, args.secret, directory["newAccount"], jwk_of(ec.generate_private_key(ec.SECP256R1())))
    # the binding has to be made for the key of the account, so it is made
    # again inside the register call
    def register_with_binding(kid, secret):
        key = ec.generate_private_key(ec.SECP256R1())
        jwk = jwk_of(key)
        url = directory["newAccount"]
        protected = {"alg": "ES256", "nonce": nonce, "url": url, "jwk": jwk}
        protected_b64 = b64u(json.dumps(protected).encode())
        payload = {
            "termsOfServiceAgreed": True,
            "contact": ["mailto:eab-test@example.com"],
            "externalAccountBinding": make_binding(kid, secret, url, jwk),
        }
        payload_b64 = b64u(json.dumps(payload).encode())
        signature = b64u(sign_es256(key, f"{protected_b64}.{payload_b64}".encode()))
        jws = json.dumps({"protected": protected_b64, "payload": payload_b64, "signature": signature})
        req = urllib.request.Request(
            url, data=jws.encode(), method="POST", headers={"Content-Type": "application/jose+json"}
        )
        try:
            with urllib.request.urlopen(req, context=CTX, timeout=60) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as err:
            return err.code, err.read()

    status, body = register_with_binding(args.kid, args.secret)
    if status in (200, 201):
        print(f"PASS  the account with a good binding was registered (status {status})")
    else:
        failures += 1
        print(f"FAIL  the account with a good binding was refused: {status} {body[:300]!r}")

    # 2. without a binding
    status, body = register(None)
    if status >= 400:
        print(f"PASS  the account without a binding was refused (status {status})")
    else:
        failures += 1
        print(f"FAIL  the account without a binding was accepted (status {status})")

    # 3. with a wrong secret
    status, body = register_with_binding(args.kid, "a-wrong-secret")
    if status >= 400:
        print(f"PASS  the account with a wrong secret was refused (status {status})")
    else:
        failures += 1
        print(f"FAIL  the account with a wrong secret was accepted (status {status})")

    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
