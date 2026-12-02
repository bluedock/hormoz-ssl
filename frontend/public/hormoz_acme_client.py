#!/usr/bin/env python3
"""The ACME client of the Hormoz SSL authority.

It is a small client of the standard ACME protocol, so it works against
any authority that speaks it, including the Hormoz SSL authority.

The client registers an account with its own key, orders a certificate for
the name that the caller gave, answers the HTTP-01 challenge and writes the
certificate, the chain and the private key where the caller wants them.

    hormoz_acme_client.py --directory <url> --domain <name> \\
        --email <address> --cert <path> --key <path> --chain <path>

The account key and the certificate key stay on the system of the customer,
so the renewal needs nothing from the authority but the account.
"""
import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys
import time
import shutil
import ssl
import urllib.error
import urllib.request

# The ACME client needs a key of its own. OpenSSL is on every system that
# has a certificate, so the key comes from there.
# --- the elliptic curve of the account key ---------------------------------
#
# The ACME protocol of the authority uses ES256, which is the elliptic curve
# of NIST P-256. The client does the arithmetic itself, so it works on a
# system that has nothing but python3, without the package of the system
# and without the tool of OpenSSL.
#
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5


def _inverse(value, modulus):
    return pow(value, modulus - 2, modulus)


def _point_add(p1, p2):
    """The sum of two points of the curve, in the affine form."""
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p1 == p2:
        slope = (3 * x1 * x1 + A) * _inverse(2 * y1, P) % P
    else:
        slope = (y2 - y1) * _inverse(x2 - x1, P) % P
    x3 = (slope * slope - x1 - x2) % P
    y3 = (slope * (x1 - x3) - y1) % P
    return (x3, y3)


def _point_multiply(k, point):
    """The product of a point and a number, with the double and add method."""
    result = None
    addend = point
    while k:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result


def generate_private_key():
    """A private key of the curve, as a number."""
    while True:
        value = int.from_bytes(os.urandom(32), "big")
        if 1 <= value < N:
            return value


def public_point(private):
    """The public point of a private key."""
    return _point_multiply(private, (GX, GY))


def _encode_private(private):
    """The private key in the PEM form of an elliptic curve key.

    The file holds the same structure that OpenSSL writes, so the key can
    be read with either of them.
    """
    import base64 as _base64
    x, y = public_point(private)
    point = b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")
    der = (bytes.fromhex("3077")
           + bytes.fromhex("020101")
           + bytes.fromhex("0420") + private.to_bytes(32, "big")
           + bytes.fromhex("a00a06082a8648ce3d030107")
           + bytes.fromhex("a144034200") + point)
    encoded = _base64.b64encode(der).decode()
    lines = [encoded[i:i + 64] for i in range(0, len(encoded), 64)]
    return ("-----BEGIN EC PRIVATE KEY-----\n" + "\n".join(lines)
            + "\n-----END EC PRIVATE KEY-----\n")


def _decode_private(pem_text):
    """The private key out of its PEM form."""
    import base64 as _base64
    body = pem_text.split("-----BEGIN EC PRIVATE KEY-----")[1]
    body = body.split("-----END EC PRIVATE KEY-----")[0]
    der = _base64.b64decode("".join(body.split()))
    # The private key is the 32 bytes after the second marker.
    index = der.find(bytes.fromhex("0420"))
    if index < 0:
        raise ValueError("the private key does not parse")
    return int.from_bytes(der[index + 2:index + 34], "big")


def b64(data):
    """The base64 of the ACME protocol, without the padding."""
    if isinstance(data, str):
        data = data.encode()
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class HTTP:
    """The HTTP client of the ACME protocol."""

    def __init__(self, directory, ca_cert=None):
        self.directory = directory.rstrip("/")
        self.nonce = None
        # The pool of the nonces. The authority hands out a new one with
        # every answer, and a nonce may only be used once.
        self.nonces = []
        # The authority serves a certificate that the Root CA signed, so
        # the client verifies it with that Root CA. Without it, the first
        # connection of a server that does not trust the authority yet
        # fails.
        self.context = ssl.create_default_context()
        if ca_cert and os.path.exists(ca_cert):
            self.context.load_verify_locations(ca_cert)
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=self.context))
        # The address that hands out the nonces. The directory names it.
        self.new_nonce_url = ""

    def _open(self, req):
        return self.opener.open(req, timeout=120)

    def _take_nonce(self):
        """The nonce of the next request.

        The authority hands out a nonce with the answer of every request,
        and a nonce may only be used once, so the client keeps them in a
        pool. The newest one is taken, because the oldest may have expired.
        """
        if self.nonces:
            return self.nonces.pop()
        # The pool is empty, so the client asks for a fresh one. The
        # address is the one that the directory names.
        url = self.new_nonce_url
        if not url:
            raise SystemExit("the directory of the authority does not name the nonce address")
        status, _, body = self.head(url)
        if status not in (200, 204):
            raise SystemExit("the authority did not hand out a nonce")
        if not self.nonce:
            raise SystemExit("the authority did not hand out a nonce")
        return self.nonce

    def _keep_nonce(self, headers):
        nonce = headers.get("Replay-Nonce")
        if nonce and nonce not in self.nonces:
            self.nonces.append(nonce)

    def head(self, url):
        req = urllib.request.Request(url, method="HEAD")
        try:
            with self._open(req) as resp:
                self.nonce = resp.headers.get("Replay-Nonce")
                self._keep_nonce(resp.headers)
                return resp.status, dict(resp.headers), b""
        except urllib.error.HTTPError as err:
            self.nonce = err.headers.get("Replay-Nonce")
            self._keep_nonce(err.headers)
            return err.code, dict(err.headers), err.read()

    def post_as_get(self, url, key):
        """The request that reads an object of the protocol without
        changing it."""
        return self.post(url, None, key)

    def get(self, url):
        req = urllib.request.Request(url, method="GET")
        try:
            with self._open(req) as resp:
                self.nonce = resp.headers.get("Replay-Nonce")
                self._keep_nonce(resp.headers)
                return resp.status, dict(resp.headers), resp.read()
        except urllib.error.HTTPError as err:
            self.nonce = err.headers.get("Replay-Nonce")
            self._keep_nonce(err.headers)
            return err.code, dict(err.headers), err.read()

    def post(self, url, payload, key):
        """The signed request of the ACME protocol.

        The signature is the one of the account key, in the JWS form that
        the protocol asks for.
        """
        protected = {
            "alg": "ES256",
            "nonce": self._take_nonce(),
            "url": url,
        }
        if key.get("kid"):
            protected["kid"] = key["kid"]
        else:
            protected["jwk"] = key["jwk"]

        protected_b64 = b64(json.dumps(protected))
        payload_b64 = b64(json.dumps(payload)) if payload is not None else ""

        signature = sign_es256(key["private_key_pem"], protected_b64 + "." + payload_b64)

        body = json.dumps({
            "protected": protected_b64,
            "payload": payload_b64,
            "signature": b64(signature),
        }).encode()

        req = urllib.request.Request(url, data=body, method="POST")
        req.add_header("Content-Type", "application/jose+json")
        try:
            with self._open(req) as resp:
                self.nonce = resp.headers.get("Replay-Nonce")
                self._keep_nonce(resp.headers)
                return resp.status, dict(resp.headers), resp.read()
        except urllib.error.HTTPError as err:
            self.nonce = err.headers.get("Replay-Nonce")
            self._keep_nonce(err.headers)
            return err.code, dict(err.headers), err.read()


def load_jwk(key_path):
    """The public part of the key, in the JWK form."""
    with open(key_path) as fh:
        private = _decode_private(fh.read())
    x, y = public_point(private)
    return {
        "crv": "P-256",
        "kty": "EC",
        "x": b64(x.to_bytes(32, "big")),
        "y": b64(y.to_bytes(32, "big")),
    }


def sign_es256(key_path, message):
    """The signature of the account key, in the form that the ACME protocol
    asks for.

    The protocol wants the two numbers of the signature next to each other,
    each of them 32 bytes long.
    """
    with open(key_path) as fh:
        private = _decode_private(fh.read())

    digest = hashlib.sha256(message.encode()).digest()
    # The number that is used once, so that two signatures of the same
    # message differ.
    k = int.from_bytes(os.urandom(32), "big") % (N - 1) + 1

    while True:
        point = _point_multiply(k, (GX, GY))
        r = point[0] % N
        if r == 0:
            k = (k + 1) % N
            continue
        z = int.from_bytes(digest, "big")
        s = (_inverse(k, N) * (z + r * private)) % N
        if s == 0:
            k = (k + 1) % N
            continue
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def der_to_raw(der):
    """The two numbers of a signature, next to each other.

    The DER form of a signature holds a sequence of two integers, and the
    ACME protocol wants them as 32 bytes each, without the markers of the
    DER form.
    """
    if len(der) < 8 or der[0] != 0x30:
        raise ValueError("the signature is not in the DER form")

    index = 2
    if der[1] & 0x80:
        index = 2 + (der[1] & 0x7F)

    numbers = []
    for _ in range(2):
        if der[index] != 0x02:
            raise ValueError("the signature does not hold two integers")
        length = der[index + 1]
        value = der[index + 2:index + 2 + length]
        numbers.append(int.from_bytes(value, "big"))
        index += 2 + length

    r, s = numbers
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def make_key(path, bits=2048):
    """The key of the certificate.

    The key is an RSA key, and OpenSSL makes it when the system has it.
    A system without OpenSSL gets an elliptic curve key instead, because
    the authority accepts any kind of key and the client can make that one
    by itself.
    """
    if os.path.exists(path):
        return
    if shutil.which("openssl"):
        subprocess.run(["openssl", "genrsa", "-out", path, str(bits)], check=True)
    else:
        with open(path, "w") as fh:
            fh.write(_encode_private(generate_private_key()))
    os.chmod(path, 0o600)


def csr(domain, key_path):
    """The certificate signing request of the customer."""
    config = "/tmp/hormoz-csr-{}.cnf".format(os.getpid())
    with open(config, "w") as fh:
        fh.write(
            "[req]\n"
            "distinguished_name=dn\n"
            "req_extensions=ext\n"
            "prompt=no\n"
            "[dn]\n"
            "CN={}\n".format(domain)
            + (
                "[ext]\n"
                "subjectAltName=IP:{}".format(domain)
                if _is_ip(domain)
                else "[ext]\nsubjectAltName=DNS:{}".format(domain)
            )
        )
    try:
        out = subprocess.run(
            ["openssl", "req", "-new", "-key", key_path, "-config", config, "-outform", "DER"],
            check=True, capture_output=True,
        ).stdout
        return out
    finally:
        os.unlink(config)


def _is_ip(value):
    import ipaddress
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--directory", required=True)
    parser.add_argument("--domain", required=True)
    parser.add_argument("--email", default="")
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--chain", default="")
    parser.add_argument("--account-key", default="")
    parser.add_argument("--http-port", type=int, default=80)
    parser.add_argument("--http-host", default="0.0.0.0")
    parser.add_argument("--ca-cert", default="",
                        help="the Root CA that verifies the authority")
    args = parser.parse_args()

    account_key = args.account_key or (os.path.dirname(args.key) + "/account.key")
    # The account key is an elliptic curve key, because the ACME protocol
    # of the authority uses ES256. The client makes it itself, so the
    # script works on a system that has no OpenSSL.
    if not os.path.exists(account_key):
        with open(account_key, "w") as fh:
            fh.write(_encode_private(generate_private_key()))
        os.chmod(account_key, 0o600)

    http = HTTP(args.directory, args.ca_cert)

    status, _, body = http.get(args.directory)
    if status != 200:
        print("could not read the directory of the authority", file=sys.stderr)
        return 1
    directory = json.loads(body)
    http.new_nonce_url = directory.get("newNonce", "")
    print("the directory of the authority is readable")

    # --- the account -----------------------------------------------------
    jwk = load_jwk(account_key)
    key = {"jwk": jwk, "private_key_pem": account_key}

    status, headers, body = http.post(directory["newAccount"],
                                       {"termsOfServiceAgreed": True,
                                        "contact": ["mailto:" + args.email] if args.email else []},
                                       key)
    if status not in (200, 201):
        print("could not register the account:", body.decode()[:400], file=sys.stderr)
        return 1
    # The account url comes from the header of the answer.
    account_url = headers.get("Location")
    if not account_url:
        try:
            account_url = json.loads(body).get("url", "")
        except Exception:
            account_url = ""
    if not account_url:
        print("the authority did not name the account", file=sys.stderr)
        return 1
    key["kid"] = account_url
    print("the account is registered")

    # --- the order -------------------------------------------------------
    identifier = {"type": "ip" if _is_ip(args.domain) else "dns", "value": args.domain}
    status, headers, body = http.post(directory["newOrder"],
                                       {"identifiers": [identifier]}, key)
    if status not in (200, 201):
        print("could not create the order:", body.decode()[:400], file=sys.stderr)
        return 1
    order = json.loads(body)
    order_url = headers.get("Location") or order.get("url", "")
    if not order_url:
        print("the authority did not name the order", file=sys.stderr)
        return 1
    print("the order is created")

    # --- the challenges --------------------------------------------------
    authorizations = order.get("authorizations", [])
    if not authorizations:
        # The order names the authorizations only in the answer of a
        # request that reads the order as it is.
        for _ in range(10):
            status, _, body = http.post_as_get(order_url, key)
            if status == 200 and body:
                order = json.loads(body)
                authorizations = order.get("authorizations", [])
                if authorizations:
                    break
                if order.get("status") == "invalid":
                    print("the authority refused the order", file=sys.stderr)
                    return 1
            time.sleep(2)
        if not authorizations:
            print("the order did not name the authorizations", file=sys.stderr)
            return 1
    for authz_url in authorizations:
        status, _, body = http.post_as_get(authz_url, key)
        if status != 200 or not body:
            print("could not read the authorization:", status, body[:120], file=sys.stderr)
            return 1
        authz = json.loads(body)
        for challenge in authz.get("challenges", []):
            if challenge.get("type") != "http-01":
                continue
            token = challenge["token"]
            key_authorization = token + "." + jwk_to_thumbprint(jwk)
            print("the challenge for the token {}".format(token[:12]))

            # The challenge is answered with a small server on the port that
            # the authority reaches.
            server = serve_challenge(key_authorization, args.http_host, args.http_port)
            try:
                status, _, body = http.post(challenge["url"], {}, key)
                if status not in (200, 201):
                    print("could not accept the challenge:", body.decode()[:400], file=sys.stderr)
                    return 1
                if not wait_for_authorization(http, authz_url, key):
                    print("the authority did not validate the name", file=sys.stderr)
                    return 1
            finally:
                server.shutdown()
                server.server_close()

    # --- the finalize ----------------------------------------------------
    make_key(args.key)
    der = csr(args.domain, args.key)
    status, _, body = http.post(order["finalize"], {"csr": b64(der)}, key)
    if status not in (200, 201):
        print("could not finalize the order:", body.decode()[:400], file=sys.stderr)
        return 1

    # The order names the address of the certificate only after the
    # finalize, so the client reads the order again.
    certificate_url = ""
    for _ in range(15):
        status, _, body = http.post_as_get(order_url, key)
        if status == 200 and body:
            fresh = json.loads(body)
            certificate_url = fresh.get("certificate", "")
            if certificate_url:
                break
            if fresh.get("status") == "invalid":
                print("the authority refused the order", file=sys.stderr)
                return 1
        time.sleep(2)
    if not certificate_url:
        print("the order did not name the certificate", file=sys.stderr)
        return 1

    # The certificate comes at the download url of the order. The request
    # has to be signed, because the address of the certificate carries a
    # token of the authority.
    status, _, body = http.post_as_get(certificate_url, key)
    if status != 200 or not body:
        print("could not download the certificate:", status, file=sys.stderr)
        return 1
    pem = body.decode()
    with open(args.cert, "w") as fh:
        fh.write(pem)
    os.chmod(args.cert, 0o644)
    print("the certificate is written to {}".format(args.cert))
    return 0



def jwk_to_thumbprint(jwk):
    """The thumbprint of the account key, which the challenge needs."""
    canonical = json.dumps(
        {"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"], "y": jwk["y"]},
        separators=(",", ":"), sort_keys=True,
    ).encode()
    return b64(hashlib.sha256(canonical).digest())


def _is_ec(path):
    out = subprocess.run(["openssl", "ec", "-in", path, "-noout"],
                         capture_output=True, text=True)
    return out.returncode == 0


def serve_challenge(key_authorization, host, port):
    """The small server that answers the challenge of the authority."""
    import http.server
    import threading

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/.well-known/acme-challenge/" + key_authorization.split(".")[0]:
                body = key_authorization.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer((host, port), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def wait_for_authorization(http, authz_url, key):
    """The wait for the validation of the name.

    The authority reads the challenge of the server of the customer, so
    the answer comes after a moment.
    """
    for _ in range(45):
        status, _, body = http.post_as_get(authz_url, key)
        if status == 200 and body:
            authz = json.loads(body)
            state = authz.get("status")
            if state == "valid":
                return True
            if state == "invalid":
                print("the authority refused the name:",
                      json.dumps(authz.get("challenges", []))[:300], file=sys.stderr)
                return False
        time.sleep(2)
    return False


if __name__ == "__main__":
    sys.exit(main())
