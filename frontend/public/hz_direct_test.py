import importlib.util, json, ssl, urllib.request, base64, hashlib, subprocess, os

spec = importlib.util.spec_from_file_location("client", "/srv/hormoz_acme_client.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

ctx = ssl.create_default_context()
ctx.load_verify_locations("/ca/bundle.pem")
# The same client, but through the proxy of the platform.
http = mod.HTTP("https://109.70.74.40:9443/acme/acme/directory")
http.opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
# The certificate of the proxy is for the hostname of the authority, so
# the client has to ask for that name.
import socket
class _Pinned(socket.socket):
    pass

status, _, body = http.get(http.directory)
print("the directory through the proxy:", status)
print("the body:", body[:220])
directory = json.loads(body)
http.new_nonce_url = directory["newNonce"]

key_path = "/tmp/hz_proxy_key.pem"
if not os.path.exists(key_path):
    with open(key_path, "w") as fh:
        fh.write(mod._encode_private(mod.generate_private_key()))
    os.chmod(key_path, 0o600)

jwk = mod.load_jwk(key_path)
key = {"jwk": jwk, "private_key_pem": key_path}

payload = {"termsOfServiceAgreed": True, "contact": ["mailto:test@example.com"]}
req = urllib.request.Request(directory["newNonce"], method="HEAD")
with http._open(req) as resp:
    nonce = resp.headers.get("Replay-Nonce")
print("the nonce:", nonce[:20] if nonce else None)

protected = {"alg": "ES256", "nonce": nonce, "url": directory["newAccount"], "jwk": jwk}
protected_b64 = mod.b64(json.dumps(protected))
payload_b64 = mod.b64(json.dumps(payload))
raw = mod.sign_es256(key_path, protected_b64 + "." + payload_b64)
body_jws = json.dumps({"protected": protected_b64, "payload": payload_b64, "signature": mod.b64(raw)})

req = urllib.request.Request(directory["newAccount"], data=body_jws.encode(), method="POST")
req.add_header("Content-Type", "application/jose+json")
try:
    with http._open(req) as resp:
        print("the status through the proxy:", resp.status)
        print("the location:", resp.headers.get("Location"))
except urllib.error.HTTPError as err:
    print("the status through the proxy:", err.code, err.read()[:150])
