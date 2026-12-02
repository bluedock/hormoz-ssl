import importlib.util, json, ssl, urllib.request, base64, hashlib, subprocess, os, sys, time

spec = importlib.util.spec_from_file_location("client", "/srv/hormoz_acme_client.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

ctx = ssl.create_default_context()
ctx.load_verify_locations("/ca/bundle.pem")
# The proxy of the platform answers on the port 80 of the network.
http = mod.HTTP("https://109.70.74.40:9443/acme/acme/directory")
http.opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))

status, _, body = http.get(http.directory)
print("the directory:", status)
directory = json.loads(body)
http.new_nonce_url = directory["newNonce"]

out = "/tmp/hzout"
os.makedirs(out, exist_ok=True)
key_path = out + "/account.key"
if not os.path.exists(key_path):
    with open(key_path, "w") as fh:
        fh.write(mod._encode_private(mod.generate_private_key()))
    os.chmod(key_path, 0o600)

jwk = mod.load_jwk(key_path)
key = {"jwk": jwk, "private_key_pem": key_path}

status, headers, body = http.post(directory["newAccount"],
                                   {"termsOfServiceAgreed": True, "contact": []}, key)
print("the account:", status)
key["kid"] = headers.get("Location")

status, headers, body = http.post(directory["newOrder"],
                                   {"identifiers": [{"type": "dns", "value": "acme-test.local"}]}, key)
print("the order:", status)
order_url = headers.get("Location")
order = json.loads(body)

authorizations = order.get("authorizations", [])
for _ in range(10):
    if authorizations:
        break
    status, _, body = http.post_as_get(order_url, key)
    if status == 200 and body:
        authorizations = json.loads(body).get("authorizations", [])
    time.sleep(1)

for authz_url in authorizations:
    status, _, body = http.post_as_get(authz_url, key)
    authz = json.loads(body)
    for challenge in authz.get("challenges", []):
        if challenge.get("type") != "http-01":
            continue
        token = challenge["token"]
        key_authorization = token + "." + mod.jwk_to_thumbprint(jwk)
        print("the challenge:", token[:12])

        # The server of the customer answers the challenge on the port 80.
        server = mod.serve_challenge(key_authorization, "0.0.0.0", 80)
        try:
            status, _, body = http.post(challenge["url"], {}, key)
            print("the challenge was accepted:", status)
            if not mod.wait_for_authorization(http, authz_url, key):
                print("the authority did not validate the name")
                sys.exit(1)
            print("the name is validated")
        finally:
            server.shutdown()
            server.server_close()

cert_path = out + "/fullchain.pem"
key_out = out + "/privkey.pem"
mod.make_key(key_out)
der = mod.csr("acme-test.local", key_out)
status, headers, body = http.post(order["finalize"], {"csr": mod.b64(der)}, key)
print("the finalize:", status)
status, _, body = http.get(order["certificate"])
print("the certificate:", status, "the length:", len(body))
with open(cert_path, "wb") as fh:
    fh.write(body)
os.chmod(cert_path, 0o644)
os.chmod(key_out, 0o600)
