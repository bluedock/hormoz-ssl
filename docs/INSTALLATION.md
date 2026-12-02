# Installation

Every command below was executed on the deployment host.

## Requirements

- Docker Engine with the Compose plugin
- ~1 GB of free memory for the whole stack
- A hostname that resolves to the reverse proxy (for example
  `ca.hormoz-ssl.local`)

## 1. Clone and prepare

```bash
cd /root/hormoz-ssl
bash scripts/bootstrap.sh
```

`bootstrap.sh` is idempotent. It:

1. creates `.env` with freshly generated secrets if the file is missing
   (the file is written with mode `0600` and is never committed);
2. initialises the offline Root CA with `ca/init-root.sh` if it is missing;
3. initialises the online Intermediate CA with `ca/init-intermediate.sh` if
   it is missing;
4. builds the images;
5. starts the services and waits until every one reports `healthy`.

Expected output at the end:

```
  8/8 healthy
```

## 2. Check the deployment

```bash
cd /root/hormoz-ssl
docker compose ps
```

```bash
curl -sk --resolve ca.hormoz-ssl.local:9443:127.0.0.1 \
     https://ca.hormoz-ssl.local:9443/api/health
```

```json
{"acme":"up","acme_directory":"https://step-ca:9000/acme/acme/directory","database":"up","status":"ok"}
```

## 3. Sign in

```bash
PW=$(grep '^HORMOZ_BOOTSTRAP_ADMIN_PASSWORD=' .env | cut -d= -f2-)
curl -sk --resolve ca.hormoz-ssl.local:9443:127.0.0.1 \
  -X POST https://ca.hormoz-ssl.local:9443/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"$PW\"}"
```

The response contains `access_token`, `expires_at` and the user with its
permissions.

## 4. Issue a certificate

```bash
TOKEN=$(curl -sk --resolve ca.hormoz-ssl.local:9443:127.0.0.1 \
  -X POST https://ca.hormoz-ssl.local:9443/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"$PW\"}" \
  | python3 -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')

curl -sk --resolve ca.hormoz-ssl.local:9443:127.0.0.1 \
  -X POST https://ca.hormoz-ssl.local:9443/api/v1/certificates \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"domains":["acme-test.local"]}'
```

The response contains the leaf certificate, the chain and the metadata. To
verify it against the Root CA:

```bash
openssl verify -CAfile ca/public/root_ca.crt \
                -untrusted ca/public/intermediate_ca.crt leaf.pem
```

## 5. Publish the Root CA

The Root CA is only trusted where it is installed. Copy `ca/public/root_ca.crt`
to the clients that must trust the certificates.

### Linux (system-wide)

```bash
sudo cp root_ca.crt /usr/local/share/ca-certificates/hormoz-ssl-root.crt
sudo update-ca-certificates
```

### Linux (one directory)

```bash
export NODE_EXTRA_CA_CERTS=/etc/hormoz/root_ca.crt   # Node.js
export REQUESTS_CA_BUNDLE=/etc/hormoz/root_ca.crt    # requests, httpx
export CURL_CA_BUNDLE=/etc/hormoz/root_ca.crt        # curl
```

### Windows

```powershell
Import-Certificate -FilePath .\root_ca.crt -CertStoreLocation Cert:\LocalMachine\Root
```

### macOS

```bash
sudo security add-trusted-cert -d -r trustRoot \
  -k /Library/Keychains/System.keychain root_ca.crt
```

### Android

Settings → Security → Encryption & credentials → Install a certificate →
CA certificate → select `root_ca.crt`.

### iOS

Install the profile, then Settings → General → About → Certificate Trust
Settings and enable full trust for the Hormoz SSL profile.

### Browsers

Firefox has its own store: Settings → Privacy & Security → Certificates →
View Certificates → Authorities → Import. Chrome, Edge and Safari on macOS
use the operating system store, so the macOS or Windows steps above are
enough.

## 6. Update the deployment

```bash
cd /root/hormoz-ssl
git pull
bash scripts/backup.sh
docker compose build
docker compose up -d
```

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `docker compose up` fails with "address already in use" | the host port is taken | change `HORMOZ_HTTP_PORT` / `HORMOZ_HTTPS_PORT` in `.env` |
| the dashboard shows a certificate warning | Caddy uses its own local certificate | point DNS at the proxy, or give Caddy a Hormoz SSL certificate |
| HTTP-01 validation fails | the validation target is unreachable | check that the domain resolves to the proxy and that port 80 reaches it |
| the API exits with "HORMOZ_KEYRING_SECRET must be at least 32 characters" | `.env` is incomplete | run `scripts/bootstrap.sh` or set the variable |
| `step-ca` will not start | the mounted directory is not owned by uid 1000 | `chown -R 1000:1000 ca/step-ca` |

## The keyring backend

The platform seals the secret material before it reaches the database. The
backend is selected in `.env`:

```
HORMOZ_KEYRING_BACKEND=software     # the key comes from HORMOZ_KEYRING_SECRET
HORMOZ_KEYRING_BACKEND=pkcs11       # the key lives in a PKCS#11 token
```

For the hardware backend the token is described by:

```
HORMOZ_PKCS11_MODULE=/usr/lib/softhsm/libsofthsm2.so
HORMOZ_PKCS11_SLOT=0
HORMOZ_PKCS11_KEY_LABEL=hormoz-ssl-keyring
HORMOZ_PKCS11_PIN=...
```

The key has to exist in the token before the platform starts:

```bash
# a software token for the test environment
docker run --rm -v hormoz-ssl_pkcs11-token:/var/lib/softhsm \
  -e SOFTHSM2_HOME=/var/lib/softhsm alpine:3.20 sh -c '
apk add --no-cache opensc softhsm >/dev/null 2>&1
softhsm2-util --init-token --free --label hormoz-ssl --so-pin 3737 --pin 1234
pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so --login --pin 1234 \
  --keygen --key-type AES:32 --label hormoz-ssl-keyring --id 01
'
```

The files of the token belong to the user that runs the API, otherwise the
module reports the token as uninitialised:

```bash
docker run --rm --user 0 -v hormoz-ssl_pkcs11-token:/var/lib/softhsm \
  alpine:3.20 chown -R 10001:10001 /var/lib/softhsm
```

For a hardware appliance, point `HORMOZ_PKCS11_MODULE` at the module of the
appliance and mount the token. The binding is the standard one, so no other
change is needed.

A value that was sealed before the move to the token still opens, because the
envelope carries the algorithm that sealed it.

## The certificate of the proxy

The proxy terminates TLS with a certificate that the CA issued for its own
hostname, so the dashboard is reachable with a chain that leads to the Root
CA.

```bash
# issue or renew it
bash scripts/issue-proxy-cert.sh

# check what is served
echo | openssl s_client -connect 127.0.0.1:9443 \
  -servername ca.hormoz-ssl.local 2>/dev/null \
  | openssl x509 -noout -subject -issuer
```

The script needs a session token. When the administrator account has the
second factor enabled, obtain one with:

```bash
TOKEN=$(bash scripts/mfa-login.sh)
```

A timer should call `scripts/issue-proxy-cert.sh` before the certificate
expires.

## The automatic renewal of the proxy certificate

The certificate of the proxy is renewed by a systemd timer that runs every
day and only issues a new certificate when the one in place is close to its
expiry.

```bash
# the timer
systemctl list-timers hormoz-proxy-cert.timer

# run it by hand
systemctl start hormoz-proxy-cert.service

# what it did
journalctl -u hormoz-proxy-cert.service -n 20
```

The script renews when less than `HORMOZ_PROXY_RENEW_WINDOW_DAYS` days of
the lifetime are left, so a daily run touches the CA only when it is
needed:

```
the certificate is valid for another 89 days, nothing to do
```

The unit files are:

```
/etc/systemd/system/hormoz-proxy-cert.service
/etc/systemd/system/hormoz-proxy-cert.timer
```

The ACME provisioner issues certificates of 90 days by default and allows
180 days at most:

```json
{
  "type": "ACME",
  "name": "acme",
  "claims": {
    "defaultTLSCertDuration": "2160h",
    "maxTLSCertDuration": "4320h",
    "disableRenewal": false,
    "allowRenewalAfterExpiry": true
  }
}
```

Without those claims step-ca issues certificates of 24 hours, which is too
short for a proxy certificate.

## The certificate of the address

The proxy answers on its own address as well, so a client that reaches it by
the address gets a certificate that matches instead of a warning.

```bash
# the address of the deployment
grep HORMOZ_PUBLIC_IP .env
```

The certificate for the address is **not** in the database, because the ACME
path of the platform uses the `dns` identifier type and an address needs the
`ip` type. The CA signs it through a provisioning token instead, which is
what `scripts/issue-proxy-cert.sh` does:

```bash
# a provisioning token that carries the address as the subject
docker compose exec -T step-ca step ca token "$IP" \
  --password-file /home/step/secrets/passwords/passwd \
  --provisioner admin --ca-url https://step-ca:9000 \
  --root /home/step/certs/root_ca.crt \
  --set "sans=$IP" --set "notAfter=2160h"

# sign with it
docker compose exec -T step-ca step ca certificate "$IP" out.crt out.key \
  --token="$TOKEN" --ca-url https://step-ca:9000 \
  --root /home/step/certs/root_ca.crt
```

The `tls` directive of Caddy takes a single pair of files, so the hostname
and the address need two site blocks. The routes are shared through a
snippet:

```
{$HORMOZ_DOMAIN:ca.hormoz-ssl.local} {
	tls /etc/caddy/certs/{$HORMOZ_DOMAIN:ca.hormoz-ssl.local}.crt \
	    /etc/caddy/certs/{$HORMOZ_DOMAIN:ca.hormoz-ssl.local}.key
	import common
}

{$HORMOZ_PUBLIC_IP:109.70.74.40} {
	tls /etc/caddy/certs/{$HORMOZ_PUBLIC_IP:109.70.74.40}.crt \
	    /etc/caddy/certs/{$HORMOZ_PUBLIC_IP:109.70.74.40}.key
	import common
}
```

A client that sends no server name indication reaches the catch-all block,
which serves the certificate of the address.

The renewal timer checks both certificates and only issues the ones that are
close to their expiry.
