# Disaster recovery

## Failure modes and the recovery procedure

| What broke | Symptom | Recovery | Data loss |
|---|---|---|---|
| The API container | the dashboard returns 502 | Docker restarts it; `docker compose up -d api` | none |
| The API image is broken after a bad change | the container exits at start | `git checkout <good-sha> && docker compose build api && docker compose up -d api` | none |
| PostgreSQL | the API logs "database unreachable" | `docker compose up -d postgres`; the data is on the volume | none |
| The whole host | nothing is reachable | restore the host, then `scripts/restore.sh` | none, if the backup is current |
| The step-ca state | the API reports `acme: down` | restore `ca/step-ca/` from the backup, `docker compose up -d step-ca` | issued certificates stay in PostgreSQL |
| The Intermediate CA key is lost | step-ca will not start | restore `ca/step-ca/secrets/` from the backup | none |
| The Root CA key is lost | a new Intermediate cannot be created | the Root is offline and backed up separately; restore it onto the offline host | **fatal for the chain**  -  every existing certificate still validates, but no new Intermediate can be issued |
| The API database is lost | the dashboard shows no certificates | `scripts/restore.sh` into the live database | the certificates that were issued after the last backup |
| `.env` is lost | the API will not start | the secrets are in the backup; restore `.env` | none |

## Recovery objectives

| Objective | Value | Basis |
|---|---|---|
| RPO | the last backup, typically one day | the daily cron |
| RTO | ~15 minutes | a restore from the encrypted archive into a scratch database, then a swap |

## A full restore, step by step

This is the procedure that was rehearsed on the deployment host.

```bash
# 1. Install the platform
cd /root
git clone <repository> hormoz-ssl
cd hormoz-ssl

# 2. Restore the configuration and the secrets
cp /mnt/backup/env.backup .env
chmod 600 .env

# 3. Start the database and restore into it
docker compose up -d postgres
sleep 15
BACKUP_PASSPHRASE="$(cat backups/backup.pass)" bash scripts/verify-backup.sh \
  backups/hormoz-ssl-<stamp>.tar.gz.age   # rehearses into a scratch database
# then swap the scratch database into place, or restore the dump directly:
docker compose exec -T postgres pg_restore -U hormoz -d hormoz_ssl --clean --no-owner \
  < /tmp/hz-restore/database.dump

# 4. Restore the CA material
cp -a /tmp/hz-restore/ca/step-ca/. ca/step-ca/
cp -a /tmp/hz-restore/ca/offline-root/. ca/offline-root/
chown -R 1000:1000 ca/step-ca

# 5. Start everything
docker compose up -d
docker compose ps          # every service must report healthy
```

## Verify the recovery

Rehearse every backup with `scripts/verify-backup.sh` before relying on it.
The script decrypts the AEAD archive, restores it into a scratch database,
checks that certificates and users are readable, parses one restored
certificate with OpenSSL and drops the scratch database. `scripts/restore.sh`
performs the restore itself when the live database has to be replaced; a
legacy unauthenticated `.enc` archive is refused unless
`ALLOW_LEGACY_BACKUP=1` is set after its checksum was verified.

```bash
# the API and the CA
curl -sk --resolve ca.hormoz-ssl.local:9443:127.0.0.1 \
     https://ca.hormoz-ssl.local:9443/api/health

# the certificates are back and still verify
PW=$(grep '^HORMOZ_BOOTSTRAP_ADMIN_PASSWORD=' .env | cut -d= -f2-)
TOKEN=$(curl -sk --resolve ca.hormoz-ssl.local:9443:127.0.0.1 \
  -X POST https://ca.hormoz-ssl.local:9443/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"$PW\"}" \
  | python3 -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')

curl -sk --resolve ca.hormoz-ssl.local:9443:127.0.0.1 \
  "$API/api/v1/certificates?limit=1" -H "Authorization: Bearer $TOKEN"
```

## Certificate revocation in an emergency

If a private key is exposed, revoke the certificate immediately  -  it stops
validating at the clients that check the revocation status:

```bash
curl -sk --resolve ca.hormoz-ssl.local:9443:127.0.0.1 \
  -X POST https://ca.hormoz-ssl.local:9443/api/v1/certificates/<id>/revoke \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"reason":1,"reason_text":"private key exposed"}'
```

The response contains `"revoked_in_ca":true`, which means the certificate
authority itself holds the revocation.

## Compromised Root CA

This is the worst case and it cannot be fixed with a backup:

1. revoke every certificate that the Root signed;
2. generate a **new** Root CA on the offline host;
3. publish the new Root and let the clients install it;
4. create a new Intermediate under the new Root;
5. re-issue every certificate.

Until the clients install the new Root, nothing the old Root signed is
trusted. This is why the Root CA must never be on an online host.
