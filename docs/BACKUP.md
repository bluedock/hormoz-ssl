# Backup

## What is backed up

| Item | Where | How |
|---|---|---|
| The management database | PostgreSQL | `pg_dump --format=custom` |
| The online CA material | `ca/step-ca/` | copied, then encrypted |
| The offline Root CA material | `ca/offline-root/` | copied, then encrypted |
| The public certificates | `ca/public/` | copied, then encrypted |
| The deployment configuration | `docker-compose.yml`, `.env` | copied, then encrypted |

## Create a backup

```bash
cd /root/hormoz-ssl
bash scripts/backup.sh
```

The output:

```
==> collecting the database dump
==> collecting the CA material
==> collecting the deployment configuration
==> using passphrase from /root/hormoz-ssl/backups/.backup-passphrase
==> encrypting

backup written: /root/hormoz-ssl/backups/hormoz-ssl-20261129T122847Z.tar.gz.age
sha256:         bc1c5d94508bfe37a13ae63af7dfbc425ad315f59f15f7b87498f074b04ad184
size:           3.7M
```

The archive is encrypted with `age -p`: scrypt key derivation and ChaCha20-Poly1305
authenticated encryption (AEAD). The `age` tool must be installed on the host.

### Passphrase handling

The passphrase is read from the following sources in order of priority:

1. `BACKUP_PASSPHRASE` environment variable
2. `BACKUP_PASSPHRASE_FILE` environment variable (path to a file containing the passphrase)
3. A file named `.backup-passphrase` in the backup directory (created once, mode `0600`)

The passphrase is **never** saved as `backup.pass` (which was a security issue in
earlier versions). Use `BACKUP_PASSPHRASE_FILE` to store the passphrase in a
secure location outside the backup directory (e.g., a secret manager, a
different volume, or an HSM-backed file system).

There is no silent fallback to unauthenticated encryption.

## Verify the archive

```bash
cd /root/hormoz-ssl/backups
sha256sum -c hormoz-ssl-*.age.sha256
```

The SHA-256 checksum is recorded for reference. The actual authentication is
provided by `age`'s AEAD encryption (ChaCha20-Poly1305); a modified archive
fails to decrypt.

## Restore

Always rehearse the restore into a scratch database first:

```bash
cd /root/hormoz-ssl
bash scripts/verify-backup.sh backups/hormoz-ssl-20261129T122847Z.tar.gz.age hormoz_ssl_restore_test
```

```
==> restoring the backup into the scratch database hormoz_ssl_restore_test
==> decrypting backups/hormoz-ssl-20261129T122847Z.tar.gz.age
==> unpacking
==> creating the scratch database hormoz_ssl_restore_test
==> restoring the database dump into hormoz_ssl_restore_test
==> verifying the restored data

restore verified
  database: hormoz_ssl_restore_test
  tables:   15
  certificates: 286
  users:    6
```

`verify-backup.sh` drops the scratch database on exit. Set `KEEP_SCRATCH=1` to
inspect it, then drop it manually:

```bash
docker compose exec postgres psql -U hormoz -d postgres \
  -c 'DROP DATABASE "hormoz_ssl_restore_test";'
```

### Passphrase for restore

The restore script reads the passphrase from:

1. `BACKUP_PASSPHRASE` environment variable
2. `BACKUP_PASSPHRASE_FILE` environment variable (path to a file containing the passphrase)
3. A file named `.backup-passphrase` in the same directory as the backup

## Restoring the live deployment

```bash
cd /root/hormoz-ssl
docker compose down

# decrypt the archive into a directory
mkdir -p /tmp/hz-restore
printf '%s\n' "$(cat backups/.backup-passphrase)" | \
  age -d -o /tmp/hz-restore/archive.tar.gz backups/hormoz-ssl-<stamp>.tar.gz.age

tar -C /tmp/hz-restore --no-absolute-names --no-same-owner -xzf /tmp/hz-restore/archive.tar.gz

# restore the CA material
cp -a /tmp/hz-restore/ca/step-ca/. ca/step-ca/
cp -a /tmp/hz-restore/ca/offline-root/. ca/offline-root/
chown -R 1000:1000 ca/step-ca

# restore the database
cat /tmp/hz-restore/database.dump | \
  docker compose up -d postgres && \
  sleep 10 && \
  docker compose exec -T postgres pg_restore -U hormoz -d hormoz_ssl --clean --no-owner

docker compose up -d
```

## Rotation and retention

The backup script does not delete old archives. A simple retention policy:

```bash
cd /root/hormoz-ssl
find backups -name 'hormoz-ssl-*.age' -mtime +30 -delete
find backups -name 'hormoz-ssl-*.age.sha256' -mtime +30 -delete
```

Run it daily from cron:

```cron
15 3 * * * cd /root/hormoz-ssl && bash scripts/backup.sh >> /var/log/hormoz-backup.log 2>&1
30 4 * * * cd /root/hormoz-ssl && find backups -name 'hormoz-ssl-*.age*' -mtime +30 -delete
```

Keep the offline Root CA backup **off the server**. The Root CA key must not
sit next to the deployment it signs for.

## Restoring the Root CA

The Root CA is only needed to create a new Intermediate. To replace a
compromised Intermediate:

1. generate a new Intermediate on the offline host with
   `ca/init-intermediate.sh`;
2. copy the new online material into `ca/step-ca/`;
3. restart step-ca;
4. the old Intermediate's certificates stop validating against the new chain,
   so every certificate that must survive has to be re-issued.
