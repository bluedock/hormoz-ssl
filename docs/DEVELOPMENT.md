# Development

## Layout

| Path | What it is |
|---|---|
| `backend/` | the Go API |
| `frontend/` | the React dashboard |
| `ca/` | the PKI scripts and the CA state |
| `database/migrations/` | the SQL migrations (also embedded in the backend) |
| `deployment/` | the Caddy configuration and the challenge responder |
| `monitoring/` | Prometheus and Grafana |
| `scripts/` | bootstrap, backup, restore, security scan |
| `tests/` | e2e, integration, persistence and compatibility tests |

## The Go backend

The backend is built inside a container so that the host does not need Go.

```bash
cd /root/hormoz-ssl/backend
docker run --rm \
  -v "$PWD":/src \
  -v /root/hormoz-ssl/.cache/gomod:/go/pkg/mod \
  -v /root/hormoz-ssl/.cache/gobuild:/root/.cache/go-build \
  -w /src \
  -e GOFLAGS=-mod=mod -e GOPROXY=https://proxy.golang.org,direct \
  -e GOCACHE=/root/.cache/go-build \
  golang:1.27.4-alpine sh -c 'go build ./... && go vet ./...'
```

`scripts/gobuild.sh` wraps the same command.

Build and deploy:

```bash
cd /root/hormoz-ssl
docker compose build api
docker compose up -d api
docker compose logs -f api
```

### Adding a migration

1. write `database/migrations/0003_<name>.sql`;
2. copy it into `backend/internal/store/migrations/` (the store embeds that
   directory);
3. rebuild the API.

The migrations are applied automatically at start-up and recorded in
`schema_migrations`.

### The ACME client

The backend uses `golang.org/x/crypto/acme`. The real API differs from the
pre-RFC-8555 API; the names that matter are:

| Concept | Name |
|---|---|
| the account URL | `Account.URI` |
| an identifier | `AuthzID` |
| a challenge URL | `Challenge.URI` |
| revocation | `RevokeCert(ctx, key, der, reason)` |
| the key authorization | `Client.HTTP01ChallengeResponse(token)` |
| the certificate | `CreateOrderCert` returns DER slices |

`Client.KID` must be set to the account URI after registration, otherwise
every signed request is rejected.

## The dashboard

```bash
cd /root/hormoz-ssl/frontend
docker run --rm -v "$PWD":/app -w /app node:20-alpine \
  sh -c 'npm install --no-audit --no-fund && npm run build'
```

For a live reload:

```bash
docker run --rm -it -v "$PWD":/app -w /app -p 5173:5173 \
  -e VITE_API_BASE=http://localhost:8080/api/v1 \
  node:20-alpine sh -c 'npm install && npm run dev -- --host 0.0.0.0'
```

The development server proxies `/api` to `http://localhost:8080`.

### Adding a page

1. create `frontend/src/pages/<Name>.tsx`;
2. register the route in `frontend/src/App.tsx`;
3. add the navigation entry in `frontend/src/components/Layout.tsx`.

## The PKI

```bash
# the offline Root CA
bash ca/init-root.sh

# the online Intermediate CA (step-ca)
bash ca/init-intermediate.sh

# verify the chain
openssl verify -CAfile ca/public/root_ca.crt ca/public/intermediate_ca.crt
```

`init-intermediate.sh` is the delicate one. The step-ca image initialises the
CA non-interactively through the `DOCKER_STEPCA_INIT_*` variables, and six
things have to be right:

1. `DOCKER_STEPCA_INIT_PASSWORD_FILE` must differ from `$STEPPATH/password`,
   otherwise the file is truncated and the CA falls back to an interactive
   prompt.
2. The Root material must stay outside `$STEPPATH/certs`, otherwise step-ca
   asks to overwrite it and blocks.
3. The Intermediate key lands at `secrets/intermediate_ca_key`; renaming it
   breaks the start-up.
4. step-ca runs as uid 1000, so the mounted directory must belong to it.
5. The running server needs the key password at `$STEPPATH/secrets/password`.
6. The ACME directory is `/acme/<provisioner>/directory`, not
   `/acme/directory`.

## Tests

```bash
bash tests/integration/api_flow.sh      # the API contract
bash tests/persistence/restart_drill.sh # the resilience contract
bash tests/compat/client_compat.sh      # Certbot, acme.sh, Caddy
```

The results are appended to `tests/RESULTS.md`.

## The Makefile

```bash
make help        # list the targets
make up          # build and start, wait until healthy
make test        # run every suite
make lint        # go vet and the dashboard build
make scan        # govulncheck, npm audit, Trivy
make backup      # an encrypted backup
make down        # stop, keep the volumes
```

## Continuous integration

`.github/workflows/ci.yml` runs `go vet`, `go build`, `go test`,
`govulncheck`, the dashboard build, `npm audit` and `docker compose config`
on every push and pull request.

## Coding conventions

- Go: standard library first, errors are wrapped with context, every exported
  function has a doc comment.
- SQL: always parameterised. The limit and the offset are clamped integers
  that are inlined, because `lib/pq` mis-parses trailing positional
  parameters.
- TypeScript: strict mode, no `any`.
- The dashboard, the API responses and the documentation are in English; the
  conversation with the operator is in Persian.
