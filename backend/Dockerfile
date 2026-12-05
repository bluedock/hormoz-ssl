# --- the dashboard ---
# The dashboard is built here and embedded in the binary of the API, so the
# image carries the same dashboard as the release. The lock file decides
# the versions.
FROM node:22-alpine AS dashboard
WORKDIR /app
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
ARG VITE_API_BASE=/api/v1
ENV VITE_API_BASE=${VITE_API_BASE}
RUN npm run build

# --- build stage ---
# The version must satisfy the directive of go.mod (go 1.26.0). A builder
# that is older cannot build the module at all.
FROM golang:1.27.4-alpine AS build
WORKDIR /src/backend
RUN apk add --no-cache ca-certificates build-base
COPY backend/go.mod backend/go.sum ./
RUN go mod download
COPY backend/ ./
# The binary embeds the dashboard. Without this copy the build of the
# binary fails, because the directory of the embed holds no file.
COPY --from=dashboard /app/dist /src/backend/cmd/hormoz-api/dist
# CGO is enabled because the PKCS#11 backend talks to the token through the
# standard C binding of the module.
RUN CGO_ENABLED=1 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/hormoz-api ./cmd/hormoz-api && \
    CGO_ENABLED=1 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/hz-unseal ./cmd/hz-unseal && \
    CGO_ENABLED=1 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/hz-admin ./cmd/hz-admin

# --- runtime stage ---
FROM alpine:3.20
# The runtime carries the PKCS#11 tooling and a software token, so the
# hardware backend can be exercised and tested. A real deployment replaces
# the module path with the one of its hardware appliance.
RUN apk add --no-cache ca-certificates tzdata softhsm opensc \
    && adduser -D -u 10001 hormoz \
    && mkdir -p /var/lib/hormoz /etc/softhsm /var/lib/softhsm \
    && chown hormoz:hormoz /var/lib/hormoz /var/lib/softhsm \
    && chmod 700 /var/lib/softhsm
ENV SOFTHSM2_HOME=/var/lib/softhsm
COPY --from=build /out/hormoz-api /usr/local/bin/hormoz-api
COPY --from=build /out/hz-unseal /usr/local/bin/hz-unseal
COPY --from=build /out/hz-admin /usr/local/bin/hz-admin
COPY backend/healthcheck.sh /usr/local/bin/hormoz-healthcheck
RUN chmod +x /usr/local/bin/hormoz-healthcheck
USER hormoz
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/hormoz-api"]
