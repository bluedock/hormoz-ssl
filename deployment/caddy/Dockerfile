# The Caddy that the proxy runs.
#
# The official image is built with Go 1.23, which does not know the hybrid
# post-quantum group X25519MLKEM768. The group arrived in Go 1.24, so the
# proxy is built here with that version, and the client and the server
# agree on a key exchange that stays safe against a future quantum
# adversary.
#
# The source comes as an archive, because the build needs no git.
FROM golang:1.26-alpine AS build

ARG CADDY_VERSION=v2.11.9

RUN apk add --no-cache ca-certificates curl

WORKDIR /src

RUN curl -fsSL \
      "https://codeload.github.com/caddyserver/caddy/tar.gz/refs/tags/${CADDY_VERSION}" \
    | tar -xz --strip-components=1

# The standard modules carry the reverse proxy, the file server and the TLS
# automation, which is everything the proxy uses.
#
# The proxy of the modules is the mirror that answers from inside the
# network of the build, because the canonical one refuses the archives from
# this network.
ARG GOPROXY=https://goproxy.cn,https://proxy.golang.org,direct

RUN GOPROXY="${GOPROXY}" go mod download \
    && GOPROXY="${GOPROXY}" GOFLAGS=-mod=mod go build -trimpath -ldflags="-s -w" -o /out/caddy ./cmd/caddy

# --- runtime stage ---
FROM alpine:3.21

RUN apk add --no-cache ca-certificates tzdata \
    && adduser -D -u 10001 caddy

COPY --from=build /out/caddy /usr/local/bin/caddy

USER 10001:10001

EXPOSE 80 443

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD wget -q --no-check-certificate -O /dev/null https://127.0.0.1:443/api/health 2>/dev/null \
        || wget -q -O /dev/null http://127.0.0.1:80/api/health 2>/dev/null || exit 1

ENTRYPOINT ["caddy"]
CMD ["run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
