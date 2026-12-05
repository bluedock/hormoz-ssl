# The agent of the ssh.
#
# The agent sits next to the authority, because the key of the provisioner
# of the ssh stays there and never leaves it. The platform asks the agent
# for a certificate of a user, and the agent makes the token, signs the
# certificate and gives it back.
#
# The agent listens on the internal network of the stack only, and it is
# not published on the host.
FROM golang:1.27.4-alpine AS build

WORKDIR /src/backend

COPY backend/go.mod backend/go.sum ./
RUN go mod download

COPY backend/ .

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/hz-ssh-agent ./cmd/hz-ssh-agent

# --- runtime stage ---
FROM alpine:3.21

RUN apk add --no-cache ca-certificates tzdata \
    && adduser -D -u 1000 -h /home/step -s /sbin/nologin step

COPY --from=build /out/hz-ssh-agent /usr/local/bin/hz-ssh-agent

# The root of the authority goes into the trust of the agent, so the
# connection to the authority is checked and not blind. The certificate
# lives in ca/trust; ca/certs does not exist in the repository.
COPY ca/trust/root_ca.crt /usr/local/share/ca-certificates/hormoz-root.crt
RUN apk add --no-cache ca-certificates >/dev/null 2>&1 \
    && update-ca-certificates

# The script that starts the agent.
RUN printf '%s\n' \
    '#!/bin/sh' \
    'set -e' \
    'exec /usr/local/bin/hz-ssh-agent "$@"' \
    > /usr/local/bin/start-agent.sh \
    && chmod 755 /usr/local/bin/start-agent.sh

# The agent runs as the user of the authority, because it reads the
# material of the authority, and that material belongs to that user. The
# user is the one of the image of the authority, which is 1000.
USER 1000:1000

EXPOSE 9100

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD wget -q -O /dev/null http://127.0.0.1:9100/health 2>/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/start-agent.sh"]
