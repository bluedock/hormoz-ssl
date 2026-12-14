# Firewall recommendation

These rules are a recommendation for the deployment host. They are **not
applied automatically**  -  applying them can lock you out of the server, so
review them and apply them yourself.

The platform publishes only two ports on the host:

| Port | Service |
|---|---|
| 8080 | Caddy  -  HTTP (redirects to HTTPS) |
| 9443 | Caddy  -  HTTPS, the dashboard, the API and the ACME directory |
| 3001 | Grafana (optional, bind it to the loopback or to the management network) |

Everything else  -  PostgreSQL, step-ca, the API, the dashboard, the challenge
responder and Prometheus  -  lives inside the Docker networks and is never
published.

## ufw

```bash
# make sure SSH is allowed before anything else
sudo ufw allow 22/tcp comment 'SSH'

# the platform
sudo ufw allow 8080/tcp comment 'Hormoz SSL HTTP'
sudo ufw allow 9443/tcp comment 'Hormoz SSL HTTPS'

# optional: Grafana, restricted to the management network
sudo ufw allow from 10.0.0.0/8 to any port 3001 proto tcp comment 'Hormoz SSL Grafana'

sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw enable
sudo ufw status verbose
```

## The HTTP-01 requirement

ACME HTTP-01 validation always uses **port 80** of the domain that is being
certified. The platform therefore needs port 80 to reach it:

```bash
sudo ufw allow 80/tcp comment 'ACME HTTP-01'
```

Two ways to satisfy it:

1. **Forward port 80 to the Caddy container.** The Caddy configuration
   already routes `/.well-known/acme-challenge/*` to the CA. Publish the
   container port on 80:

   ```yaml
   # docker-compose.yml
   caddy:
     ports:
       - "80:80"
       - "9443:443"
   ```

   On this host port 80 already belongs to another service, so the platform
   uses an internal responder instead.

2. **Use DNS-01.** No inbound port is needed at all, and wildcards work.
   The CA offers DNS-01; the platform does not yet drive a DNS provider API,
   so the record has to be created manually for now.

## Docker and ufw

Docker writes its own rules into the INPUT chain, which can bypass the ufw
policy. To make ufw effective for the published container ports, add this to
`/etc/ufw/after.rules`:

```
*nat
:POSTROUTING - [0:0]
COMMIT

# route the published container ports through ufw
*filter
:INPUT - [0:0]
-A INPUT -p tcp --dport 8080 -j ACCEPT
-A INPUT -p tcp --dport 9443 -j ACCEPT
COMMIT
```

Then apply it:

```bash
sudo ufw reload
```

## nftables

```bash
nft add table inet hormoz
nft add chain inet hormoz input '{ type filter hook input priority 0; policy drop; }'

nft add rule inet hormoz input iif "lo" accept
nft add rule inet hormoz input ct state established,related accept
nft add rule inet hormoz input tcp dport { 22, 80, 8080, 9443 } accept

nft list table inet hormoz
```

## What must stay reachable

| Port | Why |
|---|---|
| 22 | SSH, unless you use another management path |
| 80 | ACME HTTP-01, unless you use DNS-01 |
| 8080 | the platform (HTTP) |
| 9443 | the platform (HTTPS) |

Everything else should be closed. The certificate authority and the database
must never be reachable from outside the host.
