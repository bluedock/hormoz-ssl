#!/usr/bin/env bash
#
# The onboarding script of the Hormoz SSL certificate authority.
#
#   curl -sS https://<address-of-your-ca>:9443/install.sh | bash -s -- \
#        --domain-or-ip server.example.com \
#        --ca-url https://<address-of-your-ca>:9443 --token <the api key>
#
# The script does four things on the server of the customer:
#
#   1. it installs the Root CA of the Hormoz SSL authority into the trust
#      store of the operating system, so that the services of the customer
#      trust the certificates that the authority issues;
#   2. it requests a certificate for the name that the customer gave, with
#      the ACME protocol of the authority, so the private key never leaves
#      the server of the customer;
#   3. it installs the certificate and its key where the services of the
#      customer find them;
#   4. it sets a timer that renews the certificate before it ends.
#
# The script needs root, because it writes into the trust store and into
# the directory of the certificates.
#
# The options:
#
#   --domain-or-ip <name>   the name or the address of the server. Required.
#   --token <token>         the api key of the customer. The key is read
#                           from the environment as HORMOZ_TOKEN when the
#                           option is not given.
#   --ca-url <url>          the address of the authority. Required, unless it
#                           is set as HORMOZ_CA_URL in the environment.
#   --email <address>       the address of the customer, for the account of
#                           the ACME client.
#   --output <directory>    where the certificate and the key go. The
#                           default is /etc/hormoz-ssl.
#   --renew-days <days>     the renewal starts this many days before the
#                           certificate ends. The default is 30.
#   --http-port <port>      the port where the challenge of the authority
#                           is answered. The default is 80.
#   --no-trust              do not touch the trust store of the system.
#   --uninstall             remove what the script installed.
#   --help                  this text.
#
set -euo pipefail

CA_URL="${HORMOZ_CA_URL:-}"
DOMAIN_OR_IP=""
TOKEN="${HORMOZ_TOKEN:-}"
EMAIL="${HORMOZ_EMAIL:-}"
OUTPUT_DIR="${HORMOZ_OUTPUT_DIR:-/etc/hormoz-ssl}"
RENEW_DAYS="${HORMOZ_RENEW_DAYS:-30}"
HTTP_PORT="${HORMOZ_HTTP_PORT:-80}"
INSTALL_TRUST=1
UNINSTALL=0

SCRIPT_NAME="hormoz-ssl-renew"
SELF_PATH="/root/hormoz-ssl-install.sh"

info() { printf '\033[0;36m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[0;33mwarning:\033[0m %s\n' "$*" >&2; }
fail() { printf '\033[0;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  sed -n '2,42p' "$0" | sed 's/^# \{0,1\}//'
  exit 0
}

while [ $# -gt 0 ]; do
  case "$1" in
    --domain-or-ip) DOMAIN_OR_IP="${2:-}"; shift 2 ;;
    --token)        TOKEN="${2:-}"; shift 2 ;;
    --ca-url)       CA_URL="${2:-}"; shift 2 ;;
    --email)        EMAIL="${2:-}"; shift 2 ;;
    --output)       OUTPUT_DIR="${2:-}"; shift 2 ;;
    --renew-days)   RENEW_DAYS="${2:-}"; shift 2 ;;
    --http-port)    HTTP_PORT="${2:-}"; shift 2 ;;
    --no-trust)     INSTALL_TRUST=0; shift ;;
    --uninstall)    UNINSTALL=1; shift ;;
    --help|-h)      usage ;;
    *)              fail "unknown option: $1" ;;
  esac
done

need_root() {
  [ "$(id -u)" -eq 0 ] || fail "the script needs the root rights, run it with sudo"
}

# Every value below ends up in a script that systemd runs as root. Validate
# them before use so that a crafted argument or environment variable cannot
# become shell code or delete an arbitrary directory.
validate_inputs() {
  [ -n "$CA_URL" ] || fail "the address of the authority is required: pass --ca-url or set HORMOZ_CA_URL"
  case "$CA_URL" in
    https://*) ;;
    *) fail "HORMOZ_CA_URL must use https" ;;
  esac
  case "$DOMAIN_OR_IP" in
    ''|[A-Za-z0-9._-]*) ;;
    *) fail "the domain or IP contains unsupported characters" ;;
  esac
  case "$EMAIL" in
    ''|[A-Za-z0-9._@+-]*) ;;
    *) fail "the email contains unsupported characters" ;;
  esac
  case "$RENEW_DAYS" in
    ''|*[!0-9]*) fail "HORMOZ_RENEW_DAYS must be a positive integer" ;;
  esac
  case "$HTTP_PORT" in
    ''|*[!0-9]*) fail "HORMOZ_HTTP_PORT must be a port number" ;;
  esac
  case "$OUTPUT_DIR" in
    /etc/hormoz-ssl|/opt/hormoz-ssl) ;;
    *) fail "--output must be /etc/hormoz-ssl or /opt/hormoz-ssl" ;;
  esac
}

detect_system() {
  if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    OS="${ID:-unknown}"
    VERSION="${VERSION_ID:-}"
  else
    OS="unknown"
    VERSION=""
  fi
  case "$OS" in
    debian|ubuntu)          FAMILY="debian" ;;
    rhel|centos|rocky|almalinux|fedora) FAMILY="rhel" ;;
    alpine)                 FAMILY="alpine" ;;
    arch)                   FAMILY="arch" ;;
    *)                      FAMILY="unknown" ;;
  esac
}

# --- the root certificate of the authority ---------------------------------
#
# The Root CA is public material, so it is fetched from the authority. It is
# checked with OpenSSL before it goes into the trust store, so a server
# cannot be tricked into trusting another authority.
#
ROOT_CA_URL="${CA_URL}/api/v1/ca/root.pem"
ROOT_CA_PATH="$OUTPUT_DIR/hormoz-root-ca.pem"

fetch_root_ca() {
  info "fetching the Root CA of the authority"
  install -d -m 700 "$OUTPUT_DIR"

  local tmp
  tmp="$(mktemp)"

  # The bootstrap fetch cannot use the system trust store yet. It is only
  # safe with an out-of-band fingerprint that the operator publishes. Without
  # the pin, a man in the middle could install a rogue Root CA in the trust
  # store of the customer, so the script fails closed.
  if [ -z "${HORMOZ_CA_FINGERPRINT:-}" ]; then
    rm -f "$tmp"
    fail "HORMOZ_CA_FINGERPRINT is required: set it to the SHA-256 fingerprint of the Root CA published by your operator"
  fi
  if ! curl -fsS --max-time 30 --insecure "$ROOT_CA_URL" -o "$tmp"; then
    rm -f "$tmp"
    fail "could not fetch the Root CA from $ROOT_CA_URL"
  fi

  local expected actual
  expected="$(printf '%s' "$HORMOZ_CA_FINGERPRINT" | tr -d ':' | tr '[:upper:]' '[:lower:]')"
  actual="$(openssl x509 -in "$tmp" -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2 | tr -d ':' | tr '[:upper:]' '[:lower:]')"
  if [ "$actual" != "$expected" ]; then
    rm -f "$tmp"
    fail "the Root CA fingerprint does not match the pinned fingerprint"
  fi

  if ! openssl x509 -in "$tmp" -noout -text >/dev/null 2>&1; then
    rm -f "$tmp"
    fail "the Root CA that the authority returned does not parse"
  fi
  if ! openssl x509 -in "$tmp" -noout -text | grep -q 'CA:TRUE'; then
    rm -f "$tmp"
    fail "the certificate that the authority returned is not a certificate authority"
  fi

  # The bundle holds the Root CA and the Intermediate CA. The Root CA is
  # the first certificate of it.
  if ! openssl crl2pkcs7 -nocrl -certfile "$tmp" 2>/dev/null | \
       openssl pkcs7 -print_certs -noout >/dev/null 2>&1; then
    rm -f "$tmp"
    fail "the certificate that the authority returned is not a certificate"
  fi

  install -m 644 "$tmp" "$ROOT_CA_PATH"
  rm -f "$tmp"
  info "the Root CA is in $ROOT_CA_PATH"
}

install_trust() {
  info "installing the Root CA into the trust store of the system"
  case "$FAMILY" in
    debian)
      install -m 644 "$ROOT_CA_PATH" /usr/local/share/ca-certificates/hormoz-ssl-root-ca.crt
      update-ca-certificates
      ;;
    rhel)
      install -m 644 "$ROOT_CA_PATH" /etc/pki/ca-trust/source/anchors/hormoz-ssl-root-ca.crt
      update-ca-trust extract
      ;;
    alpine)
      install -m 644 "$ROOT_CA_PATH" /usr/local/share/ca-certificates/hormoz-ssl-root-ca.crt
      update-ca-certificates
      ;;
    arch)
      install -m 644 "$ROOT_CA_PATH" /etc/ca-certificates/trust-source/anchors/hormoz-ssl-root-ca.crt
      trust extract-compat
      ;;
    *)
      warn "the system is not known, the Root CA stays in $ROOT_CA_PATH"
      warn "install it by hand into the trust store of the system"
      ;;
  esac
  info "the system trusts the certificates of the authority"
}

# --- the certificate -------------------------------------------------------
#
# The certificate is requested with the ACME protocol of the authority, so
# the private key of the customer never leaves the server of the customer.
# The account key and the certificate key stay in the output directory.
#
CERT_PATH="$OUTPUT_DIR/fullchain.pem"
KEY_PATH="$OUTPUT_DIR/privkey.pem"
ACCOUNT_KEY_PATH="$OUTPUT_DIR/account.key"

get_client() {
  # The client comes with the script, so the customer needs no package of
  # their own.
  local source=""
  if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
    source="$(dirname "${BASH_SOURCE[0]}")/hormoz_acme_client.py"
  fi
  if [ ! -f "$source" ] && [ -f "$OUTPUT_DIR/hormoz_acme_client.py" ]; then
    source="$OUTPUT_DIR/hormoz_acme_client.py"
  fi
  if [ ! -f "$source" ]; then
    fail "the ACME client of the authority is missing"
  fi
  install -m 755 "$source" "$OUTPUT_DIR/hormoz_acme_client.py"
  echo "$OUTPUT_DIR/hormoz_acme_client.py"
}

run_acme() {
  local client
  client="$(get_client)"
  python3 "$client" \
    --directory "${CA_URL}/acme/acme/directory" \
    --domain "$DOMAIN_OR_IP" \
    --email "$EMAIL" \
    --cert "$CERT_PATH" \
    --key "$KEY_PATH" \
    --account-key "$ACCOUNT_KEY_PATH" \
    --ca-cert "$ROOT_CA_PATH" \
    --http-host 0.0.0.0 \
    --http-port "$HTTP_PORT"
}

issue_certificate() {
  info "requesting a certificate for $DOMAIN_OR_IP"
  if ! run_acme; then
    fail "the authority did not issue a certificate for $DOMAIN_OR_IP"
  fi
  chmod 600 "$KEY_PATH"
  chmod 644 "$CERT_PATH"
  info "the certificate is $CERT_PATH and the key is $KEY_PATH"
}

renew_certificate() {
  [ -f "$CERT_PATH" ] || { warn "there is no certificate to renew"; return 0; }

  local days_left
  days_left="$(openssl x509 -in "$CERT_PATH" -noout -enddate 2>/dev/null | cut -d= -f2 \
    | xargs -I{} date -d '{}' +%s 2>/dev/null || echo 0)"
  days_left=$(( (days_left - $(date +%s) ) / 86400 ))

  if [ "$days_left" -gt "$RENEW_DAYS" ]; then
    info "the certificate is valid for another $days_left days, nothing to do"
    return 0
  fi

  info "the certificate ends in $days_left days, it is renewed"
  if ! run_acme; then
    fail "the authority did not renew the certificate"
  fi
  chmod 600 "$KEY_PATH"
  chmod 644 "$CERT_PATH"
  info "the certificate is renewed"
}

# --- the timer -------------------------------------------------------------
install_timer() {
  info "installing the renewal timer"

  # A quoted heredoc keeps generated data from being interpreted as shell
  # code. Values are serialized with printf %q, so no argument can inject
  # commands into this root-run renewal script.
  cat > "/usr/local/sbin/$SCRIPT_NAME" <<'EOF'
#!/usr/bin/env bash
# The renewal of the certificate of the Hormoz SSL authority.
# It is written by install.sh and run every day by the systemd timer.
set -euo pipefail
EOF
  {
    printf 'export HORMOZ_CA_URL=%q\n' "$CA_URL"
    printf 'export HORMOZ_EMAIL=%q\n' "$EMAIL"
    printf 'export HORMOZ_OUTPUT_DIR=%q\n' "$OUTPUT_DIR"
    printf 'export HORMOZ_RENEW_DAYS=%q\n' "$RENEW_DAYS"
    printf 'export HORMOZ_HTTP_PORT=%q\n' "$HTTP_PORT"
    printf 'export HORMOZ_CA_FINGERPRINT=%q\n' "${HORMOZ_CA_FINGERPRINT:-}"
    printf 'exec %q renew\n' "$SELF_PATH"
  } >> "/usr/local/sbin/$SCRIPT_NAME"
  chmod 755 "/usr/local/sbin/$SCRIPT_NAME"

  # The script itself stays on the system, so the timer can call it.
  if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ] && [ "${BASH_SOURCE[0]}" != "$SELF_PATH" ]; then
    cp "${BASH_SOURCE[0]}" "$SELF_PATH"
    chmod 755 "$SELF_PATH"
    # The ACME client comes with it.
    local client_source
    client_source="$(dirname "${BASH_SOURCE[0]}")/hormoz_acme_client.py"
    [ -f "$client_source" ] && install -m 755 "$client_source" "$OUTPUT_DIR/hormoz_acme_client.py"
  fi

  cat > "/etc/systemd/system/$SCRIPT_NAME.service" <<EOF
[Unit]
Description=The renewal of the certificate of the Hormoz SSL authority
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/$SCRIPT_NAME
EOF

  cat > "/etc/systemd/system/$SCRIPT_NAME.timer" <<EOF
[Unit]
Description=The daily renewal check of the certificate of the Hormoz SSL authority

[Timer]
OnCalendar=daily
Persistent=true
RandomizedDelaySec=1h

[Install]
WantedBy=timers.target
EOF

  systemctl daemon-reload
  systemctl enable --now "$SCRIPT_NAME.timer"
  info "the timer is active, the renewal runs every day"
}

uninstall() {
  info "removing what the script installed"
  systemctl disable --now "$SCRIPT_NAME.timer" 2>/dev/null || true
  rm -f "/etc/systemd/system/$SCRIPT_NAME.timer" \
        "/etc/systemd/system/$SCRIPT_NAME.service" \
        "/usr/local/sbin/$SCRIPT_NAME" \
        "$SELF_PATH"
  systemctl daemon-reload 2>/dev/null || true

  case "$FAMILY" in
    debian|alpine)
      rm -f /usr/local/share/ca-certificates/hormoz-ssl-root-ca.crt
      update-ca-certificates 2>/dev/null || true
      ;;
    rhel)
      rm -f /etc/pki/ca-trust/source/anchors/hormoz-ssl-root-ca.crt
      update-ca-trust extract 2>/dev/null || true
      ;;
    arch)
      rm -f /etc/ca-certificates/trust-source/anchors/hormoz-ssl-root-ca.crt
      trust extract-compat 2>/dev/null || true
      ;;
  esac

  # Remove only files this installer owns. rm -rf on a user-supplied path
  # could delete the filesystem when run as root.
  rm -f -- "$ROOT_CA_PATH" "$OUTPUT_DIR/fullchain.pem" "$OUTPUT_DIR/privkey.pem" \
             "$OUTPUT_DIR/account.key" "$OUTPUT_DIR/hormoz_acme_client.py"
  rmdir "$OUTPUT_DIR" 2>/dev/null || true
  info "the removal is complete"
}

# --- the main --------------------------------------------------------------
main() {
  need_root
  validate_inputs
  detect_system

  if [ "$UNINSTALL" -eq 1 ]; then
    uninstall
    exit 0
  fi

  # The timer calls the script with the action, the rest of the options
  # come from the environment that the timer sets.
  if [ "${1:-}" = "renew" ]; then
    renew_certificate
    exit 0
  fi

  [ -n "$DOMAIN_OR_IP" ] || fail "the option --domain-or-ip is required"
  [ -n "$TOKEN" ] || fail "the option --token is required, or the variable HORMOZ_TOKEN"

  command -v curl >/dev/null 2>&1 || fail "the script needs curl"
  command -v openssl >/dev/null 2>&1 || fail "the script needs openssl"
  command -v python3 >/dev/null 2>&1 || fail "the script needs python3"

  info "the system is $OS $VERSION"
  info "the authority is $CA_URL"

  mkdir -p "$OUTPUT_DIR"
  fetch_root_ca

  if [ "$INSTALL_TRUST" -eq 1 ]; then
    install_trust
  else
    warn "the trust store of the system stays untouched"
  fi

  issue_certificate
  install_timer

  info "the certificate is in $CERT_PATH"
  info "the private key is in $KEY_PATH"
  info "the renewal runs every day, the timer is $SCRIPT_NAME.timer"
}

main "$@"
