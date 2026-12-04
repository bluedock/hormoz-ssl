#!/bin/bash
# Hormoz SSL - Universal Installer
# Downloads and installs Hormoz SSL from GitHub releases
# Usage: curl -fsSL https://raw.githubusercontent.com/bluedock/hormoz-ssl/main/install-universal.sh | bash
#        wget -qO- https://raw.githubusercontent.com/bluedock/hormoz-ssl/main/install-universal.sh | bash

set -euo pipefail

# ═══════════════════════════════════════════════════════════════════════
# CONFIGURATION
# ═══════════════════════════════════════════════════════════════════════
REPO="bluedock/hormoz-ssl"
BINARY_NAME="hormoz-ssl"
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"
VERSION="${VERSION:-latest}"
GITHUB_API="https://api.github.com/repos/${REPO}"
DOWNLOAD_BASE="https://github.com/${REPO}/releases/download"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

# ═══════════════════════════════════════════════════════════════════════
# UTILITIES
# ═══════════════════════════════════════════════════════════════════════
# All human-readable output goes to stderr so functions that return a value
# (such as download_binary) can be captured with $(...) without mixing logs
# into the result.
log() { echo -e "${GREEN}[✓]${NC} $*" >&2; }
info() { echo -e "${BLUE}[i]${NC} $*" >&2; }
warn() { echo -e "${YELLOW}[!]${NC} $*" >&2; }
error() { echo -e "${RED}[✗]${NC} $*" >&2; }
step() { echo -e "\n${CYAN}${BOLD}▶ $*${NC}" >&2; }
die() { error "$*"; exit 1; }

# Detect OS and Architecture
detect_platform() {
    OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
    ARCH="$(uname -m)"
    
    case "$ARCH" in
        x86_64|amd64) ARCH="amd64" ;;
        aarch64|arm64) ARCH="arm64" ;;
        armv7l) ARCH="armv7" ;;
        *) die "Unsupported architecture: $ARCH" ;;
    esac
    
    case "$OS" in
        linux) OS="linux" ;;
        darwin) OS="darwin" ;;
        freebsd) OS="freebsd" ;;
        *) die "Unsupported OS: $OS" ;;
    esac
    
    PLATFORM="${OS}-${ARCH}"
    log "Detected platform: ${PLATFORM}"
}

# Check if running as root for system install
check_permissions() {
    if [[ ! -w "$INSTALL_DIR" ]] && [[ "$INSTALL_DIR" != "$HOME/.local/bin" ]]; then
        warn "Install directory $INSTALL_DIR requires root privileges"
        if command -v sudo >/dev/null 2>&1; then
            SUDO="sudo"
            info "Will use sudo for installation"
        else
            die "Cannot write to $INSTALL_DIR. Run as root or set INSTALL_DIR=~/.local/bin"
        fi
    fi
}

# Get latest release version from GitHub API
get_latest_version() {
    if [[ "$VERSION" == "latest" ]]; then
        info "Fetching latest release version..."
        VERSION=$(curl -fsSL "${GITHUB_API}/releases/latest" | grep -o '"tag_name": *"[^"]*"' | cut -d'"' -f4)
        [[ -z "$VERSION" ]] && die "Failed to fetch latest version"
        log "Latest version: ${VERSION}"
    fi
}

# Download and verify binary
download_binary() {
    local file="${BINARY_NAME}-${PLATFORM}"
    local url="${DOWNLOAD_BASE}/${VERSION}/${file}"
    local tmpdir
    tmpdir="$(mktemp -d)" || die "Could not create a temporary directory"
    local outfile="${tmpdir}/${file}"

    info "Downloading ${file} from ${url}..."

    if ! curl -fsSL -o "$outfile" "$url"; then
        die "Failed to download binary. Release may not exist for ${PLATFORM}."
    fi

    # Integrity verification is mandatory: a curl | bash installer that
    # executes an unverified binary is arbitrary code execution as root.
    curl -fsSL -o "${tmpdir}/checksums.txt" "${DOWNLOAD_BASE}/${VERSION}/checksums.txt" \
        || die "Could not download checksums.txt; refusing to install an unverified binary"
    local expected
    expected="$(grep " ${file}$" "${tmpdir}/checksums.txt" | awk '{print $1}')"
    [[ -n "$expected" ]] || die "No checksum found for ${file}; refusing to install"
    local actual
    actual="$(sha256sum "$outfile" | awk '{print $1}')"
    [[ "$expected" == "$actual" ]] || die "Checksum mismatch: the download is corrupted or tampered with"
    log "Checksum verified"
    chmod +x "$outfile"

    echo "$outfile"
}

# Install binary
install_binary() {
    local src="$1"
    local dest="${INSTALL_DIR}/${BINARY_NAME}"
    
    info "Installing to ${dest}..."
    ${SUDO:-} mv "$src" "$dest"
    ${SUDO:-} chmod 755 "$dest"
    log "Installed: ${dest}"
}

# Create configuration directory and files
setup_config() {
    local config_dir="${HOME}/.config/hormoz-ssl"
    mkdir -p "$config_dir"
    
    if [[ ! -f "${config_dir}/.env" ]]; then
        info "Creating configuration at ${config_dir}/.env..."
        
        # Generate secure secrets. Each value is declared first and assigned
        # after, so a failure of openssl is not masked by `local`.
        local jwt_secret keyring_secret bootstrap_pass grafana_pass stepca_pass
        jwt_secret="$(openssl rand -base64 48 | tr -d '\n')"
        keyring_secret="$(openssl rand -base64 48 | tr -d '\n')"
        bootstrap_pass="$(openssl rand -base64 24 | tr -d '\n')"
        grafana_pass="$(openssl rand -base64 24 | tr -d '\n')"
        stepca_pass="$(openssl rand -base64 24 | tr -d '\n')"
        
        cat > "${config_dir}/.env" <<EOF
# Hormoz SSL Configuration
# Generated on $(date)
# Keep this file secure!

# Database (SQLite for local development)
HORMOZ_DATABASE_URL=file:${config_dir}/hormoz.db?_foreign_keys=on&_journal_mode=WAL

# API Security (REQUIRED)
HORMOZ_JWT_SECRET=${jwt_secret}
HORMOZ_KEYRING_SECRET=${keyring_secret}
HORMOZ_BOOTSTRAP_ADMIN_USER=admin
HORMOZ_BOOTSTRAP_ADMIN_EMAIL=admin@localhost
HORMOZ_BOOTSTRAP_ADMIN_PASSWORD=${bootstrap_pass}
HORMOZ_ALLOWED_ORIGINS=https://localhost:9443
HORMOZ_RATE_LIMIT_RPS=20
HORMOZ_RATE_LIMIT_BURST=60
HORMOZ_MAX_SESSIONS_PER_USER=10
HORMOZ_RENEWAL_INTERVAL=15m
HORMOZ_CERT_DURATION=2160h
HORMOZ_RENEW_BEFORE=720h
HORMOZ_ALLOW_WILDCARDS=true
HORMOZ_ALLOW_IP_ADDRESSES=true

# Password Policy (secure defaults)
HORMOZ_MIN_PASSWORD_LENGTH=14
HORMOZ_REQUIRE_UPPERCASE=true
HORMOZ_REQUIRE_LOWERCASE=true
HORMOZ_REQUIRE_NUMBERS=true
HORMOZ_REQUIRE_SYMBOLS=true
HORMOZ_CHECK_PWNED_PASSWORDS=false

# Monitoring
GRAFANA_ADMIN_USER=admin
GRAFANA_ADMIN_PASSWORD=${grafana_pass}
GRAFANA_ROOT_URL=http://localhost:3001

# step-ca
STEPCA_ADMIN_PASSWORD=${stepca_pass}
EOF
        chmod 600 "${config_dir}/.env"
        log "Configuration created"
        
        # Save credentials for user
        cat > "${config_dir}/CREDENTIALS.txt" <<EOF
Hormoz SSL - Admin Credentials
================================
Generated: $(date)
Config: ${config_dir}/.env

Admin Username: admin
Admin Password: ${bootstrap_pass}

IMPORTANT: Save these credentials! The password is only shown once.
You can also find it in ${config_dir}/.env as HORMOZ_BOOTSTRAP_ADMIN_PASSWORD
EOF
        chmod 600 "${config_dir}/CREDENTIALS.txt"
    else
        log "Configuration already exists at ${config_dir}/.env"
    fi
}

# Create systemd service (Linux only)
create_systemd_service() {
    if [[ "$OS" == "linux" ]] && [[ -d /etc/systemd/system ]] && [[ $EUID -eq 0 ]]; then
        info "Creating systemd service..."
        cat > /etc/systemd/system/hormoz-ssl.service <<'EOF'
[Unit]
Description=Hormoz SSL - Private Certificate Authority
Documentation=https://github.com/bluedock/hormoz-ssl
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=hormoz
Group=hormoz
WorkingDirectory=/opt/hormoz-ssl
ExecStart=/usr/local/bin/hormoz-ssl
Restart=always
RestartSec=5
StandardOutput=journal
StandardError=journal
SyslogIdentifier=hormoz-ssl

# Security hardening
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/opt/hormoz-ssl /var/lib/hormoz-ssl
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=true
LockPersonality=true
MemoryDenyWriteExecute=true
RestrictRealtime=true
RestrictSUIDSGID=true
RemoveIPC=true

EnvironmentFile=/opt/hormoz-ssl/.env

LimitNOFILE=65536
LimitNPROC=4096

[Install]
WantedBy=multi-user.target
EOF
        
        # Create user and directories
        id -u hormoz &>/dev/null || useradd -r -s /bin/false -d /opt/hormoz-ssl hormoz
        mkdir -p /opt/hormoz-ssl /var/lib/hormoz-ssl
        cp /usr/local/bin/hormoz-ssl /opt/hormoz-ssl/
        cp "${HOME}/.config/hormoz-ssl/.env" /opt/hormoz-ssl/
        chown -R hormoz:hormoz /opt/hormoz-ssl /var/lib/hormoz-ssl
        chmod 600 /opt/hormoz-ssl/.env
        
        systemctl daemon-reload
        log "Systemd service created. Enable with: sudo systemctl enable --now hormoz-ssl"
    fi
}

# Print final instructions
print_summary() {
    local config_dir="${HOME}/.config/hormoz-ssl"
    
    echo -e "\n${CYAN}${BOLD}╔═══════════════════════════════════════════════════════════════════════╗${NC}"
    echo -e "${CYAN}${BOLD}║          ${GREEN}Hormoz SSL Installed Successfully!${CYAN}                      ║${NC}"
    echo -e "${CYAN}${BOLD}╚═══════════════════════════════════════════════════════════════════════╝${NC}\n"
    
    echo -e "${GREEN}Binary:${NC} ${INSTALL_DIR}/${BINARY_NAME}"
    echo -e "${GREEN}Config:${NC} ${config_dir}/.env"
    echo -e "${GREEN}Credentials:${NC} ${config_dir}/CREDENTIALS.txt"
    echo ""
    echo -e "${YELLOW}${BOLD}Admin Credentials (SAVE THESE!):${NC}"
    echo -e "  Username: ${GREEN}admin${NC}"
    echo -e "  Password: ${YELLOW}see ${config_dir}/CREDENTIALS.txt (mode 0600)${NC}"
    echo ""
    echo -e "${YELLOW}${BOLD}Quick Start:${NC}"
    echo -e "  ${GREEN}hormoz-ssl${NC}                    # Start server (foreground)"
    echo -e "  ${GREEN}hormoz-ssl &${NC}                  # Start in background"
    echo ""
    echo -e "${YELLOW}${BOLD}Production (systemd):${NC}"
    echo -e "  ${GREEN}sudo systemctl enable --now hormoz-ssl${NC}"
    echo -e "  ${GREEN}sudo journalctl -u hormoz-ssl -f${NC}  # View logs"
    echo ""
    echo -e "${YELLOW}${BOLD}Access Dashboard:${NC}"
    echo -e "  ${GREEN}https://localhost:9443${NC}"
    echo ""
    echo -e "${YELLOW}${BOLD}Security Features Enabled:${NC}"
    echo -e "  ✓ Argon2id password hashing + policy enforcement"
    echo -e "  ✓ JWT with session tracking & revocation"
    echo -e "  ✓ Rate limiting (global + per-endpoint + per-API-key)"
    echo -e "  ✓ Max sessions per user (default: 10)"
    echo -e "  ✓ Session revocation on password/MFA change"
    echo -e "  ✓ HSTS, CSP (nonce-based), full security headers"
    echo -e "  ✓ AES-256-GCM keyring with Argon2id derivation"
    echo -e "  ✓ Hardened CORS, Security.txt, CSP reporting"
    echo -e "  ✓ SQLite database (local, no external deps)"
    echo -e "  ✓ Single binary with embedded frontend"
    echo ""
    echo -e "${CYAN}Documentation: https://github.com/${REPO}#readme${NC}"
    echo -e "${CYAN}Issues: https://github.com/${REPO}/issues${NC}"
}

# ════════════════════════════════════════════════════════════════════════
# MAIN
# ═══════════════════════════════════════════════════════════════════════
main() {
    echo -e "${CYAN}${BOLD}"
    cat <<'EOF'
    ╔═══════════════════════════════════════════════════════════════════════╗
    ║                                                                      ║
    ║    ██╗  ██╗███████╗██████╗ ███╗   ██╗ █████╗ ██╗                    ║
    ║    ██║ ██╔╝██╔════╝██╔══██╗████╗  ██║██╔══██╗██║                    ║
    ║    █████╔╝ █████╗  ██████╔╝██╔██╗ ██║███████║██║                    ║
    ║    ██╔═██╗ ██╔══╝  ██╔══██╗██║╚██╗██║██╔══██║██║                    ║
    ║    ██║  ██╗███████╗██║  ██║██║ ╚████║██║  ██║███████╗               ║
    ║    ╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝╚══════╝               ║
    ║                                                                      ║
    ║              Private Certificate Authority Platform                  ║
    ║                                                                      ║
    ╚═══════════════════════════════════════════════════════════════════════╝
EOF
    echo -e "${NC}"
    
    step "Detecting platform"
    detect_platform
    
    step "Checking permissions"
    check_permissions
    
    step "Fetching version"
    get_latest_version
    
    step "Downloading binary"
    binary=$(download_binary)
    
    step "Installing binary"
    install_binary "$binary"
    
    step "Setting up configuration"
    setup_config
    
    step "Creating systemd service"
    create_systemd_service
    
    step "Complete"
    print_summary
}

# Run main
main "$@"