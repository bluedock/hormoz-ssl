#!/bin/bash
# Hormoz SSL - Quick Install Script for Local Development
# This script sets up a complete local Hormoz SSL instance with SQLite

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

echo -e "${BLUE}╔══════════════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║         Hormoz SSL - Local Install Script                ║${NC}"
echo -e "${BLUE}║         Private Certificate Authority                     ║${NC}"
echo -e "${BLUE}╚══════════════════════════════════════════════════════════╝${NC}"
echo ""

# Check requirements
check_requirements() {
    echo -e "${YELLOW}Checking requirements...${NC}"
    
    if ! command -v go &> /dev/null; then
        echo -e "${RED}Go is not installed. Please install Go 1.24+ from https://golang.org${NC}"
        exit 1
    fi
    
    if ! command -v node &> /dev/null; then
        echo -e "${YELLOW}Node.js not found. Frontend will be skipped (pre-built assets will be used).${NC}"
    fi
    
    echo -e "${GREEN}✓ Requirements met${NC}"
}

# Generate secure secrets
generate_secrets() {
    echo -e "${YELLOW}Generating secure secrets...${NC}"
    
    JWT_SECRET=$(openssl rand -base64 48 | tr -d '\n')
    KEYRING_SECRET=$(openssl rand -base64 48 | tr -d '\n')
    ADMIN_PASSWORD=$(openssl rand -base64 24 | tr -d '\n')
    BOOTSTRAP_PASSWORD=$(openssl rand -base64 24 | tr -d '\n')
    
    echo -e "${GREEN}✓ Secrets generated${NC}"
}

# Create .env file
create_env() {
    echo -e "${YELLOW}Creating .env configuration...${NC}"

    # The file contains JWT, keyring and bootstrap secrets. Never create it
    # with the default umask (commonly 022).
    (umask 077; cat > .env <<EOF
# Hormoz SSL - Local Development Configuration
# Generated on $(date)

# Public identity
HORMOZ_CA_DNS=localhost
HORMOZ_PUBLIC_URL=https://localhost:9443
HORMOZ_STEP_CA_NAME=acme
HORMOZ_HTTP_PORT=8080
HORMOZ_HTTPS_PORT=9443
HORMOZ_API_BASE=/api/v1

# Database (SQLite for local development)
HORMOZ_DATABASE_URL=file:hormoz.db?_foreign_keys=on&_journal_mode=WAL

# API Security (REQUIRED - generated securely)
HORMOZ_JWT_SECRET=${JWT_SECRET}
HORMOZ_KEYRING_SECRET=${KEYRING_SECRET}
HORMOZ_BOOTSTRAP_ADMIN_USER=admin
HORMOZ_BOOTSTRAP_ADMIN_EMAIL=admin@localhost
HORMOZ_BOOTSTRAP_ADMIN_PASSWORD=${BOOTSTRAP_PASSWORD}
HORMOZ_ALLOWED_ORIGINS=https://localhost:9443
HORMOZ_RATE_LIMIT_RPS=20
HORMOZ_RATE_LIMIT_BURST=60
HORMOZ_MAX_SESSIONS_PER_USER=10
HORMOZ_RENEWAL_INTERVAL=15m
HORMOZ_CERT_DURATION=2160h
HORMOZ_RENEW_BEFORE=720h
HORMOZ_ALLOW_WILDCARDS=true
HORMOZ_ALLOW_IP_ADDRESSES=true

# Password policy (secure defaults)
HORMOZ_MIN_PASSWORD_LENGTH=14
HORMOZ_REQUIRE_UPPERCASE=true
HORMOZ_REQUIRE_LOWERCASE=true
HORMOZ_REQUIRE_NUMBERS=true
HORMOZ_REQUIRE_SYMBOLS=true
HORMOZ_CHECK_PWNED_PASSWORDS=false

# Monitoring (optional)
GRAFANA_ADMIN_USER=admin
GRAFANA_ADMIN_PASSWORD=$(openssl rand -base64 24 | tr -d '\n')
GRAFANA_ROOT_URL=http://localhost:3001

# step-ca (embedded, no external dependency needed)
STEPCA_ADMIN_PASSWORD=$(openssl rand -base64 24 | tr -d '\n')

EOF
    )
    chmod 600 .env

    echo -e "${GREEN}✓ .env created${NC}"
}

# Build the application
build_app() {
    echo -e "${YELLOW}Building Hormoz SSL...${NC}"
    
    # Use the build script
    ./build.sh
}

# Initialize database
init_database() {
    echo -e "${YELLOW}Initializing database...${NC}"
    
    # The database will be auto-migrated on first run
    echo -e "${GREEN}✓ Database will be initialized on first run${NC}"
}

# Print summary
print_summary() {
    echo ""
    echo -e "${BLUE}╔══════════════════════════════════════════════════════════╗${NC}"
    echo -e "${BLUE}║         Installation Complete!                            ║${NC}"
    echo -e "${BLUE}╚══════════════════════════════════════════════════════════╝${NC}"
    echo ""
    echo -e "${GREEN}Binaries created:${NC}"
    echo -e "  ${YELLOW}./hormoz-ssl${NC}     - Main API server with embedded frontend"
    echo -e "  ${YELLOW}./hz-admin${NC}       - Admin CLI (hash/seal/unseal)"
    echo -e "  ${YELLOW}./hz-unseal${NC}      - Unseal tool for recovery"
    echo ""
    echo -e "${GREEN}Configuration:${NC}"
    echo -e "  ${YELLOW}.env${NC} - All settings (keep this secure!)"
    echo ""
    echo -e "${GREEN}Admin credentials:${NC}"
    echo -e "  Username: ${YELLOW}admin${NC}"
    echo -e "  Password: ${YELLOW}see .env (HORMOZ_BOOTSTRAP_ADMIN_PASSWORD)${NC}"
    echo -e "  ${RED}Keep .env private; change the bootstrap password after the first login.${NC}"
    echo ""
    echo -e "${GREEN}To start the server:${NC}"
    echo -e "  ${YELLOW}./hormoz-ssl${NC}"
    echo ""
    echo -e "${GREEN}Then open:${NC} ${YELLOW}https://localhost:9443${NC}"
    echo ""
    echo -e "${GREEN}Security features enabled:${NC}"
    echo -e "  ✓ Argon2id password hashing with policy enforcement"
    echo -e "  ✓ JWT with session tracking and revocation"
    echo -e "  ✓ Rate limiting (global + per-endpoint)"
    echo -e "  ✓ Max sessions per user (default: 10)"
    echo -e "  ✓ Session revocation on password/MFA change"
    echo -e "  ✓ CSP, HSTS, security headers"
    echo -e "  ✓ AES-256-GCM keyring with Argon2id key derivation"
    echo -e "  ✓ SQLite database (local, no external dependency)"
    echo -e "  ✓ Single binary with embedded frontend"
}

# Main
main() {
    check_requirements
    generate_secrets
    create_env
    build_app
    init_database
    print_summary
}

main "$@"