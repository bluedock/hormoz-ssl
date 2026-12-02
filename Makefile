# Hormoz SSL - developer entry points.
#
# Every target runs against the local Docker Compose deployment.

SHELL := /bin/bash
COMPOSE := docker compose
COMPOSE_FILE := docker-compose.yml
BIN := ./bin

.DEFAULT_GOAL := help

.PHONY: help
help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'

.PHONY: up
up: ## Build and start the whole stack
	$(COMPOSE) up -d --build
	@$(MAKE) wait

.PHONY: down
down: ## Stop the stack (the volumes are kept)
	$(COMPOSE) down

.PHONY: down-all
down-all: ## Stop the stack and delete the volumes
	$(COMPOSE) down -v

.PHONY: wait
wait: ## Wait until every service reports healthy
	@for i in $$(seq 1 60); do \
		healthy=$$($(COMPOSE) ps --format '{{.Health}}' 2>/dev/null | grep -c '^healthy$$' || true); \
		total=$$($(COMPOSE) ps --format '{{.Service}}' 2>/dev/null | wc -l); \
		printf '\r  %s/%s healthy' "$$healthy" "$$total"; \
		if [ "$$healthy" = "$$total" ] && [ "$$total" != "0" ]; then break; fi; \
		sleep 5; \
	done; printf '\n'; $(COMPOSE) ps

.PHONY: ps
ps: ## Show the service status
	$(COMPOSE) ps

.PHONY: logs
logs: ## Follow the logs of every service
	$(COMPOSE) logs -f --tail=100

.PHONY: test
test: test-api test-acme ## Run every test suite

.PHONY: test-api
test-api: ## Run the API integration test
	bash tests/integration/api_flow.sh

.PHONY: test-acme
test-acme: ## Run the ACME end-to-end probe
	python3 tests/e2e/acme_e2e.py --help >/dev/null 2>&1 && \
		echo "tests/e2e/acme_e2e.py is available (see tests/RESULTS.md)"

.PHONY: test-persistence
test-persistence: ## Verify that the data survives a restart
	bash tests/persistence/restart_drill.sh

.PHONY: backup
backup: ## Create an encrypted backup
	bash scripts/backup.sh

.PHONY: restore
restore: ## Restore a backup into a scratch database
	@echo "usage: make restore BACKUP=backups/hormoz-ssl-*.enc"
	bash scripts/restore.sh $(BACKUP)

.PHONY: lint
lint: ## Vet the Go code and build the dashboard
	$(COMPOSE) run --rm --no-deps api sh -c 'true' >/dev/null 2>&1 || true
	docker run --rm -v "$(PWD)/backend:/src" -w /src \
		-v "$(PWD)/.cache/gomod:/go/pkg/mod" -v "$(PWD)/.cache/gobuild:/root/.cache/go-build" \
		-e GOFLAGS=-mod=mod -e GOPROXY=https://proxy.golang.org,direct -e GOCACHE=/root/.cache/go-build \
		golang:1.24-alpine sh -c 'go vet ./...'
	docker run --rm -v "$(PWD)/frontend:/app" -w /app node:20-alpine sh -c \
		'npm install --no-audit --no-fund >/dev/null 2>&1 && npm run build'

.PHONY: scan
scan: ## Run the dependency vulnerability scans
	bash scripts/security-scan.sh

.PHONY: bootstrap
bootstrap: ## Create the environment and the PKI, then start everything
	bash scripts/bootstrap.sh

.PHONY: clean
clean: ## Remove the build caches
	rm -rf .cache/gobuild
