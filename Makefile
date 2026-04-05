# ──────────────────────────────────────────────────────────────────────────────
# go-sec-orch Makefile
# ──────────────────────────────────────────────────────────────────────────────
# Enterprise Security Orchestrator build system.
# Usage: make [target]

BINARY      := go-sec-orch
VERSION     := 1.0.0
COMMIT      := $(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
BUILD_TIME  := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS     := -ldflags "-X go-sec-orch/pkg/engine.Version=$(VERSION)-$(COMMIT)"
GO          := go
GOFLAGS     := -trimpath
PLATFORMS   := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64

.PHONY: all build test lint clean install docker help

# ── Default ───────────────────────────────────────────────────────────────────
all: lint test build ## Run lint, test, and build

# ── Build ─────────────────────────────────────────────────────────────────────
build: ## Build the binary for the current platform
	$(GO) build $(GOFLAGS) $(LDFLAGS) -o $(BINARY) .

build-all: ## Cross-compile for all supported platforms
	@for platform in $(PLATFORMS); do \
		GOOS=$${platform%/*} GOARCH=$${platform#*/} \
		$(GO) build $(GOFLAGS) $(LDFLAGS) \
		-o dist/$(BINARY)-$${platform%/*}-$${platform#*/} . ; \
		echo "Built: $(BINARY)-$${platform%/*}-$${platform#*/}" ; \
	done

# ── Test ──────────────────────────────────────────────────────────────────────
test: ## Run all tests with race detection
	$(GO) test -race -v -count=1 ./...

test-coverage: ## Run tests with coverage report
	$(GO) test -race -coverprofile=coverage.out -covermode=atomic ./...
	$(GO) tool cover -html=coverage.out -o coverage.html
	@echo "Coverage report: coverage.html"

test-short: ## Run tests without verbose output
	$(GO) test -race -count=1 ./...

# ── Lint ──────────────────────────────────────────────────────────────────────
lint: ## Run go vet
	$(GO) vet ./...

# ── Clean ─────────────────────────────────────────────────────────────────────
clean: ## Remove build artifacts
	rm -f $(BINARY) $(BINARY).exe
	rm -rf dist/
	rm -f coverage.out coverage.html
	rm -f *.sarif *.json audit_trail.json

# ── Install ───────────────────────────────────────────────────────────────────
install: build ## Install to $GOPATH/bin
	cp $(BINARY) $(GOPATH)/bin/$(BINARY)

# ── Docker ────────────────────────────────────────────────────────────────────
docker: ## Build Docker image
	docker build -t $(BINARY):$(VERSION) -t $(BINARY):latest .

docker-scan: ## Run scan inside Docker container
	docker run --rm -v "$$(pwd)/examples:/data" $(BINARY):latest \
		scan --artifact /data/artifact --policy /data/policies/minimal.yaml --format md

# ── Dev Helpers ───────────────────────────────────────────────────────────────
demo: build ## Run a demo scan against the example artifact
	@echo "── Creating test artifact ──"
	@mkdir -p _demo_artifact
	@echo 'console.log("hello");' > _demo_artifact/app.js
	@echo '{"version":"1.0"}' > _demo_artifact/app.js.map
	@echo 'const key = "AKIAIOSFODNN7EXAMPLE";' > _demo_artifact/config.js
	@echo 'body { color: red; }' > _demo_artifact/styles.css
	@echo "── Running scan ──"
	-./$(BINARY) scan --artifact ./_demo_artifact --policy ./policy.yaml --format md
	@echo ""
	@echo "Exit code: $$?"
	@rm -rf _demo_artifact

validate-policy: build ## Validate the default policy
	./$(BINARY) validate --policy ./policy.yaml

# ── Help ──────────────────────────────────────────────────────────────────────
help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'
