# Extension Roadmap

This document outlines planned enhancements for the Security Orchestrator.

---

## Phase 1: Foundation Hardening (Current)

- [x] Artifact Collector (ZIP, tar.gz, directory)
- [x] Policy Engine (YAML, validation, defaults)
- [x] Pattern Scanner (forbidden glob patterns)
- [x] Allowlist Scanner (strict mode)
- [x] Secret Scanner (regex-based, line-level)
- [x] File Size Scanner
- [x] Decision Engine (PASS/WARN/FAIL)
- [x] JSON, SARIF v2.1.0, Markdown formatters
- [x] Structured JSON logging
- [x] Audit trail
- [x] CLI (scan, validate, version)
- [x] Unit & integration tests
- [x] Documentation (README, architecture, policies, security, development)
- [x] CI/CD integrations (GitHub, GitLab, Azure DevOps)
- [x] Dockerfile (distroless, nonroot)
- [x] Makefile with cross-compilation

---

## Phase 2: Plugin System

### Goal
Allow third-party scanner modules without modifying the core codebase.

### Design

```go
// Plugin manifest (plugin.yaml)
name: my-scanner
version: 1.0.0
entrypoint: ./my-scanner-binary

// Plugin interface (executed as subprocess)
// stdin: JSON with { "target_dir": "...", "policy": {...} }
// stdout: JSON with { "findings": [...] }
// exit 0 on success, non-zero on failure
```

### Implementation Plan

1. Define plugin manifest schema
2. Add `--plugins-dir` flag to CLI
3. Discover plugins at startup via manifest files
4. Execute plugins as subprocesses with JSON IPC
5. Merge plugin findings into the main report
6. Plugin timeout & resource limits

### Benefits
- Extend without recompiling
- Language-agnostic plugins (Python, Rust, Node.js)
- Community ecosystem

---

## Phase 3: Remote Policy Server

### Goal
Centrally manage and distribute policies across teams.

### Architecture

```
┌────────────────┐    ┌──────────────────┐    ┌──────────────────┐
│  Team A        │    │  Policy Server   │    │  Team B          │
│  CI Pipeline   │───▶│  (REST API)      │◀───│  CI Pipeline     │
│                │    │                  │    │                  │
│  go-sec-orch   │    │  • Policy CRUD   │    │  go-sec-orch     │
│  --policy-url  │    │  • Version mgmt  │    │  --policy-url    │
└────────────────┘    │  • Audit log     │    └──────────────────┘
                      │  • RBAC          │
                      └──────────────────┘
```

### Features

1. `--policy-url` flag to fetch policies via HTTPS
2. Policy versioning and rollback
3. Role-based access control
4. Central audit log
5. Policy templates library
6. Webhook notifications on policy changes

---

## Phase 4: Multi-Artifact Scanning

### Goal
Scan multiple artifacts in a single invocation for monorepo and multi-service pipelines.

### CLI Extension

```bash
go-sec-orch scan \
  --artifact ./frontend.zip \
  --artifact ./backend.tar.gz \
  --artifact ./api-gateway/ \
  --policy policy.yaml \
  --format sarif
```

### Report Aggregation

```json
{
  "artifacts": [
    {
      "path": "frontend.zip",
      "status": "PASS",
      "findings": []
    },
    {
      "path": "backend.tar.gz",
      "status": "WARN",
      "findings": [...]
    }
  ],
  "overall_status": "WARN"
}
```

---

## Phase 5: Container Layer Scanning

### Goal
Analyze Docker image layers for security policy violations.

### Design

1. Accept `--artifact image:tag` or `--artifact image.tar`
2. Use `docker save` or direct registry API to pull layers
3. Extract each layer as a tar.gz
4. Apply standard scanners to each layer independently
5. Report findings with layer attribution

### Layer-Specific Rules

```yaml
container_rules:
  max_layers: 15
  forbidden_base_images:
    - "ubuntu:latest"    # Must use versioned tags
  required_labels:
    - "org.opencontainers.image.version"
  forbidden_packages:
    - "curl"             # Minimize attack surface
    - "wget"
```

---

## Phase 6: OpenTelemetry Integration

### Goal
Export scan metrics and traces to observability platforms.

### Design

```go
// In engine.go
import "go.opentelemetry.io/otel"

func (e *Engine) Run(...) {
    tracer := otel.Tracer("go-sec-orch")
    ctx, span := tracer.Start(ctx, "security-scan")
    defer span.End()
    
    span.SetAttributes(
        attribute.String("scan.id", scanID),
        attribute.String("scan.artifact", artifactPath),
        attribute.Int("scan.findings", len(findings)),
    )
}
```

### Metrics

| Metric                        | Type      | Description                    |
|-------------------------------|-----------|--------------------------------|
| `secorch.scan.duration`       | Histogram | Scan execution time            |
| `secorch.scan.findings.total` | Gauge     | Total findings per scan        |
| `secorch.scan.findings.fail`  | Gauge     | FAIL findings per scan         |
| `secorch.scan.status`         | Gauge     | Gate status (0/1/2)            |
| `secorch.scan.files`          | Gauge     | Files scanned per run          |

---

## Phase 7: REST API Server

### Goal
Provide a REST API for programmatic access (dashboard integration, webhooks).

### Endpoints

```
POST /api/v1/scan        # Submit scan request
GET  /api/v1/scan/:id    # Get scan results
GET  /api/v1/policies    # List available policies
POST /api/v1/validate    # Validate a policy
GET  /api/v1/health      # Health check
```

### Implementation

- Go `net/http` server (no framework dependency)
- JWT-based authentication
- Rate limiting
- Swagger/OpenAPI documentation
- Optional TLS termination

---

## Phase 8: Advanced Features

### 8.1 Differential Scanning
Compare current scan against a baseline to show only new findings.

### 8.2 Auto-Fix Suggestions
Suggest `.gitignore` entries or build config changes to prevent violations.

### 8.3 Policy Templates Marketplace
Community-curated policies for common frameworks (Next.js, Django, Rails).

### 8.4 IDE Integration
VSCode extension that runs policy checks locally before commit.

### 8.5 SBOM Generation
Generate Software Bill of Materials from scanned artifacts.

### 8.6 Cryptographic Signing
Sign scan reports with GPG/ECDSA for tamper-proof audit trails.
