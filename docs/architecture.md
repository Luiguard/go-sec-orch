# Architecture

## System Overview

The Security Orchestrator is a single-binary CLI tool written in Go that evaluates build artifacts against policy-as-code rules. It is designed for deterministic, reproducible, and auditable execution within CI/CD pipelines.

### Design Principles

1. **Determinism**: Same artifact + same policy = same result, every time
2. **Read-Only**: Never modifies source code or artifacts
3. **Self-Contained**: Single binary, zero runtime dependencies
4. **Policy-as-Code**: Rules are versioned in YAML alongside application code
5. **Defense in Depth**: Multiple scanner types, each independently verifiable
6. **Minimal Privilege**: No network access, no production secrets needed

---

## Pipeline Flow

```
┌─────────────────────────────────────────────────────────────────────┐
│                         CI/CD Pipeline                              │
│                                                                     │
│  ┌──────────┐    ┌──────────────────┐    ┌──────────────────────┐  │
│  │  Build    │───▶│  go-sec-orch     │───▶│  Deploy / Block      │  │
│  │  Stage    │    │  (Release Gate)  │    │  (based on exit code)│  │
│  └──────────┘    └──────────────────┘    └──────────────────────┘  │
│       │                    │                        │               │
│       │                    ▼                        │               │
│       │          ┌─────────────────┐                │               │
│       │          │  Security       │                │               │
│       │          │  Reports        │                │               │
│       │          │  (SARIF/JSON)   │                │               │
│       │          └─────────────────┘                │               │
│       │                    │                        │               │
│       ▼                    ▼                        ▼               │
│  ┌──────────┐    ┌─────────────────┐    ┌──────────────────────┐  │
│  │ Artifact │    │ GitHub Security │    │  Production          │  │
│  │ Registry │    │ / GitLab SAST   │    │  Environment         │  │
│  └──────────┘    └─────────────────┘    └──────────────────────┘  │
└─────────────────────────────────────────────────────────────────────┘
```

---

## Internal Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                        CLI (main.go)                                │
│                                                                     │
│  Commands: scan | validate | version | help                         │
│  Exit Codes: 0 (PASS) | 1 (WARN) | 2 (FAIL)                       │
└────────────────────────────┬────────────────────────────────────────┘
                             │
                             ▼
┌─────────────────────────────────────────────────────────────────────┐
│                    Artifact Collector                                │
│                    (pkg/collector)                                   │
│                                                                     │
│  • Accepts: .zip, .tar.gz, .tgz, directories                       │
│  • Extracts to isolated temp directory                              │
│  • Zip-slip / tar-slip protection                                   │
│  • Decompression bomb detection (size + count limits)               │
│  • SHA256 hashing per file                                          │
│  • Automatic cleanup on completion                                  │
└────────────────────────────┬────────────────────────────────────────┘
                             │
                             ▼
┌─────────────────────────────────────────────────────────────────────┐
│                     Policy Engine                                   │
│                     (pkg/policy)                                    │
│                                                                     │
│  • Loads YAML policy files                                          │
│  • Validates regex patterns at load time                            │
│  • Validates severity levels (INFO/WARN/FAIL)                       │
│  • Applies safe defaults for missing values                         │
│  • Supports ignore rules for false positive suppression             │
│  • Glob matching: * (single), ** (recursive)                        │
└────────────────────────────┬────────────────────────────────────────┘
                             │
                             ▼
┌─────────────────────────────────────────────────────────────────────┐
│                    Decision Engine                                   │
│                    (pkg/engine)                                      │
│                                                                     │
│  • Orchestrates all registered scanners                             │
│  • Aggregates findings from all scanners                            │
│  • Computes overall status: max(all severities) → exit code         │
│  • Generates unique scan ID (crypto/rand)                           │
│  • Records execution metadata (timestamps, duration)                │
│  • Produces structured Report with audit trail                      │
│                                                                     │
│  Registered Scanners:                                               │
│  ┌────────────────┐ ┌──────────────────┐ ┌────────────────────┐    │
│  │ PatternScanner │ │ AllowlistScanner │ │  SecretScanner     │    │
│  │ (forbidden     │ │ (strict mode     │ │  (regex-based      │    │
│  │  glob patterns)│ │  enforcement)    │ │   content scan)    │    │
│  └────────────────┘ └──────────────────┘ └────────────────────┘    │
│  ┌────────────────┐ ┌──────────────────┐                           │
│  │ FileSizeScanner│ │  SASTScanner     │                           │
│  │ (max size      │ │  (external tool  │                           │
│  │  enforcement)  │ │   adapter hook)  │                           │
│  └────────────────┘ └──────────────────┘                           │
└────────────────────────────┬────────────────────────────────────────┘
                             │
                             ▼
┌─────────────────────────────────────────────────────────────────────┐
│                     Report Formatters                               │
│                     (pkg/formatters)                                 │
│                                                                     │
│  • JSON:     Machine-readable structured output                     │
│  • SARIF:    OASIS SARIF v2.1.0 (GitHub/Azure integration)          │
│  • Markdown: Human-readable for PR comments                         │
└─────────────────────────────────────────────────────────────────────┘
```

---

## Package Dependencies

```
main.go
  ├── pkg/types       ← Shared types (Finding, Report, Summary, AuditEvent)
  ├── pkg/logger      ← Structured JSON logging + audit trail
  ├── pkg/policy      ← Policy loading, validation, glob matching
  ├── pkg/collector   ← Artifact extraction + file metadata
  ├── pkg/scanners    ← Scanner modules (uses types + policy)
  ├── pkg/engine      ← Decision engine (orchestrates scanners)
  └── pkg/formatters  ← Report formatting (JSON/SARIF/Markdown)
```

**Import graph** (no circular dependencies):

```
types ← logger ← collector
types ← policy ← scanners ← engine ← formatters
```

---

## Data Flow

1. **CLI** parses arguments, creates logger
2. **Policy Engine** loads and validates `policy.yaml`
3. **Collector** extracts artifact to isolated temp directory, collects file metadata
4. **Engine** runs each Scanner sequentially against the extracted directory
5. Each **Scanner** walks the file tree, evaluates rules, emits `[]Finding`
6. **Engine** aggregates all findings, computes status, builds `Report`
7. **Formatter** converts Report to requested format (JSON/SARIF/MD)
8. **CLI** writes output, flushes audit trail, exits with status code

---

## Finding Model

Every scanner emits findings in the same universal format:

```go
type Finding struct {
    File        string            // Relative path within artifact
    Line        int               // Line number (0 = not applicable)
    Column      int               // Column number (0 = not applicable)
    Issue       string            // Human-readable description
    Rule        string            // Rule category
    RuleID      string            // Machine-readable rule ID (e.g. SECORCH-PAT-001)
    Severity    string            // INFO | WARN | FAIL
    Scanner     string            // Scanner that produced this finding
    Fingerprint string            // Deterministic hash for deduplication
    Metadata    map[string]string // Scanner-specific extras
}
```

---

## Security Model

- **Sandboxed Execution**: Artifacts are extracted to OS-managed temp directories. No access to the host filesystem beyond the artifact and policy file.
- **Path Traversal Protection**: Zip-slip and tar-slip attacks are detected and rejected.
- **Decompression Limits**: Total and per-file size limits prevent decompression bombs.
- **Binary Detection**: The secret scanner skips binary files (null-byte heuristic) to prevent false positives and performance issues.
- **No Network Access**: The orchestrator makes zero network calls. It operates entirely offline.
- **No Privilege Escalation**: Runs as the invoking user. Docker image runs as `nonroot`.
- **Deterministic Output**: Same inputs always produce the same findings, ensuring reproducibility.

---

## Technology Choices

| Component       | Choice        | Rationale                                           |
|----------------|---------------|-----------------------------------------------------|
| Language        | Go 1.25       | Single binary, fast compilation, excellent stdlib   |
| Dependencies    | yaml.v3 only  | Minimal dependency surface, SBOM-friendly           |
| Container Base  | Distroless    | No shell, no package manager = minimal attack surface |
| Report Format   | SARIF v2.1.0  | Industry standard, supported by GitHub/Azure/GitLab |
| Logging         | Custom JSON   | Zero-dep structured logging, OTel-compatible fields |
| Build System    | Make + Go     | Universal, no JS toolchain required                 |
