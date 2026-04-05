# Policy Authoring Guide

This document explains how to write, customize, and manage security policies for go-sec-orch.

---

## Policy File Format

Policies are YAML files with the following schema:

```yaml
metadata:
  name: string          # Human-readable policy name
  version: string       # Semver version string
  author: string        # Team or individual responsible
  description: string   # Purpose description

forbidden_patterns:     # Glob patterns to forbid
  - string

allowlist:              # Glob patterns to allow (strict mode)
  - string

secret_rules:           # Regex-based secret detection
  - name: string
    regex: string
    description: string

max_file_size_bytes: int  # Max single file size (0 = unlimited)

ignore_rules:           # Suppress known issues
  - pattern: string
    reason: string

severities:             # Severity assignments
  pattern_match: INFO|WARN|FAIL
  not_in_allowlist: INFO|WARN|FAIL
  secret_found: INFO|WARN|FAIL
  max_file_size: INFO|WARN|FAIL
  sast_finding: INFO|WARN|FAIL

sast_enabled: bool      # Enable external SAST integration
sast_config_path: string
```

---

## Forbidden Patterns

Forbidden patterns use glob syntax to match file paths within the artifact.

### Supported Wildcards

| Pattern  | Matches                                          |
|----------|--------------------------------------------------|
| `*`      | Any characters except path separators            |
| `**`     | Any characters including path separators         |

### Matching Behavior

Patterns are matched against:
1. The **full relative path** within the artifact (e.g., `src/deep/file.map`)
2. The **basename** of the file (e.g., `file.map`)

This means `*.map` will match both `file.map` and `src/deep/file.map`.

### Common Patterns

```yaml
forbidden_patterns:
  # Source artifacts
  - "*.map"         # Source maps
  - "*.ts"          # TypeScript source
  - "*.tsx"         # React TypeScript

  # Secrets & credentials
  - ".env"          # Environment files
  - ".env.*"        # Environment variants
  - "*.pem"         # Certificates
  - "*.key"         # Key files

  # Development artifacts
  - "*test*"        # Test files
  - "*spec*"        # Spec files
  - "*.log"         # Log files
  - "*.bak"         # Backups

  # Build system
  - "Makefile"
  - "Dockerfile*"
  - "docker-compose*"

  # OS metadata
  - ".DS_Store"     # macOS
  - "Thumbs.db"     # Windows

  # Dependencies
  - "node_modules/**"  # Should be bundled, not shipped
  - ".git/**"          # Git history
```

---

## Allowlist (Strict Mode)

When the `allowlist` is **non-empty**, the orchestrator enters **strict mode**:
- Only files matching at least one allowlist pattern are permitted
- All other files generate a finding with the `not_in_allowlist` severity

When the `allowlist` is **empty** (`[]`), strict mode is disabled.

### Example: Web Application Allowlist

```yaml
allowlist:
  - "*.js"
  - "*.css"
  - "*.html"
  - "*.json"
  - "*.woff2"
  - "*.png"
  - "*.jpg"
  - "*.svg"
  - "*.ico"
```

---

## Secret Detection Rules

Secret rules use Go-compatible regex patterns applied to file contents.

### Writing Rules

```yaml
secret_rules:
  - name: "My Custom Token"
    regex: "my-prefix-[A-Za-z0-9]{32}"
    description: "Detects our internal API tokens"
```

### Important Notes

- Regex is compiled with Go's `regexp` package (RE2 syntax, no backreferences)
- Patterns are applied line-by-line for performance and accurate line numbers
- Binary files are automatically skipped (null-byte detection)
- Files larger than 10 MB per-line are handled with a 1 MB line buffer

### Pre-Built Rules

The enterprise policy includes rules for:
- AWS access keys and secret keys
- GitHub PATs (classic and fine-grained)
- Google API keys
- Slack webhook URLs
- JWT tokens
- Database connection strings
- Generic secret/password/token assignments
- PEM private key headers

---

## Severity Levels

| Level   | Exit Code | CI/CD Effect           |
|---------|-----------|------------------------|
| `INFO`  | 0         | No effect              |
| `WARN`  | 1         | Pipeline continues     |
| `FAIL`  | 2         | Pipeline blocked       |

### Configuration

```yaml
severities:
  pattern_match: "WARN"      # Forbidden pattern found
  not_in_allowlist: "FAIL"   # File not in allowlist
  secret_found: "FAIL"       # Secret detected
  max_file_size: "WARN"      # File too large
  sast_finding: "WARN"       # External SAST result
```

### Best Practices

- Use `FAIL` for critical security issues (secrets, credentials)
- Use `WARN` for hygiene issues (source maps, large files)
- Use `INFO` for informational findings during initial rollout
- Gradually promote `WARN` → `FAIL` as teams mature

---

## Ignore Rules

Suppress known false positives or accepted risks:

```yaml
ignore_rules:
  - pattern: "vendor/**"
    reason: "Third-party code, reviewed separately"
  - pattern: "*.generated.go"
    reason: "Auto-generated code from protobuf"
  - pattern: "testdata/**"
    reason: "Test fixtures, not shipped to production"
```

Ignored files are **completely skipped** by all scanners.

---

## Policy Validation

Always validate policies before deploying them:

```bash
go-sec-orch validate --policy policy.yaml
```

This checks:
- ✅ YAML syntax is valid
- ✅ All regex patterns compile
- ✅ All severity levels are valid (INFO/WARN/FAIL)
- ✅ Required fields are present
- ✅ Ignore rule patterns are non-empty

---

## Policy Versioning

### Recommendations

1. Store `policy.yaml` in your application's Git repository
2. Require code review for policy changes (same as code changes)
3. Use the `metadata.version` field to track policy evolution
4. Tag releases with policy version: `policy-v1.2.0`

### Migration Strategy

When introducing the orchestrator to existing projects:

1. **Phase 1 — Observe**: Set all severities to `INFO`, run in CI, collect data
2. **Phase 2 — Warn**: Promote known-good rules to `WARN`
3. **Phase 3 — Enforce**: Promote critical rules to `FAIL`
4. **Phase 4 — Strict**: Enable allowlist for maximum security
