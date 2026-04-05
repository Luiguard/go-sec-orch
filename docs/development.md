# Developer Guide

## Prerequisites

| Tool   | Version | Purpose            | Install                            |
|--------|---------|--------------------|------------------------------------|
| Go     | 1.25+   | Build & test       | https://golang.org/dl/             |
| Make   | any     | Build automation   | Pre-installed on macOS/Linux       |
| Docker | 20+     | Container builds   | https://docs.docker.com/get-docker |
| Git    | 2.x     | Version control    | https://git-scm.com                |

### Windows Users

Install Go from the official installer. For Make support:
```powershell
# Option 1: Using Chocolatey
choco install make

# Option 2: Use Go commands directly (no Make needed)
go build -o go-sec-orch.exe .
go test -race -v ./...
```

---

## Setup

```bash
# Clone the repository
git clone https://github.com/example/go-sec-orch.git
cd go-sec-orch

# Download dependencies
go mod download

# Verify everything compiles
go build -o go-sec-orch .

# Run tests
go test -race -v ./...
```

---

## Building

### Development Build

```bash
go build -o go-sec-orch .
```

### Production Build (with version info)

```bash
go build -trimpath \
  -ldflags "-X go-sec-orch/pkg/engine.Version=1.0.0-$(git rev-parse --short HEAD)" \
  -o go-sec-orch .
```

### Cross-Compilation

```bash
# Linux AMD64
GOOS=linux GOARCH=amd64 go build -o go-sec-orch-linux-amd64 .

# macOS ARM64 (Apple Silicon)
GOOS=darwin GOARCH=arm64 go build -o go-sec-orch-darwin-arm64 .

# Windows AMD64
GOOS=windows GOARCH=amd64 go build -o go-sec-orch-windows-amd64.exe .
```

Or use Make:
```bash
make build-all
```

---

## Testing

### Run All Tests

```bash
go test -race -v -count=1 ./...
```

### Coverage

```bash
go test -race -coverprofile=coverage.out -covermode=atomic ./...
go tool cover -html=coverage.out -o coverage.html
```

### Test Structure

```
pkg/policy/policy_test.go       # Policy loading, validation, glob matching
pkg/scanners/scanners_test.go   # All scanner modules
pkg/engine/engine_test.go       # Decision engine integration
pkg/formatters/formatters_test.go  # Report format correctness
```

### Test Categories

1. **Unit Tests**: Individual function behavior
   - Policy YAML parsing and defaults
   - Glob pattern matching edge cases
   - Regex compilation validation
   - Severity level mapping
   - Fingerprint determinism

2. **Integration Tests**: Cross-component workflows
   - Engine + all scanners against temp directories
   - Full CLI pipeline with test artifacts
   - Format output validity (JSON parse, SARIF schema)

3. **Policy Tests**: Rule evaluation correctness
   - Forbidden pattern matching
   - Allowlist enforcement (strict mode)
   - Secret detection accuracy
   - Ignore rule suppression
   - File size limit enforcement

---

## Adding a New Scanner

1. Create a new type implementing the Scanner interface:

```go
// In pkg/scanners/scanners.go or a new file

type MyCustomScanner struct{}

func (s *MyCustomScanner) Name() string { return "custom" }

func (s *MyCustomScanner) Scan(targetDir string, p *policy.Policy, log *logger.Logger) ([]types.Finding, error) {
    var findings []types.Finding
    // ... walk files, apply logic, emit findings
    return findings, nil
}
```

2. Register it in the engine (`pkg/engine/engine.go`):

```go
func NewEngine(p *policy.Policy, log *logger.Logger) *Engine {
    return &Engine{
        Scanners: []scanners.Scanner{
            &scanners.PatternScanner{},
            &scanners.AllowlistScanner{},
            &scanners.SecretScanner{},
            &scanners.FileSizeScanner{},
            &scanners.SASTScanner{},
            &scanners.MyCustomScanner{},  // Add here
        },
    }
}
```

3. Add tests in `pkg/scanners/scanners_test.go`

4. If the scanner needs policy configuration, extend the `Policy` struct in `pkg/policy/policy.go`

---

## Adding a New Report Format

1. Create a new formatter implementing the Formatter interface:

```go
type CSVFormatter struct{}

func (f *CSVFormatter) Format(report *types.Report) (string, error) {
    // Build CSV output
    return csvString, nil
}
```

2. Register it in `GetFormatter()`:

```go
case "csv":
    return &CSVFormatter{}, nil
```

---

## Code Style

- Follow standard Go conventions (`gofmt`, `go vet`)
- Exported types and functions must have doc comments
- Error messages use lowercase with `fmt.Errorf("verb: %w", err)` wrapping
- Package names are short, lowercase, single-word
- Test files are colocated with source files (`_test.go` suffix)

---

## Debugging

### Verbose Mode

```bash
go-sec-orch scan --artifact ./dist/ --policy policy.yaml --verbose
```

This enables `DEBUG`-level structured JSON logs on stderr:

```json
{"timestamp":"2026-04-05T12:00:00Z","level":"DEBUG","message":"Running scanner: pattern","component":"engine"}
```

### Audit Trail

```bash
go-sec-orch scan --artifact ./dist/ --policy policy.yaml --audit audit.json
```

The audit trail JSON file contains timestamped events:

```json
[
  {
    "timestamp": "2026-04-05T12:00:00Z",
    "event_type": "scan_started",
    "scan_id": "abc123",
    "message": "Security scan initiated"
  }
]
```

---

## Release Process

1. Update `engine.Version` in `pkg/engine/engine.go`
2. Update `metadata.version` in `policy.yaml` (if policy changed)
3. Run full test suite: `make test`
4. Cross-compile: `make build-all`
5. Tag release: `git tag v1.x.x && git push --tags`
6. Build Docker image: `make docker`
