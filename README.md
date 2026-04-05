# Enterprise Security Orchestrator (go-sec-orch)

**Release Gatekeeper for CI/CD Pipelines**

Created by **Benjamin Leimer (Luiguard)**. 

`go-sec-orch` is a deterministic, policy-as-code security orchestrator designed to analyze build artifacts, enforce security and compliance policies, and prevent unintended files (like source maps, TypeScript source, secrets, and debug artifacts) from being shipped to production. 

This project was inspired by the need for robust artifact validation in modern CI/CD pipelines, preventing accidental leaks similar to high-profile supply chain incidents.

---

## 🎯 Core Value Proposition

- **Artifact-Centric**: Scans the *actual files* being shipped (NPM packages, ZIPs, Docker layers), not just the source code.
- **Policy-as-Code**: YAML-based rules versioned with your application.
- **Deterministic**: Same input + Same policy = Same result.
- **Gatekeeper**: Returns standard exit codes (`0`, `1`, `2`) to block or warn in CI/CD pipelines.
- **Non-Destructive**: Never modifies source code; only evaluates.

---

## 🚀 Quick Start

### Prerequisites
- Go 1.25+ ([golang.org/dl](https://golang.org/dl/))

### Installation

```bash
# Clone the repository
git clone https://github.com/Luiguard/go-sec-orch.git
cd go-sec-orch

# Build the orchestrator
go build -o go-sec-orch .

# Verify installation
./go-sec-orch version
```

### Run a Local Scan

```bash
# Validate your policy file
./go-sec-orch validate --policy policy.yaml

# Scan a build directory
./go-sec-orch scan --artifact ./dist/ --policy policy.yaml --format md
```

---

## 📋 CLI Reference

### Commands

| Command    | Description                                      |
|------------|--------------------------------------------------|
| `scan`     | Scan an artifact against a security policy       |
| `validate` | Validate a policy file for syntax and correctness|
| `serve`    | Run the REST API server for remote scans         |
| `version`  | Show version information                         |
| `help`     | Show usage information                           |

### Common Options

| Flag         | Description                                       |
|--------------|---------------------------------------------------|
| `--artifact` | Path to artifact (.zip, .tar.gz, or directory)    |
| `--policy`   | Path to the YAML policy file                      |
| `--format`   | Output format: `json`, `sarif`, `md` (default: `md`)|
| `--out`      | Write report to a specified file                  |
| `--audit`    | Write a structured JSON audit trail to a file     |
| `--verbose`  | Enable debug-level logging                        |

---

## 📁 Project Documentation

Detailed guides are available in the repository root and `docs/` folder:

- **[Architecture](architecture.md)** — System design and data flow.
- **[Policy Authoring](policies.md)** — How to write and customize rules.
- **[Compliance Mapping](compliance.md)** — Technical mapping to ISO 27001, SOC2, NIST, and OWASP.
- **[Security Model](security.md)** — Threat model and sandbox design.
- **[Developer Guide](development.md)** — Building, testing, and extending.
- **[Extension Roadmap](roadmap.md)** — Future enhancements.

---

## 🔧 Policy Example

```yaml
metadata:
  name: "production-gatekeeper"
  version: "1.0.0"
  author: "Benjamin Leimer (Luiguard)"

forbidden_patterns:
  - "*.map"          # No source maps in production
  - "*.ts"           # No TS source files
  - ".env*"          # No environment files

secret_rules:
  - name: "AWS Key"
    regex: "AKIA[0-9A-Z]{16}"

severities:
  pattern_match: "FAIL"
  secret_found: "FAIL"
```

---

## 🐳 Docker Deployment

The orchestrator is available as a minimal, hardened Docker image using a distroless base.

```bash
docker build -t go-sec-orch:latest .

docker run --rm -v $(pwd):/data go-sec-orch:latest \
  scan --artifact /data/dist.zip --policy /data/policy.yaml
```

---

## 📄 License & Attribution

This project is licensed under the **Apache License 2.0**.

### Why Apache-2.0?
The **Apache License 2.0** was chosen because it is enterprise-friendly, providing:
1. **Grant of Patent Rights**: Explicitly grants patent licenses from contributors to users.
2. **Clear Attribution**: Requires preservation of copyright and metadata.
3. **Liability Protection**: Includes standard disclaimers of warranty and liability.

Copyright 2026 Benjamin Leimer (Luiguard).
