# Security Model & Compliance

## Security Design

### Threat Model

The orchestrator operates in the CI/CD pipeline, a high-trust but high-risk environment. Key threats addressed:

| Threat                    | Mitigation                                                    |
|---------------------------|---------------------------------------------------------------|
| **Zip-slip / tar-slip**   | Path validation before extraction; reject traversal paths     |
| **Decompression bombs**   | Per-file (100 MB) and total (1 GB) size limits; file count cap|
| **Secret leakage**        | Regex scanning with line-level precision                      |
| **Supply chain tampering**| Artifact-only scanning (isolated from build environment)      |
| **Policy bypass**         | Policy stored in version control, validated before execution  |
| **Privilege escalation**  | Runs as invoking user; Docker image uses nonroot              |
| **Network exfiltration**  | Zero network calls; fully offline operation                   |
| **Memory exhaustion**     | File read limits; line buffer caps; binary file skipping      |

### Sandbox Execution Model

```
┌─────────────────────────────────────────────┐
│              Host OS / CI Runner            │
│                                             │
│  ┌───────────────────────────────────────┐  │
│  │          go-sec-orch process          │  │
│  │                                       │  │
│  │  Inputs:                              │  │
│  │    • policy.yaml (read-only)          │  │
│  │    • artifact file (read-only)        │  │
│  │                                       │  │
│  │  Workspace:                           │  │
│  │    • OS temp dir (auto-cleaned)       │  │
│  │                                       │  │
│  │  Outputs:                             │  │
│  │    • Report (stdout or file)          │  │
│  │    • Audit trail (optional file)      │  │
│  │    • Structured logs (stderr)         │  │
│  │                                       │  │
│  │  No access to:                        │  │
│  │    ✗ Network                          │  │
│  │    ✗ Production secrets               │  │
│  │    ✗ Host filesystem (beyond inputs)  │  │
│  │    ✗ Other processes                  │  │
│  └───────────────────────────────────────┘  │
└─────────────────────────────────────────────┘
```

### Docker Hardening

The production Docker image uses:
- **Distroless base**: No shell, no package manager, no debugging tools
- **Nonroot user**: No privilege escalation possible
- **Static binary**: No dynamic library dependencies
- **Read-only filesystem**: Container writes only to explicitly mounted volumes

---

## Compliance Mapping

### ISO 27001

| Control   | Requirement                           | How go-sec-orch Fulfills It                    |
|-----------|---------------------------------------|------------------------------------------------|
| **A.12.1**| Operational procedures & responsibilities | Automated gate in every release pipeline       |
| **A.12.5**| Control of operational software       | Prevents debug/dev artifacts from shipping     |
| **A.12.6**| Technical vulnerability management    | Secret scanning, SAST adapter hooks            |
| **A.14.1**| Security requirements of information systems | Policy-as-code ensures security requirements are codified |
| **A.14.2**| Security in development processes     | Integrated into CI/CD, enforces before deploy  |
| **A.14.3**| Test data                             | Prevents test data from entering production    |

### SOC2 (Trust Service Criteria)

| Criterion       | Requirement                        | How go-sec-orch Fulfills It                    |
|-----------------|-------------------------------------|------------------------------------------------|
| **CC6.1**       | Logical access controls             | Only versioned policy changes affect gate       |
| **CC7.2**       | System monitoring                   | Structured JSON logs, audit trail               |
| **CC8.1**       | Change management                   | Every deployment passes automated security gate |
| **CC8.2**       | Infrastructure & software changes   | Policy-as-code under version control            |

### NIST Secure Software Development Framework (SSDF)

| Practice     | ID      | How go-sec-orch Fulfills It                         |
|-------------|---------|-----------------------------------------------------|
| Protect Software | PW.6.1  | Prevents leaking source code and debug artifacts  |
| Respond to Vulnerabilities | RV.1.1 | Secret detection before deployment   |
| Produce Well-Secured Software | PO.3.2 | Automated security verification |
| Verify Third-Party Components | PS.1.1 | Allowlist enforcement              |

### OWASP Software Supply Chain Security

| Risk Category                    | Mitigation                                         |
|----------------------------------|----------------------------------------------------|
| **Compromised Build Pipeline**   | Scans built artifacts, not build scripts           |
| **Leaked Credentials**           | 11+ secret detection patterns                     |
| **Unintended File Inclusion**    | Forbidden patterns + allowlist enforcement         |
| **Insufficient Audit Trail**     | JSON audit trail with timestamps and scan IDs      |
| **Policy Circumvention**         | Policy validation + version control enforcement    |

---

## Audit Trail

Every scan produces an audit trail containing:

```json
[
  {
    "timestamp": "2026-04-05T12:00:00.000Z",
    "event_type": "policy_loaded",
    "scan_id": "a1b2c3d4e5f6g7h8",
    "message": "Policy loaded and validated",
    "data": {
      "policy_path": "policy.yaml",
      "policy_name": "enterprise-release-policy",
      "policy_version": "1.0.0"
    }
  },
  {
    "timestamp": "2026-04-05T12:00:00.015Z",
    "event_type": "scan_completed",
    "scan_id": "a1b2c3d4e5f6g7h8",
    "message": "Scan finished: PASS",
    "data": {
      "status": "PASS",
      "findings": "0",
      "fails": "0",
      "warns": "0",
      "duration": "15.234ms"
    }
  }
]
```

### Retention Recommendations

| Environment  | Retention Period | Storage                    |
|-------------|-----------------|----------------------------|
| Development  | 30 days         | CI/CD artifact storage     |
| Staging      | 90 days         | Object storage (S3, GCS)   |
| Production   | 1 year+         | Compliance archive (WORM)  |

---

## Incident Response

If the orchestrator detects a secret in a production artifact:

1. **Immediate**: The pipeline is blocked (exit code 2)
2. **Alert**: SARIF report is uploaded to security dashboard
3. **Rotate**: The detected credential must be rotated immediately
4. **Investigate**: Review audit trail for the scan that detected it
5. **Remediate**: Remove the secret from source, update `.gitignore` or policy
6. **Verify**: Re-run the scan to confirm the secret is no longer present

---

## Dependency Security

The orchestrator has exactly **one** external dependency:

| Package          | Version | Purpose     | Security Risk |
|------------------|---------|-------------|---------------|
| `gopkg.in/yaml.v3` | 3.0.1 | YAML parsing | Low (widely audited, stable) |

All other functionality uses Go's standard library:
- `archive/zip`, `archive/tar`, `compress/gzip` — archive handling
- `crypto/sha256`, `crypto/rand` — hashing and ID generation
- `encoding/json` — report serialization
- `regexp` — pattern matching (RE2, no catastrophic backtracking)
- `path/filepath`, `os`, `io` — file operations

This minimal dependency surface:
- ✅ Reduces supply chain attack surface
- ✅ Simplifies SBOM generation
- ✅ Ensures long-term maintainability
- ✅ Enables air-gapped deployments
