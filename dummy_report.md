# Security Orchestrator Report

**Overall Status:** 🔴 FAIL

**Total Issues:** 3
**Fails:** 1
**Warns:** 2

## Findings
| File | Severity | Rule | Issue |
|---|---|---|---|
| `.env` | WARN | pattern_match | Matched forbidden pattern: .env |
| `src\main.js.map` | WARN | pattern_match | Matched forbidden pattern: *.map |
| `.env` | FAIL | secret_found | Potential secret found: AWS Access Key |
