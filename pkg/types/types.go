// Copyright 2026 Benjamin Leimer (Luiguard)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package types provides shared type definitions used across all packages
// in the Security Orchestrator. Centralizing types here prevents circular
// import dependencies between scanners, engine, formatters, and policy.
package types

import "time"

// ──────────────────────────────────────────────────────────────────────────────
// Status Codes — aligned with CLI exit codes
// ──────────────────────────────────────────────────────────────────────────────

const (
	StatusPass = 0 // All policies satisfied
	StatusWarn = 1 // Warnings found, no failures
	StatusFail = 2 // Hard failures detected
)

// StatusString converts a numeric status to human-readable text.
func StatusString(code int) string {
	switch code {
	case StatusPass:
		return "PASS"
	case StatusWarn:
		return "WARN"
	case StatusFail:
		return "FAIL"
	default:
		return "UNKNOWN"
	}
}

// ──────────────────────────────────────────────────────────────────────────────
// Severity Levels
// ──────────────────────────────────────────────────────────────────────────────

const (
	SeverityInfo = "INFO"
	SeverityWarn = "WARN"
	SeverityFail = "FAIL"
)

// SeverityToStatus converts a severity string to the corresponding exit code.
func SeverityToStatus(severity string) int {
	switch severity {
	case SeverityFail:
		return StatusFail
	case SeverityWarn:
		return StatusWarn
	default:
		return StatusPass
	}
}

// ──────────────────────────────────────────────────────────────────────────────
// Finding — the universal result type emitted by every scanner
// ──────────────────────────────────────────────────────────────────────────────

// Finding represents a single issue discovered during artifact scanning.
// Every scanner module must produce findings in this format.
type Finding struct {
	// File is the relative path within the artifact.
	File string `json:"file" yaml:"file"`

	// Line is the optional 1-based line number (0 = not applicable).
	Line int `json:"line,omitempty" yaml:"line,omitempty"`

	// Column is the optional 1-based column number (0 = not applicable).
	Column int `json:"column,omitempty" yaml:"column,omitempty"`

	// Issue is a human-readable description of what was found.
	Issue string `json:"issue" yaml:"issue"`

	// Rule identifies the policy rule that triggered this finding.
	Rule string `json:"rule" yaml:"rule"`

	// RuleID is a machine-readable unique identifier for the rule.
	RuleID string `json:"rule_id" yaml:"rule_id"`

	// Severity is one of INFO, WARN, FAIL.
	Severity string `json:"severity" yaml:"severity"`

	// Scanner identifies which scanner module produced this finding.
	Scanner string `json:"scanner" yaml:"scanner"`

	// Fingerprint is a deterministic hash for deduplication.
	Fingerprint string `json:"fingerprint,omitempty" yaml:"fingerprint,omitempty"`

	// Metadata holds arbitrary scanner-specific data.
	Metadata map[string]string `json:"metadata,omitempty" yaml:"metadata,omitempty"`
}

// ──────────────────────────────────────────────────────────────────────────────
// Summary — aggregate counts for quick consumption
// ──────────────────────────────────────────────────────────────────────────────

// Summary provides aggregate counts for a scan report.
type Summary struct {
	TotalFindings int `json:"total_findings"`
	Fails         int `json:"fails"`
	Warns         int `json:"warns"`
	Infos         int `json:"infos"`
	FilesScanned  int `json:"files_scanned"`
}

// ──────────────────────────────────────────────────────────────────────────────
// Report — the top-level structure returned from the decision engine
// ──────────────────────────────────────────────────────────────────────────────

// Report is the complete result of a scan operation, containing all findings,
// summary statistics, and metadata for audit trailing.
type Report struct {
	// Status is the overall gate decision: 0=PASS, 1=WARN, 2=FAIL.
	Status int `json:"status"`

	// StatusText is the human-readable status label.
	StatusText string `json:"status_text"`

	// Findings is the ordered list of all issues found.
	Findings []Finding `json:"findings"`

	// Summary is the aggregate statistics.
	Summary Summary `json:"summary"`

	// Metadata holds execution context for audit trails.
	Metadata ReportMetadata `json:"metadata"`
}

// ReportMetadata provides execution context for reproducibility and auditing.
type ReportMetadata struct {
	// Timestamp is when the scan completed (RFC3339).
	Timestamp string `json:"timestamp"`

	// ArtifactPath is the original artifact that was scanned.
	ArtifactPath string `json:"artifact_path"`

	// PolicyPath is the policy file that was evaluated.
	PolicyPath string `json:"policy_path"`

	// Version is the orchestrator version string.
	Version string `json:"version"`

	// Duration is the total scan time.
	Duration string `json:"duration"`

	// ScanID is a unique identifier for this scan execution.
	ScanID string `json:"scan_id"`
}

// ──────────────────────────────────────────────────────────────────────────────
// AuditEvent — structured audit log entry
// ──────────────────────────────────────────────────────────────────────────────

// AuditEvent represents a single entry in the audit trail.
type AuditEvent struct {
	Timestamp time.Time         `json:"timestamp"`
	EventType string            `json:"event_type"`
	ScanID    string            `json:"scan_id"`
	Message   string            `json:"message"`
	Data      map[string]string `json:"data,omitempty"`
}


