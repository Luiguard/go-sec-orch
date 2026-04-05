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

// Package formatters implements report generation in multiple output formats:
//   - JSON: machine-readable structured output
//   - SARIF: OASIS SARIF v2.1.0 for security tool integration
//   - Markdown: human-readable for PR comments and documentation
//
// All formatters receive a types.Report and emit a string representation.
package formatters

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"go-sec-orch/pkg/types"
)

// ──────────────────────────────────────────────────────────────────────────────
// Formatter Interface
// ──────────────────────────────────────────────────────────────────────────────

// Formatter converts a Report to a string in a specific format.
type Formatter interface {
	Format(report *types.Report) (string, error)
}

// GetFormatter returns the appropriate formatter for the given format string.
func GetFormatter(format string) (Formatter, error) {
	switch strings.ToLower(format) {
	case "json":
		return &JSONFormatter{}, nil
	case "sarif":
		return &SARIFFormatter{}, nil
	case "md", "markdown":
		return &MarkdownFormatter{}, nil
	default:
		return nil, fmt.Errorf("unknown format: %q (supported: json, sarif, md)", format)
	}
}

// ──────────────────────────────────────────────────────────────────────────────
// JSON Formatter
// ──────────────────────────────────────────────────────────────────────────────

// JSONFormatter produces indented JSON output.
type JSONFormatter struct{}

func (f *JSONFormatter) Format(report *types.Report) (string, error) {
	b, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return "", fmt.Errorf("json marshal: %w", err)
	}
	return string(b), nil
}

// ──────────────────────────────────────────────────────────────────────────────
// Markdown Formatter
// ──────────────────────────────────────────────────────────────────────────────

// MarkdownFormatter produces a human-readable Markdown report suitable
// for PR comments, wiki pages, or pipeline summaries.
type MarkdownFormatter struct{}

func (f *MarkdownFormatter) Format(report *types.Report) (string, error) {
	var sb strings.Builder

	// Status icon
	icon := statusIcon(report.Status)

	sb.WriteString("# 🔐 Security Orchestrator Report\n\n")
	sb.WriteString(fmt.Sprintf("**Overall Status:** %s %s\n\n", icon, report.StatusText))

	// Metadata
	sb.WriteString("## Scan Metadata\n\n")
	sb.WriteString(fmt.Sprintf("| Field | Value |\n"))
	sb.WriteString(fmt.Sprintf("|---|---|\n"))
	sb.WriteString(fmt.Sprintf("| Scan ID | `%s` |\n", report.Metadata.ScanID))
	sb.WriteString(fmt.Sprintf("| Timestamp | %s |\n", report.Metadata.Timestamp))
	sb.WriteString(fmt.Sprintf("| Artifact | `%s` |\n", report.Metadata.ArtifactPath))
	sb.WriteString(fmt.Sprintf("| Policy | `%s` |\n", report.Metadata.PolicyPath))
	sb.WriteString(fmt.Sprintf("| Duration | %s |\n", report.Metadata.Duration))
	sb.WriteString(fmt.Sprintf("| Version | %s |\n\n", report.Metadata.Version))

	// Summary
	sb.WriteString("## Summary\n\n")
	sb.WriteString(fmt.Sprintf("| Metric | Count |\n"))
	sb.WriteString(fmt.Sprintf("|---|---|\n"))
	sb.WriteString(fmt.Sprintf("| Total Findings | **%d** |\n", report.Summary.TotalFindings))
	sb.WriteString(fmt.Sprintf("| 🔴 Failures | **%d** |\n", report.Summary.Fails))
	sb.WriteString(fmt.Sprintf("| 🟡 Warnings | **%d** |\n", report.Summary.Warns))
	sb.WriteString(fmt.Sprintf("| ℹ️ Informational | **%d** |\n\n", report.Summary.Infos))

	// Findings
	if len(report.Findings) > 0 {
		sb.WriteString("## Findings\n\n")
		sb.WriteString("| # | Severity | Scanner | File | Line | Rule | Issue |\n")
		sb.WriteString("|---|---|---|---|---|---|---|\n")

		for i, fd := range report.Findings {
			sevIcon := severityIcon(fd.Severity)
			line := "-"
			if fd.Line > 0 {
				line = fmt.Sprintf("%d", fd.Line)
			}
			sb.WriteString(fmt.Sprintf("| %d | %s %s | %s | `%s` | %s | `%s` | %s |\n",
				i+1, sevIcon, fd.Severity, fd.Scanner, fd.File, line, fd.Rule, fd.Issue))
		}
		sb.WriteString("\n")
	} else {
		sb.WriteString("## ✅ No Issues Found\n\n")
		sb.WriteString("All scanned artifacts comply with the security policy.\n\n")
	}

	// Footer
	sb.WriteString("---\n")
	sb.WriteString(fmt.Sprintf("*Generated by go-sec-orch %s at %s*\n",
		report.Metadata.Version, time.Now().UTC().Format(time.RFC3339)))

	return sb.String(), nil
}

// ──────────────────────────────────────────────────────────────────────────────
// SARIF Formatter (OASIS SARIF v2.1.0)
// ──────────────────────────────────────────────────────────────────────────────

// SARIFFormatter produces SARIF v2.1.0 compliant output for integration
// with GitHub Code Scanning, Azure DevOps, and other security platforms.
type SARIFFormatter struct{}

// SARIFDocument represents the top-level SARIF structure.
type SARIFDocument struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []SARIFRun `json:"runs"`
}

// SARIFRun represents a single SARIF run.
type SARIFRun struct {
	Tool       SARIFTool       `json:"tool"`
	Results    []SARIFResult   `json:"results"`
	Invocations []SARIFInvocation `json:"invocations,omitempty"`
}

// SARIFTool describes the analysis tool.
type SARIFTool struct {
	Driver SARIFDriver `json:"driver"`
}

// SARIFDriver is the tool driver metadata.
type SARIFDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	SemanticVersion string     `json:"semanticVersion"`
	InformationURI string      `json:"informationUri"`
	Rules          []SARIFRule `json:"rules,omitempty"`
}

// SARIFRule describes a rule that produced results.
type SARIFRule struct {
	ID               string          `json:"id"`
	Name             string          `json:"name,omitempty"`
	ShortDescription SARIFMessage    `json:"shortDescription"`
	DefaultConfiguration SARIFConfig `json:"defaultConfiguration,omitempty"`
}

// SARIFConfig holds rule defaults.
type SARIFConfig struct {
	Level string `json:"level"`
}

// SARIFResult represents a single finding in SARIF.
type SARIFResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   SARIFMessage    `json:"message"`
	Locations []SARIFLocation `json:"locations,omitempty"`
	Fingerprints map[string]string `json:"fingerprints,omitempty"`
}

// SARIFMessage is a text message container.
type SARIFMessage struct {
	Text string `json:"text"`
}

// SARIFLocation describes where a result was found.
type SARIFLocation struct {
	PhysicalLocation SARIFPhysicalLocation `json:"physicalLocation"`
}

// SARIFPhysicalLocation is a file + region reference.
type SARIFPhysicalLocation struct {
	ArtifactLocation SARIFArtifactLocation `json:"artifactLocation"`
	Region           *SARIFRegion          `json:"region,omitempty"`
}

// SARIFArtifactLocation is a URI-based file reference.
type SARIFArtifactLocation struct {
	URI string `json:"uri"`
}

// SARIFRegion describes a line/column range.
type SARIFRegion struct {
	StartLine   int `json:"startLine,omitempty"`
	StartColumn int `json:"startColumn,omitempty"`
}

// SARIFInvocation records execution context.
type SARIFInvocation struct {
	ExecutionSuccessful bool   `json:"executionSuccessful"`
	StartTimeUTC        string `json:"startTimeUtc,omitempty"`
	EndTimeUTC          string `json:"endTimeUtc,omitempty"`
}

func (f *SARIFFormatter) Format(report *types.Report) (string, error) {
	// Collect unique rules
	ruleMap := make(map[string]SARIFRule)
	for _, fd := range report.Findings {
		ruleID := fd.RuleID
		if ruleID == "" {
			ruleID = fd.Rule
		}
		if _, exists := ruleMap[ruleID]; !exists {
			ruleMap[ruleID] = SARIFRule{
				ID:               ruleID,
				Name:             fd.Rule,
				ShortDescription: SARIFMessage{Text: fd.Rule},
				DefaultConfiguration: SARIFConfig{Level: sarifLevel(fd.Severity)},
			}
		}
	}

	var rules []SARIFRule
	for _, r := range ruleMap {
		rules = append(rules, r)
	}

	// Build results
	var results []SARIFResult
	for _, fd := range report.Findings {
		ruleID := fd.RuleID
		if ruleID == "" {
			ruleID = fd.Rule
		}

		result := SARIFResult{
			RuleID:  ruleID,
			Level:   sarifLevel(fd.Severity),
			Message: SARIFMessage{Text: fd.Issue},
			Locations: []SARIFLocation{
				{
					PhysicalLocation: SARIFPhysicalLocation{
						ArtifactLocation: SARIFArtifactLocation{URI: fd.File},
					},
				},
			},
		}

		if fd.Line > 0 {
			result.Locations[0].PhysicalLocation.Region = &SARIFRegion{
				StartLine: fd.Line,
			}
			if fd.Column > 0 {
				result.Locations[0].PhysicalLocation.Region.StartColumn = fd.Column
			}
		}

		if fd.Fingerprint != "" {
			result.Fingerprints = map[string]string{
				"primaryLocationLineHash": fd.Fingerprint,
			}
		}

		results = append(results, result)
	}

	doc := SARIFDocument{
		Schema:  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/Schemata/sarif-schema-2.1.0.json",
		Version: "2.1.0",
		Runs: []SARIFRun{
			{
				Tool: SARIFTool{
					Driver: SARIFDriver{
						Name:            "go-sec-orch",
						Version:         report.Metadata.Version,
						SemanticVersion: report.Metadata.Version,
						InformationURI:  "https://github.com/example/go-sec-orch",
						Rules:           rules,
					},
				},
				Results: results,
				Invocations: []SARIFInvocation{
					{
						ExecutionSuccessful: report.Status != types.StatusFail,
						StartTimeUTC:        report.Metadata.Timestamp,
					},
				},
			},
		},
	}

	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", fmt.Errorf("sarif marshal: %w", err)
	}
	return string(b), nil
}

// ──────────────────────────────────────────────────────────────────────────────
// Helpers
// ──────────────────────────────────────────────────────────────────────────────

func statusIcon(status int) string {
	switch status {
	case types.StatusPass:
		return "🟢"
	case types.StatusWarn:
		return "🟡"
	case types.StatusFail:
		return "🔴"
	default:
		return "⚪"
	}
}

func severityIcon(severity string) string {
	switch severity {
	case types.SeverityFail:
		return "🔴"
	case types.SeverityWarn:
		return "🟡"
	case types.SeverityInfo:
		return "ℹ️"
	default:
		return "⚪"
	}
}

func sarifLevel(severity string) string {
	switch severity {
	case types.SeverityFail:
		return "error"
	case types.SeverityWarn:
		return "warning"
	case types.SeverityInfo:
		return "note"
	default:
		return "none"
	}
}


