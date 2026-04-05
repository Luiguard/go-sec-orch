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

package formatters

import (
	"encoding/json"
	"strings"
	"testing"

	"go-sec-orch/pkg/types"
)

func testReport() *types.Report {
	return &types.Report{
		Status:     types.StatusWarn,
		StatusText: "WARN",
		Findings: []types.Finding{
			{
				File:        "app.js.map",
				Issue:       "Matched forbidden pattern: *.map",
				Rule:        "pattern_match",
				RuleID:      "SECORCH-PAT-STARDOTMAP",
				Severity:    "WARN",
				Scanner:     "pattern",
				Fingerprint: "abc123",
			},
			{
				File:        "config.js",
				Line:        3,
				Issue:       "Potential secret found: AWS Access Key",
				Rule:        "secret_found",
				RuleID:      "SECORCH-SEC-AWS",
				Severity:    "FAIL",
				Scanner:     "secret",
				Fingerprint: "def456",
			},
		},
		Summary: types.Summary{
			TotalFindings: 2,
			Fails:         1,
			Warns:         1,
			Infos:         0,
			FilesScanned:  2,
		},
		Metadata: types.ReportMetadata{
			Timestamp:    "2026-04-05T12:00:00Z",
			ArtifactPath: "artifact.zip",
			PolicyPath:   "policy.yaml",
			Version:      "1.0.0",
			Duration:     "15ms",
			ScanID:       "abc123def456",
		},
	}
}

func TestJSONFormatter(t *testing.T) {
	f := &JSONFormatter{}
	output, err := f.Format(testReport())
	if err != nil {
		t.Fatal(err)
	}

	// Verify it's valid JSON
	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(output), &parsed); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}

	if !strings.Contains(output, "WARN") {
		t.Error("expected output to contain status WARN")
	}
	if !strings.Contains(output, "pattern_match") {
		t.Error("expected output to contain rule pattern_match")
	}
}

func TestMarkdownFormatter(t *testing.T) {
	f := &MarkdownFormatter{}
	output, err := f.Format(testReport())
	if err != nil {
		t.Fatal(err)
	}

	checks := []string{
		"# 🔐 Security Orchestrator Report",
		"WARN",
		"app.js.map",
		"config.js",
		"pattern_match",
		"secret_found",
		"abc123def456", // scan ID
	}

	for _, check := range checks {
		if !strings.Contains(output, check) {
			t.Errorf("markdown output missing expected content: %q", check)
		}
	}
}

func TestMarkdownFormatter_CleanReport(t *testing.T) {
	report := &types.Report{
		Status:     types.StatusPass,
		StatusText: "PASS",
		Findings:   nil,
		Summary:    types.Summary{},
		Metadata: types.ReportMetadata{
			Timestamp: "2026-04-05T12:00:00Z",
			Version:   "1.0.0",
			ScanID:    "test123",
		},
	}

	f := &MarkdownFormatter{}
	output, err := f.Format(report)
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(output, "No Issues Found") {
		t.Error("clean report should contain 'No Issues Found'")
	}
}

func TestSARIFFormatter(t *testing.T) {
	f := &SARIFFormatter{}
	output, err := f.Format(testReport())
	if err != nil {
		t.Fatal(err)
	}

	// Verify valid JSON
	var doc SARIFDocument
	if err := json.Unmarshal([]byte(output), &doc); err != nil {
		t.Fatalf("SARIF output is not valid JSON: %v", err)
	}

	if doc.Version != "2.1.0" {
		t.Errorf("expected SARIF version 2.1.0, got %q", doc.Version)
	}
	if doc.Runs[0].Tool.Driver.Name != "go-sec-orch" {
		t.Errorf("expected tool name 'go-sec-orch', got %q", doc.Runs[0].Tool.Driver.Name)
	}
	if len(doc.Runs[0].Results) != 2 {
		t.Errorf("expected 2 SARIF results, got %d", len(doc.Runs[0].Results))
	}

	// Check line number in region
	for _, result := range doc.Runs[0].Results {
		if result.RuleID == "SECORCH-SEC-AWS" {
			if len(result.Locations) == 0 {
				t.Error("expected locations for secret finding")
				continue
			}
			region := result.Locations[0].PhysicalLocation.Region
			if region == nil || region.StartLine != 3 {
				t.Errorf("expected startLine=3 for secret finding, got %v", region)
			}
		}
	}
}

func TestGetFormatter(t *testing.T) {
	tests := []struct {
		format  string
		wantErr bool
	}{
		{"json", false},
		{"sarif", false},
		{"md", false},
		{"markdown", false},
		{"xml", true},
		{"", true},
	}

	for _, tt := range tests {
		_, err := GetFormatter(tt.format)
		if (err != nil) != tt.wantErr {
			t.Errorf("GetFormatter(%q): err=%v, wantErr=%v", tt.format, err, tt.wantErr)
		}
	}
}

func TestSarifLevel(t *testing.T) {
	tests := []struct {
		severity string
		want     string
	}{
		{"FAIL", "error"},
		{"WARN", "warning"},
		{"INFO", "note"},
		{"", "none"},
	}

	for _, tt := range tests {
		got := sarifLevel(tt.severity)
		if got != tt.want {
			t.Errorf("sarifLevel(%q) = %q, want %q", tt.severity, got, tt.want)
		}
	}
}


