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

package policy

import (
	"os"
	"testing"
)

func writeTestFile(path, content string) error {
	return os.WriteFile(path, []byte(content), 0644)
}

func TestLoadPolicy_ValidFile(t *testing.T) {
	yaml := `
metadata:
  name: test-policy
  version: "2.0.0"

forbidden_patterns:
  - "*.map"
  - "*.ts"
  - ".env"

allowlist: []

secret_rules:
  - name: "AWS Access Key"
    regex: "AKIA[0-9A-Z]{16}"

severities:
  pattern_match: "WARN"
  not_in_allowlist: "FAIL"
  secret_found: "FAIL"
`
	tmpFile := t.TempDir() + "/policy.yaml"
	if err := writeTestFile(tmpFile, yaml); err != nil {
		t.Fatal(err)
	}

	p, err := LoadPolicy(tmpFile)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	if p.Metadata.Name != "test-policy" {
		t.Errorf("expected name 'test-policy', got %q", p.Metadata.Name)
	}
	if p.Metadata.Version != "2.0.0" {
		t.Errorf("expected version '2.0.0', got %q", p.Metadata.Version)
	}
	if len(p.ForbiddenPatterns) != 3 {
		t.Errorf("expected 3 forbidden patterns, got %d", len(p.ForbiddenPatterns))
	}
	if len(p.SecretRules) != 1 {
		t.Errorf("expected 1 secret rule, got %d", len(p.SecretRules))
	}
}

func TestLoadPolicy_InvalidRegex(t *testing.T) {
	yaml := `
forbidden_patterns: []
secret_rules:
  - name: "Bad Rule"
    regex: "[invalid("
severities:
  pattern_match: "WARN"
  not_in_allowlist: "FAIL"
  secret_found: "FAIL"
`
	tmpFile := t.TempDir() + "/bad_policy.yaml"
	if err := writeTestFile(tmpFile, yaml); err != nil {
		t.Fatal(err)
	}

	_, err := LoadPolicy(tmpFile)
	if err == nil {
		t.Fatal("expected validation error for invalid regex, got nil")
	}
}

func TestLoadPolicy_InvalidSeverity(t *testing.T) {
	yaml := `
forbidden_patterns: []
secret_rules: []
severities:
  pattern_match: "CRITICAL"
  not_in_allowlist: "FAIL"
  secret_found: "FAIL"
`
	tmpFile := t.TempDir() + "/bad_sev.yaml"
	if err := writeTestFile(tmpFile, yaml); err != nil {
		t.Fatal(err)
	}

	_, err := LoadPolicy(tmpFile)
	if err == nil {
		t.Fatal("expected validation error for invalid severity, got nil")
	}
}

func TestLoadPolicy_Defaults(t *testing.T) {
	yaml := `
forbidden_patterns:
  - "*.log"
`
	tmpFile := t.TempDir() + "/minimal.yaml"
	if err := writeTestFile(tmpFile, yaml); err != nil {
		t.Fatal(err)
	}

	p, err := LoadPolicy(tmpFile)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if p.Severities.PatternMatch != "WARN" {
		t.Errorf("expected default pattern_match=WARN, got %q", p.Severities.PatternMatch)
	}
	if p.Severities.SecretFound != "FAIL" {
		t.Errorf("expected default secret_found=FAIL, got %q", p.Severities.SecretFound)
	}
	if p.Metadata.Name != "default-policy" {
		t.Errorf("expected default name, got %q", p.Metadata.Name)
	}
}

func TestLoadPolicy_MissingFile(t *testing.T) {
	_, err := LoadPolicy("/nonexistent/path/policy.yaml")
	if err == nil {
		t.Fatal("expected error for missing file, got nil")
	}
}

func TestGlobMatch(t *testing.T) {
	tests := []struct {
		pattern string
		path    string
		want    bool
	}{
		{"*.map", "bundle.js.map", true},
		{"*.map", "src/deep/file.map", true},
		{"*.ts", "index.ts", true},
		{"*.ts", "app.js", false},
		{".env", ".env", true},
		{".env", "config/.env", true},
		{"**/*.log", "deep/nested/file.log", true},
		{"*test*", "unit_test.go", true},
		{"*test*", "production.go", false},
	}

	for _, tt := range tests {
		got := GlobMatch(tt.pattern, tt.path)
		if got != tt.want {
			t.Errorf("GlobMatch(%q, %q) = %v, want %v", tt.pattern, tt.path, got, tt.want)
		}
	}
}

func TestIsIgnored(t *testing.T) {
	p := &Policy{
		IgnoreRules: []IgnoreRule{
			{Pattern: "vendor/**", Reason: "third-party code"},
			{Pattern: "*.generated.go", Reason: "auto-generated"},
		},
	}

	if !p.IsIgnored("vendor/lib/file.go") {
		t.Error("expected vendor path to be ignored")
	}
	if !p.IsIgnored("types.generated.go") {
		t.Error("expected generated file to be ignored")
	}
	if p.IsIgnored("main.go") {
		t.Error("expected main.go to NOT be ignored")
	}
}


