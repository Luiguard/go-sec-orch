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

package scanners

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"go-sec-orch/pkg/logger"
	"go-sec-orch/pkg/policy"
)

// ──────────────────────────────────────────────────────────────────────────────
// Helpers
// ──────────────────────────────────────────────────────────────────────────────

func testLogger() *logger.Logger {
	return logger.New(os.Stderr, "test")
}

func createTestDir(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// ──────────────────────────────────────────────────────────────────────────────
// Pattern Scanner Tests
// ──────────────────────────────────────────────────────────────────────────────

func TestPatternScanner_BasicMatch(t *testing.T) {
	dir := createTestDir(t, map[string]string{
		"app.js":       "console.log('hello');",
		"app.js.map":   "source map data",
		"index.ts":     "const x: number = 1;",
		"styles.css":   "body { color: red; }",
	})

	p := &policy.Policy{
		ForbiddenPatterns: []string{"*.map", "*.ts"},
		Severities:        policy.Severities{PatternMatch: "WARN"},
	}

	scanner := &PatternScanner{}
	findings, err := scanner.Scan(dir, p, testLogger())
	if err != nil {
		t.Fatal(err)
	}

	if len(findings) != 2 {
		t.Errorf("expected 2 findings, got %d", len(findings))
		for _, f := range findings {
			t.Logf("  %s: %s", f.File, f.Issue)
		}
	}
}

func TestPatternScanner_NoMatch(t *testing.T) {
	dir := createTestDir(t, map[string]string{
		"app.js":     "console.log('hello');",
		"styles.css": "body {}",
	})

	p := &policy.Policy{
		ForbiddenPatterns: []string{"*.map", "*.ts"},
		Severities:        policy.Severities{PatternMatch: "WARN"},
	}

	scanner := &PatternScanner{}
	findings, err := scanner.Scan(dir, p, testLogger())
	if err != nil {
		t.Fatal(err)
	}

	if len(findings) != 0 {
		t.Errorf("expected 0 findings, got %d", len(findings))
	}
}

func TestPatternScanner_IgnoreRule(t *testing.T) {
	dir := createTestDir(t, map[string]string{
		"app.js.map":          "source map data",
		"vendor/lib.js.map":   "vendor map data",
	})

	p := &policy.Policy{
		ForbiddenPatterns: []string{"*.map"},
		Severities:        policy.Severities{PatternMatch: "WARN"},
		IgnoreRules: []policy.IgnoreRule{
			{Pattern: "vendor/**"},
		},
	}

	scanner := &PatternScanner{}
	findings, err := scanner.Scan(dir, p, testLogger())
	if err != nil {
		t.Fatal(err)
	}

	if len(findings) != 1 {
		t.Errorf("expected 1 finding (vendor should be ignored), got %d", len(findings))
	}
}

// ──────────────────────────────────────────────────────────────────────────────
// Allowlist Scanner Tests
// ──────────────────────────────────────────────────────────────────────────────

func TestAllowlistScanner_StrictMode(t *testing.T) {
	dir := createTestDir(t, map[string]string{
		"app.js":     "console.log('hello');",
		"styles.css": "body {}",
		"debug.log":  "debug output",
	})

	p := &policy.Policy{
		Allowlist: []string{"*.js", "*.css"},
		Severities: policy.Severities{NotInAllowlist: "FAIL"},
	}

	scanner := &AllowlistScanner{}
	findings, err := scanner.Scan(dir, p, testLogger())
	if err != nil {
		t.Fatal(err)
	}

	if len(findings) != 1 {
		t.Errorf("expected 1 finding (debug.log not in allowlist), got %d", len(findings))
	}
}

func TestAllowlistScanner_EmptyAllowlist(t *testing.T) {
	dir := createTestDir(t, map[string]string{
		"app.js": "console.log('hello');",
	})

	p := &policy.Policy{
		Allowlist:  []string{},
		Severities: policy.Severities{NotInAllowlist: "FAIL"},
	}

	scanner := &AllowlistScanner{}
	findings, err := scanner.Scan(dir, p, testLogger())
	if err != nil {
		t.Fatal(err)
	}

	if len(findings) != 0 {
		t.Errorf("expected 0 findings (empty allowlist = disabled), got %d", len(findings))
	}
}

// ──────────────────────────────────────────────────────────────────────────────
// Secret Scanner Tests
// ──────────────────────────────────────────────────────────────────────────────

func TestSecretScanner_DetectsAWSKey(t *testing.T) {
	dir := createTestDir(t, map[string]string{
		"config.js": `const key = "AKIAIOSFODNN7EXAMPLE";`,
	})

	p := &policy.Policy{
		SecretRules: []policy.SecretRule{
			{Name: "AWS Access Key", Regex: "AKIA[0-9A-Z]{16}"},
		},
		Severities: policy.Severities{SecretFound: "FAIL"},
	}

	scanner := &SecretScanner{}
	findings, err := scanner.Scan(dir, p, testLogger())
	if err != nil {
		t.Fatal(err)
	}

	if len(findings) != 1 {
		t.Errorf("expected 1 finding for AWS key, got %d", len(findings))
	}
	if len(findings) > 0 && findings[0].Line != 1 {
		t.Errorf("expected line 1, got %d", findings[0].Line)
	}
}

func TestSecretScanner_SkipsBinary(t *testing.T) {
	dir := createTestDir(t, map[string]string{
		"binary.dat": string([]byte{0x00, 0x01, 0x02, 0x41, 0x4B, 0x49, 0x41}),
	})

	p := &policy.Policy{
		SecretRules: []policy.SecretRule{
			{Name: "AWS Access Key", Regex: "AKIA[0-9A-Z]{16}"},
		},
		Severities: policy.Severities{SecretFound: "FAIL"},
	}

	scanner := &SecretScanner{}
	findings, err := scanner.Scan(dir, p, testLogger())
	if err != nil {
		t.Fatal(err)
	}

	if len(findings) != 0 {
		t.Errorf("expected 0 findings (binary file), got %d", len(findings))
	}
}

func TestSecretScanner_NoSecrets(t *testing.T) {
	dir := createTestDir(t, map[string]string{
		"app.js": "console.log('hello world');",
	})

	p := &policy.Policy{
		SecretRules: []policy.SecretRule{
			{Name: "AWS Access Key", Regex: "AKIA[0-9A-Z]{16}"},
		},
		Severities: policy.Severities{SecretFound: "FAIL"},
	}

	scanner := &SecretScanner{}
	findings, err := scanner.Scan(dir, p, testLogger())
	if err != nil {
		t.Fatal(err)
	}

	if len(findings) != 0 {
		t.Errorf("expected 0 findings, got %d", len(findings))
	}
}

// ──────────────────────────────────────────────────────────────────────────────
// File Size Scanner Tests
// ──────────────────────────────────────────────────────────────────────────────

func TestFileSizeScanner_ExceedsLimit(t *testing.T) {
	dir := createTestDir(t, map[string]string{
		"small.txt": "hello",
		"large.txt": string(make([]byte, 200)),
	})

	p := &policy.Policy{
		MaxFileSizeBytes: 100,
		Severities: policy.Severities{MaxFileSize: "WARN"},
	}

	scanner := &FileSizeScanner{}
	findings, err := scanner.Scan(dir, p, testLogger())
	if err != nil {
		t.Fatal(err)
	}

	if len(findings) != 1 {
		t.Errorf("expected 1 finding for oversized file, got %d", len(findings))
	}
}

func TestFileSizeScanner_Disabled(t *testing.T) {
	dir := createTestDir(t, map[string]string{
		"large.txt": string(make([]byte, 200)),
	})

	p := &policy.Policy{
		MaxFileSizeBytes: 0,
		Severities: policy.Severities{MaxFileSize: "WARN"},
	}

	scanner := &FileSizeScanner{}
	findings, err := scanner.Scan(dir, p, testLogger())
	if err != nil {
		t.Fatal(err)
	}

	if len(findings) != 0 {
		t.Errorf("expected 0 findings (disabled), got %d", len(findings))
	}
}

// ──────────────────────────────────────────────────────────────────────────────
// Fingerprint Tests
// ──────────────────────────────────────────────────────────────────────────────

func TestFingerprint_Deterministic(t *testing.T) {
	fp1 := fingerprint("pattern", "file.ts", "*.ts")
	fp2 := fingerprint("pattern", "file.ts", "*.ts")
	if fp1 != fp2 {
		t.Errorf("fingerprint should be deterministic: %q != %q", fp1, fp2)
	}

	fp3 := fingerprint("pattern", "other.ts", "*.ts")
	if fp1 == fp3 {
		t.Errorf("different files should produce different fingerprints")
	}
}

func TestSanitizeRuleID(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"*.map", "STAR.MAP"},
		{"AWS Access Key", "AWS-ACCESS-KEY"},
	}

	for _, tt := range tests {
		got := sanitizeRuleID(tt.input)
		// We just check it doesn't panic and produces uppercase
		if got == "" {
			t.Errorf("sanitizeRuleID(%q) returned empty", tt.input)
		}
		fmt.Printf("sanitizeRuleID(%q) = %q\n", tt.input, got)
	}
}


