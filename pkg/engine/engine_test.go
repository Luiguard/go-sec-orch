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

package engine

import (
	"os"
	"path/filepath"
	"testing"

	"go-sec-orch/pkg/logger"
	"go-sec-orch/pkg/policy"
	"go-sec-orch/pkg/types"
)

func testLogger() *logger.Logger {
	return logger.New(os.Stderr, "engine-test")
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

func TestEngine_PassOnCleanArtifact(t *testing.T) {
	dir := createTestDir(t, map[string]string{
		"app.js":     "console.log('hello');",
		"styles.css": "body { color: red; }",
	})

	p := &policy.Policy{
		ForbiddenPatterns: []string{"*.map", "*.ts", ".env"},
		Severities:        policy.Severities{
			PatternMatch:   "WARN",
			NotInAllowlist: "FAIL",
			SecretFound:    "FAIL",
			MaxFileSize:    "WARN",
			SASTFinding:    "WARN",
		},
	}

	eng := NewEngine(p, testLogger())
	report, err := eng.Run(dir, "test.zip", "policy.yaml")
	if err != nil {
		t.Fatal(err)
	}

	if report.Status != types.StatusPass {
		t.Errorf("expected PASS (0), got %d (%s)", report.Status, report.StatusText)
	}
	if report.Summary.TotalFindings != 0 {
		t.Errorf("expected 0 findings, got %d", report.Summary.TotalFindings)
	}
}

func TestEngine_WarnOnPatternMatch(t *testing.T) {
	dir := createTestDir(t, map[string]string{
		"app.js":     "console.log('hello');",
		"app.js.map": "source map data",
	})

	p := &policy.Policy{
		ForbiddenPatterns: []string{"*.map"},
		Severities:        policy.Severities{
			PatternMatch:   "WARN",
			NotInAllowlist: "FAIL",
			SecretFound:    "FAIL",
			MaxFileSize:    "WARN",
			SASTFinding:    "WARN",
		},
	}

	eng := NewEngine(p, testLogger())
	report, err := eng.Run(dir, "test.zip", "policy.yaml")
	if err != nil {
		t.Fatal(err)
	}

	if report.Status != types.StatusWarn {
		t.Errorf("expected WARN (1), got %d (%s)", report.Status, report.StatusText)
	}
}

func TestEngine_FailOnSecret(t *testing.T) {
	dir := createTestDir(t, map[string]string{
		"config.js": `const key = "AKIAIOSFODNN7EXAMPLE";`,
	})

	p := &policy.Policy{
		SecretRules: []policy.SecretRule{
			{Name: "AWS Access Key", Regex: "AKIA[0-9A-Z]{16}"},
		},
		Severities: policy.Severities{
			PatternMatch:   "WARN",
			NotInAllowlist: "FAIL",
			SecretFound:    "FAIL",
			MaxFileSize:    "WARN",
			SASTFinding:    "WARN",
		},
	}

	eng := NewEngine(p, testLogger())
	report, err := eng.Run(dir, "test.zip", "policy.yaml")
	if err != nil {
		t.Fatal(err)
	}

	if report.Status != types.StatusFail {
		t.Errorf("expected FAIL (2), got %d (%s)", report.Status, report.StatusText)
	}
	if report.Summary.Fails != 1 {
		t.Errorf("expected 1 fail, got %d", report.Summary.Fails)
	}
}

func TestEngine_FailOverridesWarn(t *testing.T) {
	dir := createTestDir(t, map[string]string{
		"app.js.map": "source map data",
		"config.js":  `const key = "AKIAIOSFODNN7EXAMPLE";`,
	})

	p := &policy.Policy{
		ForbiddenPatterns: []string{"*.map"},
		SecretRules: []policy.SecretRule{
			{Name: "AWS Access Key", Regex: "AKIA[0-9A-Z]{16}"},
		},
		Severities: policy.Severities{
			PatternMatch:   "WARN",
			NotInAllowlist: "FAIL",
			SecretFound:    "FAIL",
			MaxFileSize:    "WARN",
			SASTFinding:    "WARN",
		},
	}

	eng := NewEngine(p, testLogger())
	report, err := eng.Run(dir, "test.zip", "policy.yaml")
	if err != nil {
		t.Fatal(err)
	}

	if report.Status != types.StatusFail {
		t.Errorf("expected FAIL (2), got %d", report.Status)
	}
}

func TestEngine_MetadataPopulated(t *testing.T) {
	dir := createTestDir(t, map[string]string{
		"app.js": "hello",
	})

	p := &policy.Policy{
		Severities: policy.Severities{
			PatternMatch:   "WARN",
			NotInAllowlist: "FAIL",
			SecretFound:    "FAIL",
			MaxFileSize:    "WARN",
			SASTFinding:    "WARN",
		},
	}

	eng := NewEngine(p, testLogger())
	report, err := eng.Run(dir, "artifact.zip", "policy.yaml")
	if err != nil {
		t.Fatal(err)
	}

	if report.Metadata.ScanID == "" {
		t.Error("expected scan ID to be populated")
	}
	if report.Metadata.Timestamp == "" {
		t.Error("expected timestamp to be populated")
	}
	if report.Metadata.ArtifactPath != "artifact.zip" {
		t.Errorf("expected artifact path 'artifact.zip', got %q", report.Metadata.ArtifactPath)
	}
	if report.Metadata.Duration == "" {
		t.Error("expected duration to be populated")
	}
}

func TestGenerateScanID(t *testing.T) {
	id1 := generateScanID()
	id2 := generateScanID()

	if id1 == "" || id2 == "" {
		t.Error("scan IDs should not be empty")
	}
	if id1 == id2 {
		t.Error("scan IDs should be unique")
	}
	if len(id1) != 16 {
		t.Errorf("expected 16-char hex string, got %d chars", len(id1))
	}
}


