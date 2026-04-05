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

// Package scanners implements the modular scanner architecture for the
// Security Orchestrator. Each scanner implements the Scanner interface and
// produces a uniform []Finding slice.
//
// Built-in scanners:
//   - PatternScanner:   matches files against forbidden glob patterns
//   - AllowlistScanner: ensures only allowlisted files are present (strict mode)
//   - SecretScanner:    regex-based secret detection in file contents
//   - FileSizeScanner:  enforces maximum file size constraints
//   - SASTScanner:      adapter for external SAST tools (e.g. Semgrep)
//
// Extension: implement the Scanner interface and register via NewEngine().
package scanners

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"go-sec-orch/pkg/logger"
	"go-sec-orch/pkg/policy"
	"go-sec-orch/pkg/types"
)

// ──────────────────────────────────────────────────────────────────────────────
// Scanner Interface
// ──────────────────────────────────────────────────────────────────────────────

// Scanner defines the contract for all scanner modules.
type Scanner interface {
	// Name returns the scanner's unique identifier.
	Name() string

	// Scan walks the target directory and returns findings.
	Scan(targetDir string, p *policy.Policy, log *logger.Logger) ([]types.Finding, error)
}

// ──────────────────────────────────────────────────────────────────────────────
// Pattern Scanner — matches files against forbidden glob patterns
// ──────────────────────────────────────────────────────────────────────────────

// PatternScanner checks all files against the forbidden_patterns list.
type PatternScanner struct{}

func (s *PatternScanner) Name() string { return "pattern" }

func (s *PatternScanner) Scan(targetDir string, p *policy.Policy, log *logger.Logger) ([]types.Finding, error) {
	var findings []types.Finding

	err := filepath.Walk(targetDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}

		rel, _ := filepath.Rel(targetDir, path)

		// Skip ignored files
		if p.IsIgnored(rel) {
			return nil
		}

		for _, pattern := range p.ForbiddenPatterns {
			if policy.GlobMatch(pattern, rel) {
				findings = append(findings, types.Finding{
					File:        rel,
					Issue:       fmt.Sprintf("Matched forbidden pattern: %s", pattern),
					Rule:        "pattern_match",
					RuleID:      fmt.Sprintf("SECORCH-PAT-%s", sanitizeRuleID(pattern)),
					Severity:    p.Severities.PatternMatch,
					Scanner:     s.Name(),
					Fingerprint: fingerprint("pattern", rel, pattern),
				})
			}
		}
		return nil
	})

	log.Info(fmt.Sprintf("PatternScanner complete: %d findings", len(findings)))
	return findings, err
}

// ──────────────────────────────────────────────────────────────────────────────
// Allowlist Scanner — strict mode enforcement
// ──────────────────────────────────────────────────────────────────────────────

// AllowlistScanner reports files that are not in the allowlist.
// When the allowlist is empty, this scanner is a no-op.
type AllowlistScanner struct{}

func (s *AllowlistScanner) Name() string { return "allowlist" }

func (s *AllowlistScanner) Scan(targetDir string, p *policy.Policy, log *logger.Logger) ([]types.Finding, error) {
	var findings []types.Finding

	if len(p.Allowlist) == 0 {
		log.Debug("AllowlistScanner skipped: no allowlist configured")
		return findings, nil
	}

	err := filepath.Walk(targetDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}

		rel, _ := filepath.Rel(targetDir, path)

		if p.IsIgnored(rel) {
			return nil
		}

		allowed := false
		for _, pattern := range p.Allowlist {
			if policy.GlobMatch(pattern, rel) {
				allowed = true
				break
			}
		}

		if !allowed {
			findings = append(findings, types.Finding{
				File:        rel,
				Issue:       fmt.Sprintf("File not in allowlist: %s", rel),
				Rule:        "not_in_allowlist",
				RuleID:      "SECORCH-ALW-001",
				Severity:    p.Severities.NotInAllowlist,
				Scanner:     s.Name(),
				Fingerprint: fingerprint("allowlist", rel, "not_allowed"),
			})
		}
		return nil
	})

	log.Info(fmt.Sprintf("AllowlistScanner complete: %d findings", len(findings)))
	return findings, err
}

// ──────────────────────────────────────────────────────────────────────────────
// Secret Scanner — regex-based secret detection with line numbers
// ──────────────────────────────────────────────────────────────────────────────

// SecretScanner inspects file contents for potential secrets.
type SecretScanner struct{}

func (s *SecretScanner) Name() string { return "secret" }

func (s *SecretScanner) Scan(targetDir string, p *policy.Policy, log *logger.Logger) ([]types.Finding, error) {
	var findings []types.Finding

	// Pre-compile all regex patterns
	type compiledRule struct {
		name  string
		regex *regexp.Regexp
	}
	var rules []compiledRule
	for _, rule := range p.SecretRules {
		re, err := regexp.Compile(rule.Regex)
		if err != nil {
			log.Warn(fmt.Sprintf("Skipping invalid secret rule %q: %v", rule.Name, err))
			continue
		}
		rules = append(rules, compiledRule{name: rule.Name, regex: re})
	}

	err := filepath.Walk(targetDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}

		rel, _ := filepath.Rel(targetDir, path)

		if p.IsIgnored(rel) {
			return nil
		}

		// Skip binary files (heuristic: check first 512 bytes for null bytes)
		if isBinary(path) {
			return nil
		}

		// Scan line-by-line for precise location reporting
		f, err := os.Open(path)
		if err != nil {
			return nil
		}
		defer f.Close()

		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 1024*1024), 1024*1024) // 1MB line buffer
		lineNum := 0

		for scanner.Scan() {
			lineNum++
			line := scanner.Text()

			for _, rule := range rules {
				if rule.regex.MatchString(line) {
					findings = append(findings, types.Finding{
						File:        rel,
						Line:        lineNum,
						Issue:       fmt.Sprintf("Potential secret found: %s", rule.name),
						Rule:        "secret_found",
						RuleID:      fmt.Sprintf("SECORCH-SEC-%s", sanitizeRuleID(rule.name)),
						Severity:    p.Severities.SecretFound,
						Scanner:     s.Name(),
						Fingerprint: fingerprint("secret", rel, rule.name),
						Metadata: map[string]string{
							"rule_name": rule.name,
							"line":      fmt.Sprintf("%d", lineNum),
						},
					})
				}
			}
		}

		return nil
	})

	log.Info(fmt.Sprintf("SecretScanner complete: %d findings", len(findings)))
	return findings, err
}

// ──────────────────────────────────────────────────────────────────────────────
// File Size Scanner
// ──────────────────────────────────────────────────────────────────────────────

// FileSizeScanner checks for files exceeding the maximum allowed size.
type FileSizeScanner struct{}

func (s *FileSizeScanner) Name() string { return "filesize" }

func (s *FileSizeScanner) Scan(targetDir string, p *policy.Policy, log *logger.Logger) ([]types.Finding, error) {
	var findings []types.Finding

	if p.MaxFileSizeBytes <= 0 {
		log.Debug("FileSizeScanner skipped: no max_file_size_bytes configured")
		return findings, nil
	}

	err := filepath.Walk(targetDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}

		rel, _ := filepath.Rel(targetDir, path)

		if p.IsIgnored(rel) {
			return nil
		}

		if info.Size() > p.MaxFileSizeBytes {
			findings = append(findings, types.Finding{
				File:        rel,
				Issue:       fmt.Sprintf("File size %d bytes exceeds limit of %d bytes", info.Size(), p.MaxFileSizeBytes),
				Rule:        "max_file_size",
				RuleID:      "SECORCH-FSZ-001",
				Severity:    p.Severities.MaxFileSize,
				Scanner:     s.Name(),
				Fingerprint: fingerprint("filesize", rel, "exceeded"),
				Metadata: map[string]string{
					"file_size": fmt.Sprintf("%d", info.Size()),
					"max_size":  fmt.Sprintf("%d", p.MaxFileSizeBytes),
				},
			})
		}
		return nil
	})

	log.Info(fmt.Sprintf("FileSizeScanner complete: %d findings", len(findings)))
	return findings, err
}

// ──────────────────────────────────────────────────────────────────────────────
// SAST Scanner Adapter
// ──────────────────────────────────────────────────────────────────────────────

// SASTScanner is an adapter/hook for external SAST tools like Semgrep.
// In the current implementation, it provides a structural placeholder
// that can be extended to shell out to semgrep, CodeQL, or similar.
type SASTScanner struct{}

func (s *SASTScanner) Name() string { return "sast" }

func (s *SASTScanner) Scan(targetDir string, p *policy.Policy, log *logger.Logger) ([]types.Finding, error) {
	if !p.SASTEnabled {
		log.Debug("SASTScanner skipped: not enabled in policy")
		return nil, nil
	}

	log.Info("SASTScanner: external SAST integration hook invoked", map[string]string{
		"config": p.SASTConfigPath,
	})

	// Extension point: implement shelling out to Semgrep, CodeQL, etc.
	// Example:
	//   cmd := exec.Command("semgrep", "--config", p.SASTConfigPath, "--json", targetDir)
	//   output, err := cmd.Output()
	//   // parse output into []types.Finding

	return nil, nil
}

// ──────────────────────────────────────────────────────────────────────────────
// Helpers
// ──────────────────────────────────────────────────────────────────────────────

// isBinary checks if a file is binary by looking for null bytes in the first 512 bytes.
func isBinary(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	buf := make([]byte, 512)
	n, err := f.Read(buf)
	if err != nil && err != io.EOF {
		return false
	}

	for i := 0; i < n; i++ {
		if buf[i] == 0 {
			return true
		}
	}
	return false
}

// fingerprint generates a deterministic hash for finding deduplication.
func fingerprint(scanner, file, rule string) string {
	h := sha256.Sum256([]byte(scanner + ":" + file + ":" + rule))
	return hex.EncodeToString(h[:8])
}

// sanitizeRuleID converts a human-readable name into a rule ID fragment.
func sanitizeRuleID(name string) string {
	r := strings.NewReplacer(
		" ", "-",
		"*", "STAR",
		".", "DOT",
		"/", "-",
		"\\", "-",
	)
	result := r.Replace(name)
	// Ensure uppercase
	return strings.ToUpper(result)
}


