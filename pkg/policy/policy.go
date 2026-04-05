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

// Package policy implements the Policy-as-Code engine for the Security
// Orchestrator. Policies are defined in YAML files, stored in version control,
// and evaluated deterministically against artifact file trees.
//
// Policy files support:
//   - Forbidden file patterns (glob syntax)
//   - Allowlists (strict mode: only listed patterns pass)
//   - Secret detection rules (regex-based)
//   - Per-rule severity levels (INFO / WARN / FAIL)
//   - Max file size enforcement
//   - Custom metadata for audit trails
//
// Validation ensures policies are syntactically correct before evaluation.
package policy

import (
	"fmt"
	"os"
	"regexp"

	"gopkg.in/yaml.v3"
)

// ──────────────────────────────────────────────────────────────────────────────
// Type Definitions
// ──────────────────────────────────────────────────────────────────────────────

// SecretRule defines a regex-based secret detection pattern.
type SecretRule struct {
	// Name is a human-readable identifier for the secret type.
	Name string `yaml:"name" json:"name"`

	// Regex is the pattern to match against file contents.
	Regex string `yaml:"regex" json:"regex"`

	// Description provides additional context for the rule.
	Description string `yaml:"description,omitempty" json:"description,omitempty"`
}

// Severities maps each scanner rule category to a severity level.
type Severities struct {
	PatternMatch   string `yaml:"pattern_match" json:"pattern_match"`
	NotInAllowlist string `yaml:"not_in_allowlist" json:"not_in_allowlist"`
	SecretFound    string `yaml:"secret_found" json:"secret_found"`
	MaxFileSize    string `yaml:"max_file_size,omitempty" json:"max_file_size,omitempty"`
	SASTFinding    string `yaml:"sast_finding,omitempty" json:"sast_finding,omitempty"`
}

// PolicyMetadata provides audit and management context for the policy.
type PolicyMetadata struct {
	Name        string `yaml:"name,omitempty" json:"name,omitempty"`
	Version     string `yaml:"version,omitempty" json:"version,omitempty"`
	Author      string `yaml:"author,omitempty" json:"author,omitempty"`
	Description string `yaml:"description,omitempty" json:"description,omitempty"`
}

// IgnoreRule allows excluding specific paths or patterns from scanning.
type IgnoreRule struct {
	Pattern string `yaml:"pattern" json:"pattern"`
	Reason  string `yaml:"reason,omitempty" json:"reason,omitempty"`
}

// Policy is the top-level configuration loaded from a YAML policy file.
type Policy struct {
	// Metadata for human and audit identification.
	Metadata PolicyMetadata `yaml:"metadata,omitempty" json:"metadata,omitempty"`

	// ForbiddenPatterns are glob patterns that must NOT appear in the artifact.
	ForbiddenPatterns []string `yaml:"forbidden_patterns" json:"forbidden_patterns"`

	// Allowlist, when non-empty, enables strict mode: only files matching
	// these patterns are permitted.
	Allowlist []string `yaml:"allowlist" json:"allowlist"`

	// SecretRules define regex patterns for detecting secrets in file contents.
	SecretRules []SecretRule `yaml:"secret_rules" json:"secret_rules"`

	// Severities maps rule categories to severity levels.
	Severities Severities `yaml:"severities" json:"severities"`

	// MaxFileSizeBytes is the maximum allowed size for any single file (0 = unlimited).
	MaxFileSizeBytes int64 `yaml:"max_file_size_bytes,omitempty" json:"max_file_size_bytes,omitempty"`

	// IgnoreRules let operators suppress known false positives.
	IgnoreRules []IgnoreRule `yaml:"ignore_rules,omitempty" json:"ignore_rules,omitempty"`

	// SASTEnabled controls whether the optional SAST scanner adapter runs.
	SASTEnabled bool `yaml:"sast_enabled,omitempty" json:"sast_enabled,omitempty"`

	// SASTConfigPath points to an external SAST tool config (e.g. semgrep.yml).
	SASTConfigPath string `yaml:"sast_config_path,omitempty" json:"sast_config_path,omitempty"`
}

// ──────────────────────────────────────────────────────────────────────────────
// Loading & Validation
// ──────────────────────────────────────────────────────────────────────────────

// LoadPolicy reads and parses a YAML policy file, applies defaults,
// and validates all rules before returning.
func LoadPolicy(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy file: %w", err)
	}

	var p Policy
	if err := yaml.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("parse policy YAML: %w", err)
	}

	applyDefaults(&p)

	if err := validate(&p); err != nil {
		return nil, fmt.Errorf("policy validation: %w", err)
	}

	return &p, nil
}

// applyDefaults fills in missing severity values with safe defaults.
func applyDefaults(p *Policy) {
	if p.Severities.PatternMatch == "" {
		p.Severities.PatternMatch = "WARN"
	}
	if p.Severities.NotInAllowlist == "" {
		p.Severities.NotInAllowlist = "FAIL"
	}
	if p.Severities.SecretFound == "" {
		p.Severities.SecretFound = "FAIL"
	}
	if p.Severities.MaxFileSize == "" {
		p.Severities.MaxFileSize = "WARN"
	}
	if p.Severities.SASTFinding == "" {
		p.Severities.SASTFinding = "WARN"
	}
	if p.Metadata.Name == "" {
		p.Metadata.Name = "default-policy"
	}
	if p.Metadata.Version == "" {
		p.Metadata.Version = "1.0.0"
	}
}

// validate checks that all regex patterns compile and severity values are valid.
func validate(p *Policy) error {
	validSeverities := map[string]bool{"INFO": true, "WARN": true, "FAIL": true}

	// Validate severity values
	for _, sev := range []string{
		p.Severities.PatternMatch,
		p.Severities.NotInAllowlist,
		p.Severities.SecretFound,
		p.Severities.MaxFileSize,
		p.Severities.SASTFinding,
	} {
		if !validSeverities[sev] {
			return fmt.Errorf("invalid severity level: %q (must be INFO, WARN, or FAIL)", sev)
		}
	}

	// Validate secret rule regexes
	for i, rule := range p.SecretRules {
		if rule.Name == "" {
			return fmt.Errorf("secret_rules[%d]: missing required field 'name'", i)
		}
		if rule.Regex == "" {
			return fmt.Errorf("secret_rules[%d] (%s): missing required field 'regex'", i, rule.Name)
		}
		if _, err := regexp.Compile(rule.Regex); err != nil {
			return fmt.Errorf("secret_rules[%d] (%s): invalid regex %q: %w", i, rule.Name, rule.Regex, err)
		}
	}

	// Validate ignore rule patterns
	for i, rule := range p.IgnoreRules {
		if rule.Pattern == "" {
			return fmt.Errorf("ignore_rules[%d]: missing required field 'pattern'", i)
		}
	}

	return nil
}

// IsIgnored checks if a file path matches any of the policy's ignore rules.
func (p *Policy) IsIgnored(relPath string) bool {
	for _, rule := range p.IgnoreRules {
		if GlobMatch(rule.Pattern, relPath) {
			return true
		}
	}
	return false
}

// ──────────────────────────────────────────────────────────────────────────────
// Glob Matching
// ──────────────────────────────────────────────────────────────────────────────

// GlobMatch implements a simple but effective glob matcher supporting:
//   - * matches any sequence of non-separator characters
//   - ** matches any sequence including separators (recursive)
//   - Matching is attempted on both the full relative path and the basename.
func GlobMatch(pattern, path string) bool {
	// Convert glob → regex
	regexStr := "^" + regexp.QuoteMeta(pattern) + "$"
	regexStr = regexp.MustCompile(`\\\*\\\*`).ReplaceAllString(regexStr, `.*`)
	regexStr = regexp.MustCompile(`\\\*`).ReplaceAllString(regexStr, `[^/\\]*`)

	fullMatched, _ := regexp.MatchString(regexStr, toSlash(path))
	baseMatched, _ := regexp.MatchString(regexStr, baseName(path))
	return fullMatched || baseMatched
}

// toSlash normalizes path separators for cross-platform matching.
func toSlash(p string) string {
	out := make([]byte, len(p))
	for i := 0; i < len(p); i++ {
		if p[i] == '\\' {
			out[i] = '/'
		} else {
			out[i] = p[i]
		}
	}
	return string(out)
}

// baseName returns the last element of a path.
func baseName(p string) string {
	p = toSlash(p)
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '/' {
			return p[i+1:]
		}
	}
	return p
}


