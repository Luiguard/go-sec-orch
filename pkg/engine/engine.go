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

// Package engine implements the Decision Engine for the Security Orchestrator.
// It orchestrates all scanners, aggregates findings, computes the overall
// gate decision (PASS/WARN/FAIL), and produces a structured Report with
// full audit metadata.
//
// The engine runs scanners sequentially to ensure deterministic output
// ordering. For performance-critical deployments, a concurrent mode can
// be enabled (future extension).
package engine

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	"go-sec-orch/pkg/logger"
	"go-sec-orch/pkg/policy"
	"go-sec-orch/pkg/scanners"
	"go-sec-orch/pkg/types"
)

// Version is the orchestrator version, set at build time via ldflags.
var Version = "1.0.0-dev"

// ──────────────────────────────────────────────────────────────────────────────
// Engine
// ──────────────────────────────────────────────────────────────────────────────

// Engine orchestrates scanning and decision-making.
type Engine struct {
	Policy   *policy.Policy
	Scanners []scanners.Scanner
	Log      *logger.Logger
}

// NewEngine creates a new Engine with all built-in scanners registered.
func NewEngine(p *policy.Policy, log *logger.Logger) *Engine {
	return &Engine{
		Policy: p,
		Log:    log,
		Scanners: []scanners.Scanner{
			&scanners.PatternScanner{},
			&scanners.AllowlistScanner{},
			&scanners.SecretScanner{},
			&scanners.FileSizeScanner{},
			&scanners.SASTScanner{},
		},
	}
}

// NewEngineWithScanners creates an Engine with a custom set of scanners.
func NewEngineWithScanners(p *policy.Policy, log *logger.Logger, sc []scanners.Scanner) *Engine {
	return &Engine{
		Policy:   p,
		Log:      log,
		Scanners: sc,
	}
}

// Run executes all configured scanners against the target directory and
// returns a comprehensive Report.
func (e *Engine) Run(targetDir string, artifactPath string, policyPath string) (*types.Report, error) {
	scanID := generateScanID()
	e.Log.SetScanID(scanID)
	start := time.Now()

	e.Log.Info("Scan started", map[string]string{
		"scan_id":       scanID,
		"artifact":      artifactPath,
		"policy":        policyPath,
		"scanner_count": fmt.Sprintf("%d", len(e.Scanners)),
	})

	e.Log.Audit("scan_started", "Security scan initiated", map[string]string{
		"artifact_path": artifactPath,
		"policy_path":   policyPath,
		"scan_id":       scanID,
	})

	var allFindings []types.Finding
	var filesScanned int

	for _, s := range e.Scanners {
		e.Log.Debug(fmt.Sprintf("Running scanner: %s", s.Name()))

		findings, err := s.Scan(targetDir, e.Policy, e.Log)
		if err != nil {
			e.Log.Error(fmt.Sprintf("Scanner %s failed: %v", s.Name(), err))
			return nil, fmt.Errorf("scanner %s: %w", s.Name(), err)
		}

		allFindings = append(allFindings, findings...)
	}

	// Count unique files in findings
	fileSet := make(map[string]bool)
	for _, f := range allFindings {
		fileSet[f.File] = true
	}
	filesScanned = len(fileSet)

	// ── Compute Decision ─────────────────────────────────────────────────────
	report := &types.Report{
		Status:   types.StatusPass,
		Findings: allFindings,
		Summary: types.Summary{
			TotalFindings: len(allFindings),
			FilesScanned:  filesScanned,
		},
		Metadata: types.ReportMetadata{
			Timestamp:    time.Now().UTC().Format(time.RFC3339),
			ArtifactPath: artifactPath,
			PolicyPath:   policyPath,
			Version:      Version,
			Duration:     time.Since(start).String(),
			ScanID:       scanID,
		},
	}

	for _, f := range allFindings {
		switch f.Severity {
		case types.SeverityFail:
			report.Status = types.StatusFail
			report.Summary.Fails++
		case types.SeverityWarn:
			if report.Status < types.StatusWarn {
				report.Status = types.StatusWarn
			}
			report.Summary.Warns++
		case types.SeverityInfo:
			report.Summary.Infos++
		}
	}

	report.StatusText = types.StatusString(report.Status)

	// ── Audit Trail ──────────────────────────────────────────────────────────
	e.Log.Audit("scan_completed", fmt.Sprintf("Scan finished: %s", report.StatusText), map[string]string{
		"status":    report.StatusText,
		"findings":  fmt.Sprintf("%d", report.Summary.TotalFindings),
		"fails":     fmt.Sprintf("%d", report.Summary.Fails),
		"warns":     fmt.Sprintf("%d", report.Summary.Warns),
		"duration":  report.Metadata.Duration,
		"scan_id":   scanID,
	})

	e.Log.Info(fmt.Sprintf("Scan complete: %s (%d findings, %d fails, %d warns)",
		report.StatusText, report.Summary.TotalFindings, report.Summary.Fails, report.Summary.Warns))

	return report, nil
}

// ──────────────────────────────────────────────────────────────────────────────
// Helpers
// ──────────────────────────────────────────────────────────────────────────────

// generateScanID produces a cryptographically random 16-character hex string.
func generateScanID() string {
	bytes := make([]byte, 8)
	if _, err := rand.Read(bytes); err != nil {
		// Fallback to timestamp-based ID
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(bytes)
}


