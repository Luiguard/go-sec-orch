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

// go-sec-orch — Enterprise Security Orchestrator / Release Gatekeeper
//
// CLI commands:
//
//	scan       Scan an artifact against a security policy
//	validate   Validate a policy file syntax and semantics
//	serve      Run the REST API server
//	version    Show version information
//
// Exit codes:
//
//	0 — PASS: all policies satisfied
//	1 — WARN: warnings found, no hard failures
//	2 — FAIL: hard failures detected (blocks release)
package main

import (
	"flag"
	"fmt"
	"os"

	"go-sec-orch/pkg/collector"
	"go-sec-orch/pkg/engine"
	"go-sec-orch/pkg/formatters"
	"go-sec-orch/pkg/logger"
	"go-sec-orch/pkg/policy"
	"go-sec-orch/pkg/server"
)

func main() {
	log := logger.New(os.Stderr, "cli")

	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "serve":
		runServe(log)
	case "scan":
		runScan(log)
	case "validate":
		runValidate(log)
	case "version":
		fmt.Printf("go-sec-orch %s\n", engine.Version)
		os.Exit(0)
	case "help", "--help", "-h":
		printUsage()
		os.Exit(0)
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %q\n\n", os.Args[1])
		printUsage()
		os.Exit(2)
	}
}

// ──────────────────────────────────────────────────────────────────────────────
// scan command
// ──────────────────────────────────────────────────────────────────────────────

func runScan(log *logger.Logger) {
	scanCmd := flag.NewFlagSet("scan", flag.ExitOnError)
	artifactPtr := scanCmd.String("artifact", "", "Path to artifact (.zip, .tar.gz, directory)")
	policyPtr := scanCmd.String("policy", "", "Path to policy.yaml")
	formatPtr := scanCmd.String("format", "md", "Output format: json, sarif, md")
	outPtr := scanCmd.String("out", "", "Output file path (default: stdout)")
	auditPtr := scanCmd.String("audit", "", "Write audit trail to this JSON file")
	verbosePtr := scanCmd.Bool("verbose", false, "Enable debug logging")

	scanCmd.Parse(os.Args[2:])

	if *verbosePtr {
		log.SetLevel(logger.LevelDebug)
	}

	if *artifactPtr == "" || *policyPtr == "" {
		fmt.Fprintln(os.Stderr, "Error: --artifact and --policy are required.")
		fmt.Fprintln(os.Stderr, "\nUsage:")
		fmt.Fprintln(os.Stderr, "  go-sec-orch scan --artifact <path> --policy <path> [--format json|sarif|md] [--out <file>]")
		os.Exit(2)
	}

	// ── Load Policy ──────────────────────────────────────────────────────────
	log.Info("Loading policy", map[string]string{"path": *policyPtr})

	pol, err := policy.LoadPolicy(*policyPtr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "🔴 Failed to load policy: %v\n", err)
		os.Exit(2)
	}

	log.Audit("policy_loaded", "Policy loaded and validated", map[string]string{
		"policy_path":    *policyPtr,
		"policy_name":    pol.Metadata.Name,
		"policy_version": pol.Metadata.Version,
	})

	// ── Collect Artifact ─────────────────────────────────────────────────────
	log.Info("Initializing artifact collector", map[string]string{"artifact": *artifactPtr})

	col, err := collector.NewCollector(*artifactPtr, log)
	if err != nil {
		fmt.Fprintf(os.Stderr, "🔴 Failed to initialize artifact collector: %v\n", err)
		os.Exit(2)
	}
	defer col.Cleanup()

	targetDir, err := col.Extract()
	if err != nil {
		fmt.Fprintf(os.Stderr, "🔴 Failed to extract artifact: %v\n", err)
		os.Exit(2)
	}

	// ── Run Engine ───────────────────────────────────────────────────────────
	eng := engine.NewEngine(pol, log)
	report, err := eng.Run(targetDir, *artifactPtr, *policyPtr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "🔴 Scan failed: %v\n", err)
		os.Exit(2)
	}

	// ── Format Output ────────────────────────────────────────────────────────
	fmttr, err := formatters.GetFormatter(*formatPtr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "🔴 Invalid format: %v\n", err)
		os.Exit(2)
	}

	output, err := fmttr.Format(report)
	if err != nil {
		fmt.Fprintf(os.Stderr, "🔴 Failed to format output: %v\n", err)
		os.Exit(2)
	}

	// ── Write Output ─────────────────────────────────────────────────────────
	if *outPtr != "" {
		if err := os.WriteFile(*outPtr, []byte(output), 0644); err != nil {
			fmt.Fprintf(os.Stderr, "🔴 Failed to write report: %v\n", err)
			os.Exit(2)
		}
		log.Info("Report written", map[string]string{"path": *outPtr, "format": *formatPtr})
	} else {
		fmt.Println(output)
	}

	// ── Audit Trail ──────────────────────────────────────────────────────────
	if *auditPtr != "" {
		if err := log.FlushAuditTrail(*auditPtr); err != nil {
			fmt.Fprintf(os.Stderr, "🔴 Failed to write audit trail: %v\n", err)
		} else {
			log.Info("Audit trail written", map[string]string{"path": *auditPtr})
		}
	}

	os.Exit(report.Status)
}

// ──────────────────────────────────────────────────────────────────────────────
// validate command
// ──────────────────────────────────────────────────────────────────────────────

func runValidate(log *logger.Logger) {
	valCmd := flag.NewFlagSet("validate", flag.ExitOnError)
	policyPtr := valCmd.String("policy", "", "Path to policy.yaml")
	valCmd.Parse(os.Args[2:])

	if *policyPtr == "" {
		fmt.Fprintln(os.Stderr, "Error: --policy is required.")
		fmt.Fprintln(os.Stderr, "\nUsage:")
		fmt.Fprintln(os.Stderr, "  go-sec-orch validate --policy <path>")
		os.Exit(2)
	}

	pol, err := policy.LoadPolicy(*policyPtr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "🔴 Policy invalid: %v\n", err)
		os.Exit(2)
	}

	fmt.Printf("🟢 Policy is valid.\n")
	fmt.Printf("   Name:    %s\n", pol.Metadata.Name)
	fmt.Printf("   Version: %s\n", pol.Metadata.Version)
	fmt.Printf("   Rules:   %d forbidden patterns, %d secret rules\n",
		len(pol.ForbiddenPatterns), len(pol.SecretRules))
	os.Exit(0)
}

// ──────────────────────────────────────────────────────────────────────────────
// serve command
// ──────────────────────────────────────────────────────────────────────────────

func runServe(log *logger.Logger) {
	serveCmd := flag.NewFlagSet("serve", flag.ExitOnError)
	portPtr := serveCmd.Int("port", 8080, "Port to listen on")
	policyPtr := serveCmd.String("policy", "./policy.yaml", "Default policy path")
	verbosePtr := serveCmd.Bool("verbose", false, "Enable debug logging")
	serveCmd.Parse(os.Args[2:])

	if *verbosePtr {
		log.SetLevel(logger.LevelDebug)
	}

	srv := server.NewServer(log, *policyPtr)
	if err := srv.Start(*portPtr); err != nil {
		fmt.Fprintf(os.Stderr, "🔴 Server failed: %v\n", err)
		os.Exit(2)
	}
}

// ──────────────────────────────────────────────────────────────────────────────
// Usage
// ──────────────────────────────────────────────────────────────────────────────

func printUsage() {
	fmt.Println(`go-sec-orch — Enterprise Security Orchestrator / Release Gatekeeper

USAGE:
  go-sec-orch <command> [options]

COMMANDS:
  scan       Scan an artifact against a security policy
  validate   Validate a policy file for correctness
  serve      Run the REST API server
  version    Show version information
  help       Show this help message

SCAN OPTIONS:
  --artifact <path>    Path to artifact (.zip, .tar.gz, directory)  [required]
  --policy   <path>    Path to policy.yaml                          [required]
  --format   <fmt>     Output format: json, sarif, md               [default: md]
  --out      <path>    Write report to file (default: stdout)
  --audit    <path>    Write audit trail to JSON file
  --verbose            Enable debug-level logging

VALIDATE OPTIONS:
  --policy   <path>    Path to policy.yaml                          [required]

SERVE OPTIONS:
  --port     <int>     Port to listen on (default: 8080)
  --policy   <path>    Default policy path (default: ./policy.yaml)
  --verbose            Enable debug logging

EXIT CODES:
  0  PASS   All policies satisfied
  1  WARN   Warnings found, no hard failures
  2  FAIL   Hard failures detected (release blocked)

EXAMPLES:
  go-sec-orch scan --artifact ./dist.zip --policy ./policy.yaml
  go-sec-orch serve --port 9000 --policy ./p.yaml --verbose`)
}

