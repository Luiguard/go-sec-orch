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

// Package server implements a basic REST API for the Security Orchestrator.
// This allows centralized scanning and integration with webhooks.
package server

import (
	"encoding/json"
	"fmt"
	"net/http"

	"go-sec-orch/pkg/collector"
	"go-sec-orch/pkg/engine"
	"go-sec-orch/pkg/logger"
	"go-sec-orch/pkg/policy"
)

type Server struct {
	Log        *logger.Logger
	ConfigPath string
}

func NewServer(log *logger.Logger, configPath string) *Server {
	return &Server{
		Log:        log,
		ConfigPath: configPath,
	}
}

type ScanRequest struct {
	ArtifactURL string `json:"artifact_url"` // Future extension: download from URL
	LocalPath   string `json:"local_path"`   // For now, scan local paths
	PolicyPath  string `json:"policy_path"`
}

func (s *Server) Start(port int) error {
	mux := http.NewServeMux()

	mux.HandleFunc("POST /api/v1/scan", s.handleScan)
	mux.HandleFunc("GET /api/v1/health", s.handleHealth)

	s.Log.Info(fmt.Sprintf("REST API Server starting on port %d", port))
	return http.ListenAndServe(fmt.Sprintf(":%d", port), mux)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "UP", "version": engine.Version})
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	var req ScanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	if req.LocalPath == "" {
		http.Error(w, "local_path is required", http.StatusBadRequest)
		return
	}

	policyPath := req.PolicyPath
	if policyPath == "" {
		policyPath = s.ConfigPath
	}

	// ── Load Policy ──────────────────────────────────────────────────────────
	pol, err := policy.LoadPolicy(policyPath)
	if err != nil {
		s.Log.Error(fmt.Sprintf("Failed to load policy: %v", err))
		http.Error(w, fmt.Sprintf("Policy error: %v", err), http.StatusInternalServerError)
		return
	}

	// ── Collect Artifact ─────────────────────────────────────────────────────
	col, err := collector.NewCollector(req.LocalPath, s.Log)
	if err != nil {
		http.Error(w, fmt.Sprintf("Collector error: %v", err), http.StatusBadRequest)
		return
	}
	defer col.Cleanup()

	targetDir, err := col.Extract()
	if err != nil {
		http.Error(w, fmt.Sprintf("Extraction error: %v", err), http.StatusInternalServerError)
		return
	}

	// ── Run Engine ───────────────────────────────────────────────────────────
	eng := engine.NewEngine(pol, s.Log)
	report, err := eng.Run(targetDir, req.LocalPath, policyPath)
	if err != nil {
		http.Error(w, fmt.Sprintf("Scan error: %v", err), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(report)
}

