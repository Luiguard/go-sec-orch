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

// Package logger provides structured JSON logging and audit trail capabilities
// for the Security Orchestrator. All log entries are emitted as structured JSON
// to stderr, enabling machine-parseable observability. Audit events are buffered
// and can be flushed to a file for compliance record-keeping.
//
// Design decisions:
//   - Zero external dependencies (uses only encoding/json and stdlib).
//   - OpenTelemetry integration is reserved for the extension hook; we log
//     trace IDs when present but do not import the OTel SDK.
//   - Thread-safe via sync.Mutex on the shared writer.
package logger

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"go-sec-orch/pkg/types"
)

// Level represents log severity.
type Level string

const (
	LevelDebug Level = "DEBUG"
	LevelInfo  Level = "INFO"
	LevelWarn  Level = "WARN"
	LevelError Level = "ERROR"
)

// Entry is a single structured log line.
type Entry struct {
	Timestamp string            `json:"timestamp"`
	Level     Level             `json:"level"`
	Message   string            `json:"message"`
	Component string            `json:"component,omitempty"`
	ScanID    string            `json:"scan_id,omitempty"`
	Fields    map[string]string `json:"fields,omitempty"`
}

// Logger is the orchestrator's structured logger.
type Logger struct {
	mu          sync.Mutex
	writer      io.Writer
	scanID      string
	component   string
	minLevel    Level
	auditEvents []types.AuditEvent
}

// levelOrder maps levels to numeric order for filtering.
var levelOrder = map[Level]int{
	LevelDebug: 0,
	LevelInfo:  1,
	LevelWarn:  2,
	LevelError: 3,
}

// New creates a new Logger that writes structured JSON to the given writer.
// Pass os.Stderr for standard usage.
func New(w io.Writer, component string) *Logger {
	return &Logger{
		writer:    w,
		component: component,
		minLevel:  LevelInfo,
	}
}

// SetScanID sets the scan correlation ID for all subsequent log entries.
func (l *Logger) SetScanID(id string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.scanID = id
}

// SetLevel sets the minimum log level.
func (l *Logger) SetLevel(level Level) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.minLevel = level
}

func (l *Logger) shouldLog(level Level) bool {
	return levelOrder[level] >= levelOrder[l.minLevel]
}

func (l *Logger) log(level Level, msg string, fields map[string]string) {
	if !l.shouldLog(level) {
		return
	}

	entry := Entry{
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Level:     level,
		Message:   msg,
		Component: l.component,
		ScanID:    l.scanID,
		Fields:    fields,
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	b, err := json.Marshal(entry)
	if err != nil {
		fmt.Fprintf(l.writer, `{"level":"ERROR","message":"failed to marshal log entry: %v"}`+"\n", err)
		return
	}
	l.writer.Write(append(b, '\n'))
}

// Debug logs at DEBUG level.
func (l *Logger) Debug(msg string, fields ...map[string]string) {
	var f map[string]string
	if len(fields) > 0 {
		f = fields[0]
	}
	l.log(LevelDebug, msg, f)
}

// Info logs at INFO level.
func (l *Logger) Info(msg string, fields ...map[string]string) {
	var f map[string]string
	if len(fields) > 0 {
		f = fields[0]
	}
	l.log(LevelInfo, msg, f)
}

// Warn logs at WARN level.
func (l *Logger) Warn(msg string, fields ...map[string]string) {
	var f map[string]string
	if len(fields) > 0 {
		f = fields[0]
	}
	l.log(LevelWarn, msg, f)
}

// Error logs at ERROR level.
func (l *Logger) Error(msg string, fields ...map[string]string) {
	var f map[string]string
	if len(fields) > 0 {
		f = fields[0]
	}
	l.log(LevelError, msg, f)
}

// ──────────────────────────────────────────────────────────────────────────────
// Audit Trail
// ──────────────────────────────────────────────────────────────────────────────

// Audit records an audit event for compliance trail.
func (l *Logger) Audit(eventType, message string, data map[string]string) {
	event := types.AuditEvent{
		Timestamp: time.Now().UTC(),
		EventType: eventType,
		ScanID:    l.scanID,
		Message:   message,
		Data:      data,
	}

	l.mu.Lock()
	l.auditEvents = append(l.auditEvents, event)
	l.mu.Unlock()

	// Also log it as structured output
	l.Info(fmt.Sprintf("[AUDIT] %s: %s", eventType, message), data)
}

// GetAuditTrail returns a copy of all recorded audit events.
func (l *Logger) GetAuditTrail() []types.AuditEvent {
	l.mu.Lock()
	defer l.mu.Unlock()
	trail := make([]types.AuditEvent, len(l.auditEvents))
	copy(trail, l.auditEvents)
	return trail
}

// FlushAuditTrail writes the audit trail to a JSON file and clears the buffer.
func (l *Logger) FlushAuditTrail(path string) error {
	l.mu.Lock()
	events := make([]types.AuditEvent, len(l.auditEvents))
	copy(events, l.auditEvents)
	l.mu.Unlock()

	b, err := json.MarshalIndent(events, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal audit trail: %w", err)
	}

	if err := os.WriteFile(path, b, 0644); err != nil {
		return fmt.Errorf("write audit trail: %w", err)
	}

	l.mu.Lock()
	l.auditEvents = nil
	l.mu.Unlock()

	return nil
}


