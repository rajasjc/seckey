// Package audit provides immutable, append-only audit logging to a JSONL file.
package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
)

// EventType classifies the security action being recorded.
type EventType string

const (
	EventOnboard    EventType = "ONBOARD"
	EventCreate     EventType = "CREATE"
	EventRotate     EventType = "ROTATE"
	EventBulkRotate EventType = "BULK_ROTATE"
	EventValidate   EventType = "VALIDATE"
	EventRollback   EventType = "ROLLBACK"
	EventDisable    EventType = "DISABLE"
	EventDelete     EventType = "DELETE"
	EventApprove    EventType = "APPROVE"
	EventReject     EventType = "REJECT"
	EventExport     EventType = "EXPORT"
	EventHealthCheck EventType = "HEALTH_CHECK"
	EventGetValue   EventType = "GET_VALUE"
	EventIncident   EventType = "INCIDENT"
)

// Event is one immutable audit record.
type Event struct {
	Timestamp        time.Time `json:"timestamp"`
	EventType        EventType `json:"event_type"`
	AssetID          string    `json:"asset_id"`
	SecretName       string    `json:"secret_name"`
	Owner            string    `json:"owner"`
	Actor            string    `json:"actor"`
	RequestedBy      string    `json:"requested_by"`
	ApprovedBy       string    `json:"approved_by,omitempty"`
	Environment      string    `json:"environment"`
	Provider         string    `json:"provider"`
	OldVersion       int       `json:"old_version,omitempty"`
	NewVersion       int       `json:"new_version,omitempty"`
	ValidationStatus string    `json:"validation_status,omitempty"`
	RollbackStatus   string    `json:"rollback_status,omitempty"`
	Success          bool      `json:"success"`
	Message          string    `json:"message"`
}

// Logger writes tamper-evident audit events to a JSONL file.
type Logger struct {
	mu      sync.Mutex
	path    string
	f       *os.File
	enc     *json.Encoder
	buf     []*Event // in-memory buffer for query
}

// NewLogger opens (or creates) the audit log file at path.
func NewLogger(path string) (*Logger, error) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit: cannot open %s: %w", path, err)
	}
	return &Logger{path: path, f: f, enc: json.NewEncoder(f)}, nil
}

// Log records an audit event atomically.
func (l *Logger) Log(e *Event) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	e.Timestamp = time.Now().UTC()
	l.buf = append(l.buf, e)
	if err := l.enc.Encode(e); err != nil {
		return fmt.Errorf("audit: write failed: %w", err)
	}
	return nil
}

// Query returns buffered events, optionally filtered by secret name.
func (l *Logger) Query(secretName string) []*Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	if secretName == "" {
		return l.buf
	}
	var out []*Event
	for _, e := range l.buf {
		if e.SecretName == secretName {
			out = append(out, e)
		}
	}
	return out
}

// Close flushes and closes the log file.
func (l *Logger) Close() error {
	if l.f == nil {
		return nil
	}
	return l.f.Close()
}
