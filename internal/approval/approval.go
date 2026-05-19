// Package approval manages the rotation approval workflow.
package approval

import (
	"fmt"
	"sync"
	"time"

	"github.com/org/seckey/internal/store"
)

// Status of an approval request.
type Status string

const (
	StatusPending  Status = "PENDING"
	StatusApproved Status = "APPROVED"
	StatusRejected Status = "REJECTED"
)

// Request is a pending rotation approval record.
type Request struct {
	ID          string
	SecretName  string
	AssetID     string
	Environment string
	RequestedBy string
	RequestedAt time.Time
	Status      Status
	ApprovedBy  string
	ApprovedAt  time.Time
	Notes       string
}

// Workflow manages the approval queue.
type Workflow struct {
	mu       sync.Mutex
	requests map[string]*Request
	s        store.SecretStore
	counter  int
}

// New creates a Workflow.
func New(s store.SecretStore) *Workflow {
	return &Workflow{requests: make(map[string]*Request), s: s}
}

// Submit creates a new approval request.
func (w *Workflow) Submit(secretName, assetID, env, requestedBy, notes string) (*Request, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.counter++
	req := &Request{
		ID:          fmt.Sprintf("REQ-%05d", w.counter),
		SecretName:  secretName,
		AssetID:     assetID,
		Environment: env,
		RequestedBy: requestedBy,
		RequestedAt: time.Now(),
		Status:      StatusPending,
		Notes:       notes,
	}
	w.requests[req.ID] = req
	if m, err := w.s.GetMetadata(secretName); err == nil {
		m.Status = store.StatusPending
		_ = w.s.PutMetadata(m)
	}
	return req, nil
}

// Approve marks a pending request as approved.
func (w *Workflow) Approve(requestID, approver string) (*Request, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	req, ok := w.requests[requestID]
	if !ok {
		return nil, fmt.Errorf("approval: request %q not found", requestID)
	}
	if req.Status != StatusPending {
		return nil, fmt.Errorf("approval: request %q is already %s", requestID, req.Status)
	}
	req.Status = StatusApproved
	req.ApprovedBy = approver
	req.ApprovedAt = time.Now()
	if m, err := w.s.GetMetadata(req.SecretName); err == nil {
		m.Status = store.StatusActive
		_ = w.s.PutMetadata(m)
	}
	return req, nil
}

// Reject marks a pending request as rejected.
func (w *Workflow) Reject(requestID, approver, reason string) (*Request, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	req, ok := w.requests[requestID]
	if !ok {
		return nil, fmt.Errorf("approval: request %q not found", requestID)
	}
	req.Status = StatusRejected
	req.ApprovedBy = approver
	req.Notes = reason
	if m, err := w.s.GetMetadata(req.SecretName); err == nil {
		m.Status = store.StatusActive
		_ = w.s.PutMetadata(m)
	}
	return req, nil
}

// ListPending returns all pending requests.
func (w *Workflow) ListPending() []*Request {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []*Request
	for _, r := range w.requests {
		if r.Status == StatusPending {
			out = append(out, r)
		}
	}
	return out
}
