// Package rollback restores the previous secret value when validation fails.
package rollback

import (
	"fmt"
	"time"

	"github.com/org/seckey/internal/audit"
	"github.com/org/seckey/internal/notification"
	"github.com/org/seckey/internal/store"
)

// Result captures what happened during a rollback.
type Result struct {
	SecretName string
	AssetID    string
	Success    bool
	Timestamp  time.Time
	Message    string
	Error      error
}

// Engine restores previous secrets and generates incidents on rotation failure.
type Engine struct {
	store    store.SecretStore
	auditor  *audit.Logger
	notifier *notification.Notifier
}

// New creates a rollback Engine.
func New(s store.SecretStore, l *audit.Logger, n *notification.Notifier) *Engine {
	return &Engine{store: s, auditor: l, notifier: n}
}

// Execute attempts to restore the old secret value and fires an incident.
func (e *Engine) Execute(secretName, assetID, env, owner, oldValue, actor string, cause error) *Result {
	r := &Result{
		SecretName: secretName,
		AssetID:    assetID,
		Timestamp:  time.Now(),
	}

	// Step 1 — restore previous value
	if err := e.store.PutSecret(secretName, oldValue); err != nil {
		r.Error = fmt.Errorf("rollback: restore failed: %w", err)
		r.Message = r.Error.Error()
		e.logEvent(secretName, assetID, env, owner, actor, "FAILED", cause.Error())
		return r
	}

	r.Success = true
	r.Message = fmt.Sprintf("rollback successful for %q — previous value restored", secretName)

	// Step 2 — audit
	e.logEvent(secretName, assetID, env, owner, actor, "RESTORED", cause.Error())

	// Step 3 — notify owner
	if e.notifier != nil {
		e.notifier.Send(notification.Event{
			Title:      "Secret rotation FAILED — rollback executed",
			SecretName: secretName,
			AssetID:    assetID,
			Env:        env,
			Actor:      actor,
			Success:    false,
			Message:    fmt.Sprintf("Cause: %v | Rollback: SUCCESS", cause),
		})
	}

	// Step 4 — generate incident record
	e.generateIncident(secretName, assetID, env, actor, cause)

	return r
}

func (e *Engine) logEvent(secretName, assetID, env, owner, actor, rollbackStatus, msg string) {
	if e.auditor == nil {
		return
	}
	_ = e.auditor.Log(&audit.Event{
		EventType:      audit.EventRollback,
		AssetID:        assetID,
		SecretName:     secretName,
		Owner:          owner,
		Actor:          actor,
		Environment:    env,
		RollbackStatus: rollbackStatus,
		Success:        rollbackStatus == "RESTORED",
		Message:        msg,
	})
}

func (e *Engine) generateIncident(secretName, assetID, env, actor string, cause error) {
	if e.auditor == nil {
		return
	}
	_ = e.auditor.Log(&audit.Event{
		EventType:   audit.EventIncident,
		AssetID:     assetID,
		SecretName:  secretName,
		Actor:       actor,
		Environment: env,
		Success:     false,
		Message: fmt.Sprintf(
			"INCIDENT: rotation failed for asset=%s secret=%s env=%s actor=%s cause=%v",
			assetID, secretName, env, actor, cause,
		),
	})
}
