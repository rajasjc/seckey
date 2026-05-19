// Package rotation orchestrates the complete 12-step secret rotation lifecycle.
package rotation

import (
	"fmt"
	"time"

	"github.com/org/seckey/internal/audit"
	"github.com/org/seckey/internal/notification"
	"github.com/org/seckey/internal/policy"
	"github.com/org/seckey/internal/rollback"
	"github.com/org/seckey/internal/store"
	"github.com/org/seckey/internal/validation"
)

// Options controls rotation behaviour per invocation.
type Options struct {
	Force        bool
	DryRun       bool
	Actor        string
	ApprovedBy   string
	SecretLen    int
	ValidationType validation.Type
	ValidationEndpoint string
}

// Engine orchestrates the full rotation lifecycle.
type Engine struct {
	store    store.SecretStore
	policy   *policy.Engine
	auditor  *audit.Logger
	notifier *notification.Notifier
	validator *validation.Engine
	rollback *rollback.Engine
}

// New creates a rotation Engine wiring all sub-engines together.
func New(
	s store.SecretStore,
	p *policy.Engine,
	l *audit.Logger,
	n *notification.Notifier,
) *Engine {
	v := validation.New()
	rb := rollback.New(s, l, n)
	return &Engine{
		store:    s,
		policy:   p,
		auditor:  l,
		notifier: n,
		validator: v,
		rollback: rb,
	}
}

// Rotate executes the complete 12-step rotation flow for one secret.
//
// Steps:
//  1. Trigger (called externally)
//  2. Read metadata
//  3. Validate eligibility (policy check)
//  4. Generate new secret
//  5. Store new secret in vault
//  6. Update target application (hook)
//  7. Validation engine
//  8. Disable old secret / delete old version  [SUCCESS path]
//  9. Update rotation timestamp + version
// 10. Audit & compliance logging
// 11. Send notification
// 12. Rollback engine + incident generation    [FAILURE path]
func (e *Engine) Rotate(assetID, secretName, env, owner string, opts Options) (*store.RotationResult, error) {
	start := time.Now()

	// ── Step 2: Read metadata ────────────────────────────────────────────────
	meta, err := e.store.GetMetadata(secretName)
	if err != nil {
		return nil, fmt.Errorf("rotate: read metadata: %w", err)
	}

	// ── Step 3: Validate eligibility ─────────────────────────────────────────
	if err := e.policy.ValidateEligibility(meta, opts.Force); err != nil {
		return nil, err
	}

	// ── Step 4: Generate new secret ──────────────────────────────────────────
	length := opts.SecretLen
	if length == 0 {
		length = 32
	}
	newValue, err := store.GenerateSecret(length)
	if err != nil {
		return nil, fmt.Errorf("rotate: generate: %w", err)
	}

	if opts.DryRun {
		e.logEvent(audit.EventRotate, assetID, secretName, env, owner, opts.Actor, opts.ApprovedBy,
			meta.Version, meta.Version+1, "SKIPPED", "", true, "dry-run — no changes made")
		return &store.RotationResult{
			AssetID: assetID, SecretName: secretName,
			Success: true, OldVersion: meta.Version, NewVersion: meta.Version + 1,
			Timestamp: time.Now(), Message: "[DRY-RUN] rotation simulated",
		}, nil
	}

	// Keep old value for rollback
	oldValue, _ := e.store.GetSecret(secretName)

	// ── Step 5: Store new secret ─────────────────────────────────────────────
	if err := e.store.RotateSecret(secretName, newValue); err != nil {
		e.logEvent(audit.EventRotate, assetID, secretName, env, owner, opts.Actor, opts.ApprovedBy,
			meta.Version, meta.Version, "", "FAILED", false, err.Error())
		return nil, fmt.Errorf("rotate: store failed: %w", err)
	}

	// ── Step 6: Update target application (hook — stub) ──────────────────────
	// In production: push to Kubernetes secret, update DB password via SQL, etc.

	// ── Step 7: Validation engine ────────────────────────────────────────────
	vType := opts.ValidationType
	if vType == "" {
		vType = validation.TypeNone
	}
	vResult := e.validator.Validate(vType, opts.ValidationEndpoint, newValue)

	if !vResult.Success {
		// ── Step 12: Rollback + incident ─────────────────────────────────────
		rb := e.rollback.Execute(secretName, assetID, env, owner, oldValue, opts.Actor, vResult.Error)
		_ = e.store.AppendHistory(secretName, &store.RotationResult{
			AssetID: assetID, SecretName: secretName, Success: false,
			OldVersion: meta.Version, NewVersion: meta.Version,
			Timestamp: time.Now(), Error: vResult.Error, Message: rb.Message,
		})
		return nil, fmt.Errorf("rotate: validation failed — rollback %s: %w",
			map[bool]string{true: "OK", false: "ALSO FAILED"}[rb.Success], vResult.Error)
	}

	// ── Step 8: Disable old version ──────────────────────────────────────────
	_ = e.store.DeleteOldVersion(secretName)

	// ── Step 9: Update metadata ───────────────────────────────────────────────
	updatedMeta, _ := e.store.GetMetadata(secretName)
	newVersion := meta.Version + 1
	if updatedMeta != nil {
		newVersion = updatedMeta.Version
	}

	result := &store.RotationResult{
		AssetID:    assetID,
		SecretName: secretName,
		Success:    true,
		OldVersion: meta.Version,
		NewVersion: newVersion,
		Timestamp:  time.Now(),
		Duration:   time.Since(start),
		Message:    fmt.Sprintf("rotated by %s — validation: %s", opts.Actor, vResult.Message),
	}

	// ── Step 10: Audit ───────────────────────────────────────────────────────
	e.logEvent(audit.EventRotate, assetID, secretName, env, owner, opts.Actor, opts.ApprovedBy,
		meta.Version, newVersion, "PASSED", "", true, result.Message)

	_ = e.store.AppendHistory(secretName, result)

	// ── Step 11: Notify ──────────────────────────────────────────────────────
	if e.notifier != nil {
		e.notifier.Send(notification.Event{
			Title:      "Secret rotated successfully",
			SecretName: secretName,
			AssetID:    assetID,
			Env:        env,
			Actor:      opts.Actor,
			Success:    true,
			Message:    result.Message,
		})
	}

	return result, nil
}

// BulkRotate rotates all secrets matching the given environment.
func (e *Engine) BulkRotate(env, actor string, opts Options) ([]*store.RotationResult, error) {
	secrets, err := e.store.ListSecrets()
	if err != nil {
		return nil, fmt.Errorf("bulk-rotate: list: %w", err)
	}

	var results []*store.RotationResult
	for _, m := range secrets {
		if env != "" && m.Environment != env {
			continue
		}
		opts.Actor = actor
		res, err := e.Rotate(m.AssetID, m.Name, m.Environment, m.Owner, opts)
		if err != nil {
			results = append(results, &store.RotationResult{
				AssetID: m.AssetID, SecretName: m.Name,
				Success: false, Timestamp: time.Now(), Error: err, Message: err.Error(),
			})
			continue
		}
		results = append(results, res)
	}

	e.logEvent(audit.EventBulkRotate, "*", "*", env, "", actor, "",
		0, 0, "", "", true,
		fmt.Sprintf("bulk rotate: %d secrets processed in env=%s", len(results), env))

	return results, nil
}

func (e *Engine) logEvent(
	evType audit.EventType,
	assetID, secretName, env, owner, actor, approvedBy string,
	oldVer, newVer int,
	validationStatus, rollbackStatus string,
	success bool, msg string,
) {
	if e.auditor == nil {
		return
	}
	_ = e.auditor.Log(&audit.Event{
		EventType:        evType,
		AssetID:          assetID,
		SecretName:       secretName,
		Owner:            owner,
		Actor:            actor,
		RequestedBy:      actor,
		ApprovedBy:       approvedBy,
		Environment:      env,
		Provider:         e.store.ProviderName(),
		OldVersion:       oldVer,
		NewVersion:       newVer,
		ValidationStatus: validationStatus,
		RollbackStatus:   rollbackStatus,
		Success:          success,
		Message:          msg,
	})
}
