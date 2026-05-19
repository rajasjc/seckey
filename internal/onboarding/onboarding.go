// Package onboarding registers applications and creates their initial secret records.
package onboarding

import (
	"fmt"
	"time"

	"github.com/org/seckey/internal/audit"
	"github.com/org/seckey/internal/cmdb"
	"github.com/org/seckey/internal/policy"
	"github.com/org/seckey/internal/store"
)

// Request holds all the information needed to onboard a new secret.
type Request struct {
	AssetID         string
	AppName         string
	SecretName      string
	SecretType      store.SecretType
	Environment     string
	BusinessDomain  string
	Owner           string
	CloudPlatform   string
	RotationFreqDays int
	Tags            []string
	Actor           string
}

// Service orchestrates onboarding: CMDB check → policy validation → store.
type Service struct {
	store   store.SecretStore
	cmdb    *cmdb.Validator
	policy  *policy.Engine
	auditor *audit.Logger
}

// New creates an onboarding Service.
func New(s store.SecretStore, c *cmdb.Validator, p *policy.Engine, l *audit.Logger) *Service {
	return &Service{store: s, cmdb: c, policy: p, auditor: l}
}

// Onboard validates and registers a new secret.
func (svc *Service) Onboard(req *Request) (*store.SecretMetadata, error) {
	// 1. CMDB validation
	asset, err := svc.cmdb.Validate(req.AssetID, req.Owner)
	if err != nil {
		return nil, fmt.Errorf("onboard: cmdb: %w", err)
	}

	// 2. Policy validation
	meta := &store.SecretMetadata{
		AssetID:         req.AssetID,
		AppName:         asset.AppName,
		Name:            req.SecretName,
		SecretType:      req.SecretType,
		Environment:     req.Environment,
		BusinessDomain:  req.BusinessDomain,
		Owner:           req.Owner,
		CloudPlatform:   req.CloudPlatform,
		Provider:        "local",
		Tags:            req.Tags,
		RotationFreqDays: req.RotationFreqDays,
		Status:          store.StatusActive,
		Version:         1,
		CreatedAt:       time.Now(),
		LastRotatedAt:   time.Time{},
		NextRotationAt:  svc.policy.NextRotationDate(req.RotationFreqDays),
		ExpiresAt:       time.Now().AddDate(1, 0, 0),
	}
	if err := svc.policy.ValidateMetadata(meta); err != nil {
		return nil, fmt.Errorf("onboard: policy: %w", err)
	}

	// 3. Store metadata (initial placeholder value — rotate immediately after)
	if err := svc.store.PutSecret(req.SecretName, "PLACEHOLDER_ROTATE_IMMEDIATELY"); err != nil {
		return nil, fmt.Errorf("onboard: store: %w", err)
	}
	if err := svc.store.PutMetadata(meta); err != nil {
		return nil, fmt.Errorf("onboard: metadata: %w", err)
	}

	// 4. Audit
	if svc.auditor != nil {
		_ = svc.auditor.Log(&audit.Event{
			EventType:   audit.EventOnboard,
			AssetID:     req.AssetID,
			SecretName:  req.SecretName,
			Owner:       req.Owner,
			Actor:       req.Actor,
			RequestedBy: req.Actor,
			Environment: req.Environment,
			Provider:    "local",
			Success:     true,
			Message:     fmt.Sprintf("onboarded: app=%s type=%s freq=%dd", asset.AppName, req.SecretType, req.RotationFreqDays),
		})
	}

	return meta, nil
}
