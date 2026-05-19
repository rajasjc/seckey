// Package policy enforces rotation policies, naming standards, and secret strength rules.
package policy

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/org/seckey/internal/store"
)

var namePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9\-]{2,62}[a-z0-9]$`)

// Engine validates secrets against enterprise policy.
type Engine struct {
	MinSecretLength   int
	MaxRotationDays   int
	RequiredTagsEnv   map[string][]string // env → required tags
}

// DefaultEngine returns an Engine with sensible banking-grade defaults.
func DefaultEngine() *Engine {
	return &Engine{
		MinSecretLength: 24,
		MaxRotationDays: 180,
		RequiredTagsEnv: map[string][]string{
			"prod": {"pci", "critical", "tls", "api", "hsm", "kafka"},
		},
	}
}

// ValidateName checks the secret name against naming standards.
func (e *Engine) ValidateName(name string) error {
	if !namePattern.MatchString(name) {
		return fmt.Errorf("policy: name %q must be lowercase alphanumeric with hyphens (3–64 chars)", name)
	}
	return nil
}

// ValidateRotationFreq checks the requested rotation period.
func (e *Engine) ValidateRotationFreq(days int) error {
	if days <= 0 {
		return fmt.Errorf("policy: rotation frequency must be positive, got %d", days)
	}
	if days > e.MaxRotationDays {
		return fmt.Errorf("policy: rotation frequency %d days exceeds max allowed %d", days, e.MaxRotationDays)
	}
	return nil
}

// ValidateMetadata checks a fully-populated SecretMetadata against all policies.
func (e *Engine) ValidateMetadata(m *store.SecretMetadata) error {
	if err := e.ValidateName(m.Name); err != nil {
		return err
	}
	if err := e.ValidateRotationFreq(m.RotationFreqDays); err != nil {
		return err
	}
	if m.Owner == "" {
		return fmt.Errorf("policy: owner is required")
	}
	if m.AssetID == "" {
		return fmt.Errorf("policy: asset ID is required")
	}
	return nil
}

// ValidateEligibility checks whether a secret is eligible for rotation right now.
func (e *Engine) ValidateEligibility(m *store.SecretMetadata, force bool) error {
	if m.Status == store.StatusDisabled && !force {
		return fmt.Errorf("policy: secret %q is DISABLED — use --force to override", m.Name)
	}
	if m.Status == store.StatusPending && !force {
		return fmt.Errorf("policy: secret %q is PENDING_APPROVAL — approve first or use --force", m.Name)
	}
	if !force && time.Now().Before(m.NextRotationAt) {
		return fmt.Errorf(
			"policy: %q is not yet due (next: %s) — use --force for early rotation",
			m.Name, m.NextRotationAt.Format("2006-01-02"),
		)
	}
	return nil
}

// ApplyNamingStandard returns the canonical form of a secret name.
func (e *Engine) ApplyNamingStandard(appName, secretType, env string) string {
	return strings.ToLower(fmt.Sprintf("%s-%s-%s", appName, secretType, env))
}

// NextRotationDate computes the next rotation deadline from now.
func (e *Engine) NextRotationDate(freqDays int) time.Time {
	return time.Now().AddDate(0, 0, freqDays)
}
