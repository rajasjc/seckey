// Package health scores secrets as HEALTHY, WARNING, or CRITICAL.
package health

import (
	"fmt"
	"time"

	"github.com/org/seckey/internal/store"
)

// Status is the overall compliance score for a secret.
type Status string

const (
	StatusHealthy  Status = "HEALTHY"
	StatusWarning  Status = "WARNING"
	StatusCritical Status = "CRITICAL"
)

// Report is the result of a health evaluation.
type Report struct {
	SecretName      string
	AssetID         string
	Environment     string
	Owner           string
	OverallStatus   Status
	Issues          []string
	DaysUntilExpiry int
}

// Checker evaluates secret health.
type Checker struct {
	s            store.SecretStore
	WarnDays     int // days before rotation → WARNING
	CriticalDays int // days before rotation → CRITICAL
}

// New creates a Checker with sensible banking-grade thresholds.
func New(s store.SecretStore) *Checker {
	return &Checker{s: s, WarnDays: 14, CriticalDays: 7}
}

// CheckAll evaluates every secret in the store.
func (c *Checker) CheckAll() ([]*Report, error) {
	secrets, err := c.s.ListSecrets()
	if err != nil {
		return nil, fmt.Errorf("health: list failed: %w", err)
	}
	out := make([]*Report, 0, len(secrets))
	for _, m := range secrets {
		out = append(out, c.check(m))
	}
	return out, nil
}

// CheckOne evaluates a single secret by name.
func (c *Checker) CheckOne(name string) (*Report, error) {
	m, err := c.s.GetMetadata(name)
	if err != nil {
		return nil, err
	}
	return c.check(m), nil
}

// ListExpiring returns secrets whose NextRotationAt is within the next n days.
func (c *Checker) ListExpiring(days int) ([]*store.SecretMetadata, error) {
	all, err := c.s.ListSecrets()
	if err != nil {
		return nil, err
	}
	cutoff := time.Now().AddDate(0, 0, days)
	var out []*store.SecretMetadata
	for _, m := range all {
		if m.NextRotationAt.Before(cutoff) {
			out = append(out, m)
		}
	}
	return out, nil
}

func (c *Checker) check(m *store.SecretMetadata) *Report {
	r := &Report{
		SecretName:    m.Name,
		AssetID:       m.AssetID,
		Environment:   m.Environment,
		Owner:         m.Owner,
		OverallStatus: StatusHealthy,
	}
	daysLeft := int(time.Until(m.NextRotationAt).Hours() / 24)
	r.DaysUntilExpiry = daysLeft

	if m.Status == store.StatusDisabled {
		setWorse(&r.OverallStatus, StatusCritical)
		r.Issues = append(r.Issues, "secret is DISABLED")
	}
	if daysLeft < 0 {
		setWorse(&r.OverallStatus, StatusCritical)
		r.Issues = append(r.Issues, fmt.Sprintf("rotation overdue by %d days", -daysLeft))
	} else if daysLeft <= c.CriticalDays {
		setWorse(&r.OverallStatus, StatusCritical)
		r.Issues = append(r.Issues, fmt.Sprintf("rotation due in %d days (critical threshold %d)", daysLeft, c.CriticalDays))
	} else if daysLeft <= c.WarnDays {
		setWorse(&r.OverallStatus, StatusWarning)
		r.Issues = append(r.Issues, fmt.Sprintf("rotation due in %d days (warning threshold %d)", daysLeft, c.WarnDays))
	}
	if m.RotationCount == 0 {
		setWorse(&r.OverallStatus, StatusWarning)
		r.Issues = append(r.Issues, "secret has never been rotated")
	}
	if len(r.Issues) == 0 {
		r.Issues = append(r.Issues, "all checks passed")
	}
	return r
}

func setWorse(cur *Status, proposed Status) {
	order := map[Status]int{StatusHealthy: 0, StatusWarning: 1, StatusCritical: 2}
	if order[proposed] > order[*cur] {
		*cur = proposed
	}
}
