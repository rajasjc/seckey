// Package cmdb validates IT asset numbers and ownership before any secret operation.
package cmdb

import (
	"fmt"
	"strings"
)

// Asset represents a record in the CMDB.
type Asset struct {
	AssetID       string
	AppName       string
	Owner         string
	BusinessDomain string
	Environment   string
	Approved      bool
}

// Validator checks assets against the CMDB.
type Validator struct {
	// registry is an in-memory stub; replace with a real CMDB API client.
	registry map[string]*Asset
}

// New creates a Validator pre-loaded with sample CMDB records.
func New() *Validator {
	v := &Validator{registry: make(map[string]*Asset)}
	// Seed
	for _, a := range []Asset{
		{"ITA-10234", "PaymentService", "security-team", "payments", "prod", true},
		{"ITA-10235", "APIGateway", "platform-team", "platform", "prod", true},
		{"ITA-10236", "KafkaCluster", "infra-team", "messaging", "staging", true},
		{"ITA-10237", "VaultCluster", "vault-admin", "security", "prod", true},
		{"ITA-10238", "TLSTerminator", "netops-team", "networking", "prod", true},
	} {
		a2 := a
		v.registry[a.AssetID] = &a2
	}
	return v
}

// Validate returns the CMDB asset if found and approved, or an error.
func (v *Validator) Validate(assetID, owner string) (*Asset, error) {
	if assetID == "" {
		return nil, fmt.Errorf("cmdb: asset ID is required")
	}
	a, ok := v.registry[strings.ToUpper(assetID)]
	if !ok {
		return nil, fmt.Errorf("cmdb: asset %q not registered — onboard before use", assetID)
	}
	if !a.Approved {
		return nil, fmt.Errorf("cmdb: asset %q is not approved", assetID)
	}
	if owner != "" && !strings.EqualFold(a.Owner, owner) {
		return nil, fmt.Errorf("cmdb: owner mismatch — registered: %q, provided: %q", a.Owner, owner)
	}
	return a, nil
}

// Register adds a new asset to the CMDB (stub — replace with API call).
func (v *Validator) Register(a *Asset) error {
	if a.AssetID == "" {
		return fmt.Errorf("cmdb: asset ID required")
	}
	if _, exists := v.registry[a.AssetID]; exists {
		return fmt.Errorf("cmdb: asset %q already registered", a.AssetID)
	}
	a.Approved = true
	v.registry[a.AssetID] = a
	return nil
}
