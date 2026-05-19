// Package store defines the core domain types and the SecretStore interface
// that every cloud / HSM connector must implement.
package store

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
	"time"
)

// ─────────────────────────────────────────────────────────────────────────────
// Domain types
// ─────────────────────────────────────────────────────────────────────────────

// SecretType classifies the kind of credential being managed.
type SecretType string

const (
	TypePassword   SecretType = "password"
	TypeAPIKey     SecretType = "api-key"
	TypeTLSCert    SecretType = "tls-cert"
	TypeSymmetric  SecretType = "symmetric-key"
	TypeOAuth      SecretType = "oauth-token"
)

// SecretStatus represents the lifecycle state.
type SecretStatus string

const (
	StatusActive   SecretStatus = "ACTIVE"
	StatusExpiring SecretStatus = "EXPIRING"
	StatusExpired  SecretStatus = "EXPIRED"
	StatusDisabled SecretStatus = "DISABLED"
	StatusPending  SecretStatus = "PENDING_APPROVAL"
)

// SecretMetadata is the full record stored alongside the secret value.
type SecretMetadata struct {
	AssetID         string       `json:"asset_id"`
	AppName         string       `json:"app_name"`
	Name            string       `json:"name"`
	SecretType      SecretType   `json:"secret_type"`
	Environment     string       `json:"environment"`
	BusinessDomain  string       `json:"business_domain"`
	Owner           string       `json:"owner"`
	CloudPlatform   string       `json:"cloud_platform"`
	Provider        string       `json:"provider"`
	Status          SecretStatus `json:"status"`
	Tags            []string     `json:"tags"`
	RotationFreqDays int         `json:"rotation_freq_days"`
	CreatedAt       time.Time    `json:"created_at"`
	LastRotatedAt   time.Time    `json:"last_rotated_at"`
	NextRotationAt  time.Time    `json:"next_rotation_at"`
	ExpiresAt       time.Time    `json:"expires_at"`
	RotationCount   int          `json:"rotation_count"`
	Version         int          `json:"version"`
}

// RotationResult captures the full outcome of one rotation cycle.
type RotationResult struct {
	AssetID    string        `json:"asset_id"`
	SecretName string        `json:"secret_name"`
	Success    bool          `json:"success"`
	OldVersion int           `json:"old_version"`
	NewVersion int           `json:"new_version"`
	Timestamp  time.Time     `json:"timestamp"`
	Duration   time.Duration `json:"duration_ms"`
	Error      error         `json:"-"`
	Message    string        `json:"message"`
}

// ─────────────────────────────────────────────────────────────────────────────
// SecretStore interface  (enterprise connector abstraction)
// ─────────────────────────────────────────────────────────────────────────────

// SecretStore is the single interface every provider must implement.
// Swap connectors without touching the rotation / CLI logic.
type SecretStore interface {
	// Core CRUD
	GetSecret(name string) (string, error)
	PutSecret(name, value string) error
	RotateSecret(name, newValue string) error
	DeleteOldVersion(name string) error

	// Metadata & lifecycle
	GetMetadata(name string) (*SecretMetadata, error)
	PutMetadata(meta *SecretMetadata) error
	ListSecrets() ([]*SecretMetadata, error)
	DisableSecret(name string) error
	DeleteSecret(name string) error
	GetHistory(name string) ([]*RotationResult, error)
	AppendHistory(name string, r *RotationResult) error

	// Identity
	ProviderName() string
}

// ─────────────────────────────────────────────────────────────────────────────
// Local vault  (in-memory, seeded with sample data — dev / test / demo)
// ─────────────────────────────────────────────────────────────────────────────

type localVault struct {
	secrets  map[string]string
	metadata map[string]*SecretMetadata
	history  map[string][]*RotationResult
}

// NewLocalVault returns a fully-seeded in-memory SecretStore.
func NewLocalVault() SecretStore {
	v := &localVault{
		secrets:  make(map[string]string),
		metadata: make(map[string]*SecretMetadata),
		history:  make(map[string][]*RotationResult),
	}
	v.seed()
	return v
}

func (v *localVault) seed() {
	now := time.Now()
	samples := []SecretMetadata{
		{
			AssetID: "ITA-10234", AppName: "PaymentService", Name: "payment-db-password",
			SecretType: TypePassword, Environment: "prod", BusinessDomain: "payments",
			Owner: "security-team", CloudPlatform: "aws", Provider: "local",
			Status: StatusActive, Tags: []string{"pci", "critical"},
			RotationFreqDays: 30, Version: 5, RotationCount: 5,
			CreatedAt: now.AddDate(0, -6, 0), LastRotatedAt: now.AddDate(0, -1, 0),
			NextRotationAt: now.AddDate(0, 0, 15), ExpiresAt: now.AddDate(1, 0, 0),
		},
		{
			AssetID: "ITA-10235", AppName: "APIGateway", Name: "api-gateway-key",
			SecretType: TypeAPIKey, Environment: "prod", BusinessDomain: "platform",
			Owner: "platform-team", CloudPlatform: "azure", Provider: "local",
			Status: StatusExpiring, Tags: []string{"api", "external"},
			RotationFreqDays: 90, Version: 3, RotationCount: 3,
			CreatedAt: now.AddDate(-1, 0, 0), LastRotatedAt: now.AddDate(0, -3, 0),
			NextRotationAt: now.AddDate(0, 0, 5), ExpiresAt: now.AddDate(0, 1, 0),
		},
		{
			AssetID: "ITA-10236", AppName: "KafkaCluster", Name: "kafka-sasl-secret",
			SecretType: TypePassword, Environment: "staging", BusinessDomain: "messaging",
			Owner: "infra-team", CloudPlatform: "aws", Provider: "local",
			Status: StatusExpired, Tags: []string{"kafka", "internal"},
			RotationFreqDays: 60, Version: 2, RotationCount: 2,
			CreatedAt: now.AddDate(-1, 0, 0), LastRotatedAt: now.AddDate(0, -4, 0),
			NextRotationAt: now.AddDate(0, 0, -5), ExpiresAt: now.AddDate(0, -1, 0),
		},
		{
			AssetID: "ITA-10237", AppName: "VaultCluster", Name: "vault-unseal-key",
			SecretType: TypeSymmetric, Environment: "prod", BusinessDomain: "security",
			Owner: "vault-admin", CloudPlatform: "hashicorp", Provider: "local",
			Status: StatusDisabled, Tags: []string{"hsm", "critical"},
			RotationFreqDays: 180, Version: 1, RotationCount: 1,
			CreatedAt: now.AddDate(-2, 0, 0), LastRotatedAt: now.AddDate(-1, 0, 0),
			NextRotationAt: now.AddDate(0, 0, -90), ExpiresAt: now.AddDate(0, 6, 0),
		},
		{
			AssetID: "ITA-10238", AppName: "TLSTerminator", Name: "tls-ingress-cert",
			SecretType: TypeTLSCert, Environment: "prod", BusinessDomain: "networking",
			Owner: "netops-team", CloudPlatform: "azure", Provider: "local",
			Status: StatusActive, Tags: []string{"tls", "external"},
			RotationFreqDays: 365, Version: 2, RotationCount: 2,
			CreatedAt: now.AddDate(-1, 0, 0), LastRotatedAt: now.AddDate(-6, 0, 0),
			NextRotationAt: now.AddDate(0, 6, 0), ExpiresAt: now.AddDate(1, 0, 0),
		},
	}
	for i := range samples {
		m := samples[i]
		v.metadata[m.Name] = &m
		v.secrets[m.Name] = "secret-value-" + m.Name
	}
}

func (v *localVault) ProviderName() string { return "local-vault" }

func (v *localVault) GetSecret(name string) (string, error) {
	val, ok := v.secrets[name]
	if !ok {
		return "", fmt.Errorf("secret %q not found", name)
	}
	return val, nil
}

func (v *localVault) PutSecret(name, value string) error {
	v.secrets[name] = value
	if _, ok := v.metadata[name]; !ok {
		v.metadata[name] = &SecretMetadata{
			Name: name, Status: StatusActive, Provider: "local",
			CreatedAt: time.Now(), Version: 1,
		}
	}
	return nil
}

func (v *localVault) RotateSecret(name, newValue string) error {
	if _, ok := v.secrets[name]; !ok {
		return fmt.Errorf("secret %q not found — cannot rotate", name)
	}
	v.secrets[name] = newValue
	if m, ok := v.metadata[name]; ok {
		m.Version++
		m.RotationCount++
		m.LastRotatedAt = time.Now()
		m.NextRotationAt = time.Now().AddDate(0, 0, m.RotationFreqDays)
		m.Status = StatusActive
	}
	return nil
}

func (v *localVault) DeleteOldVersion(name string) error { return nil }

func (v *localVault) GetMetadata(name string) (*SecretMetadata, error) {
	m, ok := v.metadata[name]
	if !ok {
		return nil, fmt.Errorf("metadata for %q not found", name)
	}
	return m, nil
}

func (v *localVault) PutMetadata(meta *SecretMetadata) error {
	v.metadata[meta.Name] = meta
	return nil
}

func (v *localVault) ListSecrets() ([]*SecretMetadata, error) {
	list := make([]*SecretMetadata, 0, len(v.metadata))
	for _, m := range v.metadata {
		list = append(list, m)
	}
	return list, nil
}

func (v *localVault) DisableSecret(name string) error {
	m, ok := v.metadata[name]
	if !ok {
		return fmt.Errorf("secret %q not found", name)
	}
	m.Status = StatusDisabled
	return nil
}

func (v *localVault) DeleteSecret(name string) error {
	if _, ok := v.secrets[name]; !ok {
		return fmt.Errorf("secret %q not found", name)
	}
	delete(v.secrets, name)
	delete(v.metadata, name)
	delete(v.history, name)
	return nil
}

func (v *localVault) GetHistory(name string) ([]*RotationResult, error) {
	return v.history[name], nil
}

func (v *localVault) AppendHistory(name string, r *RotationResult) error {
	v.history[name] = append(v.history[name], r)
	return nil
}

// ─────────────────────────────────────────────────────────────────────────────
// AWS Secrets Manager stub
// ─────────────────────────────────────────────────────────────────────────────

type awsStore struct{ region string }

// NewAWSStore returns a stub AWS connector.
// Replace each method body with aws-sdk-go-v2/service/secretsmanager calls.
func NewAWSStore(region string) SecretStore { return &awsStore{region: region} }
func (a *awsStore) ProviderName() string    { return "aws-secrets-manager" }
func (a *awsStore) GetSecret(name string) (string, error) {
	return "", stub("AWS", "GetSecret")
}
func (a *awsStore) PutSecret(name, value string) error        { return stub("AWS", "PutSecret") }
func (a *awsStore) RotateSecret(name, v string) error         { return stub("AWS", "RotateSecret") }
func (a *awsStore) DeleteOldVersion(name string) error        { return stub("AWS", "DeleteOldVersion") }
func (a *awsStore) GetMetadata(name string) (*SecretMetadata, error) {
	return nil, stub("AWS", "GetMetadata")
}
func (a *awsStore) PutMetadata(m *SecretMetadata) error { return stub("AWS", "PutMetadata") }
func (a *awsStore) ListSecrets() ([]*SecretMetadata, error) {
	return nil, stub("AWS", "ListSecrets")
}
func (a *awsStore) DisableSecret(name string) error { return stub("AWS", "DisableSecret") }
func (a *awsStore) DeleteSecret(name string) error  { return stub("AWS", "DeleteSecret") }
func (a *awsStore) GetHistory(name string) ([]*RotationResult, error) {
	return nil, stub("AWS", "GetHistory")
}
func (a *awsStore) AppendHistory(name string, r *RotationResult) error {
	return stub("AWS", "AppendHistory")
}

// ─────────────────────────────────────────────────────────────────────────────
// Azure Key Vault stub
// ─────────────────────────────────────────────────────────────────────────────

type azureStore struct{ vaultURL string }

// NewAzureStore returns a stub Azure Key Vault connector.
// Replace method bodies with azure-sdk-for-go/sdk/keyvault/azsecrets calls.
func NewAzureStore(vaultURL string) SecretStore { return &azureStore{vaultURL: vaultURL} }
func (a *azureStore) ProviderName() string      { return "azure-key-vault" }
func (a *azureStore) GetSecret(name string) (string, error) {
	return "", stub("Azure", "GetSecret")
}
func (a *azureStore) PutSecret(name, value string) error { return stub("Azure", "PutSecret") }
func (a *azureStore) RotateSecret(name, v string) error  { return stub("Azure", "RotateSecret") }
func (a *azureStore) DeleteOldVersion(name string) error { return stub("Azure", "DeleteOldVersion") }
func (a *azureStore) GetMetadata(name string) (*SecretMetadata, error) {
	return nil, stub("Azure", "GetMetadata")
}
func (a *azureStore) PutMetadata(m *SecretMetadata) error { return stub("Azure", "PutMetadata") }
func (a *azureStore) ListSecrets() ([]*SecretMetadata, error) {
	return nil, stub("Azure", "ListSecrets")
}
func (a *azureStore) DisableSecret(name string) error { return stub("Azure", "DisableSecret") }
func (a *azureStore) DeleteSecret(name string) error  { return stub("Azure", "DeleteSecret") }
func (a *azureStore) GetHistory(name string) ([]*RotationResult, error) {
	return nil, stub("Azure", "GetHistory")
}
func (a *azureStore) AppendHistory(name string, r *RotationResult) error {
	return stub("Azure", "AppendHistory")
}

// ─────────────────────────────────────────────────────────────────────────────
// HashiCorp Vault stub
// ─────────────────────────────────────────────────────────────────────────────

type hashiStore struct{ address string }

// NewHashiCorpStore returns a stub HashiCorp Vault connector.
// Replace method bodies with github.com/hashicorp/vault/api calls.
func NewHashiCorpStore(address string) SecretStore { return &hashiStore{address: address} }
func (h *hashiStore) ProviderName() string         { return "hashicorp-vault" }
func (h *hashiStore) GetSecret(name string) (string, error) {
	return "", stub("HashiCorp", "GetSecret")
}
func (h *hashiStore) PutSecret(name, value string) error { return stub("HashiCorp", "PutSecret") }
func (h *hashiStore) RotateSecret(name, v string) error  { return stub("HashiCorp", "RotateSecret") }
func (h *hashiStore) DeleteOldVersion(name string) error {
	return stub("HashiCorp", "DeleteOldVersion")
}
func (h *hashiStore) GetMetadata(name string) (*SecretMetadata, error) {
	return nil, stub("HashiCorp", "GetMetadata")
}
func (h *hashiStore) PutMetadata(m *SecretMetadata) error { return stub("HashiCorp", "PutMetadata") }
func (h *hashiStore) ListSecrets() ([]*SecretMetadata, error) {
	return nil, stub("HashiCorp", "ListSecrets")
}
func (h *hashiStore) DisableSecret(name string) error { return stub("HashiCorp", "DisableSecret") }
func (h *hashiStore) DeleteSecret(name string) error  { return stub("HashiCorp", "DeleteSecret") }
func (h *hashiStore) GetHistory(name string) ([]*RotationResult, error) {
	return nil, stub("HashiCorp", "GetHistory")
}
func (h *hashiStore) AppendHistory(name string, r *RotationResult) error {
	return stub("HashiCorp", "AppendHistory")
}

// ─────────────────────────────────────────────────────────────────────────────
// Fortanix DSM stub
// ─────────────────────────────────────────────────────────────────────────────

type fortanixStore struct{ endpoint string }

// NewFortanixStore returns a stub Fortanix DSM connector (HSM).
func NewFortanixStore(endpoint string) SecretStore { return &fortanixStore{endpoint: endpoint} }
func (f *fortanixStore) ProviderName() string      { return "fortanix-dsm" }
func (f *fortanixStore) GetSecret(name string) (string, error) {
	return "", stub("Fortanix", "GetSecret")
}
func (f *fortanixStore) PutSecret(name, v string) error   { return stub("Fortanix", "PutSecret") }
func (f *fortanixStore) RotateSecret(name, v string) error { return stub("Fortanix", "RotateSecret") }
func (f *fortanixStore) DeleteOldVersion(name string) error {
	return stub("Fortanix", "DeleteOldVersion")
}
func (f *fortanixStore) GetMetadata(name string) (*SecretMetadata, error) {
	return nil, stub("Fortanix", "GetMetadata")
}
func (f *fortanixStore) PutMetadata(m *SecretMetadata) error { return stub("Fortanix", "PutMetadata") }
func (f *fortanixStore) ListSecrets() ([]*SecretMetadata, error) {
	return nil, stub("Fortanix", "ListSecrets")
}
func (f *fortanixStore) DisableSecret(name string) error { return stub("Fortanix", "DisableSecret") }
func (f *fortanixStore) DeleteSecret(name string) error  { return stub("Fortanix", "DeleteSecret") }
func (f *fortanixStore) GetHistory(name string) ([]*RotationResult, error) {
	return nil, stub("Fortanix", "GetHistory")
}
func (f *fortanixStore) AppendHistory(name string, r *RotationResult) error {
	return stub("Fortanix", "AppendHistory")
}

// ─────────────────────────────────────────────────────────────────────────────
// Thales CipherTrust stub
// ─────────────────────────────────────────────────────────────────────────────

type thalesStore struct{ endpoint string }

// NewThalesStore returns a stub Thales CipherTrust connector (HSM).
func NewThalesStore(endpoint string) SecretStore { return &thalesStore{endpoint: endpoint} }
func (t *thalesStore) ProviderName() string      { return "thales-ciphertrust" }
func (t *thalesStore) GetSecret(name string) (string, error) {
	return "", stub("Thales", "GetSecret")
}
func (t *thalesStore) PutSecret(name, v string) error    { return stub("Thales", "PutSecret") }
func (t *thalesStore) RotateSecret(name, v string) error { return stub("Thales", "RotateSecret") }
func (t *thalesStore) DeleteOldVersion(name string) error {
	return stub("Thales", "DeleteOldVersion")
}
func (t *thalesStore) GetMetadata(name string) (*SecretMetadata, error) {
	return nil, stub("Thales", "GetMetadata")
}
func (t *thalesStore) PutMetadata(m *SecretMetadata) error { return stub("Thales", "PutMetadata") }
func (t *thalesStore) ListSecrets() ([]*SecretMetadata, error) {
	return nil, stub("Thales", "ListSecrets")
}
func (t *thalesStore) DisableSecret(name string) error { return stub("Thales", "DisableSecret") }
func (t *thalesStore) DeleteSecret(name string) error  { return stub("Thales", "DeleteSecret") }
func (t *thalesStore) GetHistory(name string) ([]*RotationResult, error) {
	return nil, stub("Thales", "GetHistory")
}
func (t *thalesStore) AppendHistory(name string, r *RotationResult) error {
	return stub("Thales", "AppendHistory")
}

// ─────────────────────────────────────────────────────────────────────────────
// Factory
// ─────────────────────────────────────────────────────────────────────────────

// NewStore returns the correct SecretStore for the given provider tag.
func NewStore(provider, config string) (SecretStore, error) {
	switch strings.ToLower(provider) {
	case "local", "":
		return NewLocalVault(), nil
	case "aws":
		if config == "" {
			config = "ap-southeast-1"
		}
		return NewAWSStore(config), nil
	case "azure":
		return NewAzureStore(config), nil
	case "hashicorp", "vault":
		return NewHashiCorpStore(config), nil
	case "fortanix":
		return NewFortanixStore(config), nil
	case "thales":
		return NewThalesStore(config), nil
	default:
		return nil, fmt.Errorf("unknown provider %q — valid: local, aws, azure, hashicorp, fortanix, thales", provider)
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

// GenerateSecret creates a cryptographically secure random secret of the
// requested byte length, returned as a URL-safe base64 string.
func GenerateSecret(byteLen int) (string, error) {
	b := make([]byte, byteLen)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("crypto/rand failed: %w", err)
	}
	return base64.URLEncoding.EncodeToString(b)[:byteLen], nil
}

func stub(provider, method string) error {
	return fmt.Errorf("[%s] %s: stub — wire the real SDK here", provider, method)
}
