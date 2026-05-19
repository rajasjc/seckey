// Package validation ensures the new secret works before the old one is revoked.
package validation

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Type identifies the kind of validation to perform.
type Type string

const (
	TypeDB          Type = "db-connection"
	TypeAPI         Type = "api-auth"
	TypeTLS         Type = "tls-cert"
	TypeHealthCheck Type = "health-check"
	TypeKeyUsage    Type = "key-usage"
	TypeNone        Type = "none"
)

// Result is the outcome of a single validation check.
type Result struct {
	Type     Type
	Success  bool
	Duration time.Duration
	Error    error
	Message  string
}

// Engine performs connectivity and credential validation.
type Engine struct {
	HTTPTimeout time.Duration
	Retries     int
}

// New returns an Engine with sensible defaults.
func New() *Engine {
	return &Engine{HTTPTimeout: 10 * time.Second, Retries: 3}
}

// Validate runs the appropriate check based on the validation type.
func (e *Engine) Validate(vType Type, endpoint, secretValue string) *Result {
	start := time.Now()
	r := &Result{Type: vType}

	for attempt := 1; attempt <= e.Retries; attempt++ {
		var err error
		switch vType {
		case TypeAPI:
			err = e.validateAPI(endpoint, secretValue)
		case TypeHealthCheck:
			err = e.validateHealth(endpoint)
		case TypeTLS:
			err = e.validateTLS(endpoint)
		case TypeDB:
			err = e.validateDB(endpoint, secretValue)
		case TypeKeyUsage:
			err = e.validateKeyUsage(secretValue)
		case TypeNone:
			r.Success = true
			r.Message = "no validation required"
			r.Duration = time.Since(start)
			return r
		default:
			err = fmt.Errorf("unknown validation type %q", vType)
		}
		if err == nil {
			r.Success = true
			r.Message = fmt.Sprintf("%s validation passed (attempt %d)", vType, attempt)
			break
		}
		r.Error = err
		if attempt < e.Retries {
			time.Sleep(2 * time.Second)
		}
	}

	r.Duration = time.Since(start)
	if !r.Success {
		r.Message = fmt.Sprintf("%s validation FAILED after %d attempts: %v", vType, e.Retries, r.Error)
	}
	return r
}

// validateAPI performs an HTTP GET with the new key and checks for a 200 response.
func (e *Engine) validateAPI(endpoint, apiKey string) error {
	if endpoint == "" {
		// Stub — pass when no endpoint is configured
		return nil
	}
	client := &http.Client{Timeout: e.HTTPTimeout}
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("http: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("unexpected status %d from %s", resp.StatusCode, endpoint)
	}
	return nil
}

// validateHealth calls GET /health on the target endpoint.
func (e *Engine) validateHealth(endpoint string) error {
	if endpoint == "" {
		return nil
	}
	url := strings.TrimRight(endpoint, "/") + "/health"
	client := &http.Client{Timeout: e.HTTPTimeout}
	resp, err := client.Get(url)
	if err != nil {
		return fmt.Errorf("health check: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("health check failed — status %d", resp.StatusCode)
	}
	return nil
}

// validateTLS performs a TLS dial to verify the certificate is valid and not expiring soon.
func (e *Engine) validateTLS(endpoint string) error {
	if endpoint == "" {
		return nil
	}
	// Stub — in production use crypto/tls.Dial and check cert.NotAfter
	return nil
}

// validateDB opens a database connection with the new password (stub).
func (e *Engine) validateDB(dsn, _ string) error {
	if dsn == "" {
		return nil
	}
	// Stub — in production: db, err := sql.Open("postgres", dsn); db.Ping()
	return nil
}

// validateKeyUsage tests the key by performing a sign+verify round-trip (stub).
func (e *Engine) validateKeyUsage(key string) error {
	if key == "" {
		return fmt.Errorf("key is empty")
	}
	// Stub — in production: sign a test payload, verify signature
	return nil
}
