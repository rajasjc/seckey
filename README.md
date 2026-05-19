# Secret & Key Lifecycle Automation Platform
**Enterprise-grade multi-cloud secret lifecycle CLI — Golang + Cobra v1.9**

---

## Project structure

```
seckey/
├── main.go
├── go.mod
├── configs/
│   └── seckey.yaml           ← Viper config file
├── cmd/
│   ├── root.go               ← Cobra root, app context, Cobra v1.9 hooks
│   ├── rotate.go             ← onboard, create-secret, rotate, rotate-all
│   ├── admin.go              ← list-secrets, get-secret, search-secret,
│   │                            export-secrets, disable-secret, delete-secret
│   └── lifecycle.go          ← secret-health, list-expiring, secret-history,
│                                approve-rotation, gen-man
└── internal/
    ├── store/       ← SecretStore interface + all 6 provider stubs + local vault
    ├── rotation/    ← 12-step rotation orchestrator + bulk rotation
    ├── validation/  ← DB / API / TLS / health-check / key-usage validation
    ├── rollback/    ← restore previous secret + incident generation
    ├── audit/       ← immutable JSONL audit logger (all 14 event types)
    ├── policy/      ← naming standards, rotation frequency, eligibility rules
    ├── cmdb/        ← CMDB asset validation (stub — wire real API)
    ├── notification/← Slack / Teams / SIEM / stdout notifier
    ├── approval/    ← submit / approve / reject workflow
    ├── health/      ← HEALTHY / WARNING / CRITICAL compliance scoring
    └── onboarding/  ← full onboarding service (CMDB → policy → store)
```

---

## Installation

```bash
git clone https://github.com/org/seckey
cd seckey
go mod tidy
go build -o seckey .
```

---

## Quick start

```bash
# Onboard a new secret
./seckey onboard \
  --asset-id ITA-10234 \
  --secret-name payment-db-password \
  --secret-type password \
  --env prod \
  --owner security-team \
  --freq 30

# Rotate it immediately
./seckey rotate \
  --asset-id ITA-10234 \
  --secret-name payment-db-password \
  --env prod \
  --owner security-team \
  --force

# Bulk rotate all prod secrets
./seckey rotate-all --env prod --actor admin --force

# Health check
./seckey secret-health

# Secrets expiring in 7 days
./seckey list-expiring --days 7

# Export inventory
./seckey export-secrets --file inventory.csv --format csv

# Approve a pending request
./seckey approve-rotation --request-id REQ-00001 --approver ciso@bank.com
```

---

## All commands

| Command | Description |
|---|---|
| `onboard` | Register app + secret in CMDB, validate policy, create metadata |
| `create-secret` | Generate and store a new secret immediately |
| `rotate` | Full 12-step rotation (generate → store → validate → audit → notify → rollback) |
| `rotate-all` | Bulk rotation for an environment |
| `list-secrets` | Tabular / JSON inventory of all secrets |
| `get-secret` | Full metadata for one secret (--show-value for audited plaintext access) |
| `search-secret` | Filter by name, env, or owner |
| `export-secrets` | Export inventory to CSV or JSON (metadata only, no values) |
| `list-expiring` | Secrets whose rotation is due within N days |
| `secret-health` | HEALTHY / WARNING / CRITICAL compliance report |
| `approve-rotation` | Approve or reject a PENDING_APPROVAL rotation request |
| `disable-secret` | Emergency disable (blocks all future rotations) |
| `delete-secret` | Permanently delete a secret (requires --confirm) |
| `secret-history` | Version-by-version rotation audit trail |
| `gen-man` | Generate man pages (Cobra v1.9 GenManTree) |

---

## Global flags

| Flag | Default | Description |
|---|---|---|
| `--provider` | `local` | Secret store: `local\|aws\|azure\|hashicorp\|fortanix\|thales` |
| `--provider-config` | `""` | Region, vault URL, or endpoint |
| `--audit-log` | `audit.jsonl` | Append-only JSONL audit log path |
| `--output` | `table` | `table` or `json` |
| `--notify` | `stdout` | `stdout\|slack\|teams\|siem` |
| `--webhook` | `""` | Webhook URL for notifications |
| `--config` | `./seckey.yaml` | Viper config file |

---

## Cobra v1.9 features used

| Feature | Where |
|---|---|
| `PersistentPreRunE` + `cobra.EnableTraverseRunHooks` | `cmd/root.go` — audit init on every command |
| `ValidArgsFunction` shell completions | All enum flags: `--provider`, `--env`, `--output`, `--notify`, `--validation-type` |
| Dead-code elimination | Unused provider stubs are never called → linker trims them |
| Default completion command | Available even before any sub-command is registered |
| Intelligent typo suggestions | Built-in: `seckey roatte` → "Did you mean: rotate?" |
| Man-page generation | `seckey gen-man` (uncomment `doc.GenManTree` after adding import) |
| `RegisterFlagCompletionFunc` for map/enum flags | `--format`, `--secret-type` flags |

---

## Wiring a real provider (AWS example)

```go
// internal/store/store.go  →  awsStore.GetSecret
import (
    "context"
    "github.com/aws/aws-sdk-go-v2/aws"
    "github.com/aws/aws-sdk-go-v2/config"
    "github.com/aws/aws-sdk-go-v2/service/secretsmanager"
)

func (a *awsStore) GetSecret(name string) (string, error) {
    cfg, _ := config.LoadDefaultConfig(context.TODO(),
        config.WithRegion(a.region))
    client := secretsmanager.NewFromConfig(cfg)
    out, err := client.GetSecretValue(context.TODO(),
        &secretsmanager.GetSecretValueInput{SecretId: aws.String(name)})
    if err != nil {
        return "", err
    }
    return aws.ToString(out.SecretString), nil
}
```

---

## Rotation flow (12 steps)

```
1. Trigger (cron / API / EventBridge / --force)
2. Read secret metadata (asset ID, policy, version)
3. Validate eligibility (active? due? approved?)  ──── NO ──→ skip
4. Generate new secret (crypto/rand, configurable length)
5. Store new secret in vault (provider connector)
6. Update target application (DB, k8s secret, API config)
7. Validation engine (DB conn / API auth / TLS / health check)
   ├── SUCCESS → steps 8–11
   └── FAILURE → step 12 (rollback + incident)
8. Disable old secret / delete old version
9. Update rotation timestamp + version counter
10. Audit & compliance logging (immutable JSONL)
11. Send notification (Slack / Teams / SIEM / email)
12. Rollback engine — restore previous value + create incident
```
