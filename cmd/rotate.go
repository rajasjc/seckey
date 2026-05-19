package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/org/seckey/internal/onboarding"
	"github.com/org/seckey/internal/rotation"
	"github.com/org/seckey/internal/store"
	"github.com/org/seckey/internal/validation"
)

// ─────────────────────────────────────────────────────────────────────────────
// onboard
// ─────────────────────────────────────────────────────────────────────────────

func newOnboardCmd() *cobra.Command {
	var (
		assetID      string
		secretName   string
		appName      string
		secretType   string
		env          string
		domain       string
		owner        string
		cloud        string
		freqDays     int
		tags         []string
		actor        string
	)

	cmd := &cobra.Command{
		Use:   "onboard",
		Short: "Register a new application and create its initial secret record",
		Long: `Onboard registers an application with the CMDB, validates policy,
and creates the initial secret metadata record.

The secret is given a placeholder value — rotate immediately after onboarding.`,
		Example: `  seckey onboard --asset-id ITA-10234 --secret-name payment-db-password \
    --secret-type password --env prod --owner security-team --freq 30
  seckey onboard --asset-id ITA-10240 --secret-name api-gateway-key \
    --secret-type api-key --env staging --owner platform-team --freq 90`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if assetID == "" || secretName == "" {
				return fmt.Errorf("--asset-id and --secret-name are required")
			}
			req := &onboarding.Request{
				AssetID:          assetID,
				AppName:          appName,
				SecretName:       secretName,
				SecretType:       store.SecretType(secretType),
				Environment:      env,
				BusinessDomain:   domain,
				Owner:            owner,
				CloudPlatform:    cloud,
				RotationFreqDays: freqDays,
				Tags:             tags,
				Actor:            actor,
			}
			meta, err := app.onboardSvc.Onboard(req)
			if err != nil {
				return err
			}
			fmt.Printf("✅ Secret %q onboarded (asset: %s, env: %s, next rotation: %s)\n",
				meta.Name, meta.AssetID, meta.Environment,
				meta.NextRotationAt.Format("2006-01-02"))
			fmt.Println("⚠  Run 'seckey rotate' to replace the placeholder value immediately.")
			return nil
		},
	}

	cmd.Flags().StringVar(&assetID, "asset-id", "", "CMDB asset ID (required)")
	cmd.Flags().StringVar(&secretName, "secret-name", "", "Secret name (required)")
	cmd.Flags().StringVar(&appName, "app-name", "", "Application name")
	cmd.Flags().StringVar(&secretType, "secret-type", "password",
		"Type: password|api-key|tls-cert|symmetric-key|oauth-token")
	cmd.Flags().StringVar(&env, "env", "prod", "Environment: prod|staging|dev")
	cmd.Flags().StringVar(&domain, "domain", "", "Business domain")
	cmd.Flags().StringVar(&owner, "owner", "", "Owner team (required by policy)")
	cmd.Flags().StringVar(&cloud, "cloud", "local", "Cloud platform")
	cmd.Flags().IntVar(&freqDays, "freq", 30, "Rotation frequency in days")
	cmd.Flags().StringSliceVar(&tags, "tags", nil, "Comma-separated tags (e.g. pci,critical)")
	cmd.Flags().StringVar(&actor, "actor", "admin", "User performing the onboarding")

	// Tab-completions for enum flags
	_ = cmd.RegisterFlagCompletionFunc("secret-type", func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return []string{"password", "api-key", "tls-cert", "symmetric-key", "oauth-token"},
			cobra.ShellCompDirectiveNoFileComp
	})
	_ = cmd.RegisterFlagCompletionFunc("env", envCompletion)

	return cmd
}

// ─────────────────────────────────────────────────────────────────────────────
// create-secret
// ─────────────────────────────────────────────────────────────────────────────

func newCreateSecretCmd() *cobra.Command {
	var (
		assetID    string
		secretName string
		env        string
		owner      string
		secretLen  int
		actor      string
	)

	cmd := &cobra.Command{
		Use:   "create-secret",
		Short: "Create and store a new secret with a generated cryptographic value",
		Example: `  seckey create-secret --asset-id ITA-10241 --secret-name service-account-token \
    --env prod --owner platform-team`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if assetID == "" || secretName == "" {
				return fmt.Errorf("--asset-id and --secret-name are required")
			}
			if secretLen == 0 {
				secretLen = 32
			}
			val, err := store.GenerateSecret(secretLen)
			if err != nil {
				return err
			}
			if err := app.store.PutSecret(secretName, val); err != nil {
				return err
			}
			if m, err := app.store.GetMetadata(secretName); err == nil {
				m.AssetID = assetID
				m.Environment = env
				m.Owner = owner
				m.NextRotationAt = time.Now().AddDate(0, 1, 0)
				_ = app.store.PutMetadata(m)
			}
			if app.auditor != nil {
				_ = logAudit("CREATE", assetID, secretName, env, owner, actor, true, "secret created with generated value")
			}
			fmt.Printf("✅ Secret %q created (asset: %s, env: %s, len: %d bytes)\n",
				secretName, assetID, env, secretLen)
			return nil
		},
	}

	cmd.Flags().StringVar(&assetID, "asset-id", "", "Asset ID (required)")
	cmd.Flags().StringVar(&secretName, "secret-name", "", "Secret name (required)")
	cmd.Flags().StringVar(&env, "env", "prod", "Environment")
	cmd.Flags().StringVar(&owner, "owner", "", "Owner team")
	cmd.Flags().IntVar(&secretLen, "secret-len", 32, "Byte length of generated secret")
	cmd.Flags().StringVar(&actor, "actor", "admin", "User performing the action")
	_ = cmd.RegisterFlagCompletionFunc("env", envCompletion)
	return cmd
}

// ─────────────────────────────────────────────────────────────────────────────
// rotate
// ─────────────────────────────────────────────────────────────────────────────

func newRotateCmd() *cobra.Command {
	var (
		assetID    string
		secretName string
		env        string
		owner      string
		actor      string
		approvedBy string
		force      bool
		dryRun     bool
		secretLen  int
		valType    string
		valEndpt   string
	)

	cmd := &cobra.Command{
		Use:   "rotate",
		Short: "Rotate a single secret through the full 12-step lifecycle",
		Long: `Executes the complete rotation flow:
  Read metadata → Validate eligibility → Generate new secret →
  Store in vault → Update application → Validation engine →
  Disable old → Update timestamp → Audit → Notify →
  Rollback + Incident (on failure)`,
		Example: `  seckey rotate --asset-id ITA-10234 --secret-name payment-db-password --env prod --owner security-team
  seckey rotate --asset-id ITA-10235 --secret-name api-gateway-key --env prod --force
  seckey rotate --asset-id ITA-10234 --secret-name payment-db-password --env prod --dry-run
  seckey rotate --asset-id ITA-10238 --secret-name tls-ingress-cert \
    --env prod --validation-type tls-cert --validation-endpoint api.bank.com:443`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if assetID == "" || secretName == "" {
				return fmt.Errorf("--asset-id and --secret-name are required")
			}
			opts := rotation.Options{
				Force:              force,
				DryRun:             dryRun,
				Actor:              actor,
				ApprovedBy:         approvedBy,
				SecretLen:          secretLen,
				ValidationType:     validation.Type(valType),
				ValidationEndpoint: valEndpt,
			}
			result, err := app.engine.Rotate(assetID, secretName, env, owner, opts)
			if err != nil {
				fmt.Fprintf(os.Stderr, "❌  Rotation FAILED: %v\n", err)
				return err
			}
			printRotationResult(result)
			return nil
		},
	}

	cmd.Flags().StringVar(&assetID, "asset-id", "", "CMDB asset ID (required)")
	cmd.Flags().StringVar(&secretName, "secret-name", "", "Secret name (required)")
	cmd.Flags().StringVar(&env, "env", "prod", "Environment")
	cmd.Flags().StringVar(&owner, "owner", "", "Owner team")
	cmd.Flags().StringVar(&actor, "actor", "admin", "User performing the rotation")
	cmd.Flags().StringVar(&approvedBy, "approved-by", "", "Approver identity")
	cmd.Flags().BoolVar(&force, "force", false, "Force rotation (bypass eligibility / disabled check)")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Simulate without making changes")
	cmd.Flags().IntVar(&secretLen, "secret-len", 32, "Byte length of the generated secret")
	cmd.Flags().StringVar(&valType, "validation-type", "none",
		"Validation: none|db-connection|api-auth|tls-cert|health-check|key-usage")
	cmd.Flags().StringVar(&valEndpt, "validation-endpoint", "",
		"Target endpoint for validation (URL or DSN)")

	_ = cmd.RegisterFlagCompletionFunc("env", envCompletion)
	_ = cmd.RegisterFlagCompletionFunc("validation-type", func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return []string{"none", "db-connection", "api-auth", "tls-cert", "health-check", "key-usage"},
			cobra.ShellCompDirectiveNoFileComp
	})
	return cmd
}

// ─────────────────────────────────────────────────────────────────────────────
// rotate-all
// ─────────────────────────────────────────────────────────────────────────────

func newRotateAllCmd() *cobra.Command {
	var (
		env    string
		actor  string
		force  bool
		dryRun bool
	)

	cmd := &cobra.Command{
		Use:   "rotate-all",
		Short: "Bulk-rotate every secret in the given environment",
		Example: `  seckey rotate-all --env prod --actor admin --force
  seckey rotate-all --env staging --dry-run`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if actor == "" {
				return fmt.Errorf("--actor is required")
			}
			fmt.Printf("⚙  Starting bulk rotation | env=%s force=%v dry-run=%v\n\n", env, force, dryRun)
			opts := rotation.Options{Force: force, DryRun: dryRun, Actor: actor}
			results, err := app.engine.BulkRotate(env, actor, opts)
			if err != nil {
				return err
			}
			printBulkResults(results)
			return nil
		},
	}

	cmd.Flags().StringVar(&env, "env", "", "Filter by environment (empty = all)")
	cmd.Flags().StringVar(&actor, "actor", "", "User performing the rotation (required)")
	cmd.Flags().BoolVar(&force, "force", false, "Force rotation for all secrets")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Simulate without changes")
	_ = cmd.RegisterFlagCompletionFunc("env", envCompletion)
	return cmd
}

// ─────────────────────────────────────────────────────────────────────────────
// Output helpers
// ─────────────────────────────────────────────────────────────────────────────

func printRotationResult(r *store.RotationResult) {
	if outputFmt == "json" {
		b, _ := json.MarshalIndent(r, "", "  ")
		fmt.Println(string(b))
		return
	}
	fmt.Println()
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
	fmt.Fprintf(w, "%-22s\t%s\n", "Asset ID:", r.AssetID)
	fmt.Fprintf(w, "%-22s\t%s\n", "Secret:", r.SecretName)
	fmt.Fprintf(w, "%-22s\tv%d → v%d\n", "Version:", r.OldVersion, r.NewVersion)
	fmt.Fprintf(w, "%-22s\t%s\n", "Timestamp:", r.Timestamp.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(w, "%-22s\t%s\n", "Duration:", r.Duration.Truncate(time.Millisecond))
	fmt.Fprintf(w, "%-22s\t%s\n", "Message:", r.Message)
	_ = w.Flush()
	fmt.Println("\n✅  Rotation completed")
}

func printBulkResults(results []*store.RotationResult) {
	if outputFmt == "json" {
		b, _ := json.MarshalIndent(results, "", "  ")
		fmt.Println(string(b))
		return
	}
	ok, fail := 0, 0
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
	fmt.Fprintln(w, "SECRET\tASSET ID\tSTATUS\tMESSAGE")
	fmt.Fprintln(w, "──────\t────────\t──────\t───────")
	for _, r := range results {
		status := "✅ OK"
		msg := r.Message
		if !r.Success {
			status = "❌ FAIL"
			if r.Error != nil {
				msg = r.Error.Error()
			}
			fail++
		} else {
			ok++
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", r.SecretName, r.AssetID, status, msg)
	}
	_ = w.Flush()
	fmt.Printf("\nTotal: %d  ✅ %d  ❌ %d\n", len(results), ok, fail)
}
