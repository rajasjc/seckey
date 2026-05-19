package cmd

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/org/seckey/internal/audit"
	"github.com/org/seckey/internal/store"
)

// ─────────────────────────────────────────────────────────────────────────────
// list-secrets
// ─────────────────────────────────────────────────────────────────────────────

func newListSecretsCmd() *cobra.Command {
	var actor string
	cmd := &cobra.Command{
		Use:     "list-secrets",
		Short:   "List all managed secrets",
		Example: `  seckey list-secrets --actor admin`,
		RunE: func(cmd *cobra.Command, args []string) error {
			secrets, err := app.store.ListSecrets()
			if err != nil {
				return err
			}
			printSecretTable(secrets)
			_ = logAudit("LIST", "*", "*", "", "", actor, true, fmt.Sprintf("listed %d secrets", len(secrets)))
			return nil
		},
	}
	cmd.Flags().StringVar(&actor, "actor", "admin", "User requesting the list (audit)")
	return cmd
}

// ─────────────────────────────────────────────────────────────────────────────
// get-secret
// ─────────────────────────────────────────────────────────────────────────────

func newGetSecretCmd() *cobra.Command {
	var (
		secretName string
		showValue  bool
		actor      string
	)

	cmd := &cobra.Command{
		Use:     "get-secret",
		Short:   "Get metadata for a specific secret",
		Example: `  seckey get-secret --secret-name payment-db-password --actor admin`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if secretName == "" {
				return fmt.Errorf("--secret-name is required")
			}
			meta, err := app.store.GetMetadata(secretName)
			if err != nil {
				return err
			}
			if outputFmt == "json" {
				b, _ := json.MarshalIndent(meta, "", "  ")
				fmt.Println(string(b))
			} else {
				printMetaDetail(meta)
			}
			if showValue {
				val, err := app.store.GetSecret(secretName)
				if err != nil {
					return err
				}
				fmt.Printf("\n⚠  Secret value (AUDIT LOGGED): %s\n", val)
				_ = logAudit(string(audit.EventGetValue), meta.AssetID, secretName,
					meta.Environment, meta.Owner, actor, true, "plaintext value accessed")
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&secretName, "secret-name", "", "Secret name (required)")
	cmd.Flags().StringVar(&actor, "actor", "admin", "User requesting the metadata")
	cmd.Flags().BoolVar(&showValue, "show-value", false,
		"⚠  Print the actual secret value (written to audit log)")
	return cmd
}

// ─────────────────────────────────────────────────────────────────────────────
// search-secret
// ─────────────────────────────────────────────────────────────────────────────

func newSearchSecretCmd() *cobra.Command {
	var (
		query string
		env   string
		owner string
	)

	cmd := &cobra.Command{
		Use:     "search-secret",
		Short:   "Search secrets by name, environment, or owner",
		Example: `  seckey search-secret --query payment --env prod`,
		RunE: func(cmd *cobra.Command, args []string) error {
			all, err := app.store.ListSecrets()
			if err != nil {
				return err
			}
			var matched []*store.SecretMetadata
			for _, m := range all {
				if query != "" && !strings.Contains(m.Name, query) && !strings.Contains(m.AssetID, query) {
					continue
				}
				if env != "" && m.Environment != env {
					continue
				}
				if owner != "" && !strings.EqualFold(m.Owner, owner) {
					continue
				}
				matched = append(matched, m)
			}
			fmt.Printf("Found %d result(s) for query=%q env=%q owner=%q\n\n", len(matched), query, env, owner)
			printSecretTable(matched)
			return nil
		},
	}

	cmd.Flags().StringVar(&query, "query", "", "Substring to match in name or asset ID")
	cmd.Flags().StringVar(&env, "env", "", "Filter by environment")
	cmd.Flags().StringVar(&owner, "owner", "", "Filter by owner team")
	_ = cmd.RegisterFlagCompletionFunc("env", envCompletion)
	return cmd
}

// ─────────────────────────────────────────────────────────────────────────────
// export-secrets
// ─────────────────────────────────────────────────────────────────────────────

func newExportSecretsCmd() *cobra.Command {
	var (
		actor      string
		outputFile string
		format     string
	)

	cmd := &cobra.Command{
		Use:   "export-secrets",
		Short: "Export secret inventory (metadata only — no plaintext values)",
		Example: `  seckey export-secrets --actor admin --file inventory.csv --format csv
  seckey export-secrets --actor admin --file inventory.json --format json`,
		RunE: func(cmd *cobra.Command, args []string) error {
			secrets, err := app.store.ListSecrets()
			if err != nil {
				return err
			}
			f, err := os.Create(outputFile)
			if err != nil {
				return fmt.Errorf("export: create file: %w", err)
			}
			defer f.Close()

			switch strings.ToLower(format) {
			case "csv":
				w := csv.NewWriter(f)
				_ = w.Write([]string{
					"AssetID", "AppName", "Name", "Type", "Environment", "Owner",
					"Provider", "Status", "Version", "RotationCount",
					"LastRotatedAt", "NextRotationAt", "ExpiresAt", "Tags",
				})
				for _, m := range secrets {
					_ = w.Write([]string{
						m.AssetID, m.AppName, m.Name, string(m.SecretType),
						m.Environment, m.Owner, m.Provider, string(m.Status),
						fmt.Sprint(m.Version), fmt.Sprint(m.RotationCount),
						m.LastRotatedAt.Format(time.RFC3339),
						m.NextRotationAt.Format(time.RFC3339),
						m.ExpiresAt.Format(time.RFC3339),
						strings.Join(m.Tags, "|"),
					})
				}
				w.Flush()
			case "json":
				b, _ := json.MarshalIndent(secrets, "", "  ")
				_, _ = f.Write(b)
			default:
				return fmt.Errorf("unsupported format %q — use csv or json", format)
			}

			_ = logAudit(string(audit.EventExport), "*", "*", "", "", actor, true,
				fmt.Sprintf("exported %d secrets to %s (%s)", len(secrets), outputFile, format))
			fmt.Printf("✅  Exported %d secrets → %s\n", len(secrets), outputFile)
			return nil
		},
	}

	cmd.Flags().StringVar(&actor, "actor", "admin", "User performing the export (audit)")
	cmd.Flags().StringVar(&outputFile, "file", "secret-inventory.csv", "Output file path")
	cmd.Flags().StringVar(&format, "format", "csv", "Output format: csv|json")
	_ = cmd.RegisterFlagCompletionFunc("format", func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return []string{"csv", "json"}, cobra.ShellCompDirectiveNoFileComp
	})
	return cmd
}

// ─────────────────────────────────────────────────────────────────────────────
// disable-secret
// ─────────────────────────────────────────────────────────────────────────────

func newDisableSecretCmd() *cobra.Command {
	var (
		secretName string
		actor      string
	)

	cmd := &cobra.Command{
		Use:     "disable-secret",
		Short:   "Disable a secret — marks it DISABLED and blocks future rotation",
		Example: `  seckey disable-secret --secret-name vault-unseal-key --actor admin`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if secretName == "" {
				return fmt.Errorf("--secret-name is required")
			}
			if err := app.store.DisableSecret(secretName); err != nil {
				return err
			}
			_ = logAudit(string(audit.EventDisable), "", secretName, "", "", actor, true,
				"secret disabled by admin")
			fmt.Printf("🚫  Secret %q is now DISABLED\n", secretName)
			return nil
		},
	}

	cmd.Flags().StringVar(&secretName, "secret-name", "", "Secret to disable (required)")
	cmd.Flags().StringVar(&actor, "actor", "admin", "User performing the action (audit)")
	return cmd
}

// ─────────────────────────────────────────────────────────────────────────────
// delete-secret
// ─────────────────────────────────────────────────────────────────────────────

func newDeleteSecretCmd() *cobra.Command {
	var (
		secretName string
		actor      string
		confirm    bool
	)

	cmd := &cobra.Command{
		Use:     "delete-secret",
		Short:   "Permanently delete a secret",
		Example: `  seckey delete-secret --secret-name old-api-key --actor admin --confirm`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if secretName == "" {
				return fmt.Errorf("--secret-name is required")
			}
			if !confirm {
				return fmt.Errorf("⚠  Deletion is irreversible — add --confirm to proceed")
			}
			if err := app.store.DeleteSecret(secretName); err != nil {
				return err
			}
			_ = logAudit(string(audit.EventDelete), "", secretName, "", "", actor, true,
				"secret permanently deleted")
			fmt.Printf("🗑  Secret %q permanently deleted\n", secretName)
			return nil
		},
	}

	cmd.Flags().StringVar(&secretName, "secret-name", "", "Secret to delete (required)")
	cmd.Flags().StringVar(&actor, "actor", "admin", "User performing the action (audit)")
	cmd.Flags().BoolVar(&confirm, "confirm", false, "Confirm permanent deletion (required)")
	return cmd
}

// ─────────────────────────────────────────────────────────────────────────────
// Shared table rendering helpers
// ─────────────────────────────────────────────────────────────────────────────

func printSecretTable(secrets []*store.SecretMetadata) {
	if outputFmt == "json" {
		b, _ := json.MarshalIndent(secrets, "", "  ")
		fmt.Println(string(b))
		return
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
	fmt.Fprintln(w, "ASSET ID\tNAME\tTYPE\tENV\tOWNER\tSTATUS\tNEXT ROTATION\tVER")
	fmt.Fprintln(w, "────────\t────\t────\t───\t─────\t──────\t─────────────\t───")
	for _, m := range secrets {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\tv%d\n",
			m.AssetID, m.Name, m.SecretType, m.Environment, m.Owner,
			statusIcon(m.Status),
			m.NextRotationAt.Format("2006-01-02"),
			m.Version,
		)
	}
	_ = w.Flush()
	fmt.Printf("\nTotal: %d secret(s)\n", len(secrets))
}

func printMetaDetail(m *store.SecretMetadata) {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
	fmt.Fprintf(w, "%-24s\t%s\n", "Asset ID:", m.AssetID)
	fmt.Fprintf(w, "%-24s\t%s\n", "App name:", m.AppName)
	fmt.Fprintf(w, "%-24s\t%s\n", "Secret name:", m.Name)
	fmt.Fprintf(w, "%-24s\t%s\n", "Type:", m.SecretType)
	fmt.Fprintf(w, "%-24s\t%s\n", "Environment:", m.Environment)
	fmt.Fprintf(w, "%-24s\t%s\n", "Business domain:", m.BusinessDomain)
	fmt.Fprintf(w, "%-24s\t%s\n", "Owner:", m.Owner)
	fmt.Fprintf(w, "%-24s\t%s\n", "Provider:", m.Provider)
	fmt.Fprintf(w, "%-24s\t%s\n", "Status:", statusIcon(m.Status))
	fmt.Fprintf(w, "%-24s\tv%d\n", "Version:", m.Version)
	fmt.Fprintf(w, "%-24s\t%d\n", "Rotation count:", m.RotationCount)
	fmt.Fprintf(w, "%-24s\t%d days\n", "Rotation frequency:", m.RotationFreqDays)
	fmt.Fprintf(w, "%-24s\t%s\n", "Created at:", m.CreatedAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(w, "%-24s\t%s\n", "Last rotated:", m.LastRotatedAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(w, "%-24s\t%s\n", "Next rotation:", m.NextRotationAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(w, "%-24s\t%s\n", "Expires at:", m.ExpiresAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(w, "%-24s\t%s\n", "Tags:", strings.Join(m.Tags, ", "))
	_ = w.Flush()
}

func statusIcon(s store.SecretStatus) string {
	switch s {
	case store.StatusActive:
		return "✅ ACTIVE"
	case store.StatusExpiring:
		return "⚠  EXPIRING"
	case store.StatusExpired:
		return "🔴 EXPIRED"
	case store.StatusDisabled:
		return "🚫 DISABLED"
	case store.StatusPending:
		return "⏳ PENDING"
	default:
		return string(s)
	}
}
