package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/org/seckey/internal/audit"
	"github.com/org/seckey/internal/health"
)

// ─────────────────────────────────────────────────────────────────────────────
// secret-health
// ─────────────────────────────────────────────────────────────────────────────

func newSecretHealthCmd() *cobra.Command {
	var secretName string

	cmd := &cobra.Command{
		Use:   "secret-health",
		Short: "Run compliance health checks on all secrets (or one specific secret)",
		Example: `  seckey secret-health
  seckey secret-health --secret-name payment-db-password`,
		RunE: func(cmd *cobra.Command, args []string) error {
			var reports []*health.Report
			var err error
			if secretName != "" {
				r, e := app.checker.CheckOne(secretName)
				if e != nil {
					return e
				}
				reports = []*health.Report{r}
			} else {
				reports, err = app.checker.CheckAll()
				if err != nil {
					return err
				}
			}
			printHealthTable(reports)
			if app.auditor != nil {
				_ = logAudit(string(audit.EventHealthCheck), "*", secretName, "", "", "system",
					true, fmt.Sprintf("health check: %d secrets evaluated", len(reports)))
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&secretName, "secret-name", "", "Check a single secret (optional)")
	return cmd
}

// ─────────────────────────────────────────────────────────────────────────────
// list-expiring
// ─────────────────────────────────────────────────────────────────────────────

func newListExpiringCmd() *cobra.Command {
	var days int

	cmd := &cobra.Command{
		Use:     "list-expiring",
		Short:   "List secrets whose rotation is due within N days",
		Example: `  seckey list-expiring --days 7`,
		RunE: func(cmd *cobra.Command, args []string) error {
			expiring, err := app.checker.ListExpiring(days)
			if err != nil {
				return err
			}
			if len(expiring) == 0 {
				fmt.Printf("✅  No secrets expiring within %d days\n", days)
				return nil
			}
			fmt.Printf("⚠  %d secret(s) expiring or overdue within %d days:\n\n", len(expiring), days)
			printSecretTable(expiring)
			return nil
		},
	}

	cmd.Flags().IntVar(&days, "days", 30, "Look-ahead window in days")
	return cmd
}

// ─────────────────────────────────────────────────────────────────────────────
// secret-history
// ─────────────────────────────────────────────────────────────────────────────

func newSecretHistoryCmd() *cobra.Command {
	var (
		secretName string
		actor      string
	)

	cmd := &cobra.Command{
		Use:     "secret-history",
		Short:   "Show rotation history for a secret",
		Example: `  seckey secret-history --secret-name payment-db-password --actor admin`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if secretName == "" {
				return fmt.Errorf("--secret-name is required")
			}
			history, err := app.store.GetHistory(secretName)
			if err != nil {
				return err
			}
			if len(history) == 0 {
				fmt.Printf("No rotation history found for %q\n", secretName)
				return nil
			}
			if outputFmt == "json" {
				b, _ := json.MarshalIndent(history, "", "  ")
				fmt.Println(string(b))
				return nil
			}
			w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
			fmt.Fprintln(w, "TIMESTAMP\tSTATUS\tOLD VER\tNEW VER\tDURATION\tMESSAGE")
			fmt.Fprintln(w, "─────────\t──────\t───────\t───────\t────────\t───────")
			for _, h := range history {
				status := "✅ OK"
				if !h.Success {
					status = "❌ FAIL"
				}
				fmt.Fprintf(w, "%s\t%s\tv%d\tv%d\t%s\t%s\n",
					h.Timestamp.Format("2006-01-02 15:04:05"),
					status, h.OldVersion, h.NewVersion,
					h.Duration.Truncate(1),
					h.Message)
			}
			_ = w.Flush()
			_ = logAudit("GET_HISTORY", "", secretName, "", "", actor, true, "rotation history accessed")
			return nil
		},
	}

	cmd.Flags().StringVar(&secretName, "secret-name", "", "Secret name (required)")
	cmd.Flags().StringVar(&actor, "actor", "admin", "User requesting history (audit)")
	return cmd
}

// ─────────────────────────────────────────────────────────────────────────────
// approve-rotation
// ─────────────────────────────────────────────────────────────────────────────

func newApproveRotationCmd() *cobra.Command {
	var (
		requestID string
		approver  string
		reject    bool
		reason    string
	)

	cmd := &cobra.Command{
		Use:   "approve-rotation",
		Short: "Approve or reject a pending rotation request",
		Example: `  seckey approve-rotation --request-id REQ-00001 --approver ciso@bank.com
  seckey approve-rotation --request-id REQ-00001 --approver ciso@bank.com \
    --reject --reason "pending risk review"`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if requestID == "" || approver == "" {
				return fmt.Errorf("--request-id and --approver are required")
			}
			if reject {
				req, err := app.workflow.Reject(requestID, approver, reason)
				if err != nil {
					return err
				}
				_ = logAudit(string(audit.EventReject), req.AssetID, req.SecretName,
					req.Environment, "", approver, true, reason)
				fmt.Printf("🚫  Request %s REJECTED by %s\n", req.ID, req.ApprovedBy)
				return nil
			}
			req, err := app.workflow.Approve(requestID, approver)
			if err != nil {
				return err
			}
			_ = logAudit(string(audit.EventApprove), req.AssetID, req.SecretName,
				req.Environment, "", approver, true, "rotation approved")
			fmt.Printf("✅  Request %s APPROVED by %s — secret %q is now eligible for rotation\n",
				req.ID, req.ApprovedBy, req.SecretName)
			return nil
		},
	}

	cmd.Flags().StringVar(&requestID, "request-id", "", "Approval request ID e.g. REQ-00001 (required)")
	cmd.Flags().StringVar(&approver, "approver", "", "Approver identity (required)")
	cmd.Flags().BoolVar(&reject, "reject", false, "Reject the request instead of approving")
	cmd.Flags().StringVar(&reason, "reason", "", "Rejection reason")
	return cmd
}

// ─────────────────────────────────────────────────────────────────────────────
// gen-man  (Cobra v1.9 — auto-generate man pages)
// ─────────────────────────────────────────────────────────────────────────────

func newGenManCmd() *cobra.Command {
	var dir string

	cmd := &cobra.Command{
		Use:    "gen-man",
		Short:  "Generate man pages for all seckey commands",
		Hidden: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return fmt.Errorf("gen-man: mkdir: %w", err)
			}
			// cobra/doc.GenManTree writes one .1 file per command
			// Requires: import "github.com/spf13/cobra/doc"
			// doc.GenManTree(rootCmd, &doc.GenManHeader{Title: "SECKEY", Section: "1"}, dir)
			fmt.Printf("Man pages would be written to %s/\n", dir)
			fmt.Println("Uncomment doc.GenManTree in gen-man command after adding github.com/spf13/cobra/doc import.")
			return nil
		},
	}

	cmd.Flags().StringVar(&dir, "dir", "./man", "Output directory for man pages")
	return cmd
}

// ─────────────────────────────────────────────────────────────────────────────
// Shared helpers used across all cmd files
// ─────────────────────────────────────────────────────────────────────────────

// envCompletion returns valid environment values for --env flag completion.
func envCompletion(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	return []string{"prod", "staging", "dev", "uat"}, cobra.ShellCompDirectiveNoFileComp
}

// logAudit is a thin helper so every command can log without importing audit directly.
func logAudit(evType, assetID, secretName, env, owner, actor string, success bool, msg string) error {
	if app == nil || app.auditor == nil {
		return nil
	}
	return app.auditor.Log(&audit.Event{
		EventType:   audit.EventType(evType),
		AssetID:     assetID,
		SecretName:  secretName,
		Owner:       owner,
		Actor:       actor,
		RequestedBy: actor,
		Environment: env,
		Provider:    app.store.ProviderName(),
		Success:     success,
		Message:     msg,
	})
}

// printHealthTable renders health reports to stdout.
func printHealthTable(reports []*health.Report) {
	if outputFmt == "json" {
		b, _ := json.MarshalIndent(reports, "", "  ")
		fmt.Println(string(b))
		return
	}
	healthy, warn, critical := 0, 0, 0
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
	fmt.Fprintln(w, "SECRET\tENV\tOWNER\tSTATUS\tDAYS LEFT\tISSUE")
	fmt.Fprintln(w, "──────\t───\t─────\t──────\t─────────\t─────")
	for _, r := range reports {
		icon := healthIcon(r.OverallStatus)
		switch r.OverallStatus {
		case health.StatusHealthy:
			healthy++
		case health.StatusWarning:
			warn++
		case health.StatusCritical:
			critical++
		}
		issue := ""
		if len(r.Issues) > 0 {
			issue = r.Issues[0]
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%s\n",
			r.SecretName, r.Environment, r.Owner, icon, r.DaysUntilExpiry, issue)
	}
	_ = w.Flush()
	fmt.Printf("\nTotal: %d  ✅ Healthy: %d  ⚠  Warning: %d  🔴 Critical: %d\n",
		len(reports), healthy, warn, critical)
}

func healthIcon(s health.Status) string {
	switch s {
	case health.StatusHealthy:
		return "✅ HEALTHY"
	case health.StatusWarning:
		return "⚠  WARNING"
	case health.StatusCritical:
		return "🔴 CRITICAL"
	default:
		return "❓ UNKNOWN"
	}
}


