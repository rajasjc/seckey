// Package cmd contains all Cobra commands for the seckey CLI.
// Cobra v1.9 features used:
//   - PersistentPreRunE for audit-logger init (with EnableTraverseRunHooks)
//   - Dead-code elimination: unused providers are never called, so the linker trims them
//   - Default completion command present even with no other sub-commands
//   - Shell completions (bash/zsh/fish/powershell) via ValidArgsFunction
//   - Intelligent typo suggestions built into cobra.Command
//   - Man-page generation via GenManTree
package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/org/seckey/internal/approval"
	"github.com/org/seckey/internal/audit"
	"github.com/org/seckey/internal/cmdb"
	"github.com/org/seckey/internal/health"
	"github.com/org/seckey/internal/notification"
	"github.com/org/seckey/internal/onboarding"
	"github.com/org/seckey/internal/policy"
	"github.com/org/seckey/internal/rotation"
	"github.com/org/seckey/internal/store"
)

// ─────────────────────────────────────────────────────────────────────────────
// Shared application context  (one instance per CLI invocation)
// ─────────────────────────────────────────────────────────────────────────────

type appCtx struct {
	store      store.SecretStore
	engine     *rotation.Engine
	auditor    *audit.Logger
	notifier   *notification.Notifier
	checker    *health.Checker
	workflow   *approval.Workflow
	onboardSvc *onboarding.Service
	policy     *policy.Engine
	cmdb       *cmdb.Validator
}

var (
	app        *appCtx
	cfgFile    string
	provider   string
	provConfig string
	auditPath  string
	outputFmt  string
	notifyChan string
	webhookURL string
)

// ─────────────────────────────────────────────────────────────────────────────
// Root command
// ─────────────────────────────────────────────────────────────────────────────

var rootCmd = &cobra.Command{
	Use:   "seckey",
	Short: "Secret & Key Lifecycle Automation Platform",
	Long: `
╔════════════════════════════════════════════════════════════════════╗
║   Secret & Key Lifecycle Automation Platform  (enterprise edition)  ║
║   Multi-cloud · HSM-aware · Audit-immutable · Cobra v1.9 CLI        ║
╚════════════════════════════════════════════════════════════════════╝

Automates the full lifecycle of secrets, encryption keys, certificates
and API credentials across AWS, Azure, HashiCorp Vault, Fortanix DSM,
and Thales CipherTrust.

Providers: local (default) · aws · azure · hashicorp · fortanix · thales

Examples:
  seckey onboard --asset-id ITA-10234 --secret-name payment-db-password --env prod
  seckey rotate  --asset-id ITA-10234 --secret-name payment-db-password --env prod
  seckey rotate-all --env prod --force
  seckey secret-health
  seckey list-expiring --days 7
  seckey approve-rotation --request-id REQ-00001 --approver ciso@bank.com
`,
	// Cobra v1.9: PersistentPreRunE runs before EVERY sub-command.
	// cobra.EnableTraverseRunHooks = true ensures parent hooks chain correctly.
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		return initApp()
	},
}

// Execute is the single entry-point called from main().
func Execute() {
	// Cobra v1.9: traverse parent PreRun hooks even when child defines its own
	cobra.EnableTraverseRunHooks = true

	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func init() {
	cobra.OnInitialize(initConfig)

	// Global persistent flags
	rootCmd.PersistentFlags().StringVar(&cfgFile, "config", "", "config file (default: ./seckey.yaml)")
	rootCmd.PersistentFlags().StringVar(&provider, "provider", "local",
		"secret store: local|aws|azure|hashicorp|fortanix|thales")
	rootCmd.PersistentFlags().StringVar(&provConfig, "provider-config", "",
		"provider-specific config (region, vault URL, endpoint, …)")
	rootCmd.PersistentFlags().StringVar(&auditPath, "audit-log", "audit.jsonl",
		"path for the append-only audit log")
	rootCmd.PersistentFlags().StringVarP(&outputFmt, "output", "o", "table",
		"output format: table|json")
	rootCmd.PersistentFlags().StringVar(&notifyChan, "notify", "stdout",
		"notification channel: stdout|slack|teams|siem")
	rootCmd.PersistentFlags().StringVar(&webhookURL, "webhook", "",
		"webhook URL for slack/teams/siem notifications")

	// Shell completion for --provider flag (Cobra v1.9 ValidArgsFunction)
	_ = rootCmd.RegisterFlagCompletionFunc("provider", func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return []string{"local", "aws", "azure", "hashicorp", "fortanix", "thales"},
			cobra.ShellCompDirectiveNoFileComp
	})
	_ = rootCmd.RegisterFlagCompletionFunc("output", func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return []string{"table", "json"}, cobra.ShellCompDirectiveNoFileComp
	})
	_ = rootCmd.RegisterFlagCompletionFunc("notify", func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return []string{"stdout", "slack", "teams", "siem"}, cobra.ShellCompDirectiveNoFileComp
	})

	// Register all sub-commands
	rootCmd.AddCommand(
		newOnboardCmd(),
		newCreateSecretCmd(),
		newRotateCmd(),
		newRotateAllCmd(),
		newListSecretsCmd(),
		newGetSecretCmd(),
		newSearchSecretCmd(),
		newExportSecretsCmd(),
		newListExpiringCmd(),
		newSecretHealthCmd(),
		newApproveRotationCmd(),
		newDisableSecretCmd(),
		newDeleteSecretCmd(),
		newSecretHistoryCmd(),
		newGenManCmd(),
	)
}

// ─────────────────────────────────────────────────────────────────────────────
// Config + app initialisation
// ─────────────────────────────────────────────────────────────────────────────

func initConfig() {
	if cfgFile != "" {
		viper.SetConfigFile(cfgFile)
	} else {
		viper.AddConfigPath(".")
		viper.SetConfigName("seckey")
	}
	viper.AutomaticEnv()
	_ = viper.ReadInConfig()
}

func initApp() error {
	if app != nil {
		return nil
	}

	s, err := store.NewStore(provider, provConfig)
	if err != nil {
		return fmt.Errorf("init: provider: %w", err)
	}

	var l *audit.Logger
	if auditPath != "" {
		l, err = audit.NewLogger(auditPath)
		if err != nil {
			return fmt.Errorf("init: audit logger: %w", err)
		}
	}

	p := policy.DefaultEngine()
	c := cmdb.New()
	n := notification.New(notification.Channel(notifyChan), webhookURL)

	app = &appCtx{
		store:      s,
		engine:     rotation.New(s, p, l, n),
		auditor:    l,
		notifier:   n,
		checker:    health.New(s),
		workflow:   approval.New(s),
		onboardSvc: onboarding.New(s, c, p, l),
		policy:     p,
		cmdb:       c,
	}
	return nil
}
