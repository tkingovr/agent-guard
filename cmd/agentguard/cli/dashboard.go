package cli

import (
	"context"
	"fmt"
	"net"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"
	"github.com/tkingovr/agent-guard/internal/audit"
	"github.com/tkingovr/agent-guard/internal/dashboard"
)

var (
	dashAddr   string
	dashLogDir string
)

var dashboardCmd = &cobra.Command{
	Use:   "dashboard",
	Short: "Start the web dashboard only (no proxy)",
	Long: `Start the web dashboard on its own. It shows the audit log files that proxy,
serve and httpproxy write, live, and the policy.

Approvals are answered in the dashboard of the 'agentguard serve' process that
holds the call, not here.`,
	Example: `  agentguard dashboard -l :8080 -a ~/.agentguard/logs
  agentguard dashboard -c policy.yaml`,
	RunE: runDashboard,
}

func init() {
	dashboardCmd.Flags().StringVarP(&dashAddr, "listen", "l", "127.0.0.1:8080", "dashboard listen address")
	dashboardCmd.Flags().StringVarP(&dashLogDir, "audit-dir", "a", "", "audit log directory")
	rootCmd.AddCommand(dashboardCmd)
}

func runDashboard(cmd *cobra.Command, args []string) error {
	cfg, engine, err := loadPolicy()
	if err != nil {
		return err
	}
	if cmd.Flags().Changed("listen") {
		cfg.DashboardAddr = dashAddr
	}
	if dashLogDir != "" {
		cfg.LogDir = dashLogDir
	}

	auditStore, err := audit.NewJSONLStore(cfg.LogDir)
	if err != nil {
		return fmt.Errorf("creating audit store: %w", err)
	}
	defer func() { _ = auditStore.Close() }()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	ln, err := net.Listen("tcp", cfg.DashboardAddr)
	if err != nil {
		return fmt.Errorf("starting dashboard: %w", err)
	}

	// The proxies write the log from their own processes.
	loaded := make(chan struct{})
	failed := make(chan error, 1)
	go func() { failed <- auditStore.Follow(ctx, func() { close(loaded) }) }()
	select {
	case <-loaded:
	case err := <-failed:
		return err
	}
	go func() {
		if err := <-failed; err != nil {
			logger.Error("audit log is no longer being followed", "error", err)
		}
	}()

	token, _, err := dashboardToken(ln.Addr())
	if err != nil {
		return err
	}
	return dashboard.NewServer(ln.Addr().String(), token, auditStore, nil, engine, logger).Serve(ctx, ln)
}
