package cli

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"
	"github.com/tkingovr/agent-guard/internal/audit"
	"github.com/tkingovr/agent-guard/internal/dashboard"
	"github.com/tkingovr/agent-guard/internal/filter"
	stdioproxy "github.com/tkingovr/agent-guard/internal/proxy/stdio"
)

var serveCmd = &cobra.Command{
	Use:   "serve [flags] -- <command> [args...]",
	Short: "Start the stdio proxy + web dashboard",
	Long: `Start both the stdio MCP proxy and the web dashboard together.
This is the recommended way to run AgentGuard.`,
	Example: `  agentguard serve -c policy.yaml -- npx @modelcontextprotocol/server-filesystem ~/projects`,
	Args:    cobra.MinimumNArgs(1),
	RunE:    runServe,
}

func init() {
	rootCmd.AddCommand(serveCmd)
}

func runServe(cmd *cobra.Command, args []string) error {
	cfg, engine, err := loadPolicy()
	if err != nil {
		return err
	}

	auditStore, err := audit.NewJSONLStore(cfg.LogDir)
	if err != nil {
		return fmt.Errorf("creating audit store: %w", err)
	}
	defer func() { _ = auditStore.Close() }()

	aq := newApprovalQueue(cfg, auditStore)

	// Build filter chains
	chainCfg := filter.ChainConfig{
		Engine:           engine,
		AuditStore:       auditStore,
		Logger:           logger,
		SecretScanner:    cfg.SecretScanner,
		EntropyThreshold: cfg.EntropyThreshold,
		RateLimit:        filter.RateLimitConfigFromPolicy(cfg.RateLimit),
	}
	inbound := filter.BuildInboundChain(chainCfg)
	outbound := filter.BuildOutboundChain(chainCfg)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		logger.Info("shutting down")
		cancel()
	}()

	// Start dashboard in background
	ln, err := listenDashboard(cfg.DashboardAddr)
	if err != nil {
		return fmt.Errorf("starting dashboard: %w", err)
	}
	token, _, err := dashboardToken(ln.Addr())
	if err != nil {
		return err
	}
	dash := dashboard.NewServer(ln.Addr().String(), token, auditStore, aq, engine, logger)
	go func() {
		if err := dash.Serve(ctx, ln); err != nil {
			logger.Error("dashboard error", "error", err)
		}
	}()

	logger.Info("starting serve mode",
		slog.String("command", args[0]),
		slog.String("dashboard", ln.Addr().String()),
	)

	// Start proxy (blocks)
	proxy := stdioproxy.NewProxy(logger, inbound, outbound, aq)
	return proxy.Run(ctx, args[0], args[1:])
}
