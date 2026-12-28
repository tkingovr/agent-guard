package cli

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"
	"github.com/tkingovr/agent-guard/internal/audit"
	"github.com/tkingovr/agent-guard/internal/filter"
	httpproxy "github.com/tkingovr/agent-guard/internal/proxy/http"
)

var (
	httpTarget string
	httpListen string
)

var httpproxyCmd = &cobra.Command{
	Use:   "httpproxy",
	Short: "Start the HTTP Streamable MCP proxy",
	Long: `Start an HTTP reverse proxy that intercepts MCP JSON-RPC messages
sent over HTTP Streamable transport.`,
	Example: `  agentguard httpproxy -c policy.yaml --target http://localhost:4000/mcp --listen :3000`,
	RunE:    runHTTPProxy,
}

func init() {
	httpproxyCmd.Flags().StringVar(&httpTarget, "target", "", "target MCP server URL (required)")
	httpproxyCmd.Flags().StringVar(&httpListen, "listen", ":3000", "listen address")
	_ = httpproxyCmd.MarkFlagRequired("target")
	rootCmd.AddCommand(httpproxyCmd)
}

func runHTTPProxy(cmd *cobra.Command, args []string) error {
	cfg, engine, err := loadPolicy()
	if err != nil {
		return err
	}

	auditStore, err := audit.NewJSONLStore(cfg.LogDir)
	if err != nil {
		return fmt.Errorf("creating audit store: %w", err)
	}
	defer func() { _ = auditStore.Close() }()

	chainCfg := filter.ChainConfig{
		Engine:           engine,
		AuditStore:       auditStore,
		Logger:           logger,
		SecretScanner:    cfg.SecretScanner,
		EntropyThreshold: cfg.EntropyThreshold,
		RateLimit:        filter.RateLimitConfigFromPolicy(cfg.RateLimit),
	}
	chain := filter.BuildInboundChain(chainCfg)

	proxy, err := httpproxy.NewProxy(httpTarget, chain, logger)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		logger.Info("shutting down HTTP proxy")
		cancel()
	}()

	return proxy.ListenAndServe(ctx, httpListen)
}
