package cli

import (
	"log/slog"
	"os"

	"github.com/spf13/cobra"
)

var (
	cfgFile string
	verbose bool
	logger  *slog.Logger
)

var rootCmd = &cobra.Command{
	Use:   "agentguard",
	Short: "AgentGuard — security for the agent layer of your projects",
	Long: `AgentGuard is an open-source security toolkit for AI coding agents.

Before:  preflight and discover scan repositories and your machine for
         poisoned agent files, risky agent settings and unsafe MCP servers.
During:  proxy and serve sit in front of MCP servers, enforce policy on every
         tool call and block leaked secrets.
After:   every decision is written to an append-only audit log and shown in
         the dashboard.`,
	PersistentPreRun: func(cmd *cobra.Command, args []string) {
		level := slog.LevelInfo
		if verbose {
			level = slog.LevelDebug
		}
		logger = slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{
			Level: level,
		}))
	},
}

func init() {
	rootCmd.PersistentFlags().StringVarP(&cfgFile, "config", "c", "", "policy config file (YAML)")
	rootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "enable debug logging")
}

// Execute runs the root command.
func Execute() error {
	return rootCmd.Execute()
}
