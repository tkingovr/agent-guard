package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"
	"github.com/tkingovr/agent-guard/pkg/scan"
)

var (
	scanFormat      string
	scanOutput      string
	preflightFailOn string
	discoverFailOn  string
	scanRuleDir     string
	scanHome        string
)

var preflightCmd = &cobra.Command{
	Use:   "preflight [path]",
	Short: "Check a repository for poisoned agent files before you open it with an agent",
	Long: `Preflight scans a directory — usually a repository you just cloned — for
files that coding agents read or run automatically: CLAUDE.md, AGENTS.md,
Cursor/Copilot rules, skills, MCP server configs, agent settings and hooks,
VS Code tasks and dev container commands.

It reports prompt injection, hidden Unicode, remote-code-execution and
exfiltration patterns, disabled safety prompts, hard-coded secrets and
unpinned MCP servers. Nothing is executed and nothing leaves your machine.

Exit code is 1 when a finding is at or above --fail-on (default: high).`,
	Example: `  agentguard preflight .
  agentguard preflight ~/src/cloned-repo --format json
  agentguard preflight . --format sarif -o agentguard.sarif --fail-on medium`,
	Args:         cobra.MaximumNArgs(1),
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		dir := "."
		if len(args) == 1 {
			dir = args[0]
		}
		opts, err := scanOptions()
		if err != nil {
			return err
		}
		rep, err := scan.Preflight(dir, opts)
		if err != nil {
			return err
		}
		return emit(rep, preflightFailOn)
	},
}

var discoverCmd = &cobra.Command{
	Use:   "discover",
	Short: "Inventory the agents, MCP servers and skills on this machine and check them",
	Long: `Discover finds the coding agents configured for the current user (Claude Code,
Claude Desktop, Cursor, Windsurf, VS Code, Codex, Gemini CLI), lists their MCP
servers and installed skills, and runs the same checks as preflight over
them. Paths under your home directory are shown as ~ so reports can be shared.`,
	Example: `  agentguard discover
  agentguard discover --format json -o inventory.json`,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		opts, err := scanOptions()
		if err != nil {
			return err
		}
		rep, err := scan.Discover(scan.DiscoverOptions{Options: opts, Home: scanHome})
		if err != nil {
			return err
		}
		return emit(rep, discoverFailOn)
	},
}

var rulesCmd = &cobra.Command{
	Use:          "rules",
	Short:        "List the checks used by preflight and discover",
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		opts, err := scanOptions()
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		_, _ = fmt.Fprintln(tw, "ID\tSEVERITY\tCATEGORY\tSOURCE\tTITLE")
		for _, r := range scan.AllRuleInfo(opts.Rules) {
			_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", r.ID, r.Severity, r.Category, r.Source, r.Title)
		}
		return tw.Flush()
	},
}

func init() {
	for _, c := range []*cobra.Command{preflightCmd, discoverCmd} {
		c.Flags().StringVarP(&scanFormat, "format", "f", "text", "output format: text, json, sarif or markdown")
		c.Flags().StringVarP(&scanOutput, "output", "o", "", "write the report to a file instead of stdout")
		c.Flags().StringVar(&scanRuleDir, "rules", "", "directory of additional YAML rules")
	}
	preflightCmd.Flags().StringVar(&preflightFailOn, "fail-on", "high", "exit 1 if a finding is at or above this severity (none, info, low, medium, high, critical)")
	discoverCmd.Flags().StringVar(&discoverFailOn, "fail-on", "none", "exit 1 if a finding is at or above this severity")
	discoverCmd.Flags().StringVar(&scanHome, "home", "", "home directory to inspect (default: current user)")
	_ = discoverCmd.Flags().MarkHidden("home")
	rulesCmd.Flags().StringVar(&scanRuleDir, "rules", "", "directory of additional YAML rules")

	rootCmd.AddCommand(preflightCmd, discoverCmd, rulesCmd)
}

func scanOptions() (scan.Options, error) {
	scan.Version = version
	rules := scan.DefaultRules()
	if scanRuleDir != "" {
		extra, err := scan.LoadRulesDir(scanRuleDir)
		if err != nil {
			return scan.Options{}, fmt.Errorf("loading rules from %s: %w", scanRuleDir, err)
		}
		ids := map[string]bool{}
		for _, r := range rules {
			ids[r.ID] = true
		}
		for _, r := range extra {
			if ids[r.ID] {
				return scan.Options{}, fmt.Errorf("rule %s in %s duplicates a built-in rule", r.ID, scanRuleDir)
			}
		}
		rules = append(rules, extra...)
	}
	return scan.Options{Rules: rules}, nil
}

func emit(rep *scan.Report, failOn string) error {
	format, err := scan.ParseFormat(scanFormat)
	if err != nil {
		return err
	}
	threshold, err := scan.ParseSeverity(failOn)
	if err != nil {
		return err
	}
	if err := writeReport(rep, format); err != nil {
		return err
	}
	if n := rep.CountAtOrAbove(threshold); n > 0 {
		return fmt.Errorf("%d finding(s) at or above %s", n, threshold)
	}
	return nil
}

func writeReport(rep *scan.Report, format scan.Format) error {
	if scanOutput == "" {
		if format == scan.FormatText {
			return printReport(rep)
		}
		return scan.Write(os.Stdout, rep, format)
	}
	f, err := os.Create(scanOutput)
	if err != nil {
		return err
	}
	if err := scan.Write(f, rep, format); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

var (
	lockCheck  bool
	lockFile   string
	lockFormat string
)

var lockCmd = &cobra.Command{
	Use:   "lock [path]",
	Short: "Pin the repository's agent layer in agent.lock, or check it for drift",
	Long: `Lock records every agent-facing file (instructions, skills and their scripts,
MCP configs, agent settings, editor tasks, dev containers) by content hash,
and every declared MCP server by its launch configuration, in agent.lock.

Commit agent.lock. Any later change to the agent layer — a new MCP server, an
edited CLAUDE.md, a modified skill script — then shows up as a diff in review,
and 'agentguard lock --check' fails CI until someone accepts it by running
'agentguard lock' again.

MCP servers launched through npx/uvx without an exact version are recorded
but flagged: the lock pins their configuration, not the code they download.`,
	Example: `  agentguard lock                 # write ./agent.lock
  agentguard lock --check         # exit 1 if the agent layer changed
  agentguard lock --check -f json`,
	Args:         cobra.MaximumNArgs(1),
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		dir := "."
		if len(args) == 1 {
			dir = args[0]
		}
		path := lockFile
		if path == "" {
			path = filepath.Join(dir, scan.LockfileName)
		}
		format, err := scan.ParseFormat(lockFormat)
		if err != nil {
			return err
		}

		if lockCheck {
			drift, err := scan.CheckLock(dir, path)
			if err != nil {
				return err
			}
			if err := scan.WriteDrift(os.Stdout, drift, format); err != nil {
				return err
			}
			if !drift.InSync() {
				return fmt.Errorf("agent layer has %d change(s) not in %s", len(drift.Changes), path)
			}
			return nil
		}

		lock, err := scan.BuildLock(dir)
		if err != nil {
			return err
		}
		if old, err := scan.ReadLockfile(path); err == nil && len(scan.CompareLock(old, lock)) == 0 {
			fmt.Printf("%s is already up to date (%d files, %d MCP servers).\n", path, len(lock.Files), len(lock.MCPServers))
			return nil
		}
		if err := scan.WriteLockfile(path, lock); err != nil {
			return err
		}
		fmt.Printf("Wrote %s: %d agent files, %d MCP servers.\n", path, len(lock.Files), len(lock.MCPServers))
		if unpinned := lock.UnpinnedServers(); len(unpinned) > 0 {
			names := make([]string, len(unpinned))
			for i, s := range unpinned {
				names[i] = s.Name
			}
			fmt.Fprintf(os.Stderr, "warning: %d MCP server(s) are not version-pinned, so the lock cannot pin the code they download: %s\n",
				len(unpinned), strings.Join(names, ", "))
		}
		return nil
	},
}

func init() {
	lockCmd.Flags().BoolVar(&lockCheck, "check", false, "compare the agent layer with the lockfile and exit 1 on drift")
	lockCmd.Flags().StringVar(&lockFile, "lockfile", "", "lockfile path (default: <path>/agent.lock)")
	lockCmd.Flags().StringVarP(&lockFormat, "format", "f", "text", "output format for --check: text, json or markdown")
	rootCmd.AddCommand(lockCmd)
}
