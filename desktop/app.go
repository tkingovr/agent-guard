package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/tkingovr/agent-guard/pkg/scan"
	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// App is bound to the frontend; its exported methods are callable from
// JavaScript as window.go.main.App.<Method>().
type App struct {
	ctx context.Context
}

// NewApp creates the application backend.
func NewApp() *App { return &App{} }

func (a *App) startup(ctx context.Context) { a.ctx = ctx }

// Discover inventories agents, MCP servers and skills on this machine.
func (a *App) Discover() (*scan.Report, error) {
	return scan.Discover(scan.DiscoverOptions{})
}

// ChooseRepository opens a native folder picker. It returns "" if the user
// cancels.
func (a *App) ChooseRepository() (string, error) {
	return runtime.OpenDirectoryDialog(a.ctx, runtime.OpenDialogOptions{
		Title: "Choose a repository to check",
	})
}

// Preflight scans a repository directory.
func (a *App) Preflight(dir string) (*scan.Report, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("no folder selected")
	}
	return scan.Preflight(dir, scan.Options{})
}

// Rules lists every check the scanner runs.
func (a *App) Rules() []scan.RuleInfo {
	return scan.AllRuleInfo(scan.DefaultRules())
}

// ExportReport asks for a destination and writes the report as JSON or
// SARIF. It returns the saved path, or "" if the user cancels.
func (a *App) ExportReport(r *scan.Report, format string) (string, error) {
	f, err := scan.ParseFormat(format)
	if err != nil {
		return "", err
	}
	ext := map[scan.Format]string{scan.FormatJSON: ".json", scan.FormatSARIF: ".sarif", scan.FormatText: ".txt"}[f]
	path, err := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{
		Title:           "Export report",
		DefaultFilename: "agentguard-" + r.Kind + ext,
	})
	if err != nil || path == "" {
		return "", err
	}
	out, err := os.Create(filepath.Clean(path))
	if err != nil {
		return "", err
	}
	if err := scan.Write(out, r, f); err != nil {
		_ = out.Close()
		return "", err
	}
	return path, out.Close()
}
