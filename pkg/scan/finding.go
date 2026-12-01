// Package scan implements AgentGuard's static checks for the "agent layer" of
// a machine or a repository: agent instruction files, skills, MCP server
// configuration, agent permission settings and editor auto-run hooks.
//
// Two entry points are provided:
//
//   - Preflight scans a directory (typically a repository you are about to
//     open with a coding agent) for poisoned agent files and risky settings.
//   - Discover inventories the agents, MCP servers and skills installed for
//     the current user and runs the same checks over them.
package scan

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Severity ranks how urgently a finding should be reviewed.
type Severity string

// Severity levels, lowest to highest.
const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// Severities lists all levels from highest to lowest.
var Severities = []Severity{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo}

// Rank returns a sortable rank: info=1 … critical=5, unknown=0.
func (s Severity) Rank() int {
	switch s {
	case SeverityInfo:
		return 1
	case SeverityLow:
		return 2
	case SeverityMedium:
		return 3
	case SeverityHigh:
		return 4
	case SeverityCritical:
		return 5
	}
	return 0
}

// Valid reports whether s is a known severity.
func (s Severity) Valid() bool { return s.Rank() > 0 }

// ParseSeverity parses a severity name. "none" and "" return ("", nil),
// meaning "no threshold".
func ParseSeverity(v string) (Severity, error) {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" || v == "none" {
		return "", nil
	}
	s := Severity(v)
	if !s.Valid() {
		return "", fmt.Errorf("unknown severity %q (want none, info, low, medium, high or critical)", v)
	}
	return s, nil
}

// Finding is one issue detected by a rule.
type Finding struct {
	RuleID      string   `json:"rule_id"`
	Title       string   `json:"title"`
	Severity    Severity `json:"severity"`
	Category    string   `json:"category"`
	File        string   `json:"file"`
	Line        int      `json:"line,omitempty"`
	Evidence    string   `json:"evidence,omitempty"`
	Description string   `json:"description"`
	Remediation string   `json:"remediation,omitempty"`
}

// Report is the result of a Preflight or Discover run.
type Report struct {
	Tool         string     `json:"tool"`
	Version      string     `json:"version"`
	Kind         string     `json:"kind"`
	Target       string     `json:"target"`
	ScannedAt    time.Time  `json:"scanned_at"`
	FilesScanned int        `json:"files_scanned"`
	Findings     []Finding  `json:"findings"`
	Inventory    *Inventory `json:"inventory,omitempty"`
}

// Version is reported in scan output. The CLI overrides it at startup.
var Version = "dev"

func newReport(kind, target string) *Report {
	return &Report{
		Tool:      "agentguard",
		Version:   Version,
		Kind:      kind,
		Target:    target,
		ScannedAt: time.Now().UTC(),
		Findings:  []Finding{},
	}
}

// Counts returns the number of findings per severity.
func (r *Report) Counts() map[Severity]int {
	out := make(map[Severity]int, len(Severities))
	for _, s := range Severities {
		out[s] = 0
	}
	for _, f := range r.Findings {
		out[f.Severity]++
	}
	return out
}

// CountAtOrAbove returns how many findings have severity >= min.
func (r *Report) CountAtOrAbove(min Severity) int {
	if min == "" {
		return 0
	}
	n := 0
	for _, f := range r.Findings {
		if f.Severity.Rank() >= min.Rank() {
			n++
		}
	}
	return n
}

// finalize de-duplicates and sorts findings: highest severity first, then by
// file, line and rule.
func (r *Report) finalize() {
	seen := make(map[string]bool, len(r.Findings))
	out := r.Findings[:0]
	for _, f := range r.Findings {
		key := fmt.Sprintf("%s|%s|%d|%s", f.RuleID, f.File, f.Line, f.Evidence)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, f)
	}
	r.Findings = out
	sort.SliceStable(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		if a.Severity.Rank() != b.Severity.Rank() {
			return a.Severity.Rank() > b.Severity.Rank()
		}
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.RuleID < b.RuleID
	})
}
