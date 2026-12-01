package scan

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
)

// Format is an output format for reports.
type Format string

// Supported output formats.
const (
	FormatText     Format = "text"
	FormatJSON     Format = "json"
	FormatSARIF    Format = "sarif"
	FormatMarkdown Format = "markdown"
)

// ParseFormat validates a format name.
func ParseFormat(s string) (Format, error) {
	switch f := Format(strings.ToLower(s)); f {
	case FormatText, FormatJSON, FormatSARIF, FormatMarkdown:
		return f, nil
	case "md":
		return FormatMarkdown, nil
	}
	return "", fmt.Errorf("unknown format %q (want text, json, sarif or markdown)", s)
}

// Write renders the report in the given format.
func Write(w io.Writer, r *Report, f Format) error {
	switch f {
	case FormatJSON:
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	case FormatSARIF:
		return writeSARIF(w, r)
	case FormatMarkdown:
		return writeMarkdown(w, r)
	default:
		return writeText(w, r)
	}
}

func writeText(w io.Writer, r *Report) error {
	var b strings.Builder
	title := "AgentGuard preflight"
	if r.Kind == "discover" {
		title = "AgentGuard discover"
	}
	fmt.Fprintf(&b, "%s — %s (%d agent files scanned)\n\n", title, r.Target, r.FilesScanned)

	if inv := r.Inventory; inv != nil && r.Kind == "discover" {
		if len(inv.Agents) == 0 {
			b.WriteString("No agent configuration found.\n\n")
		}
		for _, a := range inv.Agents {
			fmt.Fprintf(&b, "  %-15s %s\n", a.Name, strings.Join(a.ConfigFiles, ", "))
		}
		if len(inv.Agents) > 0 {
			b.WriteString("\n")
		}
		if len(inv.MCPServers) > 0 {
			fmt.Fprintf(&b, "MCP servers (%d)\n", len(inv.MCPServers))
			for _, s := range inv.MCPServers {
				target := s.URL
				if target == "" {
					target = strings.TrimSpace(s.Command + " " + strings.Join(s.Args, " "))
				}
				scope := ""
				if s.Scope != "" {
					scope = " [" + s.Scope + "]"
				}
				fmt.Fprintf(&b, "  %-24s %-6s %s%s\n", s.Name, s.Transport, sanitizeEvidence(target), scope)
			}
			b.WriteString("\n")
		}
		if len(inv.Skills) > 0 {
			fmt.Fprintf(&b, "Skills (%d)\n", len(inv.Skills))
			for _, s := range inv.Skills {
				scripts := ""
				if s.HasScripts {
					scripts = "  (ships scripts)"
				}
				fmt.Fprintf(&b, "  %-24s %-12s %s%s\n", s.Name, s.Agent, s.Path, scripts)
			}
			b.WriteString("\n")
		}
	}

	if len(r.Findings) == 0 {
		b.WriteString("No findings.\n")
		_, err := io.WriteString(w, b.String())
		return err
	}
	for _, f := range r.Findings {
		loc := f.File
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		fmt.Fprintf(&b, "%-8s  %-10s  %s\n", strings.ToUpper(string(f.Severity)), f.RuleID, f.Title)
		fmt.Fprintf(&b, "%22s%s\n", "", loc)
		if f.Evidence != "" {
			fmt.Fprintf(&b, "%22s%s\n", "", f.Evidence)
		}
		if f.Remediation != "" {
			fmt.Fprintf(&b, "%22s→ %s\n", "", f.Remediation)
		}
		b.WriteString("\n")
	}
	c := r.Counts()
	var parts []string
	for _, s := range Severities {
		parts = append(parts, fmt.Sprintf("%d %s", c[s], s))
	}
	fmt.Fprintf(&b, "Summary: %s\n", strings.Join(parts, ", "))
	_, err := io.WriteString(w, b.String())
	return err
}

// ---------------------------------------------------------------------------
// SARIF 2.1.0 — consumed by GitHub code scanning and most security tooling.

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID                   string            `json:"id"`
	Name                 string            `json:"name"`
	ShortDescription     sarifText         `json:"shortDescription"`
	FullDescription      sarifText         `json:"fullDescription"`
	Help                 sarifText         `json:"help"`
	DefaultConfiguration map[string]string `json:"defaultConfiguration"`
	Properties           map[string]any    `json:"properties"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifText       `json:"message"`
	Locations []sarifLocation `json:"locations,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation map[string]string `json:"artifactLocation"`
	Region           *sarifRegion      `json:"region,omitempty"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

func sarifLevel(s Severity) string {
	switch s {
	case SeverityCritical, SeverityHigh:
		return "error"
	case SeverityMedium:
		return "warning"
	}
	return "note"
}

func securitySeverity(s Severity) string {
	switch s {
	case SeverityCritical:
		return "9.5"
	case SeverityHigh:
		return "8.0"
	case SeverityMedium:
		return "5.5"
	case SeverityLow:
		return "3.0"
	}
	return "1.0"
}

func writeSARIF(w io.Writer, r *Report) error {
	rulesByID := map[string]sarifRule{}
	for _, f := range r.Findings {
		if _, ok := rulesByID[f.RuleID]; ok {
			continue
		}
		help := f.Description
		if f.Remediation != "" {
			help += "\n\nRemediation: " + f.Remediation
		}
		rulesByID[f.RuleID] = sarifRule{
			ID:                   f.RuleID,
			Name:                 pascalCase(f.Title),
			ShortDescription:     sarifText{f.Title},
			FullDescription:      sarifText{f.Description},
			Help:                 sarifText{help},
			DefaultConfiguration: map[string]string{"level": sarifLevel(f.Severity)},
			Properties: map[string]any{
				"security-severity": securitySeverity(f.Severity),
				"tags":              []string{"security", "ai-agents", f.Category},
			},
		}
	}
	ids := make([]string, 0, len(rulesByID))
	for id := range rulesByID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	rules := make([]sarifRule, 0, len(ids))
	for _, id := range ids {
		rules = append(rules, rulesByID[id])
	}

	results := make([]sarifResult, 0, len(r.Findings))
	for _, f := range r.Findings {
		msg := f.Title
		if f.Evidence != "" {
			msg += ": " + f.Evidence
		}
		res := sarifResult{RuleID: f.RuleID, Level: sarifLevel(f.Severity), Message: sarifText{msg}}
		if f.File != "" {
			loc := sarifLocation{PhysicalLocation: sarifPhysical{ArtifactLocation: map[string]string{"uri": f.File}}}
			if f.Line > 0 {
				loc.PhysicalLocation.Region = &sarifRegion{StartLine: f.Line}
			}
			res.Locations = []sarifLocation{loc}
		}
		results = append(results, res)
	}

	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "AgentGuard",
				Version:        r.Version,
				InformationURI: "https://github.com/tkingovr/agent-guard",
				Rules:          rules,
			}},
			Results: results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}

// pascalCase turns a rule title into a SARIF rule name ("Hidden Unicode
// characters" -> "HiddenUnicodeCharacters").
func pascalCase(s string) string {
	var b strings.Builder
	for _, w := range strings.FieldsFunc(s, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9')
	}) {
		b.WriteString(strings.ToUpper(w[:1]) + w[1:])
	}
	return b.String()
}

// ---------------------------------------------------------------------------
// Markdown — for GitHub job summaries and pull request comments.

var severityIcon = map[Severity]string{
	SeverityCritical: "🔴", SeverityHigh: "🟠", SeverityMedium: "🟡", SeverityLow: "🔵", SeverityInfo: "⚪",
}

// mdEscape makes attacker-controlled text safe inside a Markdown table cell:
// no HTML, no table breaks, no code-span or emphasis tricks.
func mdEscape(s string) string {
	r := strings.NewReplacer(
		"&", "&amp;", "<", "&lt;", ">", "&gt;", "|", "\\|", "`", "\\`",
		"*", "\\*", "_", "\\_", "[", "\\[", "]", "\\]", "\n", " ", "\r", " ",
	)
	return r.Replace(sanitizeEvidence(s))
}

func writeMarkdown(w io.Writer, r *Report) error {
	var b strings.Builder
	title := "AgentGuard preflight"
	if r.Kind == "discover" {
		title = "AgentGuard discover"
	}
	fmt.Fprintf(&b, "### %s\n\n", title)
	fmt.Fprintf(&b, "%d agent files scanned", r.FilesScanned)
	if len(r.Findings) == 0 {
		b.WriteString(" — **no findings** ✅\n")
		_, err := io.WriteString(w, b.String())
		return err
	}
	c := r.Counts()
	var parts []string
	for _, s := range Severities {
		if c[s] > 0 {
			parts = append(parts, fmt.Sprintf("%s %d %s", severityIcon[s], c[s], s))
		}
	}
	fmt.Fprintf(&b, " — %s\n\n", strings.Join(parts, " · "))
	b.WriteString("| Severity | Rule | Finding | Location |\n|---|---|---|---|\n")
	for _, f := range r.Findings {
		loc := f.File
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		fmt.Fprintf(&b, "| %s %s | %s | %s | %s |\n", severityIcon[f.Severity], f.Severity, f.RuleID, mdEscape(f.Title), mdEscape(loc))
	}
	b.WriteString("\n<details><summary>Evidence and fixes</summary>\n\n")
	for _, f := range r.Findings {
		loc := f.File
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		fmt.Fprintf(&b, "- **%s** %s (%s)", f.RuleID, mdEscape(f.Title), mdEscape(loc))
		if f.Evidence != "" {
			fmt.Fprintf(&b, "<br>Evidence: %s", mdEscape(f.Evidence))
		}
		if f.Remediation != "" {
			fmt.Fprintf(&b, "<br>Fix: %s", mdEscape(f.Remediation))
		}
		b.WriteString("\n")
	}
	b.WriteString("\n</details>\n")
	_, err := io.WriteString(w, b.String())
	return err
}
