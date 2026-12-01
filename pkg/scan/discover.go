package scan

import (
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

// Inventory lists the agent components found on a machine or in a repository.
type Inventory struct {
	Agents           []AgentInstall `json:"agents,omitempty"`
	MCPServers       []MCPServer    `json:"mcp_servers,omitempty"`
	Skills           []Skill        `json:"skills,omitempty"`
	InstructionFiles []string       `json:"instruction_files,omitempty"`
}

// AgentInstall is an agent whose configuration was found.
type AgentInstall struct {
	Name        string   `json:"name"`
	ConfigFiles []string `json:"config_files"`
}

// Skill is an installed agent skill.
type Skill struct {
	Name       string `json:"name"`
	Agent      string `json:"agent"`
	Path       string `json:"path"`
	HasScripts bool   `json:"has_scripts"`
}

// DiscoverOptions configures Discover. Zero values mean "this machine".
type DiscoverOptions struct {
	Options
	Home    string // user home directory
	AppData string // Windows %APPDATA%
	GOOS    string
}

type location struct {
	agent   string
	path    string // relative to home, slash-separated; "$APPDATA/..." for Windows roaming
	classes []FileClass
}

type skillRoot struct {
	agent string
	path  string
}

func userLocations(goos string) ([]location, []skillRoot) {
	instr := []FileClass{ClassInstructions}
	settings := []FileClass{ClassAgentSettings}
	mcp := []FileClass{ClassMCPConfig}
	settingsMCP := []FileClass{ClassAgentSettings, ClassMCPConfig}

	locs := []location{
		{"Claude Code", ".claude.json", mcp},
		{"Claude Code", ".claude/settings.json", settings},
		{"Claude Code", ".claude/settings.local.json", settings},
		{"Claude Code", ".claude/CLAUDE.md", instr},
		{"Cursor", ".cursor/mcp.json", mcp},
		{"Windsurf", ".codeium/windsurf/mcp_config.json", mcp},
		{"Windsurf", ".codeium/windsurf/memories/global_rules.md", instr},
		{"Codex", ".codex/config.toml", settingsMCP},
		{"Codex", ".codex/AGENTS.md", instr},
		{"Gemini CLI", ".gemini/settings.json", settingsMCP},
		{"Gemini CLI", ".gemini/GEMINI.md", instr},
	}
	switch goos {
	case "darwin":
		locs = append(locs,
			location{"Claude Desktop", "Library/Application Support/Claude/claude_desktop_config.json", mcp},
			location{"VS Code", "Library/Application Support/Code/User/mcp.json", mcp},
			location{"VS Code", "Library/Application Support/Code/User/settings.json", settingsMCP},
		)
	case "windows":
		locs = append(locs,
			location{"Claude Desktop", "$APPDATA/Claude/claude_desktop_config.json", mcp},
			location{"VS Code", "$APPDATA/Code/User/mcp.json", mcp},
			location{"VS Code", "$APPDATA/Code/User/settings.json", settingsMCP},
		)
	default:
		locs = append(locs,
			location{"Claude Desktop", ".config/Claude/claude_desktop_config.json", mcp},
			location{"VS Code", ".config/Code/User/mcp.json", mcp},
			location{"VS Code", ".config/Code/User/settings.json", settingsMCP},
		)
	}
	skills := []skillRoot{
		{"Claude Code", ".claude/skills"},
		{"Claude Code", ".claude/commands"},
		{"Claude Code", ".claude/agents"},
		{"Codex", ".codex/skills"},
		{"Cursor", ".cursor/skills"},
		{"Gemini CLI", ".gemini/skills"},
		{"Shared", ".agents/skills"},
	}
	return locs, skills
}

// Discover inventories the agents, MCP servers and skills configured for the
// current user and runs the scanner's checks over them.
func Discover(opts DiscoverOptions) (*Report, error) {
	if opts.Home == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		opts.Home = h
	}
	if opts.GOOS == "" {
		opts.GOOS = runtime.GOOS
	}
	if opts.AppData == "" {
		opts.AppData = os.Getenv("APPDATA")
	}
	rules := opts.rules()
	rep := newReport("discover", "~")
	inv := &Inventory{}
	agents := map[string]*AgentInstall{}
	note := func(agent, display string) {
		a := agents[agent]
		if a == nil {
			a = &AgentInstall{Name: agent}
			agents[agent] = a
		}
		for _, f := range a.ConfigFiles {
			if f == display {
				return
			}
		}
		a.ConfigFiles = append(a.ConfigFiles, display)
	}

	locs, skillRoots := userLocations(opts.GOOS)
	for _, l := range locs {
		abs := resolveUserPath(opts, l.path)
		if abs == "" {
			continue
		}
		content, ok := readTextFile(abs)
		if !ok {
			continue
		}
		display := displayPath(opts, abs)
		note(l.agent, display)
		rep.FilesScanned++
		rep.Findings = append(rep.Findings, scanContent(display, l.path, content, l.classes, rules)...)
		if hasClass(l.classes, ClassMCPConfig) {
			inv.MCPServers = append(inv.MCPServers, parseMCPFile(display, l.path, content)...)
		}
		if hasClass(l.classes, ClassInstructions) {
			inv.InstructionFiles = append(inv.InstructionFiles, display)
		}
	}

	for _, sr := range skillRoots {
		base := filepath.Join(opts.Home, filepath.FromSlash(sr.path))
		entries, err := os.ReadDir(base)
		if err != nil {
			continue
		}
		for _, e := range entries {
			p := filepath.Join(base, e.Name())
			if e.IsDir() {
				sk, findings, scanned := scanSkillDir(opts, sr.agent, p, rules)
				if sk == nil {
					continue
				}
				inv.Skills = append(inv.Skills, *sk)
				rep.FilesScanned += scanned
				rep.Findings = append(rep.Findings, findings...)
				note(sr.agent, displayPath(opts, base))
				continue
			}
			if strings.EqualFold(filepath.Ext(e.Name()), ".md") {
				content, ok := readTextFile(p)
				if !ok {
					continue
				}
				display := displayPath(opts, p)
				rep.FilesScanned++
				rep.Findings = append(rep.Findings, scanContent(display, display,
					content, []FileClass{ClassSkill, ClassInstructions}, rules)...)
				inv.InstructionFiles = append(inv.InstructionFiles, display)
				note(sr.agent, displayPath(opts, base))
			}
		}
	}

	for _, a := range agents {
		sort.Strings(a.ConfigFiles)
		inv.Agents = append(inv.Agents, *a)
	}
	sort.Slice(inv.Agents, func(i, j int) bool { return inv.Agents[i].Name < inv.Agents[j].Name })
	sort.Slice(inv.Skills, func(i, j int) bool { return inv.Skills[i].Path < inv.Skills[j].Path })
	rep.Inventory = inv
	rep.finalize()
	return rep, nil
}

// scanSkillDir scans one skill directory (SKILL.md plus bundled files, two
// levels deep).
func scanSkillDir(opts DiscoverOptions, agent, dir string, rules []*Rule) (*Skill, []Finding, int) {
	var findings []Finding
	scanned := 0
	sk := &Skill{Name: filepath.Base(dir), Agent: agent, Path: displayPath(opts, dir)}
	found := false
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		depth := strings.Count(filepath.ToSlash(rel), "/")
		if d.IsDir() {
			if p != dir && (skipDirs[d.Name()] || depth >= 2) {
				return filepath.SkipDir
			}
			return nil
		}
		name := strings.ToLower(d.Name())
		ext := filepath.Ext(name)
		var classes []FileClass
		switch {
		case name == "skill.md":
			classes = []FileClass{ClassSkill, ClassInstructions}
			found = true
		case ext == ".md":
			classes = []FileClass{ClassSkill}
			found = true
		case scriptExts[ext]:
			classes = []FileClass{ClassSkillScript}
			sk.HasScripts = true
		default:
			return nil
		}
		content, ok := readTextFile(p)
		if !ok {
			return nil
		}
		scanned++
		display := displayPath(opts, p)
		findings = append(findings, scanContent(display, display, content, classes, rules)...)
		return nil
	})
	if !found && !sk.HasScripts {
		return nil, nil, 0
	}
	return sk, findings, scanned
}

func resolveUserPath(opts DiscoverOptions, p string) string {
	if strings.HasPrefix(p, "$APPDATA/") {
		if opts.AppData == "" {
			return ""
		}
		return filepath.Join(opts.AppData, filepath.FromSlash(strings.TrimPrefix(p, "$APPDATA/")))
	}
	return filepath.Join(opts.Home, filepath.FromSlash(p))
}

// displayPath shortens paths under the home directory to "~/...", so reports
// can be shared without exposing the user name.
func displayPath(opts DiscoverOptions, abs string) string {
	if opts.AppData != "" {
		if rel, err := filepath.Rel(opts.AppData, abs); err == nil && !strings.HasPrefix(rel, "..") {
			return "%APPDATA%/" + filepath.ToSlash(rel)
		}
	}
	if rel, err := filepath.Rel(opts.Home, abs); err == nil && !strings.HasPrefix(rel, "..") {
		return "~/" + filepath.ToSlash(rel)
	}
	return filepath.ToSlash(abs)
}
