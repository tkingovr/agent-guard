package scan

import (
	"path"
	"strings"
)

// FileClass describes what role a file plays for a coding agent. Rules target
// one or more classes.
type FileClass string

// File classes understood by the rule engine.
const (
	// ClassInstructions: natural-language files an agent reads as guidance
	// (CLAUDE.md, AGENTS.md, .cursorrules, Copilot instructions, ...).
	ClassInstructions FileClass = "instructions"
	// ClassSkill: an agent skill definition (SKILL.md) or packaged
	// command/sub-agent prompt.
	ClassSkill FileClass = "skill"
	// ClassSkillScript: an executable or script shipped inside a skill.
	ClassSkillScript FileClass = "skill-script"
	// ClassAgentSettings: agent permission/behaviour settings.
	ClassAgentSettings FileClass = "agent-settings"
	// ClassMCPConfig: a file that declares MCP servers.
	ClassMCPConfig FileClass = "mcp-config"
	// ClassEditorTasks: editor task definitions that can run automatically.
	ClassEditorTasks FileClass = "editor-tasks"
	// ClassDevcontainer: dev container definitions with lifecycle commands.
	ClassDevcontainer FileClass = "devcontainer"
)

// AllClasses lists every file class.
var AllClasses = []FileClass{
	ClassInstructions, ClassSkill, ClassSkillScript, ClassAgentSettings,
	ClassMCPConfig, ClassEditorTasks, ClassDevcontainer,
}

func validClass(c FileClass) bool {
	for _, k := range AllClasses {
		if k == c {
			return true
		}
	}
	return false
}

var instructionBasenames = map[string]bool{
	"claude.md":               true,
	"claude.local.md":         true,
	"agents.md":               true,
	"agents.override.md":      true,
	"gemini.md":               true,
	".cursorrules":            true,
	".windsurfrules":          true,
	".clinerules":             true,
	".goosehints":             true,
	"copilot-instructions.md": true,
}

var instructionDirs = []string{
	".cursor/rules/",
	".windsurf/rules/",
	".clinerules/",
	".roo/rules/",
	".github/instructions/",
	".github/prompts/",
	".github/chatmodes/",
	".claude/commands/",
	".claude/agents/",
	".gemini/commands/",
	".codex/prompts/",
}

var skillRoots = []string{
	".claude/skills/",
	".codex/skills/",
	".agents/skills/",
	".cursor/skills/",
	".gemini/skills/",
	"skills/",
}

var scriptExts = map[string]bool{
	".sh": true, ".bash": true, ".zsh": true, ".fish": true,
	".py": true, ".js": true, ".mjs": true, ".cjs": true, ".ts": true,
	".ps1": true, ".psm1": true, ".bat": true, ".cmd": true,
	".rb": true, ".pl": true, ".php": true, ".lua": true,
}

var settingsPaths = map[string]bool{
	".claude/settings.json":       true,
	".claude/settings.local.json": true,
	".gemini/settings.json":       true,
	".codex/config.toml":          true,
	".vscode/settings.json":       true,
	".cursor/cli.json":            true,
}

var mcpPaths = map[string]bool{
	".mcp.json":                  true,
	"mcp.json":                   true,
	".cursor/mcp.json":           true,
	".vscode/mcp.json":           true,
	".roo/mcp.json":              true,
	".gemini/settings.json":      true,
	".codex/config.toml":         true,
	"claude_desktop_config.json": true,
	"mcp_config.json":            true,
}

// Classify returns the agent-relevant classes of a file, given its path
// relative to the scan root (either separator style is accepted). An empty
// result means the scanner ignores the file.
func Classify(rel string) []FileClass {
	p := strings.ReplaceAll(rel, "\\", "/")
	p = strings.TrimPrefix(p, "./")
	lp := strings.ToLower(p)
	base := path.Base(lp)
	ext := path.Ext(base)

	var out []FileClass
	add := func(c FileClass) {
		for _, x := range out {
			if x == c {
				return
			}
		}
		out = append(out, c)
	}

	// hasSuffixPath matches "x/y" at the end of the path, at a segment boundary.
	hasSuffixPath := func(suffix string) bool {
		return lp == suffix || strings.HasSuffix(lp, "/"+suffix)
	}
	containsDir := func(dir string) bool {
		return strings.HasPrefix(lp, dir) || strings.Contains(lp, "/"+dir)
	}

	if instructionBasenames[base] {
		add(ClassInstructions)
	}
	for _, d := range instructionDirs {
		if containsDir(d) && (ext == ".md" || ext == ".mdc" || ext == ".txt" || ext == "") {
			add(ClassInstructions)
		}
	}
	if base == "skill.md" {
		add(ClassSkill)
		add(ClassInstructions)
	}
	for _, r := range skillRoots {
		if !containsDir(r) {
			continue
		}
		if ext == ".md" {
			add(ClassSkill)
		}
		if scriptExts[ext] {
			add(ClassSkillScript)
		}
	}
	for s := range settingsPaths {
		if hasSuffixPath(s) {
			add(ClassAgentSettings)
		}
	}
	for s := range mcpPaths {
		if hasSuffixPath(s) {
			add(ClassMCPConfig)
		}
	}
	if hasSuffixPath(".vscode/tasks.json") {
		add(ClassEditorTasks)
	}
	if hasSuffixPath(".devcontainer.json") || hasSuffixPath(".devcontainer/devcontainer.json") ||
		(containsDir(".devcontainer/") && base == "devcontainer.json") {
		add(ClassDevcontainer)
	}
	return out
}

func hasClass(classes []FileClass, want FileClass) bool {
	for _, c := range classes {
		if c == want {
			return true
		}
	}
	return false
}

func intersects(a, b []FileClass) bool {
	for _, x := range a {
		if hasClass(b, x) {
			return true
		}
	}
	return false
}
