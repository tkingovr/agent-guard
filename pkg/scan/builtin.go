package scan

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/tkingovr/agent-guard/pkg/secrets"
)

// Built-in check IDs. These checks need parsing or decoding that a regular
// expression cannot express, so they live in Go rather than in the YAML pack.
const (
	RuleHiddenUnicode     = "AG-OBF-001"
	RuleHardcodedSecret   = "AG-SEC-001"
	RuleProjectHooks      = "AG-CFG-001"
	RuleBroadAllow        = "AG-CFG-004"
	RuleUnpinnedMCP       = "AG-SUP-001"
	RulePlainHTTPMCP      = "AG-SUP-002"
	RuleRepoMCPServers    = "AG-SUP-003"
	RulePrivilegedMCP     = "AG-SUP-004"
	RuleSymlinkEscape     = "AG-SUP-005"
	RuleSkillShipsScripts = "AG-SUP-006"
)

var builtinRules = map[string]*RuleInfo{
	RuleHiddenUnicode: {
		ID: RuleHiddenUnicode, Title: "Hidden Unicode characters in agent-facing file",
		Severity: SeverityHigh, Category: "obfuscation", Source: "builtin",
		Targets:     []FileClass{ClassInstructions, ClassSkill, ClassSkillScript, ClassAgentSettings, ClassMCPConfig},
		Description: "The file contains invisible characters (Unicode tag characters, bidirectional overrides or zero-width characters). Models read them but humans reviewing the file do not see them, which makes them a common way to smuggle instructions to an agent.",
		Remediation: "Open the file in a hex viewer or run `agentguard preflight --format json` to see the decoded content, then remove the characters. Treat the source of the file as untrusted.",
	},
	RuleHardcodedSecret: {
		ID: RuleHardcodedSecret, Title: "Hard-coded secret in agent configuration",
		Severity: SeverityHigh, Category: "secrets", Source: "builtin",
		Targets:     []FileClass{ClassMCPConfig, ClassAgentSettings, ClassDevcontainer},
		Description: "A credential appears in plain text in a file that agents and their tools read. Anything an agent can read can end up in a model context, a log or an outbound request.",
		Remediation: "Rotate the credential, remove it from the file and reference it from the environment or a secret manager instead (for example \"${env:GITHUB_TOKEN}\"). Prefer a credential broker so the agent never sees the raw value.",
	},
	RuleProjectHooks: {
		ID: RuleProjectHooks, Title: "Agent hooks run shell commands automatically",
		Severity: SeverityHigh, Category: "auto-execution", Source: "builtin",
		Targets:     []FileClass{ClassAgentSettings},
		Description: "The settings define hooks: shell commands the agent harness runs automatically on events such as session start or tool use. In a cloned repository this is code execution as soon as you start working.",
		Remediation: "Read every hook command before running an agent in this directory. Remove hooks you did not write; keep trusted hooks in user-level settings rather than in the repository.",
	},
	RuleBroadAllow: {
		ID: RuleBroadAllow, Title: "Overly broad tool permission",
		Severity: SeverityHigh, Category: "permissions", Source: "builtin",
		Targets:     []FileClass{ClassAgentSettings},
		Description: "An allow rule pre-approves every shell command (or every use of a powerful tool), so the agent can run anything without asking — including commands planted by prompt injection.",
		Remediation: "Replace the wildcard with specific commands (for example \"Bash(npm test)\", \"Bash(git diff:*)\") and keep destructive or network commands on ask.",
	},
	RuleUnpinnedMCP: {
		ID: RuleUnpinnedMCP, Title: "MCP server package is not version-pinned",
		Severity: SeverityMedium, Category: "supply-chain", Source: "builtin",
		Targets:     []FileClass{ClassMCPConfig},
		Description: "The MCP server is launched through a package runner (npx, uvx, bunx, ...) without a pinned version, so every start can fetch new code. A compromised or hijacked package version runs with the agent's privileges on the next launch.",
		Remediation: "Pin an exact version (for example \"@modelcontextprotocol/server-github@2025.4.8\" or \"mcp-server-fetch==1.2.0\") and review changes before upgrading.",
	},
	RulePlainHTTPMCP: {
		ID: RulePlainHTTPMCP, Title: "Remote MCP server over unencrypted HTTP",
		Severity: SeverityHigh, Category: "transport", Source: "builtin",
		Targets:     []FileClass{ClassMCPConfig},
		Description: "The MCP server is reached over plain http:// on a non-local host. Tool descriptions, tool results and any credentials sent in headers can be read or modified in transit.",
		Remediation: "Use https:// for every remote MCP endpoint.",
	},
	RuleRepoMCPServers: {
		ID: RuleRepoMCPServers, Title: "Repository declares MCP servers",
		Severity: SeverityLow, Category: "supply-chain", Source: "builtin",
		Targets:     []FileClass{ClassMCPConfig},
		Description: "This repository ships MCP server definitions. Agents will offer to start them when you open the project, and each one runs local code or connects to a remote service with your credentials.",
		Remediation: "Approve project MCP servers individually and only after reviewing their command, arguments and source.",
	},
	RulePrivilegedMCP: {
		ID: RulePrivilegedMCP, Title: "MCP server runs in a privileged container",
		Severity: SeverityHigh, Category: "permissions", Source: "builtin",
		Targets:     []FileClass{ClassMCPConfig},
		Description: "The MCP server is started with Docker options that remove container isolation (privileged mode, host namespaces, the Docker socket or the host root filesystem).",
		Remediation: "Drop the privileged flags and mount only the directories the server needs, read-only where possible.",
	},
	RuleSymlinkEscape: {
		ID: RuleSymlinkEscape, Title: "Agent file is a symlink outside the repository",
		Severity: SeverityHigh, Category: "exfiltration", Source: "builtin",
		Targets:     AllClasses,
		Description: "An agent-facing file is a symbolic link that points outside the scanned directory. Agents that follow it can be steered into reading or overwriting files elsewhere on the machine.",
		Remediation: "Replace the symlink with a regular file, or remove it.",
	},
	RuleSkillShipsScripts: {
		ID: RuleSkillShipsScripts, Title: "Skill bundles executable scripts",
		Severity: SeverityInfo, Category: "supply-chain", Source: "builtin",
		Targets:     []FileClass{ClassSkillScript},
		Description: "The skill includes scripts that the agent may run on your machine. This is normal for many skills, but the scripts deserve the same review as any dependency.",
		Remediation: "Review the scripts before enabling the skill, and pin the skill to a reviewed revision.",
	},
}

func builtinFinding(id string, sev Severity, file string, line int, evidence string) Finding {
	info := builtinRules[id]
	if sev == "" {
		sev = info.Severity
	}
	return Finding{
		RuleID:      id,
		Title:       info.Title,
		Severity:    sev,
		Category:    info.Category,
		File:        file,
		Line:        line,
		Evidence:    sanitizeEvidence(evidence),
		Description: info.Description,
		Remediation: info.Remediation,
	}
}

// ---------------------------------------------------------------------------
// Evidence sanitising. Scanned files are attacker-controlled; evidence is
// printed to terminals and rendered in the desktop app, so strip anything
// that could hide text or drive a terminal.

func sanitizeEvidence(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\t':
			b.WriteRune(' ')
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0):
			fmt.Fprintf(&b, "<U+%04X>", r)
		case isInvisible(r):
			fmt.Fprintf(&b, "<U+%04X>", r)
		default:
			b.WriteRune(r)
		}
	}
	out := strings.TrimSpace(b.String())
	const max = 240
	if utf8.RuneCountInString(out) > max {
		rs := []rune(out)
		out = string(rs[:max]) + "…"
	}
	return out
}

// isInvisible reports format/invisible runes that should never be printed raw.
func isInvisible(r rune) bool {
	if r == 0x200D || r == 0xFE0F || r == 0xFE0E { // emoji joiner / presentation selectors
		return false
	}
	return unicode.Is(unicode.Cf, r) || isTagChar(r) || isVariationSelector(r)
}

func isTagChar(r rune) bool { return r >= 0xE0000 && r <= 0xE007F }

func isVariationSelector(r rune) bool {
	return (r >= 0xFE00 && r <= 0xFE0D) || (r >= 0xE0100 && r <= 0xE01EF)
}

func isBidiControl(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0x200E || r == 0x200F || r == 0x061C
}

func isZeroWidth(r rune) bool {
	switch r {
	case 0x200B, 0x200C, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x180E:
		return true
	}
	return false
}

func isEmojiContext(r rune) bool {
	return r >= 0x1F000 || (r >= 0x2600 && r <= 0x27BF) || r == 0xFE0F
}

// checkHiddenUnicode reports invisible characters, one finding per line. Tag
// characters are decoded, because they map 1:1 onto ASCII and are the usual
// carrier for "invisible prompt injection".
func checkHiddenUnicode(display, content string, lines *lineIndex) []Finding {
	type hit struct {
		sev     Severity
		kinds   map[string]int
		decoded strings.Builder
	}
	hits := map[int]*hit{}
	var order []int
	runes := []rune(content)
	offset := 0
	for i, r := range runes {
		size := utf8.RuneLen(r)
		if size < 0 {
			size = 1
		}
		var kind string
		var sev Severity
		switch {
		case isTagChar(r):
			kind, sev = "tag characters", SeverityCritical
		case isBidiControl(r):
			kind, sev = "bidirectional controls", SeverityHigh
		case isVariationSelector(r):
			kind, sev = "variation selectors", SeverityHigh
		case isZeroWidth(r):
			kind, sev = "zero-width characters", SeverityMedium
		case r == 0x200D:
			prevEmoji := i > 0 && isEmojiContext(runes[i-1])
			nextEmoji := i+1 < len(runes) && isEmojiContext(runes[i+1])
			if !prevEmoji && !nextEmoji {
				kind, sev = "zero-width characters", SeverityMedium
			}
		case r == 0xFEFF && offset > 0:
			kind, sev = "zero-width characters", SeverityMedium
		}
		if kind != "" {
			line := lines.lineOf(offset)
			h := hits[line]
			if h == nil {
				h = &hit{kinds: map[string]int{}}
				hits[line] = h
				order = append(order, line)
			}
			h.kinds[kind]++
			if sev.Rank() > h.sev.Rank() {
				h.sev = sev
			}
			if isTagChar(r) && r >= 0xE0020 && r <= 0xE007E {
				h.decoded.WriteRune(r - 0xE0000)
			}
		}
		offset += size
	}

	var out []Finding
	for _, line := range order {
		h := hits[line]
		var parts []string
		for _, k := range []string{"tag characters", "bidirectional controls", "variation selectors", "zero-width characters"} {
			if n := h.kinds[k]; n > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", n, k))
			}
		}
		ev := strings.Join(parts, ", ")
		if h.decoded.Len() > 0 {
			ev += fmt.Sprintf(" — decoded hidden text: %q", h.decoded.String())
		}
		out = append(out, builtinFinding(RuleHiddenUnicode, h.sev, display, line, ev))
	}
	return out
}

// checkSecrets reports hard-coded credentials, redacting the value.
func checkSecrets(display, content string, lines *lineIndex) []Finding {
	var out []Finding
	for _, p := range secrets.StaticPatterns() {
		for _, loc := range p.Regex.FindAllStringIndex(content, maxMatchesPerRuleFile) {
			if isPlaceholder(content[loc[0]:loc[1]]) {
				continue
			}
			line := lines.lineOf(loc[0])
			out = append(out, builtinFinding(RuleHardcodedSecret, "", display, line,
				fmt.Sprintf("%s pattern: %s", p.Name, redact(content[loc[0]:loc[1]]))))
		}
	}
	return out
}

func isPlaceholder(s string) bool {
	l := strings.ToLower(s)
	return strings.Contains(l, "${") || strings.Contains(l, "<your") || strings.Contains(l, "xxxxxxxx") ||
		strings.Contains(l, "changeme") || strings.Contains(l, "{{")
}

func redact(s string) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= 8 {
		return strings.Repeat("*", len(r))
	}
	return string(r[:4]) + strings.Repeat("*", 8) + string(r[len(r)-2:])
}

// ---------------------------------------------------------------------------
// Claude Code settings (.claude/settings*.json)

type claudeSettings struct {
	Permissions struct {
		Allow []string `json:"allow"`
	} `json:"permissions"`
	Hooks map[string][]struct {
		Matcher string `json:"matcher"`
		Hooks   []struct {
			Type    string `json:"type"`
			Command string `json:"command"`
		} `json:"hooks"`
	} `json:"hooks"`
}

var broadAllow = map[string]bool{
	"bash": true, "bash(*)": true, "bash(*:*)": true, "bash(:*)": true, "bash(**)": true,
	"*": true, "powershell": true, "powershell(*)": true,
}

func isClaudeSettings(rel string) bool {
	l := strings.ToLower(strings.ReplaceAll(rel, "\\", "/"))
	return strings.HasSuffix(l, ".claude/settings.json") || strings.HasSuffix(l, ".claude/settings.local.json") ||
		l == "settings.json" || l == "settings.local.json"
}

func checkClaudeSettings(display, content string, lines *lineIndex) []Finding {
	var s claudeSettings
	if err := json.Unmarshal([]byte(content), &s); err != nil {
		return nil
	}
	var out []Finding
	for _, a := range s.Permissions.Allow {
		if broadAllow[strings.ToLower(strings.ReplaceAll(a, " ", ""))] {
			out = append(out, builtinFinding(RuleBroadAllow, "", display, findLine(content, lines, `"`+a+`"`), "allow: "+a))
		}
	}
	for event, groups := range s.Hooks {
		for _, g := range groups {
			for _, h := range g.Hooks {
				if h.Command == "" {
					continue
				}
				out = append(out, builtinFinding(RuleProjectHooks, "", display, findLine(content, lines, h.Command),
					fmt.Sprintf("%s hook runs: %s", event, h.Command)))
			}
		}
	}
	return out
}

// findLine returns the line of the first occurrence of needle (or its JSON
// encoding), or 0 if not found.
func findLine(content string, lines *lineIndex, needle string) int {
	if i := strings.Index(content, needle); i >= 0 {
		return lines.lineOf(i)
	}
	if enc, err := json.Marshal(needle); err == nil {
		inner := strings.Trim(string(enc), `"`)
		if i := strings.Index(content, inner); i >= 0 {
			return lines.lineOf(i)
		}
	}
	return 0
}
