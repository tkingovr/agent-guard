package scan

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"sort"
	"strings"
)

// MCPServer is one MCP server declaration found in a configuration file.
type MCPServer struct {
	Name      string   `json:"name"`
	Source    string   `json:"source"`
	Scope     string   `json:"scope,omitempty"`
	Transport string   `json:"transport"`
	Command   string   `json:"command,omitempty"`
	Args      []string `json:"args,omitempty"`
	URL       string   `json:"url,omitempty"`
	EnvKeys   []string `json:"env_keys,omitempty"`
}

type rawServer struct {
	Command string            `json:"command"`
	Args    []string          `json:"args"`
	URL     string            `json:"url"`
	HTTPURL string            `json:"httpUrl"`
	Type    string            `json:"type"`
	Env     map[string]string `json:"env"`
}

// parseMCPJSON extracts server declarations from the JSON layouts used by
// Claude Code/Desktop, Cursor, Windsurf, Gemini CLI ("mcpServers"), VS Code
// ("servers", or "mcp.servers" in settings.json) and ~/.claude.json
// (top-level plus per-project "mcpServers").
func parseMCPJSON(source, content string) []MCPServer {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal([]byte(stripJSONComments(content)), &doc); err != nil {
		return nil
	}
	var out []MCPServer
	collect := func(raw json.RawMessage, scope string) {
		var m map[string]rawServer
		if err := json.Unmarshal(raw, &m); err != nil {
			return
		}
		for name, r := range m {
			out = append(out, r.toServer(name, source, scope))
		}
	}
	if v, ok := doc["mcpServers"]; ok {
		collect(v, "")
	}
	if v, ok := doc["servers"]; ok {
		collect(v, "")
	}
	if v, ok := doc["mcp"]; ok {
		var inner map[string]json.RawMessage
		if json.Unmarshal(v, &inner) == nil {
			if s, ok := inner["servers"]; ok {
				collect(s, "")
			}
		}
	}
	if v, ok := doc["projects"]; ok {
		var projects map[string]map[string]json.RawMessage
		if json.Unmarshal(v, &projects) == nil {
			for dir, p := range projects {
				if s, ok := p["mcpServers"]; ok {
					collect(s, "project "+dir)
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Scope != out[j].Scope {
			return out[i].Scope < out[j].Scope
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func (r rawServer) toServer(name, source, scope string) MCPServer {
	s := MCPServer{Name: name, Source: source, Scope: scope, Command: r.Command, Args: r.Args}
	s.URL = r.URL
	if s.URL == "" {
		s.URL = r.HTTPURL
	}
	switch {
	case r.Type != "":
		s.Transport = r.Type
	case s.URL != "":
		s.Transport = "http"
	default:
		s.Transport = "stdio"
	}
	for k := range r.Env {
		s.EnvKeys = append(s.EnvKeys, k)
	}
	sort.Strings(s.EnvKeys)
	return s
}

// parseMCPTOML extracts [mcp_servers.<name>] tables from a Codex config.toml.
// It understands the subset of TOML those tables use: string values, string
// arrays and an inline env table.
func parseMCPTOML(source, content string) []MCPServer {
	var out []MCPServer
	var cur *MCPServer
	flush := func() {
		if cur != nil {
			if cur.Transport == "" {
				cur.Transport = "stdio"
				if cur.URL != "" {
					cur.Transport = "http"
				}
			}
			sort.Strings(cur.EnvKeys)
			out = append(out, *cur)
			cur = nil
		}
	}
	sc := bufio.NewScanner(strings.NewReader(content))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	envTable := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			header := strings.Trim(line, "[] ")
			envTable = false
			if strings.HasPrefix(header, "mcp_servers.") {
				rest := strings.TrimPrefix(header, "mcp_servers.")
				if strings.HasSuffix(rest, ".env") {
					envTable = true
					continue
				}
				flush()
				cur = &MCPServer{Name: strings.Trim(rest, `"`), Source: source}
				continue
			}
			flush()
			continue
		}
		if cur == nil {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		if envTable {
			cur.EnvKeys = append(cur.EnvKeys, key)
			continue
		}
		switch key {
		case "command":
			cur.Command = tomlString(val)
		case "url":
			cur.URL = tomlString(val)
		case "args":
			cur.Args = tomlStringArray(val)
		case "env":
			for _, kv := range strings.Split(strings.Trim(val, "{} "), ",") {
				k, _, ok := strings.Cut(kv, "=")
				if !ok {
					continue
				}
				cur.EnvKeys = append(cur.EnvKeys, strings.Trim(strings.TrimSpace(k), `"`))
			}
		}
	}
	flush()
	return out
}

func tomlString(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		return v[1 : len(v)-1]
	}
	return v
}

func tomlStringArray(v string) []string {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "[")
	v = strings.TrimSuffix(v, "]")
	var out []string
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		out = append(out, tomlString(part))
	}
	return out
}

// stripJSONComments removes // and /* */ comments outside strings, so JSONC
// files (VS Code settings) can be parsed with encoding/json.
func stripJSONComments(s string) string {
	var b strings.Builder
	inStr, esc := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inStr {
			b.WriteByte(c)
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			b.WriteByte(c)
			continue
		}
		if c == '/' && i+1 < len(s) && s[i+1] == '/' {
			for i < len(s) && s[i] != '\n' {
				i++
			}
			if i < len(s) {
				b.WriteByte('\n')
			}
			continue
		}
		if c == '/' && i+1 < len(s) && s[i+1] == '*' {
			i += 2
			for i+1 < len(s) && !(s[i] == '*' && s[i+1] == '/') {
				if s[i] == '\n' {
					b.WriteByte('\n')
				}
				i++
			}
			i++
			continue
		}
		b.WriteByte(c)
	}
	return removeTrailingCommas(b.String())
}

// removeTrailingCommas drops commas directly before } or ] (outside strings).
func removeTrailingCommas(s string) string {
	var b strings.Builder
	inStr, esc := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inStr {
			b.WriteByte(c)
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
		}
		if c == ',' {
			j := i + 1
			for j < len(s) && (s[j] == ' ' || s[j] == '\t' || s[j] == '\n' || s[j] == '\r') {
				j++
			}
			if j < len(s) && (s[j] == '}' || s[j] == ']') {
				continue
			}
		}
		b.WriteByte(c)
	}
	return b.String()
}

func parseMCPFile(source, rel, content string) []MCPServer {
	if strings.HasSuffix(strings.ToLower(rel), ".toml") {
		return parseMCPTOML(source, content)
	}
	return parseMCPJSON(source, content)
}

// ---------------------------------------------------------------------------
// Checks over parsed servers.

var packageRunners = map[string]string{
	"npx": "npm", "bunx": "npm", "pnpx": "npm",
	"uvx": "pypi", "pipx": "pypi",
}

// unpinnedPackage returns the package spec if the server is launched through
// a package runner without an exact version, or "" otherwise.
func unpinnedPackage(s MCPServer) string {
	cmd := strings.ToLower(path.Base(strings.ReplaceAll(s.Command, "\\", "/")))
	cmd = strings.TrimSuffix(cmd, ".cmd")
	cmd = strings.TrimSuffix(cmd, ".exe")
	args := s.Args
	eco, ok := packageRunners[cmd]
	if !ok {
		// "pnpm dlx pkg", "yarn dlx pkg", "pipx run pkg"
		if (cmd == "pnpm" || cmd == "yarn") && len(args) > 0 && args[0] == "dlx" {
			eco, args = "npm", args[1:]
		} else {
			return ""
		}
	}
	if cmd == "pipx" {
		if len(args) == 0 || args[0] != "run" {
			return ""
		}
		args = args[1:]
	}

	// uvx --from "pkg==1.0" entrypoint
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "--from" {
			if pinnedSpec(eco, args[i+1]) {
				return ""
			}
			return args[i+1]
		}
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			// flags that take a value
			if a == "-p" || a == "--package" || a == "--python" || a == "--with" {
				i++
			}
			continue
		}
		if pinnedSpec(eco, a) {
			return ""
		}
		return a
	}
	return ""
}

func pinnedSpec(eco, spec string) bool {
	switch eco {
	case "npm":
		at := strings.LastIndex(spec, "@")
		if at <= 0 { // no version, or only a scope prefix
			return false
		}
		v := spec[at+1:]
		return v != "" && v != "latest" && v != "next" && (v[0] >= '0' && v[0] <= '9')
	case "pypi":
		if i := strings.Index(spec, "=="); i > 0 {
			return true
		}
		if i := strings.LastIndex(spec, "@"); i > 0 { // uvx pkg@1.2.3
			v := spec[i+1:]
			return v != "" && v != "latest" && v[0] >= '0' && v[0] <= '9'
		}
		return false
	}
	return true
}

func isLocalHost(h string) bool {
	h = strings.ToLower(h)
	return h == "localhost" || h == "127.0.0.1" || h == "::1" || strings.HasSuffix(h, ".localhost") || h == "0.0.0.0"
}

var dangerousDockerArgs = []string{
	"--privileged", "--pid=host", "--network=host", "--net=host", "--ipc=host",
	"/var/run/docker.sock", "--cap-add=all", "--cap-add=sys_admin",
}

func privilegedDockerArg(s MCPServer) string {
	cmd := strings.ToLower(path.Base(strings.ReplaceAll(s.Command, "\\", "/")))
	if cmd != "docker" && cmd != "podman" && cmd != "docker.exe" && cmd != "podman.exe" {
		return ""
	}
	for i, a := range s.Args {
		la := strings.ToLower(a)
		joined := la
		if (la == "--network" || la == "--net" || la == "--pid" || la == "--ipc" || la == "--cap-add") && i+1 < len(s.Args) {
			joined = la + "=" + strings.ToLower(s.Args[i+1])
		}
		for _, d := range dangerousDockerArgs {
			if strings.Contains(joined, d) {
				return a
			}
		}
		if (la == "-v" || la == "--volume") && i+1 < len(s.Args) {
			src, _, _ := strings.Cut(s.Args[i+1], ":")
			if src == "/" || src == "C:\\" || src == "~" || src == "$HOME" || src == "${HOME}" {
				return a + " " + s.Args[i+1]
			}
		}
	}
	return ""
}

func checkMCPServers(display, content string, lines *lineIndex, servers []MCPServer) []Finding {
	var out []Finding
	for _, s := range servers {
		line := findLine(content, lines, `"`+s.Name+`"`)
		if line == 0 {
			line = findLine(content, lines, s.Name)
		}
		label := s.Name
		if s.Scope != "" {
			label += " (" + s.Scope + ")"
		}
		if pkg := unpinnedPackage(s); pkg != "" {
			out = append(out, builtinFinding(RuleUnpinnedMCP, "", display, line,
				fmt.Sprintf("server %s: %s %s", label, s.Command, pkg)))
		}
		if s.URL != "" {
			if u, err := url.Parse(s.URL); err == nil && u.Scheme == "http" && !isLocalHost(u.Hostname()) {
				out = append(out, builtinFinding(RulePlainHTTPMCP, "", display, line,
					fmt.Sprintf("server %s: %s://%s", label, u.Scheme, u.Host)))
			}
		}
		if arg := privilegedDockerArg(s); arg != "" {
			out = append(out, builtinFinding(RulePrivilegedMCP, "", display, line,
				fmt.Sprintf("server %s: %s %s", label, s.Command, arg)))
		}
	}
	return out
}
