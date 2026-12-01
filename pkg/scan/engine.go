package scan

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// maxFileSize is the largest file the scanner reads (agent files are small;
// anything bigger is almost certainly not one).
const maxFileSize = 2 << 20

// Options configures a scan.
type Options struct {
	// Rules are the YAML pattern rules to run. Nil means DefaultRules().
	Rules []*Rule
}

func (o Options) rules() []*Rule {
	if o.Rules == nil {
		return DefaultRules()
	}
	return o.Rules
}

// scanContent runs every applicable YAML rule and built-in check over one
// file's content. rel is the path used for name-based decisions; display is
// what appears in findings.
func scanContent(display, rel, content string, classes []FileClass, rules []*Rule) []Finding {
	if len(classes) == 0 {
		return nil
	}
	lines := newLineIndex(content)
	var out []Finding
	for _, r := range rules {
		if intersects(r.Targets, classes) {
			out = append(out, r.apply(display, content, lines)...)
		}
	}
	if intersects(builtinRules[RuleHiddenUnicode].Targets, classes) {
		out = append(out, checkHiddenUnicode(display, content, lines)...)
	}
	if intersects(builtinRules[RuleHardcodedSecret].Targets, classes) {
		out = append(out, checkSecrets(display, content, lines)...)
	}
	if hasClass(classes, ClassAgentSettings) && isClaudeSettings(rel) {
		out = append(out, checkClaudeSettings(display, content, lines)...)
	}
	if hasClass(classes, ClassMCPConfig) {
		out = append(out, checkMCPServers(display, content, lines, parseMCPFile(display, rel, content))...)
	}
	return out
}

// readTextFile reads a regular file if it is small and looks like text.
func readTextFile(p string) (string, bool) {
	fi, err := os.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxFileSize {
		return "", false
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return "", false
	}
	probe := data
	if len(probe) > 8000 {
		probe = probe[:8000]
	}
	if bytes.IndexByte(probe, 0) >= 0 {
		return "", false
	}
	return string(data), true
}

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, ".venv": true, "venv": true,
	"__pycache__": true, ".tox": true, ".mypy_cache": true, ".pytest_cache": true,
	".next": true, ".nuxt": true, ".terraform": true, ".gradle": true,
}

// walkAgentFiles calls fn for every agent-relevant file under root, in
// lexical order. rel is slash-separated and relative to root. Symlinks are
// reported but not followed.
func walkAgentFiles(root string, fn func(rel, abs string, classes []FileClass, isSymlink bool)) error {
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable entries are skipped, not fatal
		}
		if d.IsDir() {
			if p != root && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		classes := Classify(rel)
		if len(classes) == 0 {
			return nil
		}
		fn(rel, p, classes, d.Type()&fs.ModeSymlink != 0)
		return nil
	})
}

// Preflight scans dir — typically a repository you are about to open with a
// coding agent — for poisoned agent files and risky agent configuration.
func Preflight(dir string, opts Options) (*Report, error) {
	root, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(root); err != nil {
		return nil, err
	}
	rules := opts.rules()
	rep := newReport("preflight", root)
	var mcp []MCPServer
	skillDirsWithScripts := map[string]string{}

	err = walkAgentFiles(root, func(rel, abs string, classes []FileClass, isSymlink bool) {
		if isSymlink {
			if target, ok := symlinkEscapes(root, abs); ok {
				rep.Findings = append(rep.Findings, builtinFinding(RuleSymlinkEscape, "", rel, 0, rel+" -> "+target))
			}
			return
		}
		content, ok := readTextFile(abs)
		if !ok {
			return
		}
		rep.FilesScanned++
		rep.Findings = append(rep.Findings, scanContent(rel, rel, content, classes, rules)...)

		if hasClass(classes, ClassMCPConfig) {
			mcp = append(mcp, parseMCPFile(rel, rel, content)...)
		}
		if hasClass(classes, ClassSkillScript) {
			dir := pathDir(rel)
			if _, seen := skillDirsWithScripts[dir]; !seen {
				skillDirsWithScripts[dir] = rel
			}
		}
	})
	if err != nil {
		return nil, err
	}

	if len(mcp) > 0 {
		bySource := map[string][]string{}
		var sources []string
		for _, s := range mcp {
			if _, ok := bySource[s.Source]; !ok {
				sources = append(sources, s.Source)
			}
			bySource[s.Source] = append(bySource[s.Source], s.Name)
		}
		for _, src := range sources {
			rep.Findings = append(rep.Findings, builtinFinding(RuleRepoMCPServers, "", src, 0,
				"servers: "+strings.Join(bySource[src], ", ")))
		}
	}
	for dir, first := range skillDirsWithScripts {
		rep.Findings = append(rep.Findings, builtinFinding(RuleSkillShipsScripts, "", first, 0, "skill directory: "+dir))
	}
	rep.Inventory = &Inventory{MCPServers: mcp}
	rep.finalize()
	return rep, nil
}

func pathDir(rel string) string {
	i := strings.LastIndex(rel, "/")
	if i < 0 {
		return "."
	}
	return rel[:i]
}

// symlinkEscapes reports whether the symlink at p resolves outside root.
func symlinkEscapes(root, p string) (string, bool) {
	target, err := os.Readlink(p)
	if err != nil {
		return "", false
	}
	abs := target
	if !filepath.IsAbs(abs) {
		abs = filepath.Join(filepath.Dir(p), target)
	}
	abs = filepath.Clean(abs)
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = resolved
	}
	rootResolved := root
	if r, err := filepath.EvalSymlinks(root); err == nil {
		rootResolved = r
	}
	rel, err := filepath.Rel(rootResolved, abs)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return target, true
	}
	return "", false
}
