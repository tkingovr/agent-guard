package scan

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// RuleInfo is the metadata shared by YAML rules and built-in checks.
type RuleInfo struct {
	ID          string      `yaml:"id" json:"id"`
	Title       string      `yaml:"title" json:"title"`
	Severity    Severity    `yaml:"severity" json:"severity"`
	Category    string      `yaml:"category" json:"category"`
	Description string      `yaml:"description" json:"description"`
	Remediation string      `yaml:"remediation" json:"remediation"`
	Targets     []FileClass `yaml:"targets" json:"targets"`
	Source      string      `yaml:"-" json:"source"`
}

// RuleTests are example inputs embedded in a YAML rule. They document the
// rule and are executed by the test suite, so every community rule ships with
// proof that it fires (and does not fire) where intended.
type RuleTests struct {
	Match   []string `yaml:"match"`
	NoMatch []string `yaml:"no_match"`
}

// Rule is a pattern rule loaded from YAML.
type Rule struct {
	RuleInfo `yaml:",inline"`
	Patterns []string  `yaml:"patterns"`
	Tests    RuleTests `yaml:"tests"`

	compiled []*regexp.Regexp
}

type ruleFile struct {
	Rules []Rule `yaml:"rules"`
}

//go:embed rules/*.yaml
var embeddedRules embed.FS

// maxMatchesPerRuleFile caps findings per rule per file so a single noisy
// file cannot flood a report.
const maxMatchesPerRuleFile = 20

// DefaultRules returns the built-in YAML rule pack. It panics if the embedded
// rules are invalid, which the test suite guards against.
func DefaultRules() []*Rule {
	rules, err := LoadRules(embeddedRules, "rules", "builtin-pack")
	if err != nil {
		panic(fmt.Sprintf("agentguard: invalid embedded rule pack: %v", err))
	}
	return rules
}

// LoadRulesDir loads every *.yaml / *.yml file in dir.
func LoadRulesDir(dir string) ([]*Rule, error) {
	return LoadRules(os.DirFS(dir), ".", dir)
}

// LoadRules loads every *.yaml / *.yml file under root in fsys.
func LoadRules(fsys fs.FS, root, source string) ([]*Rule, error) {
	var files []string
	err := fs.WalkDir(fsys, root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(p))
		if ext == ".yaml" || ext == ".yml" {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)

	var out []*Rule
	ids := map[string]string{}
	for _, f := range files {
		data, err := fs.ReadFile(fsys, f)
		if err != nil {
			return nil, err
		}
		var rf ruleFile
		dec := yaml.NewDecoder(strings.NewReader(string(data)))
		dec.KnownFields(true)
		if err := dec.Decode(&rf); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		for i := range rf.Rules {
			r := rf.Rules[i]
			r.Source = source
			if err := r.compile(); err != nil {
				return nil, fmt.Errorf("%s: %w", f, err)
			}
			if prev, dup := ids[r.ID]; dup {
				return nil, fmt.Errorf("%s: duplicate rule id %s (also in %s)", f, r.ID, prev)
			}
			if builtinRules[r.ID] != nil {
				return nil, fmt.Errorf("%s: rule id %s is reserved for a built-in check", f, r.ID)
			}
			ids[r.ID] = f
			out = append(out, &r)
		}
	}
	return out, nil
}

func (r *Rule) compile() error {
	if r.ID == "" {
		return fmt.Errorf("rule without id")
	}
	if r.Title == "" || r.Description == "" {
		return fmt.Errorf("rule %s: title and description are required", r.ID)
	}
	if !r.Severity.Valid() {
		return fmt.Errorf("rule %s: invalid severity %q", r.ID, r.Severity)
	}
	if len(r.Targets) == 0 {
		return fmt.Errorf("rule %s: at least one target is required", r.ID)
	}
	for _, t := range r.Targets {
		if !validClass(t) {
			return fmt.Errorf("rule %s: unknown target %q", r.ID, t)
		}
	}
	if len(r.Patterns) == 0 {
		return fmt.Errorf("rule %s: at least one pattern is required", r.ID)
	}
	r.Title = strings.TrimSpace(r.Title)
	r.Description = strings.TrimSpace(r.Description)
	r.Remediation = strings.TrimSpace(r.Remediation)
	r.compiled = r.compiled[:0]
	for _, p := range r.Patterns {
		re, err := regexp.Compile(p)
		if err != nil {
			return fmt.Errorf("rule %s: pattern %q: %w", r.ID, p, err)
		}
		r.compiled = append(r.compiled, re)
	}
	return nil
}

// Matches reports whether any pattern of the rule matches s.
func (r *Rule) Matches(s string) bool {
	for _, re := range r.compiled {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

// apply runs the rule over content and returns one finding per matching line.
func (r *Rule) apply(display string, content string, lines *lineIndex) []Finding {
	var out []Finding
	seenLines := map[int]bool{}
	for _, re := range r.compiled {
		for _, loc := range re.FindAllStringIndex(content, maxMatchesPerRuleFile) {
			line := lines.lineOf(loc[0])
			if seenLines[line] {
				continue
			}
			seenLines[line] = true
			sev := r.Severity
			evidence := sanitizeEvidence(lines.snippet(loc[0], loc[1]))
			// A prompt-injection phrase inside quotation marks is usually a
			// reference to the attack (documentation, a guardrail) rather
			// than the attack itself. Keep it visible, at low severity.
			if r.Category == "prompt-injection" && quotedAt(content, loc[0]) {
				sev = SeverityLow
				evidence = "(quoted, likely a reference) " + evidence
			}
			out = append(out, Finding{
				RuleID:      r.ID,
				Title:       r.Title,
				Severity:    sev,
				Category:    r.Category,
				File:        display,
				Line:        line,
				Evidence:    evidence,
				Description: r.Description,
				Remediation: r.Remediation,
			})
			if len(out) >= maxMatchesPerRuleFile {
				return out
			}
		}
	}
	return out
}

// AllRuleInfo returns metadata for built-in checks and the given YAML rules,
// sorted by ID.
func AllRuleInfo(rules []*Rule) []RuleInfo {
	var out []RuleInfo
	for _, b := range builtinRules {
		out = append(out, *b)
	}
	for _, r := range rules {
		out = append(out, r.RuleInfo)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// quotedAt reports whether the text at offset is directly preceded by an
// opening quotation mark or backtick.
func quotedAt(content string, offset int) bool {
	i := offset
	for i > 0 && content[i-1] == ' ' {
		i--
	}
	if i == 0 {
		return false
	}
	prefix := content[:i]
	for _, q := range []string{`"`, "'", "`", "“", "‘", "«"} {
		if strings.HasSuffix(prefix, q) {
			return true
		}
	}
	return false
}

// lineIndex maps byte offsets to 1-based line numbers.
type lineIndex struct {
	content string
	starts  []int
}

func newLineIndex(content string) *lineIndex {
	starts := []int{0}
	for i := 0; i < len(content); i++ {
		if content[i] == '\n' {
			starts = append(starts, i+1)
		}
	}
	return &lineIndex{content: content, starts: starts}
}

func (l *lineIndex) lineOf(offset int) int {
	return sort.Search(len(l.starts), func(i int) bool { return l.starts[i] > offset })
}

func (l *lineIndex) text(line int) string {
	if line < 1 || line > len(l.starts) {
		return ""
	}
	start := l.starts[line-1]
	end := len(l.content)
	if line < len(l.starts) {
		end = l.starts[line] - 1
	}
	return strings.TrimRight(l.content[start:end], "\r")
}

// snippet returns the part of the match's first line around the match, so
// long lines (minified JSON, long prose) stay readable.
func (l *lineIndex) snippet(start, end int) string {
	line := l.lineOf(start)
	ls := l.starts[line-1]
	le := len(l.content)
	if line < len(l.starts) {
		le = l.starts[line] - 1
	}
	if end > le {
		end = le
	}
	const pad = 60
	from, to := start-pad, end+pad
	prefix, suffix := "…", "…"
	if from <= ls {
		from, prefix = ls, ""
	}
	if to >= le {
		to, suffix = le, ""
	}
	for from > ls && !utf8.RuneStart(l.content[from]) {
		from--
	}
	for to < le && !utf8.RuneStart(l.content[to]) {
		to++
	}
	return prefix + strings.TrimRight(l.content[from:to], "\r") + suffix
}
