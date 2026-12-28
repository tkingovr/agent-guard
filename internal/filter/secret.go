package filter

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/tkingovr/agent-guard/api"
	"github.com/tkingovr/agent-guard/pkg/secrets"
)

// SecretPattern defines a named regex pattern for detecting secrets.
type SecretPattern = secrets.Pattern

// DefaultSecretPatterns returns the built-in set of secret detection patterns.
func DefaultSecretPatterns() []SecretPattern {
	return secrets.DefaultPatterns()
}

// SecretScannerFilter scans arguments for secrets using regex patterns and entropy analysis.
type SecretScannerFilter struct {
	patterns         []SecretPattern
	entropyThreshold float64
	minTokenLength   int
}

// SecretScannerOption configures the SecretScannerFilter.
type SecretScannerOption func(*SecretScannerFilter)

// WithPatterns sets custom secret patterns (replaces defaults).
func WithPatterns(patterns []SecretPattern) SecretScannerOption {
	return func(f *SecretScannerFilter) {
		f.patterns = patterns
	}
}

// WithEntropyThreshold sets the Shannon entropy threshold for high-entropy string detection.
// Default is 4.5 (a random 32-char hex string has ~4.0 entropy).
func WithEntropyThreshold(threshold float64) SecretScannerOption {
	return func(f *SecretScannerFilter) {
		f.entropyThreshold = threshold
	}
}

// NewSecretScannerFilter creates a new secret scanner filter.
func NewSecretScannerFilter(opts ...SecretScannerOption) *SecretScannerFilter {
	f := &SecretScannerFilter{
		patterns:         DefaultSecretPatterns(),
		entropyThreshold: 4.5,
		minTokenLength:   20,
	}
	for _, opt := range opts {
		opt(f)
	}
	return f
}

func (f *SecretScannerFilter) Name() string { return "secret_scanner" }

func (f *SecretScannerFilter) Process(_ context.Context, fc *FilterContext) error {
	// Only scan inbound requests
	if fc.Direction != api.DirectionInbound {
		return nil
	}

	// Skip if already denied
	if fc.Halted {
		return nil
	}

	// Scan the raw message for secret patterns
	text := string(fc.Raw)

	// Check regex patterns
	for _, p := range f.patterns {
		if p.Regex.MatchString(text) {
			fc.Verdict = api.VerdictDeny
			fc.MatchedRule = "secret_scanner:" + p.Name
			fc.VerdictMessage = fmt.Sprintf("potential secret detected: %s pattern matched", p.Name)
			fc.Halted = true
			fc.Arguments = f.redact(fc.Arguments)
			return nil
		}
	}

	// Check high-entropy strings in arguments
	if fc.Arguments != nil {
		if token, found := f.findHighEntropyToken(string(fc.Arguments)); found {
			fc.Verdict = api.VerdictDeny
			fc.MatchedRule = "secret_scanner:high_entropy"
			fc.VerdictMessage = fmt.Sprintf("potential secret detected: high-entropy string (%.1f bits) starting with %q",
				shannonEntropy(token), truncateStr(token, 4))
			fc.Halted = true
			fc.Arguments = f.redact(fc.Arguments)
			return nil
		}
	}

	return nil
}

// redact masks the argument values that hold a secret, so that blocking a leak
// does not copy it into the audit log and the dashboard.
func (f *SecretScannerFilter) redact(args json.RawMessage) json.RawMessage {
	if args == nil {
		return nil
	}
	withheld := json.RawMessage(`"[redacted]"`)
	var v any
	if json.Unmarshal(args, &v) != nil {
		return withheld
	}
	out, err := json.Marshal(f.redactValue("", v))
	if err != nil || f.leaks(string(out)) {
		return withheld
	}
	return out
}

func (f *SecretScannerFilter) redactValue(key string, v any) any {
	switch v := v.(type) {
	case string:
		// The key is part of the text because some patterns look like `password: ...`.
		quoted, _ := json.Marshal(v)
		if f.leaks(v) || f.leaks(`"`+key+`":`+string(quoted)) {
			return "[redacted]"
		}
	case []any:
		for i := range v {
			v[i] = f.redactValue(key, v[i])
		}
	case map[string]any:
		for k := range v {
			v[k] = f.redactValue(k, v[k])
		}
	}
	return v
}

func (f *SecretScannerFilter) leaks(text string) bool {
	for _, p := range f.patterns {
		if p.Regex.MatchString(text) {
			return true
		}
	}
	_, found := f.findHighEntropyToken(text)
	return found
}

// findHighEntropyToken splits text into tokens and checks each for high entropy.
func (f *SecretScannerFilter) findHighEntropyToken(text string) (string, bool) {
	// Extract string values from JSON-like text
	tokens := extractStringTokens(text)
	for _, token := range tokens {
		if len(token) >= f.minTokenLength && shannonEntropy(token) >= f.entropyThreshold {
			return token, true
		}
	}
	return "", false
}

// extractStringTokens extracts quoted string values from text.
func extractStringTokens(text string) []string {
	var tokens []string
	// Simple extraction: find quoted strings
	inQuote := false
	var current strings.Builder
	for i := 0; i < len(text); i++ {
		if text[i] == '"' {
			if inQuote {
				t := current.String()
				if t != "" {
					tokens = append(tokens, t)
				}
				current.Reset()
			}
			inQuote = !inQuote
			continue
		}
		if text[i] == '\\' && i+1 < len(text) {
			i++ // skip escaped char
			if inQuote {
				current.WriteByte(text[i])
			}
			continue
		}
		if inQuote {
			current.WriteByte(text[i])
		}
	}
	return tokens
}

// shannonEntropy calculates Shannon entropy of a string in bits per character.
func shannonEntropy(s string) float64 {
	return secrets.ShannonEntropy(s)
}

func truncateStr(s string, max int) string {
	if len(s) > max {
		return s[:max] + "..."
	}
	return s
}
