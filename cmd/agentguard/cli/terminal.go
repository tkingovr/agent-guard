package cli

import (
	"bytes"
	"os"
	"regexp"

	"github.com/tkingovr/agent-guard/pkg/scan"
)

const (
	bold   = "1"
	dim    = "2"
	red    = "31"
	green  = "32"
	yellow = "33"
	cyan   = "36"
)

// paint colours s for a terminal. Pipes, files and NO_COLOR get plain text.
func paint(code, s string) string {
	if !isTerminal(os.Stdout) || os.Getenv("NO_COLOR") != "" {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// Only the severity is at the start of a line; content from scanned files is
// always indented, so it can't pick its own colour.
var severityLine = regexp.MustCompile(`(?m)^(CRITICAL|HIGH|MEDIUM|LOW|INFO) .*$`)

func printReport(rep *scan.Report) error {
	var b bytes.Buffer
	if err := scan.Write(&b, rep, scan.FormatText); err != nil {
		return err
	}
	colours := map[string]string{"CRITICAL": "1;31", "HIGH": red, "MEDIUM": yellow, "LOW": cyan, "INFO": dim}
	_, err := os.Stdout.WriteString(severityLine.ReplaceAllStringFunc(b.String(), func(line string) string {
		return paint(colours[severityLine.FindStringSubmatch(line)[1]], line)
	}))
	return err
}
