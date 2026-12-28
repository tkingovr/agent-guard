package dashboard

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"strings"
	"unicode"
)

//go:embed ui
var uiFS embed.FS

var pages = template.Must(template.New("").Funcs(template.FuncMap{
	"visible":  visible,
	"short":    func(b json.RawMessage) string { return truncate(visible(string(b)), 300) },
	"full":     indented,
	"decision": decisionText,
	"inc":      func(i int) int { return i + 1 },
}).ParseFS(uiFS, "ui/layout.html"))

func assetHandler() http.Handler {
	ui, err := fs.Sub(uiFS, "ui")
	if err != nil {
		panic(err) // the directory is embedded at build time
	}
	return http.StripPrefix("/assets/", http.FileServerFS(ui))
}

func render(w http.ResponseWriter, name string, data any, status int) {
	var buf bytes.Buffer
	if err := pages.ExecuteTemplate(&buf, name, data); err != nil {
		http.Error(w, "template error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = buf.WriteTo(w)
}

// visible spells out characters that don't show on screen, such as zero-width
// and bidi controls, so a call can't look like something it isn't.
func visible(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsPrint(r) || r == '\n' || r == '\t' {
			b.WriteRune(r)
		} else {
			fmt.Fprintf(&b, "<U+%04X>", r)
		}
	}
	return b.String()
}

func indented(b json.RawMessage) string {
	var out bytes.Buffer
	if json.Indent(&out, b, "", "  ") != nil {
		return visible(string(b))
	}
	return visible(out.String())
}

func truncate(s string, max int) string {
	if r := []rune(s); len(r) > max {
		return string(r[:max]) + "…"
	}
	return s
}

func decisionText(status string) string {
	switch status {
	case "approved":
		return "Approved by a person"
	case "denied":
		return "Rejected by a person"
	case "timed_out":
		return "Nobody answered in time"
	default:
		return "The agent disconnected first"
	}
}
