package dashboard

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tkingovr/agent-guard/api"
	"github.com/tkingovr/agent-guard/internal/approval"
	"github.com/tkingovr/agent-guard/internal/audit"
	"github.com/tkingovr/agent-guard/internal/policy"
)

func testServer(t *testing.T) *Server {
	t.Helper()
	dir := t.TempDir()
	store, err := audit.NewJSONLStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })

	pf := &policy.PolicyFile{
		Version: 1,
		Settings: policy.Settings{
			DefaultAction: api.VerdictDeny,
		},
		Rules: []policy.Rule{
			{Name: "allow-init", Match: policy.RuleMatch{Method: "initialize"}, Action: "allow"},
		},
	}
	engine, err := policy.NewYAMLEngineFromPolicy(pf)
	if err != nil {
		t.Fatal(err)
	}

	aq := approval.NewQueue(5 * time.Minute)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	return NewServer("127.0.0.1:0", testToken, store, aq, engine, logger)
}

func TestOverviewPage(t *testing.T) {
	s := testServer(t)
	req := httptest.NewRequest("GET", "/", nil)
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "AgentGuard") {
		t.Error("expected page to contain 'AgentGuard'")
	}
}

func TestAuditPage(t *testing.T) {
	s := testServer(t)

	// Write some audit records
	s.auditStore.Write(context.Background(), &api.AuditRecord{
		Timestamp: time.Now(),
		Method:    "tools/call",
		Tool:      "read_file",
		Verdict:   api.VerdictAllow,
		Rule:      "allow-read",
	})

	req := httptest.NewRequest("GET", "/audit", nil)
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Audit Log") {
		t.Error("expected page to contain 'Audit Log'")
	}
}

func TestApprovalPage(t *testing.T) {
	s := testServer(t)
	req := httptest.NewRequest("GET", "/approval", nil)
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

func TestPolicyPage(t *testing.T) {
	s := testServer(t)
	req := httptest.NewRequest("GET", "/policy", nil)
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Active Policy") {
		t.Error("expected page to contain 'Active Policy'")
	}
}

func TestAPIStats(t *testing.T) {
	s := testServer(t)
	req := httptest.NewRequest("GET", "/api/v1/stats", nil)
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}

	var stats api.AuditStats
	if err := json.NewDecoder(w.Body).Decode(&stats); err != nil {
		t.Fatal(err)
	}
}

func TestAPICheck(t *testing.T) {
	s := testServer(t)

	body := `{"method":"initialize"}`
	req := httptest.NewRequest("POST", "/api/v1/check", strings.NewReader(body))
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}

	var resp api.CheckResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if resp.Verdict != api.VerdictAllow {
		t.Errorf("expected allow, got %s", resp.Verdict)
	}
}

func TestAPICheck_Deny(t *testing.T) {
	s := testServer(t)

	body := `{"method":"unknown/method"}`
	req := httptest.NewRequest("POST", "/api/v1/check", strings.NewReader(body))
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)

	var resp api.CheckResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Verdict != api.VerdictDeny {
		t.Errorf("expected deny, got %s", resp.Verdict)
	}
}

func TestPagesEscapeAndRevealHostileArguments(t *testing.T) {
	s := testServer(t)
	if err := s.auditStore.Write(context.Background(), &api.AuditRecord{
		Method: "tools/call", Tool: "<img src=x>", Verdict: api.VerdictDeny,
		Arguments: json.RawMessage(`{"cmd":"ls ` + "\u202e" + `</td><script>alert(1)</script>"}`),
	}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/", "/audit", "/audit?verdict=deny", "/audit?show=all"} {
		w := httptest.NewRecorder()
		s.mux.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		body := w.Body.String()
		if strings.Contains(body, "<img") || strings.Contains(body, "<script>") {
			t.Errorf("%s: arguments not escaped", path)
		}
		if !strings.Contains(body, "202E") {
			t.Errorf("%s: bidi override not made visible", path)
		}
	}
}

func TestEventsFireOnNewRecord(t *testing.T) {
	s := testServer(t)
	ts := httptest.NewServer(s.mux)
	defer ts.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", ts.URL+"/events", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	go func() {
		for ctx.Err() == nil { // the subscription starts just after the headers arrive
			_ = s.auditStore.Write(ctx, &api.AuditRecord{Method: "ping", Verdict: api.VerdictAllow})
			time.Sleep(20 * time.Millisecond)
		}
	}()
	buf := make([]byte, 64)
	n, err := resp.Body.Read(buf)
	if err != nil || !strings.HasPrefix(string(buf[:n]), "data: changed") {
		t.Fatalf("got %q, %v", buf[:n], err)
	}
}

func TestDashboardWithoutQueueHasNoApprovals(t *testing.T) {
	s := testServer(t)
	s = NewServer(s.addr, testToken, s.auditStore, nil, s.engine, s.logger)
	for path, want := range map[string]int{"/": http.StatusOK, "/approval": http.StatusNotFound} {
		w := httptest.NewRecorder()
		s.mux.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != want {
			t.Errorf("%s: got %d, want %d", path, w.Code, want)
		}
		if strings.Contains(w.Body.String(), `href="/approval"`) {
			t.Errorf("%s links to approvals", path)
		}
	}
}
