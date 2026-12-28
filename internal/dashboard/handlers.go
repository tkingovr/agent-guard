package dashboard

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"

	"github.com/tkingovr/agent-guard/api"
	"github.com/tkingovr/agent-guard/internal/approval"
	"github.com/tkingovr/agent-guard/internal/policy"
	"gopkg.in/yaml.v3"
)

// page is what the "page" template renders. Each view fills in its own fields.
type page struct {
	Page      string
	Approvals bool // whether calls can be approved from here
	Pending   []*approval.Request

	Stats   *api.AuditStats
	Records []*api.AuditRecord
	Filters []filterLink
	LogDir  string
	Settled []*approval.Request
	Policy  *policy.PolicyFile
	Source  string
}

type filterLink struct {
	Label, URL string
	Active     bool
}

func (s *Server) newPage(name string) page {
	p := page{Page: name}
	if s.approvalQ != nil {
		p.Approvals = true
		p.Pending = s.approvalQ.Pending()
	}
	return p
}

// newest returns the latest records that match f, newest first.
func (s *Server) newest(ctx context.Context, f api.QueryFilter) ([]*api.AuditRecord, error) {
	records, err := s.auditStore.Query(ctx, f)
	slices.Reverse(records)
	return records, err
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}

	p := s.newPage("overview")
	var err error
	if p.Stats, err = s.auditStore.Stats(r.Context()); err != nil {
		http.Error(w, "failed to get stats", http.StatusInternalServerError)
		return
	}
	if p.Records, err = s.newest(r.Context(), api.QueryFilter{Method: "tools/call", Limit: 12}); err != nil {
		http.Error(w, "failed to query audit log", http.StatusInternalServerError)
		return
	}
	render(w, "page", p, http.StatusOK)
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	verdict, all := api.Verdict(r.FormValue("verdict")), r.FormValue("show") == "all"

	p := s.newPage("audit")
	for _, f := range []struct {
		label, query string
		verdict      api.Verdict
	}{
		{"Tool calls", "", ""},
		{"Blocked", "?verdict=deny", api.VerdictDeny},
		{"Asked", "?verdict=ask", api.VerdictAsk},
		{"Allowed", "?verdict=allow", api.VerdictAllow},
	} {
		p.Filters = append(p.Filters, filterLink{f.label, "/audit" + f.query, !all && verdict == f.verdict})
	}
	p.Filters = append(p.Filters, filterLink{"All traffic", "/audit?show=all", all})

	filter := api.QueryFilter{Method: "tools/call", Verdict: verdict, Limit: 200}
	if all {
		filter = api.QueryFilter{Limit: 200}
	}
	var err error
	if p.Records, err = s.newest(r.Context(), filter); err != nil {
		http.Error(w, "failed to query audit log", http.StatusInternalServerError)
		return
	}
	p.LogDir = s.auditStore.Dir()
	render(w, "page", p, http.StatusOK)
}

// handleEvents tells the open page that something changed. The page then
// fetches itself again, so no data goes through here.
func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming not supported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	records, cancel := s.auditStore.Subscribe(r.Context())
	defer cancel()
	var requests <-chan *approval.Request // stays nil, and so silent, without a queue
	if s.approvalQ != nil {
		ch, cancel := s.approvalQ.Subscribe()
		defer cancel()
		requests = ch
	}

	for {
		select {
		case <-records:
		case <-requests:
		case <-r.Context().Done():
			return
		}
		if _, err := fmt.Fprint(w, "data: changed\n\n"); err != nil {
			return
		}
		flusher.Flush()
	}
}

func (s *Server) handleApproval(w http.ResponseWriter, _ *http.Request) {
	p := s.newPage("approval")
	p.Settled = slices.DeleteFunc(s.approvalQ.All(), func(r *approval.Request) bool {
		return r.Status == approval.StatusPending
	})
	slices.Reverse(p.Settled)
	render(w, "page", p, http.StatusOK)
}

func (s *Server) settle(decide func(id string) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := decide(r.PathValue("id")); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		http.Redirect(w, r, "/approval", http.StatusSeeOther)
	}
}

func (s *Server) handlePolicy(w http.ResponseWriter, _ *http.Request) {
	p := s.newPage("policy")
	switch e := s.engine.(type) {
	case *policy.YAMLEngine:
		p.Policy = e.Policy()
		source, err := yaml.Marshal(p.Policy)
		if err != nil {
			http.Error(w, "failed to render policy", http.StatusInternalServerError)
			return
		}
		p.Source = string(source)
	case *policy.OPAEngine:
		p.Source = e.Source()
	}
	render(w, "page", p, http.StatusOK)
}

func (s *Server) handleAPIStats(w http.ResponseWriter, r *http.Request) {
	stats, err := s.auditStore.Stats(r.Context())
	if err != nil {
		http.Error(w, "failed to get stats", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(stats)
}

func (s *Server) handleAPICheck(w http.ResponseWriter, r *http.Request) {
	var req api.CheckRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	input := &policy.EvalInput{
		Method:    req.Method,
		Tool:      req.Tool,
		Arguments: req.Arguments,
	}

	result, err := s.engine.Evaluate(context.Background(), input)
	if err != nil {
		http.Error(w, "evaluation error: "+err.Error(), http.StatusInternalServerError)
		return
	}

	resp := api.CheckResponse{
		Verdict: result.Verdict,
		Rule:    result.Rule,
		Message: result.Message,
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}
