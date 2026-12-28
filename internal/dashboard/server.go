package dashboard

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/tkingovr/agent-guard/internal/approval"
	"github.com/tkingovr/agent-guard/internal/audit"
	"github.com/tkingovr/agent-guard/internal/policy"
)

// Server is the web dashboard HTTP server.
type Server struct {
	mux        *http.ServeMux
	logger     *slog.Logger
	auditStore audit.Store
	approvalQ  *approval.Queue
	engine     policy.Engine
	addr       string
	auth       *auth
}

// NewServer creates a new dashboard server. token is required: every request
// must present it as a bearer header or hold the session cookie that /login
// sets after checking it. Use GenerateToken when the user hasn't set one.
// aq is nil when no proxy runs in this process, so nothing can be approved.
func NewServer(addr, token string, store audit.Store, aq *approval.Queue, engine policy.Engine, logger *slog.Logger) *Server {
	s := &Server{
		mux:        http.NewServeMux(),
		logger:     logger,
		auditStore: store,
		approvalQ:  aq,
		engine:     engine,
		addr:       addr,
		auth:       newAuth(token, addr),
	}
	s.registerRoutes()
	return s
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /", s.handleOverview)
	s.mux.HandleFunc("GET /audit", s.handleAudit)
	s.mux.HandleFunc("GET /events", s.handleEvents)
	s.mux.Handle("GET /assets/", assetHandler())
	if s.approvalQ != nil {
		s.mux.HandleFunc("GET /approval", s.handleApproval)
		s.mux.HandleFunc("POST /approval/{id}/approve", s.settle(s.approvalQ.Approve))
		s.mux.HandleFunc("POST /approval/{id}/deny", s.settle(s.approvalQ.Deny))
	}
	s.mux.HandleFunc("GET /policy", s.handlePolicy)
	s.mux.HandleFunc("GET /api/v1/stats", s.handleAPIStats)
	s.mux.HandleFunc("POST /api/v1/check", s.handleAPICheck)
}

// ListenAndServe starts the dashboard HTTP server.
func (s *Server) ListenAndServe(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return err
	}
	return s.Serve(ctx, ln)
}

// Serve is ListenAndServe on a listener that is already open.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	if s.auth.token == "" {
		_ = ln.Close()
		return errors.New("dashboard: refusing to start without a token")
	}
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()

	s.logger.Info("starting dashboard", "addr", ln.Addr().String())
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// Handler returns the authenticated HTTP handler for embedding in other servers.
func (s *Server) Handler() http.Handler {
	return s.auth.wrap(s.mux)
}
