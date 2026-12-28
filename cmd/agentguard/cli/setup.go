package cli

import (
	"context"
	"fmt"
	"path/filepath"

	"github.com/tkingovr/agent-guard/api"
	"github.com/tkingovr/agent-guard/internal/approval"
	"github.com/tkingovr/agent-guard/internal/audit"
	"github.com/tkingovr/agent-guard/internal/config"
	"github.com/tkingovr/agent-guard/internal/policy"
)

// loadPolicy reads the --config file, or the deny-all default without one, and
// builds the engine it asks for: OPA when opa_policy is set, YAML otherwise.
func loadPolicy() (*config.Config, policy.Engine, error) {
	cfg := config.DefaultConfig()
	if cfgFile != "" {
		var err error
		if cfg, err = config.Load(cfgFile); err != nil {
			return nil, nil, err
		}
	}

	if path := cfg.OPAPolicy; path != "" {
		if !filepath.IsAbs(path) {
			path = filepath.Join(filepath.Dir(cfgFile), path)
		}
		engine, err := policy.NewOPAEngine(path)
		if err != nil {
			return nil, nil, fmt.Errorf("creating policy engine: %w", err)
		}
		return cfg, engine, nil
	}

	engine, err := policy.NewYAMLEngineFromPolicy(cfg.PolicyFile)
	if err != nil {
		return nil, nil, fmt.Errorf("creating policy engine: %w", err)
	}
	return cfg, engine, nil
}

// newApprovalQueue returns a queue that records how each request was settled.
func newApprovalQueue(cfg *config.Config, store audit.Store) *approval.Queue {
	q := approval.NewQueue(cfg.ApprovalTimeout)
	q.OnDecision(func(r approval.Request) {
		verdict := api.VerdictDeny
		if r.Status == approval.StatusApproved {
			verdict = api.VerdictAllow
		}
		err := store.Write(context.Background(), &api.AuditRecord{
			Direction: api.DirectionInbound,
			Method:    r.Method,
			Tool:      r.Tool,
			Arguments: r.Arguments,
			Verdict:   verdict,
			Rule:      r.Rule,
			Decision:  string(r.Status),
		})
		if err != nil {
			logger.Error("writing approval decision to audit log", "error", err)
		}
	})
	return q
}
