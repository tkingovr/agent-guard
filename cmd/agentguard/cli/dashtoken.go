package cli

import (
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/tkingovr/agent-guard/internal/dashboard"
)

// dashboardToken returns the token the dashboard will require. It uses
// AGENTGUARD_DASHBOARD_TOKEN when set; otherwise it makes a random one for
// this run. Either way it prints a login link to stderr (stdout carries MCP
// traffic in serve mode).
func dashboardToken(addr string) (string, error) {
	token := strings.TrimSpace(os.Getenv(dashboard.TokenEnv))
	fromEnv := token != ""
	if !fromEnv {
		var err error
		if token, err = dashboard.GenerateToken(); err != nil {
			return "", fmt.Errorf("generating dashboard token: %w", err)
		}
	}

	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		host, port = addr, ""
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	base := "http://" + net.JoinHostPort(host, port)

	if fromEnv {
		fmt.Fprintf(os.Stderr, "Dashboard: %s (token from %s)\n", base, dashboard.TokenEnv)
	} else {
		fmt.Fprintf(os.Stderr, "Dashboard: %s/login?token=%s\n", base, token)
		fmt.Fprintf(os.Stderr, "  New token for this run. Set %s to keep one across runs and to use the API.\n", dashboard.TokenEnv)
	}
	return token, nil
}
