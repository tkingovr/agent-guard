package cli

import (
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/tkingovr/agent-guard/internal/dashboard"
)

// listenDashboard opens addr, or a free port on the same host when addr is
// taken. An AI app starts one agentguard per MCP server, so that is normal, and
// without a dashboard nobody could answer its approvals.
func listenDashboard(addr string) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err == nil {
		return ln, nil
	}
	host, _, splitErr := net.SplitHostPort(addr)
	if splitErr != nil {
		return nil, err
	}
	if ln, retryErr := net.Listen("tcp", net.JoinHostPort(host, "0")); retryErr == nil {
		return ln, nil
	}
	return nil, err
}

// dashboardToken returns the token the dashboard will require and a login
// link. It uses AGENTGUARD_DASHBOARD_TOKEN when set; otherwise it makes a random
// token for this run. It prints where to log in to stderr (stdout carries MCP
// traffic in serve mode).
func dashboardToken(addr net.Addr) (token, link string, err error) {
	token = strings.TrimSpace(os.Getenv(dashboard.TokenEnv))
	fromEnv := token != ""
	if !fromEnv {
		if token, err = dashboard.GenerateToken(); err != nil {
			return "", "", fmt.Errorf("generating dashboard token: %w", err)
		}
	}

	host, port, err := net.SplitHostPort(addr.String())
	if err != nil {
		return "", "", err
	}
	if ip := net.ParseIP(host); ip == nil || ip.IsUnspecified() {
		host = "127.0.0.1"
	}
	base := "http://" + net.JoinHostPort(host, port)
	link = base + "/login?token=" + token

	if fromEnv {
		fmt.Fprintf(os.Stderr, "Dashboard: %s (token from %s)\n", base, dashboard.TokenEnv)
	} else {
		fmt.Fprintf(os.Stderr, "Dashboard: %s\n", link)
		fmt.Fprintf(os.Stderr, "  New token for this run. Set %s to keep one across runs and to use the API.\n", dashboard.TokenEnv)
	}
	return token, link, nil
}
