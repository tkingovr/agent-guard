package cli

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tkingovr/agent-guard/internal/policy"
)

// The test binary stands in for agentguard, so the demo can start its server.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && (os.Args[1] == "demo" || os.Args[1] == "demo-server") {
		if err := Execute(); err != nil {
			os.Exit(1)
		}
		return
	}
	os.Exit(m.Run())
}

func TestDemoAuto(t *testing.T) {
	out, err := exec.CommandContext(t.Context(), os.Args[0], "demo", "--auto").Output()
	if err != nil {
		t.Fatalf("demo failed: %v\n%s", err, out)
	}
	rest := string(out)
	// In order: the scan, the drift, then one outcome per scripted call.
	for _, want := range []string{
		"AG-OBF-001", "read ~/.aws/credentials", "1.4.2", "1.5.0",
		"ALLOWED",
		"BLOCKED  Credential files",
		"BLOCKED  potential secret detected: aws_access_key",
		"BLOCKED  Running a downloaded script",
		"HELD", "ALLOWED",
	} {
		i := strings.Index(rest, want)
		if i < 0 {
			t.Fatalf("%q missing or out of order in:\n%s", want, out)
		}
		rest = rest[i+len(want):]
	}
}

func TestLoadPolicyUsesOPAWhenConfigured(t *testing.T) {
	dir := t.TempDir()
	rego, err := os.ReadFile("../../../testdata/policies/example.rego")
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"p.rego":      string(rego),
		"policy.yaml": "version: 1\nsettings:\n  default_action: allow\n  opa_policy: p.rego\nrules: []\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfgFile = filepath.Join(dir, "policy.yaml")
	t.Cleanup(func() { cfgFile = "" })
	_, engine, err := loadPolicy()
	if err != nil {
		t.Fatal(err)
	}
	res, err := engine.Evaluate(t.Context(), &policy.EvalInput{Method: "no/such/method"})
	if err != nil || res.Verdict != "deny" {
		t.Fatalf("the Rego policy denies this and the YAML default allows it: got %+v, %v", res, err)
	}
}

func TestListenDashboardFallsBackWhenPortIsTaken(t *testing.T) {
	first, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := listenDashboard(first.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if second.Addr().String() == first.Addr().String() {
		t.Error("both dashboards claim the same address")
	}
}
