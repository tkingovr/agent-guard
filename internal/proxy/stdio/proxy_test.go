package stdio

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/tkingovr/agent-guard/api"
	"github.com/tkingovr/agent-guard/internal/approval"
	"github.com/tkingovr/agent-guard/internal/audit"
	"github.com/tkingovr/agent-guard/internal/filter"
	"github.com/tkingovr/agent-guard/internal/policy"
)

// serverArg, as the first argument of the test binary, makes it run as the
// stdio MCP server that the proxy spawns (see TestMain and runTestServer).
const serverArg = "-agentguard-stdio-test-server"

// waitTimeout bounds every wait on the proxy, so a broken proxy fails the test
// instead of hanging it.
const waitTimeout = 10 * time.Second

func TestMain(m *testing.M) {
	if len(os.Args) == 3 && os.Args[1] == serverArg {
		os.Exit(runTestServer(os.Args[2]))
	}
	os.Exit(m.Run())
}

// runTestServer is the MCP server behind the proxy. It appends each line it
// receives to logPath before doing anything else with it, so a test can see
// exactly what the proxy forwarded. It answers every message that has an id
// with serverReply, and answers nothing else (notifications, garbage).
func runTestServer(logPath string) int {
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		fmt.Fprintln(os.Stderr, "test server:", err)
		return 1
	}
	defer func() { _ = logFile.Close() }()

	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 0, 64*1024), 10*1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if _, err := io.WriteString(logFile, line+"\n"); err != nil {
			fmt.Fprintln(os.Stderr, "test server:", err)
			return 1
		}
		var msg struct {
			ID json.RawMessage `json:"id"`
		}
		if json.Unmarshal([]byte(line), &msg) != nil || msg.ID == nil {
			continue
		}
		if _, err := fmt.Println(serverReply(line, string(msg.ID))); err != nil {
			return 1
		}
	}
	return 0
}

// serverReply is the test server's answer to request, whose id is id. Its key
// order and spacing differ from what encoding/json writes, so it reaches the
// client byte for byte only if the proxy passes server output through as is.
func serverReply(request, id string) string {
	return fmt.Sprintf(`{"result": {"echo": %s}, "id": %s, "jsonrpc": "2.0"}`, request, id)
}

const testPolicy = `
version: 1
settings:
  default_action: deny
rules:
  - name: allow-initialize
    match:
      method: initialize
    action: allow
  - name: allow-initialized
    match:
      method: notifications/initialized
    action: allow
  - name: allow-ping
    match:
      method: ping
    action: allow
  - name: allow-read
    match:
      method: tools/call
      tool: read_file
    action: allow
  - name: log-list
    match:
      method: tools/list
    action: log
  - name: block-shell
    match:
      method: tools/call
      tool: run_command
    action: deny
    message: shell commands are blocked by policy
  - name: block-cancel
    match:
      method: notifications/cancelled
    action: deny
    message: cancellation notifications are blocked
  - name: approve-write
    match:
      method: tools/call
      tool: write_file
    action: ask
    message: file writes need approval
`

// Requests the tests send. pingRequest is allowed and answered by the server,
// so its reply marks the point by which everything sent before it has been
// handled.
const (
	pingRequest  = `{"jsonrpc":"2.0","id":"ping-1","method":"ping"}`
	pingID       = `"ping-1"`
	writeRequest = `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"/tmp/out.txt","content":"hi"}}}`
	writeID      = `5`
)

type proxyHarness struct {
	t         *testing.T
	in        *io.PipeWriter
	out       <-chan string
	serverLog string
	audit     *audit.JSONLStore
}

// startProxy runs a Proxy that enforces testPolicy in front of the test
// server, with queue as its approval queue (nil for none). Write to the proxy
// with send; read what it writes to the client with next.
//
// The proxy's input stays open until the test ends.
func startProxy(t *testing.T, queue *approval.Queue) *proxyHarness {
	t.Helper()
	dir := t.TempDir()

	pf, err := policy.LoadBytes([]byte(testPolicy))
	if err != nil {
		t.Fatalf("loading policy: %v", err)
	}
	engine, err := policy.NewYAMLEngineFromPolicy(pf)
	if err != nil {
		t.Fatalf("creating policy engine: %v", err)
	}
	store, err := audit.NewJSONLStore(filepath.Join(dir, "audit"))
	if err != nil {
		t.Fatalf("creating audit store: %v", err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := filter.ChainConfig{Engine: engine, AuditStore: store, Logger: logger}
	p := NewProxy(logger, filter.BuildInboundChain(cfg), filter.BuildOutboundChain(cfg), queue)

	self, err := os.Executable()
	if err != nil {
		t.Fatalf("finding test binary: %v", err)
	}
	serverLog := filepath.Join(dir, "server-received.log")

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	runErr := make(chan error, 1)
	go func() {
		runErr <- p.RunWithIO(ctx, self, []string{serverArg, serverLog}, inR, outW)
	}()

	// Large enough that no test fills it, so the proxy never blocks on a
	// client that is not reading yet.
	lines := make(chan string, 1024)
	stop := make(chan struct{})
	go func() {
		defer close(lines)
		scanner := bufio.NewScanner(outR)
		scanner.Buffer(make([]byte, 0, 64*1024), 10*1024*1024)
		for scanner.Scan() {
			select {
			case lines <- scanner.Text():
			case <-stop:
				return
			}
		}
	}()

	t.Cleanup(func() {
		// Input EOF is the proxy's normal shutdown: RunWithIO returns nil.
		_ = inW.Close()
		select {
		case err := <-runErr:
			if err != nil {
				t.Errorf("RunWithIO returned %v after input EOF, want nil", err)
			}
		case <-time.After(waitTimeout):
			t.Error("RunWithIO did not return after input EOF")
		}
		cancel()
		close(stop)
		_ = outR.Close()
		_ = store.Close()
	})

	return &proxyHarness{t: t, in: inW, out: lines, serverLog: serverLog, audit: store}
}

// send writes lines to the proxy's input, one message per line, and waits
// until the proxy has read them.
func (h *proxyHarness) send(lines ...string) {
	h.t.Helper()
	data := strings.Join(lines, "\n") + "\n"
	done := make(chan error, 1)
	go func() {
		_, err := io.WriteString(h.in, data)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			h.t.Fatalf("writing to proxy: %v", err)
		}
	case <-time.After(waitTimeout):
		h.t.Fatal("proxy did not read its input")
	}
}

// next returns the next line the proxy wrote to the client.
func (h *proxyHarness) next() string {
	h.t.Helper()
	select {
	case line, ok := <-h.out:
		if !ok {
			h.t.Fatal("proxy output ended")
		}
		return line
	case <-time.After(waitTimeout):
		h.t.Fatal("timed out waiting for proxy output")
	}
	return ""
}

// expectNext reads the next client line and checks it is want.
func (h *proxyHarness) expectNext(want string) {
	h.t.Helper()
	if got := h.next(); got != want {
		h.t.Fatalf("client got:\n  %s\nwant:\n  %s", got, want)
	}
}

// expectNoOutput checks that the proxy writes nothing to the client for d.
func (h *proxyHarness) expectNoOutput(d time.Duration) {
	h.t.Helper()
	select {
	case line, ok := <-h.out:
		if ok {
			h.t.Fatalf("client got %s, want no output", line)
		}
		h.t.Fatal("proxy output ended")
	case <-time.After(d):
	}
}

// ping sends pingRequest and waits for the server's reply. Because the proxy
// handles its input in order and the server logs each line before replying,
// once ping returns every line sent before it has been either forwarded and
// logged by the server or held back, and any response the proxy wrote for it
// has been read already.
func (h *proxyHarness) ping() {
	h.t.Helper()
	h.send(pingRequest)
	h.expectNext(serverReply(pingRequest, pingID))
}

// expectServerReceived checks that the server has received exactly want, in
// order. Call it after a reply, such as ping's, that orders it after the
// lines in question.
func (h *proxyHarness) expectServerReceived(want ...string) {
	h.t.Helper()
	data, err := os.ReadFile(h.serverLog)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		h.t.Fatalf("reading server log: %v", err)
	}
	got := []string{}
	if s := strings.TrimSuffix(string(data), "\n"); s != "" {
		got = strings.Split(s, "\n")
	}
	if want == nil {
		want = []string{}
	}
	if !reflect.DeepEqual(got, want) {
		h.t.Fatalf("server received:\n  %s\nwant:\n  %s",
			strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

// expectAudited checks that an inbound message was audited with verdict under
// rule, which shows that the policy, not a parse failure, decided it.
func (h *proxyHarness) expectAudited(method, rule string, verdict api.Verdict) {
	h.t.Helper()
	records, err := h.audit.Query(context.Background(), api.QueryFilter{Method: method})
	if err != nil {
		h.t.Fatalf("querying audit store: %v", err)
	}
	for _, r := range records {
		if r.Direction == api.DirectionInbound && r.Rule == rule && r.Verdict == verdict {
			return
		}
	}
	h.t.Fatalf("no inbound audit record for %s with rule %q and verdict %q; have %d records for that method",
		method, rule, verdict, len(records))
}

// expectDenyResponse checks that line is the proxy's JSON-RPC error response
// to the request with id: code -32001, message msg, no result.
func expectDenyResponse(t *testing.T, line, id, msg string) {
	t.Helper()
	var resp api.JSONRPCMessage
	if err := json.Unmarshal([]byte(line), &resp); err != nil {
		t.Fatalf("client got invalid JSON %s: %v", line, err)
	}
	if resp.JSONRPC != "2.0" {
		t.Errorf("jsonrpc = %q, want 2.0 in %s", resp.JSONRPC, line)
	}
	if string(resp.ID) != id {
		t.Errorf("id = %s, want the request's id %s in %s", resp.ID, id, line)
	}
	if resp.Result != nil || resp.Method != "" {
		t.Errorf("deny response carries a result or method: %s", line)
	}
	if resp.Error == nil {
		t.Fatalf("client got %s, want an error response", line)
	}
	if resp.Error.Code != -32001 { // jsonrpc.ErrorCodePolicyDenied
		t.Errorf("error code = %d, want -32001 (policy denied)", resp.Error.Code)
	}
	if resp.Error.Message != msg {
		t.Errorf("error message = %q, want %q", resp.Error.Message, msg)
	}
}

func TestProxy_AllowedMessagesAreForwardedAndRepliesReturnUnchanged(t *testing.T) {
	t.Parallel()
	h := startProxy(t, nil)

	initialize := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{}}}`
	initialized := `{"jsonrpc":"2.0","method":"notifications/initialized"}`
	readFile := `{"jsonrpc":"2.0","id":"req-2","method":"tools/call","params":{"name":"read_file","arguments":{"path":"/tmp/a.txt"}}}`
	listTools := `{"jsonrpc":"2.0","id":3,"method":"tools/list"}` // "log" verdict: forwarded too

	h.send(initialize, initialized, readFile, listTools)

	h.expectNext(serverReply(initialize, `1`))
	h.expectNext(serverReply(readFile, `"req-2"`))
	h.expectNext(serverReply(listTools, `3`))
	h.expectServerReceived(initialize, initialized, readFile, listTools)

	h.expectAudited("tools/call", "allow-read", api.VerdictAllow)
	h.expectAudited("tools/list", "log-list", api.VerdictLog)
}

func TestProxy_DeniedRequestGetsErrorAndNeverReachesServer(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		request string
		id      string
		method  string
		rule    string
		message string
	}{
		{
			name:    "rule deny, string id",
			request: `{"jsonrpc":"2.0","id":"call-7","method":"tools/call","params":{"name":"run_command","arguments":{"command":"rm -rf /"}}}`,
			id:      `"call-7"`,
			method:  "tools/call",
			rule:    "block-shell",
			message: "shell commands are blocked by policy",
		},
		{
			name:    "default deny, numeric id",
			request: `{"jsonrpc":"2.0","id":42,"method":"resources/read","params":{"uri":"file:///etc/passwd"}}`,
			id:      `42`,
			method:  "resources/read",
			rule:    "_default",
			message: "no matching rule; default action applied",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := startProxy(t, nil)

			h.send(tt.request)
			expectDenyResponse(t, h.next(), tt.id, tt.message)

			h.ping()
			h.expectServerReceived(pingRequest)
			h.expectAudited(tt.method, tt.rule, api.VerdictDeny)
		})
	}
}

func TestProxy_DeniedNotificationIsDroppedWithoutResponse(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name         string
		notification string
		method       string
		rule         string
	}{
		{
			name:         "rule deny",
			notification: `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1,"reason":"user"}}`,
			method:       "notifications/cancelled",
			rule:         "block-cancel",
		},
		{
			name:         "default deny",
			notification: `{"jsonrpc":"2.0","method":"notifications/unknown"}`,
			method:       "notifications/unknown",
			rule:         "_default",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := startProxy(t, nil)

			h.send(tt.notification)
			// The proxy would write a response to the notification before it
			// reads the ping, so the ping's reply coming first shows there
			// was none.
			h.ping()
			h.expectServerReceived(pingRequest)
			h.expectAudited(tt.method, tt.rule, api.VerdictDeny)
		})
	}
}

// awaitApproval returns the approval request the proxy queues next.
func awaitApproval(t *testing.T, pending <-chan *approval.Request) *approval.Request {
	t.Helper()
	select {
	case req := <-pending:
		if req.Method != "tools/call" || req.Tool != "write_file" || req.Rule != "approve-write" {
			t.Errorf("queued approval for %s/%s under rule %q, want tools/call/write_file under approve-write",
				req.Method, req.Tool, req.Rule)
		}
		if req.Message != "file writes need approval" {
			t.Errorf("approval message = %q, want the rule's message", req.Message)
		}
		return req
	case <-time.After(waitTimeout):
		t.Fatal("proxy queued no approval request")
	}
	return nil
}

func TestProxy_AskWaitsForApprovalQueue(t *testing.T) {
	t.Parallel()

	t.Run("approved request is forwarded", func(t *testing.T) {
		t.Parallel()
		queue := approval.NewQueue(time.Minute)
		pending, unsubscribe := queue.Subscribe()
		t.Cleanup(unsubscribe)
		h := startProxy(t, queue)
		h.ping() // server is up, so a premature forward would show in its log

		h.send(writeRequest)
		req := awaitApproval(t, pending)

		// While the request is pending, nothing reaches the server or the client.
		h.expectNoOutput(200 * time.Millisecond)
		h.expectServerReceived(pingRequest)

		if err := queue.Approve(req.ID); err != nil {
			t.Fatalf("approving: %v", err)
		}
		h.expectNext(serverReply(writeRequest, writeID))
		h.expectServerReceived(pingRequest, writeRequest)
	})

	t.Run("rejected request gets error", func(t *testing.T) {
		t.Parallel()
		queue := approval.NewQueue(time.Minute)
		pending, unsubscribe := queue.Subscribe()
		t.Cleanup(unsubscribe)
		h := startProxy(t, queue)

		h.send(writeRequest)
		req := awaitApproval(t, pending)
		h.expectNoOutput(200 * time.Millisecond)

		if err := queue.Deny(req.ID); err != nil {
			t.Fatalf("rejecting: %v", err)
		}
		expectDenyResponse(t, h.next(), writeID, "request denied by approver")

		h.ping()
		h.expectServerReceived(pingRequest)
	})

	t.Run("timed out request gets error", func(t *testing.T) {
		t.Parallel()
		queue := approval.NewQueue(50 * time.Millisecond)
		pending, unsubscribe := queue.Subscribe()
		t.Cleanup(unsubscribe)
		h := startProxy(t, queue)

		h.send(writeRequest)
		awaitApproval(t, pending)

		if line := h.next(); !strings.Contains(line, `"code":-32002`) || !strings.Contains(line, `"id":`+writeID) {
			t.Fatalf("want a -32002 timeout error for id %s, got %s", writeID, line)
		}

		h.ping()
		h.expectServerReceived(pingRequest)
	})
}

func TestProxy_UnparseableLineIsNotForwarded(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		line string
	}{
		{"not JSON", `this is not json`},
		{"truncated JSON", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file"`},
		{"wrong JSON-RPC version", `{"jsonrpc":"1.0","id":2,"method":"ping"}`},
		{"missing JSON-RPC version", `{"id":3,"method":"ping"}`},
		{"tools/call params not an object", `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":"read_file"}`},
		{"tools/call without params", `{"jsonrpc":"2.0","id":5,"method":"tools/call"}`},
		{"tools/call name not a string", `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":["read_file"]}}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := startProxy(t, nil)

			h.send(tt.line, pingRequest)

			// The line must not reach the server. The client may get an error
			// response for it (today the proxy sends none) but never a result.
			pingReply := serverReply(pingRequest, pingID)
			for {
				line := h.next()
				if line == pingReply {
					break
				}
				var msg api.JSONRPCMessage
				if err := json.Unmarshal([]byte(line), &msg); err != nil || msg.Error == nil {
					t.Fatalf("client got %s for an unparseable line, want nothing or an error response", line)
				}
			}
			h.expectServerReceived(pingRequest)
		})
	}
}

// Deny responses come from the proxy's input goroutine and server replies from
// its output goroutine; both write to the client. Every client line must stay a
// whole JSON-RPC message, answering the right request.
func TestProxy_DenyResponsesAndServerRepliesDoNotInterleave(t *testing.T) {
	t.Parallel()
	h := startProxy(t, nil)

	const pairs = 100
	var lines []string
	want := map[string]string{} // id → expected client line, or "deny"
	for i := range pairs {
		allowID := fmt.Sprintf(`"allow-%d"`, i)
		allowed := fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/tmp/%d"}}}`, allowID, i)
		denyID := fmt.Sprintf(`"deny-%d"`, i)
		denied := fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"method":"tools/call","params":{"name":"run_command","arguments":{"command":"echo %d"}}}`, denyID, i)
		lines = append(lines, allowed, denied)
		want[allowID] = serverReply(allowed, allowID)
		want[denyID] = "deny"
	}
	h.send(lines...)

	for range 2 * pairs {
		line := h.next()
		var msg api.JSONRPCMessage
		if err := json.Unmarshal([]byte(line), &msg); err != nil {
			t.Fatalf("client got a line that is not one JSON message: %s", line)
		}
		id := string(msg.ID)
		expected, ok := want[id]
		if !ok {
			t.Fatalf("client got an unexpected or repeated id %s: %s", id, line)
		}
		delete(want, id)
		if expected == "deny" {
			expectDenyResponse(t, line, id, "shell commands are blocked by policy")
		} else if line != expected {
			t.Fatalf("client got:\n  %s\nwant:\n  %s", line, expected)
		}
	}
	if len(want) != 0 {
		t.Fatalf("%d requests got no response", len(want))
	}
}

func TestProxy_RunWithIOReportsStartFailure(t *testing.T) {
	t.Parallel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	p := NewProxy(logger, filter.NewChain(logger), filter.NewChain(logger), nil)

	missing := filepath.Join(t.TempDir(), "no-such-server")
	err := p.RunWithIO(context.Background(), missing, nil, strings.NewReader(""), io.Discard)
	if err == nil {
		t.Fatal("RunWithIO succeeded with a missing server binary, want an error")
	}
	if !strings.Contains(err.Error(), "starting subprocess") {
		t.Errorf("error = %v, want it to say the subprocess did not start", err)
	}
}

func TestProxy_AskWithoutQueueIsRefused(t *testing.T) {
	t.Parallel()
	h := startProxy(t, nil)
	h.send(writeRequest)
	expectDenyResponse(t, h.next(), writeID, "approval error: no approver available")
	h.ping()
	h.expectServerReceived(pingRequest)
}
