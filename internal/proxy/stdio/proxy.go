package stdio

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/tkingovr/agent-guard/api"
	"github.com/tkingovr/agent-guard/internal/approval"
	"github.com/tkingovr/agent-guard/internal/filter"
	"github.com/tkingovr/agent-guard/internal/jsonrpc"
)

// drainTimeout is how long the subprocess may keep replying after the client
// has closed its side.
const drainTimeout = 5 * time.Second

// Proxy is the stdio MITM proxy that sits between the AI host and the real MCP server.
type Proxy struct {
	logger        *slog.Logger
	inboundChain  *filter.Chain
	outboundChain *filter.Chain
	approvalQueue *approval.Queue
}

// NewProxy creates a new stdio proxy with the given filter chains.
func NewProxy(logger *slog.Logger, inbound, outbound *filter.Chain, aq *approval.Queue) *Proxy {
	return &Proxy{
		logger:        logger,
		inboundChain:  inbound,
		outboundChain: outbound,
		approvalQueue: aq,
	}
}

// Run starts the proxy, spawning the subprocess and bridging stdin/stdout.
func (p *Proxy) Run(ctx context.Context, command string, args []string) error {
	return p.RunWithIO(ctx, command, args, os.Stdin, os.Stdout)
}

// RunWithIO is Run with the client side injected: it reads newline-delimited
// JSON-RPC messages from in and writes responses and server messages to out.
//
// When in reaches EOF, RunWithIO closes the subprocess's stdin and gives it
// drainTimeout to finish its replies and exit, then kills it. It returns at
// once when the subprocess closes its stdout.
func (p *Proxy) RunWithIO(ctx context.Context, command string, args []string, in io.Reader, out io.Writer) error {
	proc, err := StartProcess(command, args)
	if err != nil {
		return err
	}
	defer func() {
		_ = proc.Kill()
	}()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Deny responses (inbound goroutine) and server messages (outbound
	// goroutine) share the client stream, so both go through one writer.
	client := &lineWriter{w: out}

	inDone := make(chan error, 1)
	outDone := make(chan error, 1)

	// Inbound: client → filter chain → subprocess stdin
	go func() {
		inDone <- p.pipeInbound(ctx, in, proc.Stdin(), client)
	}()

	// Outbound: subprocess stdout → filter chain → client
	go func() {
		outDone <- p.pipeOutbound(ctx, proc.Stdout(), client)
	}()

	select {
	case err := <-outDone:
		return err
	case <-ctx.Done():
		return ctx.Err()
	case err := <-inDone:
		if err != nil {
			return err
		}
	}

	_ = proc.Stdin().Close()
	select {
	case err := <-outDone:
		return err
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(drainTimeout):
		return nil
	}
}

func (p *Proxy) pipeInbound(ctx context.Context, src io.Reader, dst io.WriteCloser, client *lineWriter) error {
	scanner := bufio.NewScanner(src)
	scanner.Buffer(make([]byte, 0, 1024*1024), 10*1024*1024) // 10MB max message

	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}

		fc := filter.NewFilterContext(line, api.DirectionInbound)
		if err := p.inboundChain.Process(ctx, fc); err != nil {
			p.logger.Error("inbound filter error", "error", err)
			continue
		}

		switch fc.Verdict {
		case api.VerdictDeny:
			p.logger.Warn("request denied",
				"method", fc.Method,
				"tool", fc.Tool,
				"rule", fc.MatchedRule,
				"message", fc.VerdictMessage,
			)
			// Send error response back to client
			if fc.Message != nil && fc.Message.ID != nil {
				errResp := jsonrpc.NewDenyResponse(fc.Message.ID, fc.VerdictMessage)
				if err := writeLine(client, errResp); err != nil {
					return fmt.Errorf("writing deny response: %w", err)
				}
			}
			continue

		case api.VerdictAsk:
			p.logger.Info("request pending approval",
				"method", fc.Method,
				"tool", fc.Tool,
				"rule", fc.MatchedRule,
			)
			// Without a queue nobody can approve, so the call is refused.
			verdict, err := api.VerdictDeny, errors.New("no approver available")
			if p.approvalQueue != nil {
				verdict, err = p.approvalQueue.Submit(ctx, fc.Method, fc.Tool, fc.MatchedRule, fc.VerdictMessage, fc.Arguments)
			}
			if err != nil || verdict != api.VerdictAllow {
				if fc.Message != nil && fc.Message.ID != nil {
					errResp := jsonrpc.NewDenyResponse(fc.Message.ID, "request denied by approver")
					if errors.Is(err, approval.ErrTimedOut) {
						errResp = jsonrpc.NewApprovalTimeoutResponse(fc.Message.ID)
					} else if err != nil {
						errResp = jsonrpc.NewDenyResponse(fc.Message.ID, "approval error: "+err.Error())
					}
					if err := writeLine(client, errResp); err != nil {
						return fmt.Errorf("writing deny response: %w", err)
					}
				}
				continue
			}
		}

		// Forward allowed/logged messages to subprocess
		if _, err := dst.Write(line); err != nil {
			return fmt.Errorf("writing to subprocess: %w", err)
		}
		if _, err := dst.Write([]byte("\n")); err != nil {
			return fmt.Errorf("writing newline to subprocess: %w", err)
		}
	}

	return scanner.Err()
}

func (p *Proxy) pipeOutbound(ctx context.Context, src io.Reader, dst *lineWriter) error {
	scanner := bufio.NewScanner(src)
	scanner.Buffer(make([]byte, 0, 1024*1024), 10*1024*1024)

	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}

		if p.outboundChain != nil {
			fc := filter.NewFilterContext(line, api.DirectionOutbound)
			if err := p.outboundChain.Process(ctx, fc); err != nil {
				p.logger.Error("outbound filter error", "error", err)
			}
		}

		// Always forward outbound (responses from server)
		if err := dst.WriteLine(line); err != nil {
			return fmt.Errorf("writing to stdout: %w", err)
		}
	}

	return scanner.Err()
}

func writeLine(w *lineWriter, msg *api.JSONRPCMessage) error {
	data, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	return w.WriteLine(data)
}

// lineWriter writes newline-delimited messages to the client. Each message and
// its newline go out in a single Write under a lock, so messages written from
// different goroutines cannot interleave.
type lineWriter struct {
	mu  sync.Mutex
	w   io.Writer
	buf []byte
}

// WriteLine writes line followed by a newline.
func (lw *lineWriter) WriteLine(line []byte) error {
	lw.mu.Lock()
	defer lw.mu.Unlock()
	lw.buf = append(append(lw.buf[:0], line...), '\n')
	_, err := lw.w.Write(lw.buf)
	return err
}
