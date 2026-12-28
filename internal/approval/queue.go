package approval

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/tkingovr/agent-guard/api"
)

// Queue manages pending approval requests.
type Queue struct {
	mu       sync.RWMutex
	requests map[string]*Request
	timeout  time.Duration
	nextID   int

	onDecision func(Request)

	// Subscribers for real-time updates
	subMu   sync.RWMutex
	subs    map[int]chan *Request
	nextSub int
}

// NewQueue creates a new approval queue with the given timeout.
func NewQueue(timeout time.Duration) *Queue {
	return &Queue{
		requests: make(map[string]*Request),
		timeout:  timeout,
		subs:     make(map[int]chan *Request),
	}
}

// ErrTimedOut means nobody decided before the timeout. The verdict is a deny.
var ErrTimedOut = errors.New("approval request timed out")

// OnDecision registers fn to run after each request is settled, whether by a
// person, the timeout or the client going away. Call it before Submit.
func (q *Queue) OnDecision(fn func(Request)) { q.onDecision = fn }

// Submit creates a new approval request and blocks until it's resolved or times out.
func (q *Queue) Submit(ctx context.Context, method, tool, rule, message string, args []byte) (api.Verdict, error) {
	req := q.enqueue(method, tool, rule, message, args)

	// Notify subscribers
	q.notifySubscribers(req)

	select {
	case <-req.Wait():
	case <-time.After(q.timeout):
		_ = q.resolve(req.ID, StatusTimedOut) // fails if a decision just won the race; that one stands
	case <-ctx.Done():
		_ = q.resolve(req.ID, StatusCanceled)
	}

	q.mu.RLock()
	settled := *req
	q.mu.RUnlock()
	if q.onDecision != nil {
		q.onDecision(settled)
	}

	switch settled.Status {
	case StatusApproved:
		return api.VerdictAllow, nil
	case StatusTimedOut:
		return api.VerdictDeny, ErrTimedOut
	case StatusCanceled:
		return api.VerdictDeny, ctx.Err()
	default:
		return api.VerdictDeny, nil
	}
}

func (q *Queue) enqueue(method, tool, rule, message string, args []byte) *Request {
	q.mu.Lock()
	defer q.mu.Unlock()

	q.nextID++
	now := time.Now()
	req := &Request{
		ID:        fmt.Sprintf("approval-%d", q.nextID),
		CreatedAt: now,
		ExpiresAt: now.Add(q.timeout),
		Method:    method,
		Tool:      tool,
		Arguments: args,
		Message:   message,
		Rule:      rule,
		Status:    StatusPending,
		done:      make(chan struct{}),
	}
	q.requests[req.ID] = req
	return req
}

// Approve marks a request as approved.
func (q *Queue) Approve(id string) error {
	return q.resolve(id, StatusApproved)
}

// Deny marks a request as denied.
func (q *Queue) Deny(id string) error {
	return q.resolve(id, StatusDenied)
}

func (q *Queue) resolve(id string, status Status) error {
	req, err := q.settle(id, status)
	if err != nil {
		return err
	}
	q.notifySubscribers(req)
	return nil
}

func (q *Queue) settle(id string, status Status) (*Request, error) {
	q.mu.Lock()
	defer q.mu.Unlock()

	req, ok := q.requests[id]
	if !ok {
		return nil, fmt.Errorf("approval request %q not found", id)
	}
	if req.Status != StatusPending {
		return nil, fmt.Errorf("approval request %q already resolved: %s", id, req.Status)
	}

	req.Status = status
	now := time.Now()
	req.DecidedAt = &now

	if status == StatusApproved {
		req.Verdict = api.VerdictAllow
	} else {
		req.Verdict = api.VerdictDeny
	}

	close(req.done)
	return req, nil
}

// Pending returns copies of the pending approval requests, oldest first.
func (q *Queue) Pending() []*Request {
	return slices.DeleteFunc(q.All(), func(r *Request) bool { return r.Status != StatusPending })
}

// All returns copies of all requests, oldest first (for dashboard history).
func (q *Queue) All() []*Request {
	q.mu.RLock()
	defer q.mu.RUnlock()

	all := make([]*Request, 0, len(q.requests))
	for _, req := range q.requests {
		c := *req
		all = append(all, &c)
	}
	slices.SortFunc(all, func(a, b *Request) int { return a.CreatedAt.Compare(b.CreatedAt) })
	return all
}

// Subscribe returns a channel that receives requests when they are created and
// when they are settled.
func (q *Queue) Subscribe() (<-chan *Request, func()) {
	q.subMu.Lock()
	defer q.subMu.Unlock()

	ch := make(chan *Request, 50)
	id := q.nextSub
	q.nextSub++
	q.subs[id] = ch

	cancel := func() {
		q.subMu.Lock()
		defer q.subMu.Unlock()
		delete(q.subs, id)
		close(ch)
	}

	return ch, cancel
}

func (q *Queue) notifySubscribers(req *Request) {
	q.subMu.RLock()
	defer q.subMu.RUnlock()

	for _, ch := range q.subs {
		select {
		case ch <- req:
		default:
		}
	}
}
