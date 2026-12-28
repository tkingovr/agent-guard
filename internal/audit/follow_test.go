package audit

import (
	"context"
	"testing"
	"time"

	"github.com/tkingovr/agent-guard/api"
)

func TestFollowReadsOldAndNewRecordsFromAnotherStore(t *testing.T) {
	dir := t.TempDir()
	open := func() *JSONLStore {
		s, err := NewJSONLStore(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	writer, reader := open(), open()
	write := func(tool string, day int) {
		t.Helper()
		err := writer.Write(t.Context(), &api.AuditRecord{
			Tool: tool, Verdict: api.VerdictAllow, Timestamp: time.Date(2026, 1, day, 12, 0, 0, 0, time.UTC),
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	write("old", 1)
	write("today", 2)

	updates, cancel := reader.Subscribe(t.Context())
	defer cancel()
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	ready := make(chan struct{})
	go func() { _ = reader.Follow(ctx, func() { close(ready) }) }()
	<-ready
	write("new", 2)

	for _, want := range []string{"old", "today", "new"} {
		select {
		case r := <-updates:
			if r.Tool != want {
				t.Fatalf("got %s, want %s", r.Tool, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("never saw %s", want)
		}
	}
}

func TestQueryLimitKeepsNewestAndStatsCountRequestsOnce(t *testing.T) {
	s, err := NewJSONLStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	for _, r := range []*api.AuditRecord{
		{Tool: "first", Direction: api.DirectionInbound, Verdict: api.VerdictAllow},
		{Tool: "second", Direction: api.DirectionInbound, Verdict: api.VerdictAsk},
		{Tool: "second", Direction: api.DirectionInbound, Verdict: api.VerdictAllow, Decision: "approved"},
		{Tool: "reply", Direction: api.DirectionOutbound, Verdict: api.VerdictAllow},
	} {
		if err := s.Write(t.Context(), r); err != nil {
			t.Fatal(err)
		}
	}
	got, _ := s.Query(t.Context(), api.QueryFilter{Limit: 1})
	if len(got) != 1 || got[0].Tool != "reply" {
		t.Errorf("Limit should keep the newest record, got %+v", got)
	}
	st, _ := s.Stats(t.Context())
	if st.TotalRequests != 2 || st.AllowCount != 1 || st.AskCount != 1 {
		t.Errorf("want 2 requests (1 allow, 1 ask), got %+v", st)
	}
}
