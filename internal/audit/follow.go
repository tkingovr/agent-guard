package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/tkingovr/agent-guard/api"
)

// Follow loads the records already in the log directory, then polls it for
// records that other agentguard processes append until ctx is done. ready is
// called once the existing records are loaded. Use it on a store that is not
// written to: its own records would show up twice.
func (s *JSONLStore) Follow(ctx context.Context, ready func()) error {
	offsets := map[string]int64{}
	if err := s.readNew(offsets); err != nil {
		return err
	}
	ready()

	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
			if err := s.readNew(offsets); err != nil {
				return err
			}
		}
	}
}

// readNew reads every complete line past the known offset of each log file.
func (s *JSONLStore) readNew(offsets map[string]int64) error {
	files, err := filepath.Glob(filepath.Join(s.dir, "*.jsonl"))
	if err != nil {
		return err
	}
	sort.Strings(files) // named by date, so oldest first
	for _, path := range files {
		if err := s.readFrom(path, offsets); err != nil {
			return fmt.Errorf("reading audit log: %w", err)
		}
	}
	return nil
}

func (s *JSONLStore) readFrom(path string, offsets map[string]int64) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.Size() <= offsets[path] {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if _, err := f.Seek(offsets[path], io.SeekStart); err != nil {
		return err
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return err
	}
	end := bytes.LastIndexByte(data, '\n') + 1 // leave a half-written line for next time
	offsets[path] += int64(end)

	s.mu.Lock()
	defer s.mu.Unlock()
	for _, line := range bytes.Split(data[:end], []byte("\n")) {
		var r api.AuditRecord
		if json.Unmarshal(line, &r) == nil {
			s.remember(&r)
		}
	}
	return nil
}
