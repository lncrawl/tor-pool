package stats

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"github.com/lncrawl/tor-pool/internal/atomicfile"
)

// journalSlack is how many times over the file may hold what the log retains before
// it is rewritten. Rewriting on every event would cost the whole file each time.
const journalSlack = 2

// journal is where an EventLog keeps its events, one JSON object to a line.
//
// The log itself is the queue. The writer remembers the last sequence number it
// saved and takes whatever came after it, so a disk that stalls holds up nothing
// and costs no memory beyond the ring.
type journal struct {
	// wake tells the writer there is something new. It holds one signal, because
	// one write saves everything that has arrived by then.
	wake chan struct{}

	// mu serialises writers. Add never takes it: events are recorded on request
	// paths, and this is held across the disk.
	mu   sync.Mutex
	path string
	// file is open for appending, or nil when the next write has to replace the
	// whole file: the first one after a boot, and the first after one that failed
	// and may have left half a line behind.
	file  *os.File
	lines int
	saved uint64
}

// Persist loads the events kept at path and has Run and Flush keep new ones there.
// It has to be called before anything is added or subscribed.
//
// It reports how many events it loaded and how many lines it could not read. Those
// are dropped: one bad line is no reason to lose the rest of the history.
func (l *EventLog) Persist(path string) (restored, damaged int, err error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return 0, 0, fmt.Errorf("create the directory of %s: %w", path, err)
	}
	raw, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, 0, fmt.Errorf("read %s: %w", path, err)
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	for line := range bytes.Lines(raw) {
		var e Event
		if json.Unmarshal(line, &e) != nil || e.Seq <= l.seq {
			damaged++
			continue
		}
		// Numbered on from the saved ones, because an open dashboard tells events
		// apart by their number and outlives a restart of the pool.
		l.seq = e.Seq
		l.putLocked(e)
		restored++
	}
	l.journal = &journal{wake: make(chan struct{}, 1), path: path, saved: l.seq}
	return min(restored, len(l.events)), damaged, nil
}

// Run saves events as they are added, until ctx is cancelled. Without Persist it
// has nothing to do and returns at once.
func (l *EventLog) Run(ctx context.Context, log *slog.Logger) {
	if l.journal == nil {
		return
	}
	failing := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-l.journal.wake:
		}
		err := l.Flush()
		switch {
		case err != nil && !failing:
			// Once, not per event: a full disk stays full.
			log.Error("saving the audit log failed, it is in memory only for now", "error", err)
		case err == nil && failing:
			log.Info("the audit log is being saved again")
		}
		failing = err != nil
	}
}

// Flush saves whatever has not been saved yet.
func (l *EventLog) Flush() error {
	j := l.journal
	if j == nil {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()

	events := l.since(j.saved)
	if len(events) == 0 {
		return nil
	}
	if j.file == nil || j.lines+len(events) > journalSlack*len(l.events) {
		return j.replace(l.since(0))
	}
	return j.append(events)
}

// append adds events to the end of the file.
//
// Not synced. A crash of this process loses nothing that was written, and an fsync
// per event is a high price for the last seconds before a power cut.
func (j *journal) append(events []Event) error {
	if _, err := j.file.Write(encodeEvents(events)); err != nil {
		_ = j.file.Close()
		j.file = nil
		return fmt.Errorf("append to %s: %w", j.path, err)
	}
	j.lines += len(events)
	j.saved = events[len(events)-1].Seq
	return nil
}

// replace writes the file anew with just these events, which is what bounds it.
func (j *journal) replace(events []Event) error {
	if j.file != nil {
		_ = j.file.Close()
		j.file = nil
	}
	if err := atomicfile.Write(j.path, encodeEvents(events)); err != nil {
		return err
	}
	j.lines = len(events)
	j.saved = events[len(events)-1].Seq

	file, err := os.OpenFile(j.path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", j.path, err)
	}
	j.file = file
	return nil
}

func encodeEvents(events []Event) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	for i := range events {
		// Strings, numbers and a time, so there is nothing here that cannot be encoded.
		_ = enc.Encode(&events[i])
	}
	return b.Bytes()
}

// since returns the retained events after seq, oldest first.
func (l *EventLog) since(seq uint64) []Event {
	l.mu.RLock()
	defer l.mu.RUnlock()

	size := len(l.events)
	count := l.next
	if l.full {
		count = size
	}
	var out []Event
	for i := range count {
		e := &l.events[(l.next-1-i+size)%size]
		if e.Seq <= seq {
			break
		}
		out = append(out, *e)
	}
	slices.Reverse(out)
	return out
}
