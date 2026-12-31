package stats

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func persisted(t *testing.T, path string, size int) *EventLog {
	t.Helper()
	l := NewEventLog(size)
	if _, _, err := l.Persist(path); err != nil {
		t.Fatalf("Persist: %v", err)
	}
	return l
}

func addAndFlush(t *testing.T, l *EventLog, messages ...string) {
	t.Helper()
	for _, message := range messages {
		l.Add(Event{Type: EventQuarantine, Message: message})
	}
	if err := l.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
}

func messages(l *EventLog) string {
	var out []string
	for _, e := range l.Recent(0) {
		out = append(out, e.Message)
	}
	return strings.Join(out, " ")
}

func TestEventsSurviveARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data", "events.jsonl")
	first := persisted(t, path, 10)
	at := time.Now().Add(-time.Hour)
	instance := 3
	first.Add(Event{At: at, Type: EventRotate, Instance: &instance, Session: "a\nb", Message: "one", Detail: "why"})
	addAndFlush(t, first, "two")

	second := persisted(t, path, 10)
	if got := messages(second); got != "two one" {
		t.Fatalf("events = %q, want both, newest first", got)
	}
	old := second.Recent(0)[1]
	if !old.At.Equal(at) || old.Type != EventRotate || old.Instance == nil || *old.Instance != 3 ||
		old.Session != "a\nb" || old.Detail != "why" {
		t.Errorf("restored event = %+v, want it as it was recorded", old)
	}

	// An open dashboard keys its rows by the number, across restarts of the pool.
	addAndFlush(t, second, "three")
	if got := second.Recent(1)[0].Seq; got != 3 {
		t.Errorf("seq = %d after a restart, want it to go on at 3", got)
	}
	if got := messages(persisted(t, path, 10)); got != "three two one" {
		t.Errorf("events = %q after two restarts", got)
	}
}

func TestTheJournalStaysBounded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	const size = 5
	l := persisted(t, path, size)
	for i := range 100 {
		addAndFlush(t, l, fmt.Sprint(i))
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if lines := bytes.Count(raw, []byte("\n")); lines > journalSlack*size {
			t.Fatalf("%d lines after %d events, want at most %d", lines, i+1, journalSlack*size)
		}
	}
	if got := messages(persisted(t, path, size)); got != "99 98 97 96 95" {
		t.Errorf("events = %q, want the newest %d", got, size)
	}
}

func TestADamagedLineCostsOnlyItself(t *testing.T) {
	// A power cut can leave the last line half written. An event that is appended to
	// it as it stands is lost with it.
	path := filepath.Join(t.TempDir(), "events.jsonl")
	addAndFlush(t, persisted(t, path, 10), "one", "two")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(raw, `{"seq":3,"mess`...), 0o600); err != nil {
		t.Fatal(err)
	}

	l := NewEventLog(10)
	restored, damaged, err := l.Persist(path)
	if err != nil || restored != 2 || damaged != 1 {
		t.Fatalf("Persist = %d, %d, %v; want 2 restored and 1 damaged", restored, damaged, err)
	}
	addAndFlush(t, l, "three")
	if got := messages(persisted(t, path, 10)); got != "three two one" {
		t.Errorf("events = %q, want the history and the new one", got)
	}
}

func TestAFailedSaveIsMadeUpFor(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	path := filepath.Join(dir, "events.jsonl")
	l := persisted(t, path, 10)
	addAndFlush(t, l, "one")

	// The disk goes away under the open file, as a volume that is remounted does.
	_ = l.journal.file.Close()
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	for _, message := range []string{"two", "three"} {
		l.Add(Event{Message: message})
		if err := l.Flush(); err == nil {
			t.Fatal("saving to a directory that is gone succeeded")
		}
	}
	if got := messages(l); got != "three two one" {
		t.Errorf("events in memory = %q, want them kept whatever the disk does", got)
	}

	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	addAndFlush(t, l, "four")
	if got := messages(persisted(t, path, 10)); got != "four three two one" {
		t.Errorf("events = %q, want what failed to be saved as well", got)
	}
}

func TestRunSavesWithoutBeingAsked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	l := persisted(t, path, 10)
	ctx, cancel := context.WithCancel(t.Context())
	stopped := make(chan struct{})
	go func() { l.Run(ctx, slog.New(slog.DiscardHandler)); close(stopped) }()

	l.Add(Event{Message: "one"})
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if raw, _ := os.ReadFile(path); bytes.Contains(raw, []byte(`"one"`)) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the event was not saved")
		}
	}
	cancel()
	<-stopped
}

func TestWithoutAJournalNothingIsWritten(t *testing.T) {
	l := NewEventLog(10)
	l.Add(Event{Message: "one"})
	l.Run(t.Context(), slog.New(slog.DiscardHandler)) // returns, having nothing to do
	if err := l.Flush(); err != nil {
		t.Errorf("Flush: %v", err)
	}
}

func TestAnUnreadableJournalIsLeftAlone(t *testing.T) {
	path := t.TempDir() // a directory where the file should be
	l := NewEventLog(10)
	if _, _, err := l.Persist(path); err == nil {
		t.Fatal("reading a directory as the journal succeeded")
	}
	addAndFlush(t, l, "one")
	if got := messages(l); got != "one" {
		t.Errorf("events = %q, want the log to work without its file", got)
	}
}
