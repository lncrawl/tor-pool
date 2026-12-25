package tor

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lncrawl/tor-pool/internal/tortest"
)

func TestMain(m *testing.M) {
	tortest.Main()
	os.Exit(m.Run())
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func newFakeInstance(t *testing.T, faults ...string) *Instance {
	t.Helper()
	inst := NewInstance(tortest.Binary(), InstanceConfig{
		DataDirectory: t.TempDir(),
		SocksPort:     freePort(t),
		ControlPort:   freePort(t),
		ExtraConfig:   strings.Join(faults, "\n"),
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(func() { _ = inst.Close() })
	return inst
}

func startFake(t *testing.T, inst *Instance) {
	t.Helper()
	if err := inst.Start(t.Context()); err != nil {
		t.Fatalf("start: %v", err)
	}
	if !inst.Ready() {
		t.Fatal("a started instance should be ready")
	}
}

func TestARetiredInstanceCannotBeRestarted(t *testing.T) {
	t.Parallel()
	// A remediation waiting out a backoff still holds the instance after a resize
	// retires it. Restarting it then launches a tor nobody owns, on ports the next
	// instance to take the index needs.
	inst := newFakeInstance(t)
	startFake(t, inst)
	if err := inst.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := inst.Restart(t.Context(), true); !errors.Is(err, ErrInstanceClosed) {
		t.Errorf("restart = %v, want ErrInstanceClosed", err)
	}
	if inst.Running() {
		t.Error("a retired instance has a process again")
	}
	if _, err := os.Stat(inst.Config().DataDirectory); err != nil {
		t.Errorf("the refused restart wiped the directory: %v", err)
	}
}

func TestStopBeforeStartPreventsTheLaunch(t *testing.T) {
	t.Parallel()
	inst := newFakeInstance(t)
	if err := inst.Stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if err := inst.Start(t.Context()); !errors.Is(err, ErrStopped) {
		t.Errorf("start = %v, want ErrStopped", err)
	}
	if inst.Running() {
		t.Error("tor is running after it was stopped")
	}
}

func TestConcurrentRestartsLeaveOneProcess(t *testing.T) {
	t.Parallel()
	// The loser used to replace the winner's process without stopping it, leaving
	// an orphan on the ports that made every later launch fail to bind.
	inst := newFakeInstance(t)
	startFake(t, inst)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() { _ = inst.Restart(t.Context(), false) })
	}
	wg.Wait()

	if err := inst.Restart(t.Context(), false); err != nil {
		t.Fatalf("restart afterwards: %v", err)
	}
	if err := inst.Stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if conn, err := net.Dial("tcp", inst.Config().ControlAddr()); err == nil {
		_ = conn.Close()
		t.Error("something still holds the control port after stop")
	}
}

func TestStoppingDuringACommandDoesNotPanic(t *testing.T) {
	t.Parallel()
	for range 5 {
		inst := newFakeInstance(t)
		startFake(t, inst)
		done := make(chan struct{})
		go func() {
			defer close(done)
			for inst.Running() {
				_, _ = inst.RefreshExitNode()
			}
		}()
		time.Sleep(5 * time.Millisecond)
		if err := inst.Stop(); err != nil {
			t.Fatalf("stop: %v", err)
		}
		<-done
	}
}

func TestTorDyingAtLaunchIsNotReportedAsACancellation(t *testing.T) {
	t.Parallel()
	// Callers pass over context.Canceled as a deliberate shutdown, so a tor that
	// will not start used to leave no trace.
	err := newFakeInstance(t, tortest.ExitAtOnce).Start(t.Context())
	if err == nil || errors.Is(err, context.Canceled) {
		t.Errorf("start = %v, want an error that is not a cancellation", err)
	}
}

func TestRetiredPortsAreNotReusedWhileTorShutsDown(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	f := NewFleet(FleetOptions{}, log)
	f.instances[0] = NewInstance("tor", InstanceConfig{Index: 0}, log)
	f.retiring[1] = true
	if got := f.freeIndexLocked(); got != 2 {
		t.Errorf("free index = %d, want 2 while 1 is still shutting down", got)
	}
}

func TestLogWriterReassemblesLines(t *testing.T) {
	var got []string
	w := &logWriter{onLog: func(level, message string) { got = append(got, level+":"+message) }}
	for _, chunk := range []string{"Jan 1 [war", "n] one\nJan 1 [notice] two\n\nJan 1 [err] th", "ree\n"} {
		if n, err := w.Write([]byte(chunk)); n != len(chunk) || err != nil {
			t.Fatalf("write = %d, %v", n, err)
		}
	}
	if want := "warn:one|notice:two|err:three"; strings.Join(got, "|") != want {
		t.Errorf("lines = %q, want %q", got, want)
	}

	// A line with no end must be let go of rather than grow for ever.
	_, _ = w.Write(make([]byte, maxLogLine))
	if len(w.partial) != 0 {
		t.Errorf("holding %d bytes of an endless line", len(w.partial))
	}
}
