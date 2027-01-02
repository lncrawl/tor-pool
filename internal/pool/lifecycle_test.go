package pool

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/lncrawl/tor-pool/internal/config"
	"github.com/lncrawl/tor-pool/internal/tor"
	"github.com/lncrawl/tor-pool/internal/tortest"
)

func TestMain(m *testing.M) {
	tortest.Main()
	os.Exit(m.Run())
}

// newFakePool runs a pool of size fake tors, all of them ready. Probing is off
// unless adjust turns it on, so that failures to connect quarantine by themselves.
func newFakePool(t testing.TB, size int, adjust func(*config.Config)) *Pool {
	t.Helper()
	cfg := config.Defaults()
	cfg.DataDir = t.TempDir()
	cfg.ProbeInterval = 0
	if adjust != nil {
		adjust(&cfg)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	// A port that was free when it was picked can be gone when the fake binds it,
	// because other tests run alongside. That fake dies at launch and nothing here
	// would start it again, so the fleet is replaced by one on other ports.
	const attempts = 5
	for attempt := 1; ; attempt++ {
		fleet, err := startFakeFleet(t, size, &cfg, log)
		if err == nil {
			p := New(&cfg, fleet, log)
			p.ctx = t.Context()
			return p
		}
		if attempt == attempts {
			t.Fatalf("start fleet: %v", err)
		}
	}
}

func startFakeFleet(t testing.TB, size int, cfg *config.Config, log *slog.Logger) (*tor.Fleet, error) {
	t.Helper()
	var mu sync.Mutex
	ports := map[string]int{}
	port := func(kind string) func(int) int {
		return func(index int) int {
			mu.Lock()
			defer mu.Unlock()
			key := fmt.Sprint(kind, index)
			if ports[key] == 0 {
				ports[key] = freePort(t)
			}
			return ports[key]
		}
	}
	fleet := tor.NewFleet(tor.FleetOptions{
		Size: size, MinReady: size, Binary: tortest.Binary(), DataDir: cfg.DataDir,
		SocksPortFor: port("socks"), ControlPortFor: port("control"),
		ExtraTorConfig: cfg.ExtraTorConfig,
	}, log)
	t.Cleanup(func() { _ = fleet.Stop() })
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := fleet.Start(ctx); err != nil {
		_ = fleet.Stop()
		return nil, err
	}
	return fleet, nil
}

// freePort picks at random, and below the range the kernel hands out for itself:
// every connection the other tests open would compete for a port in there.
func freePort(t testing.TB) int {
	t.Helper()
	for range 100 {
		port := 22000 + rand.IntN(10000)
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			_ = ln.Close()
			return port
		}
	}
	t.Fatal("no free port")
	return 0
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); {
		if done() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func stateOf(p *Pool, instance int) State {
	return p.healthFor(instance).snapshot(time.Now(), p.policy()).State
}

func quarantineByFailures(p *Pool, instance int) {
	for range p.cfg.QuarantineConsecutive {
		p.RecordFailure(instance, SourceTransport, KindTransport, "test")
	}
}

func TestRemediationClimbsPastARungThatFails(t *testing.T) {
	// A quarantined instance takes no traffic, so nothing would ever report on it
	// again: stopping at the first rung that failed lost it for good.
	t.Parallel()
	p := newFakePool(t, 1, func(cfg *config.Config) {
		cfg.ExtraTorConfig = tortest.RefuseNewnym
	})
	inst, _ := p.fleet.Get(0)
	before := inst.Pid()

	quarantineByFailures(p, 0)
	waitFor(t, "the instance to return on probation", func() bool { return stateOf(p, 0) == StateProbation })
	if inst.Pid() == before || p.RoutableCount() != 1 {
		t.Errorf("pid %d -> %d, routable = %d; want a restarted, routable instance",
			before, inst.Pid(), p.RoutableCount())
	}
}

func TestAStalledRelaunchIsWipedAndTriedAgain(t *testing.T) {
	// The relaunch owned the instance while it waited for a bootstrap that would
	// never finish, and the supervisor leaves an owned instance alone.
	t.Parallel()
	p := newFakePool(t, 1, func(cfg *config.Config) {
		cfg.ExtraTorConfig = tortest.StallWithState
		cfg.BootstrapStallTimeout = 1500 * time.Millisecond
	})
	inst, _ := p.fleet.Get(0)
	if err := syscall.Kill(inst.Pid(), syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the process to be reaped", func() bool { return !inst.Running() })
	waitFor(t, "the instance to recover", func() bool {
		p.superviseProcesses()
		return inst.Ready()
	})
}

func TestShrinkingCallsOffARemediationInBackoff(t *testing.T) {
	t.Parallel()
	p := newFakePool(t, 2, func(cfg *config.Config) { cfg.RemediationBackoff = time.Second })
	inst, _ := p.fleet.Get(1)
	p.healthFor(1).rung = RungBackoff
	p.healthFor(1).lastRemediation = time.Now()
	quarantineByFailures(p, 1)
	waitFor(t, "the backoff to begin", func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		j := p.stateLocked(1).job
		return j != nil && j.waiting
	})

	if err := p.Resize(1); err != nil {
		t.Fatalf("resize: %v", err)
	}
	time.Sleep(1200 * time.Millisecond)
	if inst.Running() || p.fleet.Size() != 1 {
		t.Errorf("running = %v, size = %d; want the retired instance to stay down", inst.Running(), p.fleet.Size())
	}
	if err := p.Resize(2); err != nil {
		t.Fatalf("grow: %v", err)
	}
	waitFor(t, "the replacement on the same ports", func() bool { return p.RoutableCount() == 2 })
}

func TestAnOperatorDoesNotWaitForABackoff(t *testing.T) {
	t.Parallel()
	for name, act := range map[string]func(*Pool) error{
		"restart": func(p *Pool) error { return p.RestartInstance(0, false) },
		"release": func(p *Pool) error { p.ReleaseInstance(0); return nil },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newFakePool(t, 1, func(cfg *config.Config) { cfg.RemediationBackoff = time.Hour })
			p.healthFor(0).rung = RungBackoff
			p.healthFor(0).lastRemediation = time.Now()
			quarantineByFailures(p, 0)
			waitFor(t, "the backoff to begin", func() bool {
				j := p.runningJob(0)
				p.mu.Lock()
				defer p.mu.Unlock()
				return j != nil && j.waiting
			})

			if err := act(p); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if got := stateOf(p, 0); got != StateHealthy {
				t.Errorf("state = %s, want healthy", got)
			}
			if p.runningJob(0) != nil {
				t.Error("the remediation is still scheduled to undo this")
			}
		})
	}
}

func TestConcurrentFirstRequestsShareAnInstance(t *testing.T) {
	// The key exists so that everyone presenting it leaves through one exit, and
	// a client opening several connections at once is the ordinary case.
	t.Parallel()
	p := newFakePool(t, 4, nil)
	for round := range 200 {
		key := fmt.Sprint("caller-", round)
		got := make([]int, 8)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range got {
			wg.Go(func() {
				<-start
				if inst, err := p.Route(key); err == nil {
					got[i] = inst.Index()
				} else {
					got[i] = -1
				}
			})
		}
		close(start)
		wg.Wait()
		for _, instance := range got {
			if instance != got[0] {
				t.Fatalf("round %d was split across instances %v", round, got)
			}
		}
		if sess, _ := p.Session(key); sess.Requests != 8 || sess.Active != 8 {
			t.Fatalf("requests = %d, active = %d; want 8 and 8", sess.Requests, sess.Active)
		}
	}
}

func TestRouteLeavesAQuarantinedInstance(t *testing.T) {
	// Quarantine moves the sessions it finds. One pinned in the same instant would
	// otherwise stay, since a quarantined tor is up and looks ready.
	t.Parallel()
	p := newFakePool(t, 2, nil)
	p.sessions.pin("late", 0, time.Now())
	p.healthFor(0).quarantine(time.Now())
	if inst, err := p.Route("late"); err != nil || inst.Index() != 1 {
		t.Errorf("route = %v, %v; want instance 1", inst, err)
	}
}

func BenchmarkRoutePinned(b *testing.B) {
	p := newFakePool(b, 5, nil)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := p.Route("caller"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRouteNewKeyFullTable(b *testing.B) {
	p := newFakePool(b, 5, nil)
	now := time.Now()
	for i := range p.cfg.MaxSessions {
		p.sessions.pin(fmt.Sprint("fill-", i), i%5, now)
	}
	b.ReportAllocs()
	n := 0
	for b.Loop() {
		n++
		key := fmt.Sprint("new-", n)
		if _, err := p.Route(key); err != nil {
			b.Fatal(err)
		}
		p.sessions.finish(key, 0, 0, false)
	}
}

func BenchmarkDivertSessions(b *testing.B) {
	p := newFakePool(b, 5, nil)
	now := time.Now()
	for i := range 2000 {
		p.sessions.pin(fmt.Sprint("s-", i), i%5, now)
	}
	n := 0
	for b.Loop() {
		p.divertSessions(n % 5)
		n++
	}
}

func TestRestartAllBringsBackAPoolThatIsDown(t *testing.T) {
	t.Parallel()
	p := newFakePool(t, 3, nil)
	before := map[int]int{}
	for _, inst := range p.fleet.Instances() {
		before[inst.Index()] = inst.Pid()
		p.healthFor(inst.Index()).quarantine(time.Now())
	}
	if p.RoutableCount() != 0 {
		t.Fatal("the pool should be down")
	}

	if queued, running := p.RestartAll(true); queued != 3 || running {
		t.Errorf("RestartAll = %d, %v; want 3, false", queued, running)
	}
	if queued, running := p.RestartAll(true); queued != 0 || !running {
		t.Errorf("a second RestartAll = %d, %v; want 0, true", queued, running)
	}
	waitFor(t, "every instance to return", func() bool { return p.RoutableCount() == 3 })
	for _, inst := range p.fleet.Instances() {
		if inst.Pid() == before[inst.Index()] {
			t.Errorf("instance %d was not restarted", inst.Index())
		}
	}
}

func TestRestartAllKeepsAServingPoolServing(t *testing.T) {
	t.Parallel()
	p := newFakePool(t, 3, nil)
	before := map[int]int{}
	for _, inst := range p.fleet.Instances() {
		before[inst.Index()] = inst.Pid()
	}

	p.RestartAll(false)
	waitFor(t, "the sweep to finish", func() bool {
		if n := p.RoutableCount(); n < 2 {
			t.Fatalf("routable = %d; want one instance out at a time", n)
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		return !p.sweeping
	})
	for _, inst := range p.fleet.Instances() {
		if inst.Pid() == before[inst.Index()] || !inst.Ready() {
			t.Errorf("instance %d was not restarted", inst.Index())
		}
	}
}

func TestRestartAllStopsWhenAnInstanceDoesNotReturn(t *testing.T) {
	// Going on would take a working pool down one instance after the other.
	t.Parallel()
	p := newFakePool(t, 3, func(cfg *config.Config) {
		cfg.ExtraTorConfig = tortest.StallWithState
		cfg.BootstrapStallTimeout = 1500 * time.Millisecond
	})
	p.RestartAll(false)
	waitFor(t, "the sweep to stop", func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return !p.sweeping
	})
	if n := p.RoutableCount(); n != 2 {
		t.Errorf("routable = %d; want the other 2 to keep serving", n)
	}
}

func TestAStalledBootstrapIsWipedAtOnce(t *testing.T) {
	// A try that keeps the state stalls again, and a healthcheck restarts the
	// container before the one that would have wiped it.
	t.Parallel()
	p := newFakePool(t, 1, func(cfg *config.Config) {
		cfg.ExtraTorConfig = tortest.StallWithState
		cfg.BootstrapStallTimeout = 1500 * time.Millisecond
	})
	inst, _ := p.fleet.Get(0)
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	if err := inst.Restart(ctx, false); err == nil {
		t.Fatal("the relaunch should stall on the state it kept")
	}
	waitFor(t, "the bootstrap to stall", func() bool { return p.bootstrapStalled(inst, time.Now()) })

	p.superviseProcesses()
	waitFor(t, "the instance to recover", inst.Ready)
	p.mu.Lock()
	defer p.mu.Unlock()
	if n := p.stateLocked(0).startAttempts; n > 1 {
		t.Errorf("it took %d attempts, want 1", n)
	}
}
