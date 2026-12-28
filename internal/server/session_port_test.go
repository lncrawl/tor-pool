package server

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/lncrawl/tor-pool/internal/auth"
	"github.com/lncrawl/tor-pool/internal/config"
	"github.com/lncrawl/tor-pool/internal/pool"
	"github.com/lncrawl/tor-pool/internal/proxy"
	"github.com/lncrawl/tor-pool/internal/tor"
	"github.com/lncrawl/tor-pool/internal/tortest"
)

func TestMain(m *testing.M) {
	tortest.Main()
	os.Exit(m.Run())
}

// largestTestPool is how many consecutive session ports these tests need free.
const largestTestPool = 3

// newSessionPortServer runs a pool of size fake tors with session ports on, wired
// the way cmd/torpool wires them.
func newSessionPortServer(t *testing.T, size int) *testServer {
	t.Helper()
	cfg := config.Defaults()
	cfg.DataDir = t.TempDir()
	cfg.BindHost = "127.0.0.1"
	cfg.PoolSize = size
	cfg.SpawnStagger = 0
	cfg.AuthDisabled = true
	cfg.SocksPort, cfg.HTTPPort = 0, 0
	cfg.SessionPortBase = freePortBlock(t, largestTestPool)
	log := slog.New(slog.DiscardHandler)

	fleet := tor.NewFleet(tor.FleetOptions{
		Size: size, MinReady: size, Binary: tortest.Binary(), DataDir: cfg.DataDir,
		SocksPortFor: cfg.InstanceSocksPort, ControlPortFor: cfg.InstanceControlPort,
	}, log)
	t.Cleanup(func() { _ = fleet.Stop() })

	p := pool.New(&cfg, fleet, log)
	credentials, _, err := auth.Open(&cfg, p.Events(), log)
	if err != nil {
		t.Fatalf("auth.Open: %v", err)
	}
	proxies := proxy.NewServer(&cfg, p, credentials.CheckProxy, log)
	fleet.OnChange(proxies.OpenSessionPort, proxies.CloseSessionPort)
	t.Cleanup(func() { _ = proxies.Close() })
	if err := proxies.Start(t.Context()); err != nil {
		t.Fatalf("start proxies: %v", err)
	}
	if err := fleet.Start(t.Context()); err != nil {
		t.Fatalf("start fleet: %v", err)
	}
	return &testServer{Server: New(p, credentials, &cfg, proxies.SessionPort, "test", log)}
}

// freePortBlock finds n consecutive free ports below the range the kernel hands out
// for itself, where another test's listener could take one in the meantime.
func freePortBlock(t *testing.T, n int) int {
	t.Helper()
next:
	for base := 20000; base < 32000; base += n {
		for port := base; port < base+n; port++ {
			ln, err := net.Listen("tcp", localAddr(port))
			if err != nil {
				continue next
			}
			_ = ln.Close()
		}
		return base
	}
	t.Fatal("no free block of ports")
	return 0
}

func localAddr(port int) string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(port)) }

func resize(t *testing.T, s *testServer, size int) {
	t.Helper()
	rec := do(t, s, http.MethodPost, "/api/pool/resize", fmt.Sprintf(`{"size":%d}`, size))
	if rec.Code != http.StatusOK {
		t.Fatalf("resize to %d = %d: %s", size, rec.Code, rec.Body)
	}
	for deadline := time.Now().Add(20 * time.Second); s.pool.RoutableCount() != size; {
		if time.Now().After(deadline) {
			t.Fatalf("routable = %d, want %d", s.pool.RoutableCount(), size)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// pinOnePerInstance opens a session on every instance and returns their keys by
// instance. New sessions go to the least loaded one, so size of them cover the pool.
func pinOnePerInstance(t *testing.T, s *testServer, size int) map[int]string {
	t.Helper()
	keys := make(map[int]string, size)
	for n := range size {
		key := fmt.Sprintf("caller-%d-of-%d", n, size)
		instance, _, err := s.pool.RouteAddr(key)
		if err != nil {
			t.Fatalf("route %s: %v", key, err)
		}
		keys[instance] = key
	}
	if len(keys) != size {
		t.Fatalf("sessions landed on %d instances, want %d", len(keys), size)
	}
	return keys
}

// reportedPort is the session_port the API gives for a session, or 0 if the field
// is missing.
func reportedPort(t *testing.T, s *testServer, key string) int {
	t.Helper()
	rec := do(t, s, http.MethodGet, "/api/sessions/"+key, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET session %s = %d", key, rec.Code)
	}
	var view map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
		t.Fatalf("decode: %v", err)
	}
	port, present := view["session_port"].(float64)
	if present && port == 0 {
		t.Errorf("session %s reports port 0, want the field left out", key)
	}
	return int(port)
}

func listening(port int) bool {
	conn, err := net.DialTimeout("tcp", localAddr(port), time.Second)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// roundTrip sends bytes through a session port the way a browser would, with no
// credentials, and fails unless they come back from the fake tor behind it.
func roundTrip(t *testing.T, port int) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", localAddr(port), time.Second)
	if err != nil {
		t.Errorf("port %d was reported but does not answer: %v", port, err)
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	host := "example.com"
	connect := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	connect = append(connect, 0x01, 0xbb)
	for _, step := range []struct {
		send []byte
		want string
	}{
		{[]byte{5, 1, 0}, "\x05\x00"},
		{connect, "\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00"},
		{[]byte("ping"), "ping"},
	} {
		if _, err := conn.Write(step.send); err != nil {
			t.Errorf("port %d: write: %v", port, err)
			return
		}
		got := make([]byte, len(step.want))
		if _, err := io.ReadFull(conn, got); err != nil || string(got) != step.want {
			t.Errorf("port %d answered %q, %v; want %q", port, got, err, step.want)
			return
		}
	}
}

func TestGrowingThePoolOpensThePortsItReports(t *testing.T) {
	// The API used to work a port out from the instance number while only the
	// instances present at boot had one, so a session on a newer instance was sent
	// to a port nothing listened on.
	s := newSessionPortServer(t, 1)
	for instance := 1; instance < largestTestPool; instance++ {
		if listening(s.cfg.SessionPort(instance)) {
			t.Fatalf("instance %d has a session port before it exists", instance)
		}
	}

	resize(t, s, largestTestPool)
	for instance, key := range pinOnePerInstance(t, s, largestTestPool) {
		port := reportedPort(t, s, key)
		if want := s.cfg.SessionPort(instance); port != want {
			t.Errorf("instance %d: session_port = %d, want %d", instance, port, want)
			continue
		}
		roundTrip(t, port)
	}
}

func TestShrinkingThePoolClosesTheRetiredPorts(t *testing.T) {
	s := newSessionPortServer(t, largestTestPool)
	keys := pinOnePerInstance(t, s, largestTestPool)

	resize(t, s, 1)
	if got, want := reportedPort(t, s, keys[0]), s.cfg.SessionPort(0); got != want {
		t.Errorf("session_port = %d on the instance that stayed, want %d", got, want)
	}
	roundTrip(t, s.cfg.SessionPort(0))
	for instance := 1; instance < largestTestPool; instance++ {
		if listening(s.cfg.SessionPort(instance)) {
			t.Errorf("instance %d is gone and its port still answers", instance)
		}
		// Asked directly, because a session outlives its instance only for as long as
		// tor takes to exit. The API answers 404 for it after that.
		if port, open := s.sessionPort(instance); open {
			t.Errorf("instance %d is gone and port %d is still reported", instance, port)
		}
	}

	// Indexes are reused, so the next instance needs the very ports just closed.
	resize(t, s, largestTestPool)
	for instance := range largestTestPool {
		roundTrip(t, s.cfg.SessionPort(instance))
	}
}

func TestASessionPortThatCannotBeBoundIsLeftOut(t *testing.T) {
	s := newSessionPortServer(t, 1)
	taken, err := net.Listen("tcp", localAddr(s.cfg.SessionPort(1)))
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()

	// The instance is worth having without the port, so the resize still succeeds.
	resize(t, s, 2)
	keys := pinOnePerInstance(t, s, 2)
	if got := reportedPort(t, s, keys[1]); got != 0 {
		t.Errorf("session_port = %d for a port the pool does not hold, want it left out", got)
	}
	if got, want := reportedPort(t, s, keys[0]), s.cfg.SessionPort(0); got != want {
		t.Errorf("session_port = %d, want %d", got, want)
	}
}
