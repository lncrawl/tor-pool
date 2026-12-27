package proxy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// http.ReadResponse reads headers without limit, so before the bound an origin
// reached over plain HTTP decided how much the proxy held in memory: 96 MiB of
// headers was 96 MiB of heap, in the process that owns every tor.
func TestHTTPProxyBoundsResponseHeaders(t *testing.T) {
	const flood = 16 * maxResponseHeader

	var sent atomic.Int64
	addr, _ := originTor(t, func(_ int, conn net.Conn, br *bufio.Reader) {
		if _, err := http.ReadRequest(br); err != nil {
			return
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\n")
		line := []byte("X-Pad: " + strings.Repeat("a", 8000) + "\r\n")
		for sent.Load() < flood {
			n, err := conn.Write(line)
			sent.Add(int64(n))
			if err != nil {
				return
			}
		}
	})
	client, br, router := proxied(t, addr)

	fmt.Fprintf(client, "GET http://a.example/ HTTP/1.1\r\nHost: a.example\r\n\r\n")
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("no answer to a flooded request: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", resp.StatusCode)
	}

	// The socket buffers hold a little more than was read, but nowhere near the
	// flood: the origin is cut off, not drained.
	if got := sent.Load(); got >= flood {
		t.Errorf("the origin sent all %d bytes, so nothing stopped reading", got)
	}
	// The instance carried the bytes faithfully. What they said is the origin's.
	if _, finished, failures := router.counts(); failures != 0 || finished != 1 {
		t.Errorf("finished = %d, transport failures = %d, want 1 and 0", finished, failures)
	}
}

// A run of interim responses shares one allowance with the answer, or the limit
// is a per-response one that a patient origin never reaches.
func TestHTTPProxyBoundsInterimResponsesTogether(t *testing.T) {
	addr, _ := originTor(t, func(_ int, conn net.Conn, br *bufio.Reader) {
		if _, err := http.ReadRequest(br); err != nil {
			return
		}
		interim := []byte("HTTP/1.1 102 Processing\r\nX-Pad: " + strings.Repeat("a", 8000) + "\r\n\r\n")
		for sent := 0; sent < 4*maxResponseHeader; {
			n, err := conn.Write(interim)
			sent += n
			if err != nil {
				return
			}
		}
		reply(conn, "late")
	})
	client, br, _ := proxied(t, addr)

	if got := get(t, client, br, "/"); !strings.HasPrefix(got, "502") {
		t.Errorf("answer = %q, want a 502", got)
	}
}

// refusingTor is a SOCKS5 listener that answers every CONNECT with one reply
// code, the way tor reports what the exit said about a destination.
func refusingTor(t *testing.T, code byte) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				if _, err := readSocksRequest(conn, nil); err != nil {
					return
				}
				writeSocksReply(conn, code)
			}()
		}
	}()
	return ln.Addr().String()
}

// request sends one plain request through s on a fresh connection and waits for
// the answer.
func request(t *testing.T, s *Server, host string) {
	t.Helper()
	client, server := tcpPair(t)
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.handleHTTP(context.Background(), server)
	}()
	fmt.Fprintf(client, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("request for %s: %v", host, err)
	}
	_ = resp.Body.Close()
	<-done
}

// Three consecutive failures quarantine an instance, and a client retrying one
// dead link produced exactly that against an instance with nothing wrong with it.
func TestADeadDestinationIsScoredOnce(t *testing.T) {
	for name, code := range map[string]byte{
		"host unreachable":   replyHostUnreachable,
		"connection refused": replyConnectionRefused,
	} {
		router := &fakeRouter{addr: refusingTor(t, code)}
		s := newOpenProxyServer(t, router)

		for range 5 {
			request(t, s, "dead.example")
		}
		if _, finished, failures := router.counts(); failures != 1 || finished != 5 {
			t.Errorf("%s: 5 tries at one destination scored %d times over %d requests, want 1 over 5",
				name, failures, finished)
		}

		// An exit that cannot reach anything fails for every destination, and
		// that has to stay visible.
		request(t, s, "another.example")
		request(t, s, "dead.example:8080")
		if _, _, failures := router.counts(); failures != 3 {
			t.Errorf("%s: two more destinations brought the score to %d, want 3", name, failures)
		}
	}
}

// A reply that describes the path and not the destination is the instance's
// every time it happens.
func TestACircuitFailureIsScoredEveryTime(t *testing.T) {
	router := &fakeRouter{addr: refusingTor(t, replyGeneralFailure)}
	s := newOpenProxyServer(t, router)

	for range 3 {
		request(t, s, "fine.example")
	}
	if _, _, failures := router.counts(); failures != 3 {
		t.Errorf("3 general failures scored %d times, want 3", failures)
	}
}

func TestDeadDestinationsAreForgottenAfterTheWindow(t *testing.T) {
	var d deadTargets
	now := time.Now()

	if d.scored(0, "a.example:80", now, time.Minute) {
		t.Fatal("a first failure was reported as already scored")
	}
	if !d.scored(0, "a.example:80", now.Add(30*time.Second), time.Minute) {
		t.Error("a repeat inside the window was scored again")
	}
	if d.scored(1, "a.example:80", now.Add(30*time.Second), time.Minute) {
		t.Error("another instance inherited the first one's record")
	}
	if d.scored(0, "a.example:80", now.Add(2*time.Minute), time.Minute) {
		t.Error("a failure after the window was not scored")
	}

	// Callers choose the destinations, so the record has to stay bounded.
	for i := range 4 * maxDeadTargets {
		d.scored(0, fmt.Sprintf("host-%d.example:80", i), now, time.Minute)
	}
	if len(d.seen) > maxDeadTargets {
		t.Errorf("record holds %d destinations, want at most %d", len(d.seen), maxDeadTargets)
	}
}

// A hostname too long for the wire format never reaches tor, so the instance
// has nothing to answer for.
func TestAnOverlongHostnameIsNotScored(t *testing.T) {
	router := &fakeRouter{addr: fakeTor(t)}
	s := newOpenProxyServer(t, router)

	request(t, s, strings.Repeat("a", maxDomainLen+1)+".example")
	if _, finished, failures := router.counts(); failures != 0 || finished != 1 {
		t.Errorf("finished = %d, transport failures = %d, want 1 and 0", finished, failures)
	}
}
