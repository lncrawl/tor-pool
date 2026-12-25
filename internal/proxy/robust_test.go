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
	"syscall"
	"testing"
	"time"
)

// originTor is a SOCKS5 listener whose every connection is handed to serve as
// though it were the origin server.
func originTor(t testing.TB, serve func(n int, conn net.Conn, br *bufio.Reader)) (string, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var dials atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			n := int(dials.Add(1))
			go func() {
				defer func() { _ = conn.Close() }()
				if _, err := readSocksRequest(conn, nil); err != nil {
					return
				}
				writeSocksReply(conn, replySuccess)
				serve(n, conn, bufio.NewReader(conn))
			}()
		}
	}()
	return ln.Addr().String(), &dials
}

// tcpPair is a connected pair of real sockets, for behaviour net.Pipe does not
// have: half-closes, buffering, and writes that outlive the peer.
func tcpPair(t testing.TB) (client, server net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	if client, err = net.Dial("tcp", ln.Addr().String()); err != nil {
		t.Fatalf("dial: %v", err)
	}
	if server, err = ln.Accept(); err != nil {
		t.Fatalf("accept: %v", err)
	}
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	return client, server
}

// proxied starts the HTTP proxy over an origin and returns a client connection.
func proxied(t *testing.T, addr string) (net.Conn, *bufio.Reader, *fakeRouter) {
	t.Helper()
	router := &fakeRouter{addr: addr}
	s := newOpenProxyServer(t, router)
	client, server := tcpPair(t)
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	go s.handleHTTP(context.Background(), server)
	return client, bufio.NewReader(client), router
}

func get(t *testing.T, client net.Conn, br *bufio.Reader, path string) string {
	t.Helper()
	fmt.Fprintf(client, "GET http://a.example%s HTTP/1.1\r\nHost: a.example\r\n\r\n", path)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("GET %s body: %v", path, err)
	}
	return fmt.Sprintf("%d %s", resp.StatusCode, body)
}

func reply(w io.Writer, body string) {
	fmt.Fprintf(w, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
}

func TestHTTPProxyRedialsAnUpstreamTheOriginClosedWhileIdle(t *testing.T) {
	// Origins close idle keep-alive connections as a matter of course. Doing so
	// answered the client's next request with a 502 and scored the instance.
	addr, dials := originTor(t, func(n int, conn net.Conn, br *bufio.Reader) {
		if _, err := http.ReadRequest(br); err == nil {
			reply(conn, fmt.Sprintf("dial %d", n))
		}
	})
	client, br, router := proxied(t, addr)

	if got := get(t, client, br, "/one"); got != "200 dial 1" {
		t.Fatalf("first = %q", got)
	}
	time.Sleep(50 * time.Millisecond)
	if got := get(t, client, br, "/two"); got != "200 dial 2" {
		t.Errorf("second = %q, want it served over a fresh connection", got)
	}
	if n := dials.Load(); n != 2 {
		t.Errorf("dials = %d, want 2", n)
	}
	if _, _, failures := router.counts(); failures != 0 {
		t.Errorf("scored %d failures for an ordinary idle close", failures)
	}
}

func TestHTTPProxyHandlesInterimResponses(t *testing.T) {
	// A 100 Continue is not the answer. Treating it as one left the real response
	// unread, so the *next* request on the connection received it.
	addr, _ := originTor(t, func(_ int, conn net.Conn, br *bufio.Reader) {
		for {
			req, err := http.ReadRequest(br)
			if err != nil {
				return
			}
			if req.Method == http.MethodPost {
				fmt.Fprint(conn, "HTTP/1.1 100 Continue\r\n\r\n")
			}
			body, _ := io.ReadAll(req.Body)
			reply(conn, req.URL.Path+" "+string(body))
		}
	})
	client, br, _ := proxied(t, addr)

	fmt.Fprint(client, "POST http://a.example/up HTTP/1.1\r\nHost: a.example\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n")
	// A conforming client waits for the go-ahead before sending the body.
	line, err := br.ReadString('\n')
	if err != nil || !strings.Contains(line, "100") {
		t.Fatalf("interim = %q, %v; want 100 Continue", line, err)
	}
	if line, _ = br.ReadString('\n'); line != "\r\n" {
		t.Fatalf("interim terminator = %q", line)
	}
	fmt.Fprint(client, "hello")
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("final response: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "/up hello" {
		t.Fatalf("final = %d %q", resp.StatusCode, body)
	}
	if got := get(t, client, br, "/next"); got != "200 /next " {
		t.Errorf("next = %q, want its own response", got)
	}
}

func TestHTTPProxyFramesABodyTheOriginEndsByClosing(t *testing.T) {
	// The client learns where such a body ends only from the connection closing.
	// Keeping the client connection open therefore hung it until the idle timeout.
	addr, _ := originTor(t, func(_ int, conn net.Conn, br *bufio.Reader) {
		if _, err := http.ReadRequest(br); err == nil {
			fmt.Fprint(conn, "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nuntil close")
		}
	})
	client, br, _ := proxied(t, addr)

	for _, path := range []string{"/one", "/two"} {
		if got := get(t, client, br, path); got != "200 until close" {
			t.Errorf("%s = %q", path, got)
		}
	}
}

func TestHTTPProxyBoundsRequestHeaders(t *testing.T) {
	// Headers are read before the credential in them can be checked, so without a
	// bound anyone who can open the port can grow the process without limit.
	addr, _ := originTor(t, func(int, net.Conn, *bufio.Reader) {})
	client, br, _ := proxied(t, addr)

	go func() {
		fmt.Fprint(client, "GET http://a.example/ HTTP/1.1\r\nHost: a.example\r\n")
		junk := "X-Junk: " + strings.Repeat("a", 64<<10) + "\r\n"
		for range 1000 {
			if _, err := io.WriteString(client, junk); err != nil {
				return
			}
		}
	}()
	start := time.Now()
	_, _ = br.ReadByte()
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("connection still open after %s of endless headers", took)
	}
}

func TestHTTPProxyDoesNotBlameTheInstanceForAnAbortedUpload(t *testing.T) {
	addr, _ := originTor(t, func(_ int, _ net.Conn, br *bufio.Reader) {
		_, _ = io.Copy(io.Discard, br)
	})
	client, _, router := proxied(t, addr)
	fmt.Fprint(client, "POST http://a.example/ HTTP/1.1\r\nHost: a.example\r\nContent-Length: 1000\r\n\r\npartial")
	_ = client.Close()

	for range 200 {
		if _, finished, _ := router.counts(); finished > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, finished, failures := router.counts(); finished != 1 || failures != 0 {
		t.Errorf("finished = %d, scored = %d; want 1 and 0", finished, failures)
	}
}

func BenchmarkTunnel(b *testing.B) {
	addr, _ := originTor(b, func(_ int, conn net.Conn, br *bufio.Reader) {
		_, _ = br.ReadByte()
		_, _ = conn.Write([]byte("x"))
	})
	s := newOpenProxyServer(b, &fakeRouter{addr: addr})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handleSocks(context.Background(), conn)
		}
	}()
	b.ReportAllocs()
	for b.Loop() {
		conn, err := dialThroughInstance(context.Background(), ln.Addr().String(), target{host: "a.example", port: 80, atyp: atypDomain})
		if err != nil {
			b.Fatal(err)
		}
		_, _ = conn.Write([]byte("x"))
		_, _ = io.Copy(io.Discard, conn)
		_ = conn.Close()
	}
}

func TestHTTPProxyAddsNoUserAgent(t *testing.T) {
	addr, _ := originTor(t, func(_ int, conn net.Conn, br *bufio.Reader) {
		if req, err := http.ReadRequest(br); err == nil {
			reply(conn, fmt.Sprintf("%q", req.Header["User-Agent"]))
		}
	})
	client, br, _ := proxied(t, addr)
	if got := get(t, client, br, "/"); got != "200 []" {
		t.Errorf("origin saw %s, want no User-Agent the client did not send", got)
	}
}

func TestRelayIsNotHeldOpenByAClientThatNeverCloses(t *testing.T) {
	client, server := tcpPair(t)
	upstream, tor := tcpPair(t)
	_, _ = tor.Write([]byte("done"))
	_ = tor.Close()

	result := make(chan relayResult, 1)
	go func() { result <- relayWithin(server, upstream, 100*time.Millisecond) }()
	got, err := io.ReadAll(client)
	if err != nil || string(got) != "done" {
		t.Fatalf("client read %q, %v", got, err)
	}
	select {
	case res := <-result:
		if res.Err != nil || res.BytesDown != 4 {
			t.Errorf("result = %+v, want 4 bytes down and no error", res)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("relay is still waiting on the client")
	}
}

// brokenListener fails every accept, as one does with no descriptors left.
type brokenListener struct {
	net.Listener
	accepts atomic.Int32
}

func (l *brokenListener) Accept() (net.Conn, error) {
	l.accepts.Add(1)
	return nil, syscall.EMFILE
}

func TestAcceptPausesBetweenFailures(t *testing.T) {
	s := newOpenProxyServer(t, &fakeRouter{})
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	ln := &brokenListener{}
	s.accept(ctx, "socks5", ln, nil)
	if n := ln.accepts.Load(); n > 10 {
		t.Errorf("accepted %d times in 200ms, want a growing pause between failures", n)
	}
}
