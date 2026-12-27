package proxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// httpIdleTimeout is how long a client connection may sit between requests
// before it is closed. Without it every keep-alive client that walks away holds
// a goroutine and an upstream tor connection open indefinitely.
const httpIdleTimeout = 2 * time.Minute

// maxRequestHeader bounds one request's line and headers, the same as net/http's
// own server does by default.
const maxRequestHeader = http.DefaultMaxHeaderBytes

// maxResponseHeader bounds one response's status line and headers, interim
// responses included. http.ReadResponse sets no limit of its own, so without
// this any origin reached over plain HTTP, or an exit relay answering for one,
// decides how much this process buffers.
const maxResponseHeader = http.DefaultMaxHeaderBytes

// errResponseHeaderTooLarge is an origin that sent more than maxResponseHeader
// before finishing its headers.
var errResponseHeaderTooLarge = errors.New("response headers exceed the limit")

// responseTimeout bounds how long an origin may take to start answering. Generous,
// since a slow answer over tor is ordinary; without it one that never comes holds
// the client, the goroutine and the tor stream for good.
const responseTimeout = 5 * time.Minute

// hopByHopHeaders never reach the origin server. Proxy-Authorization carries the
// session key and forwarding it would hand every visited site the key that names
// this caller's exit identity.
var hopByHopHeaders = []string{
	"Proxy-Authorization",
	"Proxy-Connection",
	"Connection",
	"Keep-Alive",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

// handleHTTP serves one client on the HTTP proxy port, handling both CONNECT
// tunnels and plain absolute-URI requests.
//
// This is hand-rolled rather than built on net/http because a proxy has to own
// the raw connection for CONNECT, and because a session must map to exactly one
// upstream instance for the life of a tunnel.
//
// Plain requests are served in a loop, each routed on its own. A keep-alive
// client sends requests for several hosts down one connection, so a proxy that
// dials once and then relays raw bytes delivers the second request to the first
// request's host. Routing per request also means a rotation takes effect on the
// very next plain request rather than whenever the client happens to reconnect.
func (s *Server) handleHTTP(ctx context.Context, client net.Conn) {
	defer func() { _ = client.Close() }()

	// Headers are read before the credential among them can be checked, so their
	// size is bounded here: http.ReadRequest sets no limit of its own.
	limited := &io.LimitedReader{R: client}
	br := bufio.NewReader(limited)
	var upstream *httpUpstream
	defer func() {
		if upstream != nil {
			upstream.close()
		}
	}()

	for {
		if err := client.SetReadDeadline(time.Now().Add(httpIdleTimeout)); err != nil {
			return
		}
		limited.N = maxRequestHeader
		req, err := http.ReadRequest(br)
		if err != nil {
			// EOF or an idle timeout is how a keep-alive connection ends.
			s.log.Debug("http proxy read finished", "remote", remoteHost(client), "error", err)
			return
		}
		if err := client.SetReadDeadline(time.Time{}); err != nil {
			return
		}
		limited.N = math.MaxInt64

		// Authenticated per request, not per connection: a keep-alive client can
		// change or drop Proxy-Authorization on its second request, and checking
		// only the first would let that one ride on the first one's credential.
		//
		// Checked before routing, which also means an unauthenticated caller
		// cannot claim a session and consume a MAX_SESSIONS entry (invariant 11).
		// A nil check is AUTH_DISABLED. The header is still parsed either way,
		// because its username is the session key and a caller that sends one
		// must keep its stickiness.
		supplied, secret, ok := proxyAuthCredential(req)
		if verify := s.credentials(); verify != nil && (!ok || verify(secret) != nil) {
			// Nothing was routed, so no instance is scored and Finish is not
			// called. Logged to stderr rather than the bounded event ring, which a
			// flood of refusals would otherwise wipe.
			s.log.Warn("http proxy credential refused",
				"remote", remoteHost(client), "method", req.Method)
			writeProxyAuthRequired(client)
			return
		}

		key := s.sessionKey(supplied, client)
		tgt, err := httpTarget(req)
		if err != nil {
			// A request with no absolute URI is a browser talking to us as if we
			// were an origin server, not a proxy. Nothing was routed, so nothing
			// is scored.
			writeHTTPError(client, http.StatusBadRequest, err.Error())
			return
		}

		instance, socksAddr, err := s.router.RouteAddr(key)
		if err != nil {
			s.log.Warn("no instance for session", "session", key, "error", err)
			writeHTTPError(client, http.StatusServiceUnavailable, "no healthy tor instance available")
			return
		}

		if req.Method == http.MethodConnect {
			// A tunnel owns the rest of the connection: once it is established
			// there are no more proxy-level requests to read.
			s.tunnel(ctx, client, br, key, instance, socksAddr, tgt)
			return
		}

		// One upstream per (instance, target) so a keep-alive client talking to
		// one host reuses its connection, and one talking to several does not
		// have its requests crossed.
		if upstream != nil && !upstream.serves(instance, tgt) {
			upstream.close()
			upstream = nil
		}

		if req.ContentLength != 0 {
			req.Body = &clientBody{ReadCloser: req.Body}
		}
		if expectsContinue(req) {
			// Answered here rather than by the origin: the body is forwarded as it
			// is read, so waiting for the origin's go-ahead would wait on a client
			// that is itself waiting.
			if _, err := io.WriteString(client, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
				s.router.Finish(key, Outcome{Instance: instance, Failed: true})
				return
			}
		}

		var res exchangeResult
		for {
			if upstream == nil {
				upstream, err = s.dialUpstream(ctx, key, instance, socksAddr, tgt)
				if err != nil {
					writeHTTPError(client, http.StatusBadGateway, "tor could not reach the destination")
					return
				}
				s.sampleExitSoon(instance)
			}
			res = s.exchange(client, upstream, req, key)
			if !res.keepUpstream {
				upstream.close()
				upstream = nil
			}
			if !res.stale {
				break
			}
		}
		if !res.keepClient {
			return
		}
	}
}

// expectsContinue reports whether the client is holding its body back until told
// to send it.
func expectsContinue(req *http.Request) bool {
	return req.ProtoAtLeast(1, 1) && req.ContentLength != 0 &&
		strings.EqualFold(req.Header.Get("Expect"), "100-continue")
}

// clientBody remembers that reading a request body failed, which is what tells an
// upload the client abandoned from an instance that stopped accepting it.
type clientBody struct {
	io.ReadCloser
	err error
}

func (b *clientBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		b.err = err
	}
	return n, err
}

func clientBodyFailed(req *http.Request) bool {
	body, ok := req.Body.(*clientBody)
	return ok && body.err != nil
}

// httpUpstream is one connection to an origin server through a tor instance.
type httpUpstream struct {
	conn net.Conn
	// limit sits under reader and is what a response's headers are counted
	// against. It is lifted again for the body, which is streamed, not held.
	limit    *io.LimitedReader
	reader   *bufio.Reader
	instance int
	target   string
	latency  time.Duration
	// used is set once a response has come back over this connection, which makes
	// it one the origin may have closed since.
	used bool
}

func (u *httpUpstream) serves(instance int, t target) bool {
	return u.instance == instance && u.target == t.String()
}

func (u *httpUpstream) close() { _ = u.conn.Close() }

// dialUpstream opens a connection to the target through an instance, scoring the
// instance if it cannot.
func (s *Server) dialUpstream(
	ctx context.Context, key string, instance int, socksAddr string, t target,
) (*httpUpstream, error) {
	start := time.Now()
	conn, err := dialThroughInstance(ctx, socksAddr, t)
	if err != nil {
		s.reportDialFailure(instance, key, t, err)
		return nil, err
	}
	limit := &io.LimitedReader{R: conn, N: math.MaxInt64}
	return &httpUpstream{
		conn:     conn,
		limit:    limit,
		reader:   bufio.NewReader(limit),
		instance: instance,
		target:   t.String(),
		latency:  time.Since(start),
	}, nil
}

// exchangeResult says what may happen next on the two connections.
//
// Keeping them apart matters: an origin server that closes after responding says
// nothing about whether this client can send another request, and closing the
// client connection for it would make every such response look to the client
// like the proxy hung up.
type exchangeResult struct {
	keepClient   bool
	keepUpstream bool
	// stale means the origin had already closed a reused connection and nothing
	// has been accounted for or sent to the client, so the request can go again
	// over a fresh one.
	stale bool
}

// exchange forwards one request and copies the response back.
func (s *Server) exchange(
	client net.Conn, up *httpUpstream, req *http.Request, key string,
) exchangeResult {
	clientWantsClose := req.Close || strings.EqualFold(req.Header.Get("Connection"), "close")

	resp, reason, err := roundTrip(up, req)
	if err != nil {
		s.log.Debug("http exchange failed", "session", key, "reason", reason, "error", err)
		if errors.Is(err, errResponseHeaderTooLarge) {
			// What the origin sent, not how the instance carried it.
			s.router.Finish(key, Outcome{Instance: up.instance, Failed: true})
			writeHTTPError(client, http.StatusBadGateway, "the destination's response headers are too large")
			return exchangeResult{}
		}
		// An origin closing an idle connection is routine, and the request that
		// finds out is not evidence against the instance.
		stale := up.used && !up.answering()
		if stale && replayable(req) {
			return exchangeResult{keepClient: !clientWantsClose, stale: true}
		}
		if !stale && !clientBodyFailed(req) {
			s.router.RecordTransportFailure(up.instance, reason)
		}
		s.router.Finish(key, Outcome{Instance: up.instance, Failed: true})
		writeHTTPError(client, http.StatusBadGateway, "no response from the destination")
		return exchangeResult{}
	}
	up.used = true
	keepUpstream := !resp.Close
	keepClient := !clientWantsClose && reframe(resp, req)

	// resp.Write reads the body to EOF, which is also what leaves the upstream
	// connection positioned for the next response.
	counter := &countingWriter{w: client}
	writeErr := resp.Write(counter)
	_ = resp.Body.Close()

	s.router.Finish(key, Outcome{
		Instance:  up.instance,
		BytesUp:   requestSize(req),
		BytesDown: counter.n,
		Latency:   up.latency,
		Failed:    writeErr != nil,
	})
	if writeErr != nil {
		s.log.Debug("writing response to client failed", "session", key, "error", writeErr)
		return exchangeResult{}
	}
	// Only the first request through a connection paid for the handshake.
	up.latency = 0
	return exchangeResult{keepClient: keepClient, keepUpstream: keepUpstream}
}

// roundTrip sends a request and reads the response's headers, naming the half
// that failed if one did.
func roundTrip(up *httpUpstream, req *http.Request) (resp *http.Response, reason string, err error) {
	if err := forwardRequest(up.conn, req); err != nil {
		return nil, "request_write_error", err
	}
	if err := up.conn.SetReadDeadline(time.Now().Add(responseTimeout)); err != nil {
		return nil, "response_read_error", err
	}
	// Set once, outside the loop, so a run of interim responses shares the
	// allowance with the answer they precede.
	up.limit.N = maxResponseHeader
	for {
		resp, err = http.ReadResponse(up.reader, req)
		if err != nil {
			if up.limit.N <= 0 {
				return nil, "response_header_too_large", errResponseHeaderTooLarge
			}
			return nil, "response_read_error", err
		}
		// An interim response is not the answer. Passing one on as though it were
		// leaves the real response unread, to be delivered to the next request.
		if resp.StatusCode >= http.StatusOK || resp.StatusCode == http.StatusSwitchingProtocols {
			break
		}
	}
	up.limit.N = math.MaxInt64
	if err := up.conn.SetReadDeadline(time.Time{}); err != nil {
		return nil, "response_read_error", err
	}
	return resp, "", nil
}

// answering reports whether the origin has sent anything that was not yet read.
func (u *httpUpstream) answering() bool { return u.reader.Buffered() > 0 }

// replayable reports whether a request can safely be sent a second time: it has
// no body to have been consumed, and repeating it changes nothing.
func replayable(req *http.Request) bool {
	if req.ContentLength != 0 {
		return false
	}
	switch req.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return true
	default:
		return false
	}
}

// reframe makes a response describe the client's connection rather than the
// origin's, and reports whether the client can tell where it ends without the
// connection closing.
//
// A body the origin ends by closing has no length to pass on. Sent as it stands
// down a connection that stays open, it leaves the client waiting for more until
// the idle timeout — so it is chunked, which only HTTP/1.1 understands.
func reframe(resp *http.Response, req *http.Request) (delimited bool) {
	for _, header := range hopByHopHeaders {
		resp.Header.Del(header)
	}
	resp.Proto, resp.ProtoMajor, resp.ProtoMinor = "HTTP/1.1", 1, 1
	resp.Close = false

	hasBody := req.Method != http.MethodHead &&
		resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotModified
	if !hasBody || resp.ContentLength >= 0 {
		return true
	}
	if !req.ProtoAtLeast(1, 1) {
		resp.TransferEncoding = nil
		resp.Close = true
		return false
	}
	resp.TransferEncoding = []string{"chunked"}
	return true
}

// tunnel establishes a CONNECT tunnel and relays it until either side closes.
func (s *Server) tunnel(
	ctx context.Context, client net.Conn, br *bufio.Reader,
	key string, instance int, socksAddr string, t target,
) {
	dialStart := time.Now()
	upstream, err := dialThroughInstance(ctx, socksAddr, t)
	if err != nil {
		s.reportDialFailure(instance, key, t, err)
		writeHTTPError(client, http.StatusBadGateway, "tor could not reach the destination")
		return
	}
	latency := time.Since(dialStart)
	defer func() { _ = upstream.Close() }()

	if _, err := client.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
		// The client is gone. It never got a tunnel, so this is not the
		// instance's failure — but the request must still be closed out, or the
		// session keeps an in-flight request forever and is never swept.
		s.router.Finish(key, Outcome{Instance: instance, Latency: latency})
		return
	}

	s.sampleExitSoon(instance)

	// Anything the client pipelined behind the CONNECT — a TLS ClientHello,
	// typically — is already in the reader and must be relayed, not dropped.
	if buffered := br.Buffered(); buffered > 0 {
		pending, err := br.Peek(buffered)
		if err == nil {
			if _, err := upstream.Write(pending); err != nil {
				s.log.Debug("flushing buffered client bytes failed", "session", key, "error", err)
			}
			_, _ = br.Discard(buffered)
		}
	}

	s.finish(key, instance, t, latency, relay(client, upstream))
}

// countingWriter counts what it passes through, so a response written with
// resp.Write can still be accounted for.
type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// requestSize approximates the bytes a request cost upstream. Only the body is
// known exactly; a negative ContentLength means chunked, which is rare enough
// for a proxy's own byte counters not to warrant buffering it to find out.
func requestSize(req *http.Request) int64 {
	if req.ContentLength > 0 {
		return req.ContentLength
	}
	return 0
}

// httpTarget derives the destination from a proxy request.
func httpTarget(req *http.Request) (target, error) {
	host := req.Host
	if req.Method != http.MethodConnect && req.URL != nil && req.URL.Host != "" {
		host = req.URL.Host
	}
	if host == "" {
		return target{}, fmt.Errorf("%s request has no absolute URI or Host header", req.Method)
	}

	defaultPort := "80"
	if req.Method == http.MethodConnect {
		// CONNECT authority form is host:port, but tolerate a bare host.
		defaultPort = "443"
	} else if req.URL != nil && req.URL.Scheme == "https" {
		defaultPort = "443"
	}

	hostname, portStr, err := net.SplitHostPort(host)
	if err != nil {
		// No port. An IPv6 literal still arrives bracketed, and those brackets
		// are part of the URL syntax, not of the address — left on, the address
		// parses as neither an IP nor a resolvable name, so tor was asked to look
		// up the literal string "[::1]".
		hostname, portStr = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]"), defaultPort
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return target{}, fmt.Errorf("invalid port %q", portStr)
	}

	t := target{host: hostname, port: port, atyp: atypDomain}
	// Preserve a literal IP as a literal, but keep hostnames as names so DNS
	// resolution happens inside Tor.
	if ip := net.ParseIP(hostname); ip != nil {
		if ip.To4() != nil {
			t.atyp = atypIPv4
		} else {
			t.atyp = atypIPv6
		}
	}
	return t, nil
}

// forwardRequest writes a non-CONNECT request to the upstream connection in
// origin form, with hop-by-hop headers stripped.
func forwardRequest(upstream net.Conn, req *http.Request) error {
	for _, header := range hopByHopHeaders {
		req.Header.Del(header)
	}
	// Already answered by handleHTTP, and the origin would answer it again.
	req.Header.Del("Expect")
	if _, sent := req.Header["User-Agent"]; !sent {
		// Request.Write names Go's own client when the caller names nothing, which
		// announces the proxy to every site it visits. An empty value sends none.
		req.Header.Set("User-Agent", "")
	}
	// Let Request.Write decide the framing from the body it has, rather than
	// forwarding the client's own idea of it.
	req.Close = false

	if err := req.Write(upstream); err != nil {
		return fmt.Errorf("write request upstream: %w", err)
	}
	return nil
}

// proxyAuthCredential splits Proxy-Authorization into the session key and the
// credential.
//
// Exactly as with SOCKS5: the username names the session and the password is the
// token. The header never reaches the origin server — it is stripped as
// hop-by-hop in forwardRequest, which is now protecting a credential rather than
// just a session name.
func proxyAuthCredential(req *http.Request) (sessionKey, secret string, ok bool) {
	scheme, encoded, found := strings.Cut(req.Header.Get("Proxy-Authorization"), " ")
	// The scheme is case-insensitive per RFC 9110 §11.1.
	if !found || !strings.EqualFold(scheme, "Basic") {
		return "", "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return "", "", false
	}
	user, pass, found := strings.Cut(string(decoded), ":")
	if !found {
		return "", "", false
	}
	return user, pass, true
}

// writeProxyAuthRequired refuses a request that carried no usable credential.
//
// 407 rather than 401, and the Proxy-Authenticate header is a MUST on it (RFC
// 9110 §15.5.8): without the challenge, curl and browsers never re-send
// credentials and report a protocol violation instead. writeHTTPError cannot
// express an extra header, which is why this exists alongside it.
//
// The connection closes rather than staying open for a retry. A client that has
// credentials sends them preemptively and never sees this, and one that does not
// would otherwise be free to hold a goroutine for the whole idle timeout sending
// unauthenticated requests.
func writeProxyAuthRequired(conn net.Conn) {
	const body = "proxy credentials required\n"
	_, _ = fmt.Fprintf(conn,
		"HTTP/1.1 %d %s\r\n"+
			"Proxy-Authenticate: Basic realm=\"tor-pool\", charset=\"UTF-8\"\r\n"+
			"Content-Type: text/plain; charset=utf-8\r\n"+
			"Content-Length: %d\r\n"+
			"Connection: close\r\n\r\n%s",
		http.StatusProxyAuthRequired, http.StatusText(http.StatusProxyAuthRequired),
		len(body), body)
}

func writeHTTPError(conn net.Conn, status int, message string) {
	body := message + "\n"
	_, _ = fmt.Fprintf(conn,
		"HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, http.StatusText(status), len(body), body)
}
