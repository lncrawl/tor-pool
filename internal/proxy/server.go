package proxy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/lncrawl/tor-pool/internal/config"
	"github.com/lncrawl/tor-pool/internal/pool"
	"github.com/lncrawl/tor-pool/internal/tor"
)

// Outcome re-exports the pool's connection outcome so callers of this package
// need only one import.
type Outcome = pool.Outcome

// Router is the pool behaviour the listeners depend on. Keeping it an interface
// means the proxy layer can be tested without a live fleet.
type Router interface {
	// Route returns the SOCKS address of the instance this session should use.
	RouteAddr(sessionKey string) (instance int, socksAddr string, err error)
	// InstanceAddr returns the SOCKS address of one named instance, refusing
	// rather than substituting when it cannot serve.
	InstanceAddr(instance int) (socksAddr string, err error)
	// Finish records the outcome of a completed connection.
	Finish(sessionKey string, out Outcome)
	// RecordTransportFailure attributes a transport-level failure to an
	// instance, independent of any session.
	RecordTransportFailure(instance int, reason string)
	// SampleExit asks the pool to re-read an instance's exit relay while one of
	// its connections is live.
	SampleExit(instance int)
}

// credentialCheck verifies a proxy password.
//
// A function type rather than an interface because that is the whole dependency,
// and declaring it here rather than importing internal/auth keeps the handshake
// tests free of a credential store — the same reason Router is declared here.
//
// A nil check means authentication is disabled and the listeners must not
// challenge at all. That is a distinct state from a check that accepts
// everything: SOCKS5 refuses a client offering only "no authentication", and the
// HTTP proxy answers 407 to a request with no Proxy-Authorization header, both
// before any password exists to be accepted. Nil arrives from exactly one place,
// Server.credentials, so there is a single line to read to know when it happens.
type credentialCheck func(secret string) error

// handshakeTimeout bounds how long a client may take to complete a SOCKS5
// handshake.
//
// Without one, a client that connects and sends a single byte holds a goroutine
// and a file descriptor indefinitely. That was always true; mandatory
// authentication makes stalling mid-handshake the cheapest way to attack the
// port, so it is no longer only a tidiness question.
const handshakeTimeout = 30 * time.Second

// exitSampleDelay is how long after a connection is established the instance's
// exit relay is sampled.
//
// The exit is resolved by asking tor which circuit currently carries a stream,
// and that only works while a stream exists. Sampling between requests finds no
// stream and falls back to guessing from the newest built circuit — which is
// often one tor built preemptively and no traffic ever used. A short delay lands
// the query inside the connection's lifetime.
const exitSampleDelay = 250 * time.Millisecond

// The bounds on how long a listener pauses after a failed accept.
const (
	minAcceptPause = 5 * time.Millisecond
	maxAcceptPause = time.Second
)

// Server owns the client-facing listeners.
type Server struct {
	cfg    *config.Config
	router Router
	verify credentialCheck
	log    *slog.Logger

	mu sync.Mutex
	// listeners holds every open listener by name, so that one instance's session
	// port can be closed, and asked about, on its own.
	listeners map[string]net.Listener

	dead deadTargets
}

// maxDeadTargets bounds the destinations deadTargets remembers. Callers choose
// the destinations, so they also choose how many there are.
const maxDeadTargets = 1024

// deadTargets remembers which destinations an instance has already been scored
// for failing to reach.
//
// Tor answering "host unreachable" or "connection refused" is the exit reporting
// on the destination, and one that is simply down says so on every try. Scoring
// each try let a client retrying one dead link quarantine a healthy instance.
// The first failure per destination still counts, because an exit that cannot
// resolve anything fails for every name and has to be noticed.
type deadTargets struct {
	mu   sync.Mutex
	seen map[deadTarget]time.Time
}

type deadTarget struct {
	instance int
	target   string
}

// scored reports whether this failure was already counted inside the window,
// and records it if not.
func (d *deadTargets) scored(instance int, target string, now time.Time, window time.Duration) bool {
	d.mu.Lock()
	defer d.mu.Unlock()

	key := deadTarget{instance: instance, target: target}
	if at, ok := d.seen[key]; ok && now.Sub(at) < window {
		return true
	}
	if d.seen == nil || len(d.seen) >= maxDeadTargets {
		// Dropped whole and not scanned for a victim. Forgetting only means a
		// destination can be scored once more.
		d.seen = make(map[deadTarget]time.Time)
	}
	d.seen[key] = now
	return false
}

// NewServer builds the proxy listeners. Nothing binds until Start.
func NewServer(cfg *config.Config, router Router, verify credentialCheck, log *slog.Logger) *Server {
	return &Server{
		cfg: cfg, router: router, verify: verify, log: log,
		listeners: make(map[string]net.Listener),
	}
}

// credentials is the check the handshake must apply, or nil when AUTH_DISABLED
// has switched authentication off.
//
// The flag is consulted here rather than at each use so that the whole listener
// side of the decision is one function. The verifier is kept, not discarded: a
// caller that still sends a token is still sending a session key alongside it,
// and that key is the reason the credential travels in a proxy URL at all.
func (s *Server) credentials() credentialCheck {
	if s.cfg.AuthDisabled {
		return nil
	}
	return s.verify
}

// Start binds the configured listeners and serves until ctx is cancelled.
func (s *Server) Start(ctx context.Context) error {
	if s.cfg.SocksPort != 0 {
		addr := net.JoinHostPort(s.cfg.BindHost, fmt.Sprint(s.cfg.SocksPort))
		if err := s.serve(ctx, "socks5", addr, s.handleSocks); err != nil {
			return err
		}
	}
	if s.cfg.HTTPPort != 0 {
		addr := net.JoinHostPort(s.cfg.BindHost, fmt.Sprint(s.cfg.HTTPPort))
		if err := s.serve(ctx, "http", addr, s.handleHTTP); err != nil {
			return err
		}
	}
	if err := s.startSessionPorts(ctx); err != nil {
		return err
	}
	return nil
}

// startSessionPorts binds one credential-free listener for each instance the pool
// starts with. OpenSessionPort and CloseSessionPort follow it from there.
//
// Refused unless authentication is off, because these listeners cannot ask for a
// password — see Config.SessionPortBase. Failing at boot is the point: a pool
// that quietly ignored the setting would hand a caller an address that routes
// nowhere, and the symptom would appear as a browser that cannot solve.
func (s *Server) startSessionPorts(ctx context.Context) error {
	if s.cfg.SessionPortBase == 0 {
		return nil
	}
	if !s.cfg.AuthDisabled {
		return errors.New(
			"SESSION_PORT_BASE needs AUTH_DISABLED: these listeners take no credentials")
	}
	for instance := range s.cfg.PoolSize {
		if err := s.serveSessionPort(ctx, instance); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) serveSessionPort(ctx context.Context, instance int) error {
	addr := net.JoinHostPort(s.cfg.BindHost, fmt.Sprint(s.cfg.SessionPort(instance)))
	return s.serve(ctx, sessionPortName(instance), addr, func(ctx context.Context, conn net.Conn) {
		s.handlePinnedSocks(ctx, conn, instance)
	})
}

func sessionPortName(instance int) string { return fmt.Sprintf("socks5/instance-%d", instance) }

// OpenSessionPort gives an instance joining the pool its session port, if the
// feature is on and startSessionPorts has not already.
//
// Unlike at boot, a port that cannot be bound is not fatal. The instance still
// serves everyone on the main ports, and SessionPort reports that this one is not
// there.
func (s *Server) OpenSessionPort(ctx context.Context, instance int) {
	if s.cfg.SessionPortBase == 0 {
		return
	}
	if _, open := s.SessionPort(instance); open {
		return
	}
	if err := s.serveSessionPort(ctx, instance); err != nil {
		s.log.Warn("session port unavailable", "instance", instance, "error", err)
	}
}

// CloseSessionPort closes the session port of an instance leaving the pool.
// Connections already accepted are left to finish on their own.
func (s *Server) CloseSessionPort(instance int) {
	name := sessionPortName(instance)
	s.mu.Lock()
	ln, open := s.listeners[name]
	delete(s.listeners, name)
	s.mu.Unlock()
	if !open {
		return
	}
	if err := ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		s.log.Warn("closing session port failed", "instance", instance, "error", err)
		return
	}
	s.log.Info("session port closed", "instance", instance)
}

// SessionPort reports the port that reaches an instance without credentials, and
// whether anything is listening on it.
//
// Answered from the open listeners and not computed from the index, because a
// caller handed a port that nothing listens on sees a broken proxy, while one told
// there is no port knows to do without.
func (s *Server) SessionPort(instance int) (port int, open bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, open := s.listeners[sessionPortName(instance)]; !open {
		return 0, false
	}
	return s.cfg.SessionPort(instance), true
}

// serve binds one listener and accepts in the background.
func (s *Server) serve(ctx context.Context, name, addr string, handle func(context.Context, net.Conn)) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen %s on %s: %w", name, addr, err)
	}

	s.mu.Lock()
	s.listeners[name] = ln
	s.mu.Unlock()

	s.log.Info("proxy listening", "protocol", name, "addr", addr)

	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	go func() {
		// A session port can close long before ctx ends, and a pool resized often
		// must not collect one waiter for each.
		defer stop()
		s.accept(ctx, name, ln, handle)
	}()
	return nil
}

// accept hands each connection to its own goroutine until the listener closes.
//
// A failed accept is retried after a growing pause. The usual cause is running
// out of file descriptors, which fails again instantly for as long as it lasts,
// so retrying at once spends a core and floods the log exactly when the pool is
// busiest.
func (s *Server) accept(ctx context.Context, name string, ln net.Listener, handle func(context.Context, net.Conn)) {
	var pause time.Duration
	for {
		conn, err := ln.Accept()
		if err == nil {
			pause = 0
			go handle(ctx, conn)
			continue
		}
		if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
			return
		}

		pause = min(max(2*pause, minAcceptPause), maxAcceptPause)
		s.log.Warn("accept failed", "protocol", name, "error", err, "retry_in", pause)
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
	}
}

// Close stops every listener. In-flight connections finish on their own.
func (s *Server) Close() error {
	s.mu.Lock()
	listeners := s.listeners
	// Empty and not nil: a resize still running at shutdown may add to it.
	s.listeners = make(map[string]net.Listener)
	s.mu.Unlock()

	var errs []error
	for _, ln := range listeners {
		if err := ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// handleSocks serves one SOCKS5 client connection.
func (s *Server) handleSocks(ctx context.Context, client net.Conn) {
	defer func() { _ = client.Close() }()

	if err := client.SetReadDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		return
	}
	req, err := readSocksRequest(client, s.credentials())
	if err != nil {
		// A malformed handshake or a refused credential is the client's fault; no
		// instance is involved yet, so nothing is scored.
		//
		// Logged to stderr and deliberately not to the event log: that ring is
		// bounded, so one entry per refused connection would let anyone flush the
		// audit history in seconds, exactly when it matters.
		s.log.Warn("socks handshake failed", "remote", remoteHost(client), "error", err)
		return
	}
	if err := client.SetReadDeadline(time.Time{}); err != nil {
		return
	}

	key := s.sessionKey(req.sessionKey, client)
	instance, socksAddr, err := s.router.RouteAddr(key)
	if err != nil {
		s.log.Warn("no instance for session", "session", key, "error", err)
		writeSocksReply(client, replyGeneralFailure)
		return
	}

	s.forwardSocks(ctx, client, key, instance, socksAddr, req.target)
}

// forwardSocks dials the target through an instance, answers the client's CONNECT
// with how that went, and relays until either side is done.
func (s *Server) forwardSocks(
	ctx context.Context, client net.Conn, key string, instance int, socksAddr string, t target,
) {
	dialStart := time.Now()
	upstream, err := dialThroughInstance(ctx, socksAddr, t)
	if err != nil {
		s.reportDialFailure(instance, key, t, err)
		writeSocksReply(client, dialFailureReply(err))
		return
	}
	latency := time.Since(dialStart)
	defer func() { _ = upstream.Close() }()

	writeSocksReply(client, replySuccess)
	s.sampleExitSoon(instance)
	s.finish(key, instance, t, latency, relay(client, upstream))
}

// handlePinnedSocks serves a session port: the instance is decided by which
// port the client connected to, not by anything the client said.
//
// The handshake still runs, and still with s.credentials() — which is nil here,
// since these listeners only exist when authentication is off. A username is
// accepted and ignored rather than refused: it names a session, and a session is
// the one thing this port is not choosing by.
func (s *Server) handlePinnedSocks(ctx context.Context, client net.Conn, instance int) {
	defer func() { _ = client.Close() }()

	if err := client.SetReadDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		return
	}
	req, err := readSocksRequest(client, s.credentials())
	if err != nil {
		s.log.Warn("socks handshake failed",
			"remote", remoteHost(client), "instance", instance, "error", err)
		return
	}
	if err := client.SetReadDeadline(time.Time{}); err != nil {
		return
	}

	socksAddr, err := s.router.InstanceAddr(instance)
	if err != nil {
		s.log.Warn("session port has no usable instance", "instance", instance, "error", err)
		writeSocksReply(client, replyGeneralFailure)
		return
	}

	// Accounted under a key of its own. Naming the instance keeps these
	// connections legible in the session table, and keeps them from being mixed
	// into the statistics of whichever session happens to share the instance.
	key := fmt.Sprintf("instance-%d", instance)

	s.forwardSocks(ctx, client, key, instance, socksAddr, req.target)
}

// sampleExitSoon schedules an exit-relay sample inside this connection's
// lifetime. The pool debounces, so a burst of connections costs one query.
func (s *Server) sampleExitSoon(instance int) {
	time.AfterFunc(exitSampleDelay, func() { s.router.SampleExit(instance) })
}

// sessionKey resolves the key a connection is pinned by.
//
// A caller that supplied SOCKS credentials has named its own session. One that
// did not falls back to DEFAULT_SESSION, so plain curl still gets stickiness
// instead of hopping instances on every request.
func (s *Server) sessionKey(supplied string, conn net.Conn) string {
	if supplied != "" {
		// The SOCKS5 wire format already caps a username, but the HTTP path
		// has no such limit.
		return pool.BoundKey(supplied)
	}
	switch s.cfg.DefaultSession {
	case config.SessionShared:
		return "shared"
	case config.SessionRandom:
		return "random-" + randomSuffix()
	case config.SessionFromIP:
		return "ip-" + remoteHost(conn)
	default:
		return "ip-" + remoteHost(conn)
	}
}

func randomSuffix() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		// A duplicate suffix only means two callers share a session, which is
		// already a supported state.
		return "fallback"
	}
	return hex.EncodeToString(b[:])
}

func remoteHost(conn net.Conn) string {
	host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return conn.RemoteAddr().String()
	}
	return host
}

// reportDialFailure scores a failed upstream dial against its instance.
//
// Except when the destination was never reachable through tor to begin with. A
// loopback or private literal is refused by tor itself, so blaming the instance
// for it lets any caller quarantine the entire pool by asking for 127.0.0.1 a few
// times — measured at three requests with the default thresholds. The request is
// still recorded as failed, so the accounting stays honest; only the remediation
// ladder is spared.
func (s *Server) reportDialFailure(instance int, key string, t target, err error) {
	s.log.Info("upstream dial failed",
		"session", key, "instance", instance, "target", t.String(), "error", err)

	var upstreamErr *tor.UpstreamError
	refused := errors.As(err, &upstreamErr)

	switch {
	case unroutableTarget(t):
		s.log.Warn("destination is unroutable through tor, not scored against the instance",
			"session", key, "instance", instance, "target", t.String())

	case refused && blamesDestination(upstreamErr.Code) &&
		s.dead.scored(instance, t.String(), time.Now(), s.cfg.FailureWindow):
		s.log.Debug("destination already scored against the instance, not scored again",
			"session", key, "instance", instance, "target", t.String())

	default:
		reason := "dial_error"
		if refused {
			reason = "socks_" + strings.ReplaceAll(upstreamErr.Reply(), " ", "_")
		}
		s.router.RecordTransportFailure(instance, reason)
	}
	s.router.Finish(key, Outcome{Instance: instance, Failed: true})
}

// blamesDestination reports whether a SOCKS reply is the exit describing the
// destination and not the path to it.
func blamesDestination(code byte) bool {
	return code == replyHostUnreachable || code == replyConnectionRefused
}

// unroutableTarget reports whether tor could never have reached a destination
// whatever the instance's state.
//
// Only address literals. Whether a *hostname* resolves to something private is
// tor's business and unknowable here, and a name that fails to resolve genuinely
// can mean a broken circuit — so those stay the instance's problem.
func unroutableTarget(t target) bool {
	ip, err := netip.ParseAddr(t.host)
	if err != nil {
		// A name too long for the SOCKS5 wire format was never sent to tor at all.
		return len(t.host) > maxDomainLen
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast()
}

// dialFailureReply maps an upstream failure onto the SOCKS reply code the client
// should see, so a client can distinguish "that host is unreachable" from "this
// proxy is broken".
func dialFailureReply(err error) byte {
	var upstreamErr *tor.UpstreamError
	if errors.As(err, &upstreamErr) {
		return upstreamErr.Code
	}
	return replyHostUnreachable
}

// finish records a completed connection.
func (s *Server) finish(key string, instance int, t target, latency time.Duration, res relayResult) {
	failed := res.Err != nil
	if failed {
		s.log.Debug("relay ended with error",
			"session", key, "instance", instance, "target", t.String(), "error", res.Err)
		s.router.RecordTransportFailure(instance, "relay_error")
	}
	s.router.Finish(key, Outcome{
		Instance:  instance,
		BytesUp:   res.BytesUp,
		BytesDown: res.BytesDown,
		Latency:   latency,
		Failed:    failed,
	})
}
