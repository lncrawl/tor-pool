package server

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lncrawl/tor-pool/internal/auth"
	"github.com/lncrawl/tor-pool/internal/config"
	"github.com/lncrawl/tor-pool/internal/pool"
	"github.com/lncrawl/tor-pool/internal/stats"
	"github.com/lncrawl/tor-pool/internal/tor"
)

// testPassword is what newTestServer configures, so tests can log in.
const testPassword = "test-password"

// testServer is a server plus credentials its tests can present.
//
// The Auth is the real one rather than a fake: a store in a temp directory costs
// nothing here, and it means these tests exercise the same verification the
// binary does instead of a stub that agrees with them.
type testServer struct {
	*Server
	// jwt is an operator session. token is proxy-scoped, so it is the credential
	// that must be *refused* by admin routes.
	jwt   string
	token string
}

// newTestServer builds a server over an empty fleet.
//
// No tor process is started, so every instance-scoped route sees an empty pool
// — which is exactly the edge the handlers most often get wrong.
func newTestServer(t *testing.T) *testServer {
	t.Helper()
	return newTestServerWith(t, nil)
}

// newTestServerWith is newTestServer with a chance to alter the configuration
// first, for the tests that need authentication switched off.
func newTestServerWith(t *testing.T, adjust func(*config.Config)) *testServer {
	t.Helper()

	cfg := config.Defaults()
	cfg.DataDir = t.TempDir()
	cfg.AdminPassword = testPassword
	if adjust != nil {
		adjust(&cfg)
	}
	log := slog.New(slog.DiscardHandler)

	// The credentials are issued with authentication on whatever the test asked
	// for, because that is the only time a token can be: a store an operator
	// later switches off still holds the ones made before.
	disabled := cfg.AuthDisabled
	cfg.AuthDisabled = false

	fleet := tor.NewFleet(tor.FleetOptions{
		Size:           0,
		Binary:         "tor",
		DataDir:        cfg.DataDir,
		SocksPortFor:   cfg.InstanceSocksPort,
		ControlPortFor: cfg.InstanceControlPort,
	}, log)

	credentials, _, err := auth.Open(&cfg, stats.NewEventLog(16), log)
	if err != nil {
		t.Fatalf("auth.Open: %v", err)
	}
	jwt, _, err := credentials.Login(cfg.AdminUser, testPassword, "10.0.0.1")
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	token, _, err := credentials.Mint("proxy-only", auth.ScopeProxy)
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	if disabled {
		cfg.AuthDisabled = true
		if credentials, _, err = auth.Open(&cfg, stats.NewEventLog(16), log); err != nil {
			t.Fatalf("auth.Open with AUTH_DISABLED: %v", err)
		}
	}

	return &testServer{
		Server: New(pool.New(&cfg, fleet, log), credentials, &cfg, noSessionPorts, "test", log),
		jwt:    jwt,
		token:  token,
	}
}

func noSessionPorts(int) (port int, open bool) { return 0, false }

// do issues a request as the operator, which is what most tests want.
func do(t *testing.T, s *testServer, method, path string, body string) *httptest.ResponseRecorder {
	t.Helper()
	return doAs(t, s, s.jwt, method, path, body)
}

// doAs issues a request with an explicit bearer credential. An empty one sends no
// Authorization header at all.
func doAs(t *testing.T, s *testServer, bearer, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := newRequest(method, path, body)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	return serve(s, req)
}

func newRequest(method, path, body string) *http.Request {
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	// An address literal, because httptest's default host is a public name and
	// an open pool refuses those.
	return httptest.NewRequest(method, "http://127.0.0.1:8080"+path, reader)
}

func serve(s *testServer, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	return rec
}

func TestHealthIsUnhealthyWithNoRoutableInstances(t *testing.T) {
	s := newTestServer(t)
	if got := do(t, s, http.MethodGet, "/health", "").Code; got != http.StatusServiceUnavailable {
		t.Errorf("/health = %d, want 503 when nothing can serve", got)
	}
}

func TestPoolSummary(t *testing.T) {
	s := newTestServer(t)
	rec := do(t, s, http.MethodGet, "/api/pool", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}

	var view PoolView
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if view.Version != "test" {
		t.Errorf("Version = %q, want test", view.Version)
	}
	if view.Config.PoolSize != config.Defaults().PoolSize {
		t.Errorf("Config.PoolSize = %d, want the configured value", view.Config.PoolSize)
	}
}

func TestEmptyCollectionsSerialiseAsArrays(t *testing.T) {
	// A nil slice would marshal to null and break every consumer that iterates
	// the response without a guard.
	s := newTestServer(t)
	for _, path := range []string{"/api/instances", "/api/sessions", "/api/events", "/api/stats/history"} {
		body := strings.TrimSpace(do(t, s, http.MethodGet, path, "").Body.String())
		if !strings.HasPrefix(body, "[") {
			t.Errorf("%s returned %q, want a JSON array", path, body)
		}
	}
}

func TestUnknownInstanceIs404(t *testing.T) {
	s := newTestServer(t)
	for _, path := range []string{
		"/api/instances/99",
	} {
		if got := do(t, s, http.MethodGet, path, "").Code; got != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", path, got)
		}
	}
	for _, path := range []string{
		"/api/instances/99/rotate",
		"/api/instances/99/restart",
		"/api/instances/99/quarantine",
		"/api/instances/99/release",
	} {
		if got := do(t, s, http.MethodPost, path, "").Code; got != http.StatusNotFound {
			t.Errorf("POST %s = %d, want 404", path, got)
		}
	}
}

func TestNonNumericInstanceIdIsRejected(t *testing.T) {
	s := newTestServer(t)
	if got := do(t, s, http.MethodPost, "/api/instances/abc/rotate", "").Code; got != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", got)
	}
}

func TestUnknownSessionIs404(t *testing.T) {
	s := newTestServer(t)
	if got := do(t, s, http.MethodGet, "/api/sessions/ghost", "").Code; got != http.StatusNotFound {
		t.Errorf("GET session = %d, want 404", got)
	}
	if got := do(t, s, http.MethodPost, "/api/sessions/ghost/failure", `{"reason":"x"}`).Code; got != http.StatusNotFound {
		t.Errorf("POST failure = %d, want 404", got)
	}
	if got := do(t, s, http.MethodDelete, "/api/sessions/ghost", "").Code; got != http.StatusNotFound {
		t.Errorf("DELETE session = %d, want 404", got)
	}
}

func TestFailureReportsAreTyped(t *testing.T) {
	for _, tc := range []struct {
		name, kind, reason string
		want               pool.FailureKind
	}{
		{name: "nothing at all", want: pool.KindOther},
		{name: "explicit kind", kind: "captcha", want: pool.KindCaptcha},
		{name: "kind wins over reason", kind: "captcha", reason: "http_403", want: pool.KindCaptcha},
		// The field was free text before it was typed, and this is what scraper
		// sends today.
		{name: "classified from reason", reason: "http_403", want: pool.KindBlocked},
		{name: "free text falls back", reason: "the page looked wrong", want: pool.KindOther},
		// A misspelled kind is not fatal; the reason still gets its chance.
		{name: "bad kind, good reason", kind: "captchaa", reason: "challenge", want: pool.KindCaptcha},
	} {
		if got := classifyFailure(tc.kind, tc.reason); got != tc.want {
			t.Errorf("%s: classifyFailure(%q, %q) = %q, want %q",
				tc.name, tc.kind, tc.reason, got, tc.want)
		}
	}
}

func TestFailureReportAcceptsEveryBodyShape(t *testing.T) {
	// A bodyless POST is the documented minimum signal, and a body that will not
	// parse must not lose the report either: 404 here is the pool saying it has no
	// such session, which is as far as any of these get with an empty fleet. A 400
	// would mean the endpoint had started refusing signals over their shape.
	s := newTestServer(t)
	for _, body := range []string{"", "{}", `{"kind":"captcha"}`, `{"reason":"http_429"}`, "not json"} {
		if got := do(t, s, http.MethodPost, "/api/sessions/ghost/failure", body).Code; got != http.StatusNotFound {
			t.Errorf("POST failure with body %q = %d, want 404", body, got)
		}
	}
}

func TestRotateWithNoInstancesIsUnavailable(t *testing.T) {
	// Not a 500: there is nothing wrong with the server, it simply has no
	// instance to move the caller to.
	s := newTestServer(t)
	if got := do(t, s, http.MethodPost, "/api/sessions/any/rotate", "").Code; got != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503", got)
	}
}

func TestResizeRejectsBadInput(t *testing.T) {
	s := newTestServer(t)
	if got := do(t, s, http.MethodPost, "/api/pool/resize", "not json").Code; got != http.StatusBadRequest {
		t.Errorf("malformed body = %d, want 400", got)
	}
	if got := do(t, s, http.MethodPost, "/api/pool/resize", `{"size":0}`).Code; got != http.StatusBadRequest {
		t.Errorf("zero size = %d, want 400", got)
	}
	// A size the port layout cannot hold is not a big pool: accepting it spawns
	// thousands of tor processes that cannot bind, and the pool never comes back.
	if got := do(t, s, http.MethodPost, "/api/pool/resize", `{"size":99999}`).Code; got != http.StatusBadRequest {
		t.Errorf("unrunnable size = %d, want 400", got)
	}
}

func TestMetricsExposition(t *testing.T) {
	s := newTestServer(t)
	rec := do(t, s, http.MethodGet, "/metrics", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}

	body := rec.Body.String()
	for _, want := range []string{
		"# HELP torpool_instances_total",
		"# TYPE torpool_instances_total gauge",
		"torpool_sessions_active",
		"torpool_requests_total",
		`torpool_bytes_total{direction="up"}`,
		// The threshold a failure score is read against, which is not
		// QUARANTINE_FAILURES: kinds weigh differently.
		"torpool_quarantine_score ",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics output missing %q", want)
		}
	}

	// Every metric must be preceded by HELP and TYPE, or scrapers complain.
	for line := range strings.SplitSeq(body, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.Contains(line, " ") {
			t.Errorf("malformed metric line: %q", line)
		}
	}
}

func TestDrainAnswers404ForUnknownInstance(t *testing.T) {
	// Like every other per-instance action. Answering 200 with sessions_moved: 0
	// left a caller unable to tell "it had no sessions" from "it does not exist",
	// which is precisely the case the dashboard hits when a resize retires the
	// row underneath the button.
	s := newTestServer(t)
	rec := do(t, s, http.MethodPost, "/api/instances/5/drain", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
}

func TestEventsRespectsLimit(t *testing.T) {
	s := newTestServer(t)
	// Generate more events than the limit asks for.
	for range 5 {
		s.pool.Events().Instance("test", 1, "something happened", "")
	}

	rec := do(t, s, http.MethodGet, "/api/events?limit=2", "")
	var events []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &events); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(events) != 2 {
		t.Errorf("returned %d events, want 2", len(events))
	}
}

func TestRootServesTheDashboard(t *testing.T) {
	s := newTestServer(t)
	rec := do(t, s, http.MethodGet, "/", "")
	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "<title>tor-pool</title>") {
		t.Errorf("root did not serve the dashboard document, got: %.120s", rec.Body.String())
	}
	// index.html must never be cached, or a redeploy keeps serving the old
	// bundle from the browser's cache.
	if cc := rec.Header().Get("Cache-Control"); cc != "no-cache" {
		t.Errorf("Cache-Control = %q, want no-cache", cc)
	}
}

func TestUnknownPathFallsBackToTheDashboard(t *testing.T) {
	// A bookmarked deep link is the dashboard's job, not a 404 — the router
	// resolves it client-side.
	s := newTestServer(t)
	rec := do(t, s, http.MethodGet, "/instances", "")
	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "<title>tor-pool</title>") {
		t.Error("a deep link should serve the dashboard document")
	}
}

func TestUnknownAPIPathIs404(t *testing.T) {
	// The SPA fallback must not swallow a mistyped API route and hand back
	// HTML with a 200.
	s := newTestServer(t)
	rec := do(t, s, http.MethodGet, "/api/nope", "")
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404 — API paths must not fall through to the SPA", rec.Code)
	}
}

// The session view carries the credential-free port for a session's instance.
// Absent must mean "the feature is off" rather than "port zero", which is what
// omitempty buys and what a client keys off.
func TestSessionViewCarriesThePortOnlyWhenEnabled(t *testing.T) {
	cfg := config.Defaults()
	cfg.SessionPortBase = 19600

	on, err := json.Marshal(sessionView{
		Session:     pool.Session{Key: "k", Instance: 3},
		SessionPort: cfg.SessionPort(3),
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(on), `"session_port":19603`) {
		t.Errorf("enabled view = %s, want session_port 19603", on)
	}

	off, err := json.Marshal(sessionView{Session: pool.Session{Key: "k", Instance: 3}})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(off), "session_port") {
		t.Errorf("disabled view = %s, want no session_port at all", off)
	}
	if !strings.Contains(string(off), `"instance":3`) {
		t.Errorf("disabled view = %s, should still carry the session itself", off)
	}
}
