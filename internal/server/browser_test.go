package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/lncrawl/tor-pool/internal/config"
)

// browserRequest is a request as a browser would send it from some page.
func browserRequest(method, path, body string, headers map[string]string) *http.Request {
	req := newRequest(method, path, body)
	for name, value := range headers {
		if name == "Host" {
			req.Host = value
			continue
		}
		req.Header.Set(name, value)
	}
	return req
}

// An open pool has no credential for another site to be missing, so the check
// on where a request came from is all that stands between any page the operator
// has open and the pool. The login endpoint is in the same position with
// authentication on.
func TestCrossSiteRequestsAreRefused(t *testing.T) {
	foreign := map[string]string{
		"Origin":         "https://evil.example",
		"Sec-Fetch-Site": "cross-site",
		// What a form or a no-cors fetch can send without a preflight.
		"Content-Type": "text/plain;charset=UTF-8",
	}
	for name, s := range map[string]*testServer{
		"auth on":  newTestServer(t),
		"auth off": newOpenTestServer(t),
	} {
		for _, tc := range []struct{ method, path, body string }{
			{http.MethodPost, "/api/auth/login", `{"user":"admin","password":"` + testPassword + `"}`},
			{http.MethodPost, "/api/pool/resize", `{"size":500}`},
			{http.MethodPost, "/api/instances/0/restart", ""},
			{http.MethodDelete, "/api/sessions/somekey", ""},
		} {
			rec := serve(s, browserRequest(tc.method, tc.path, tc.body, foreign))
			if rec.Code != http.StatusForbidden {
				t.Errorf("%s: cross-site %s %s = %d, want 403", name, tc.method, tc.path, rec.Code)
			}
		}
	}
}

func TestSameSiteIsNotSameOrigin(t *testing.T) {
	// Another port on the same machine is the same site and a different origin.
	s := newOpenTestServer(t)
	rec := serve(s, browserRequest(http.MethodPost, "/api/pool/rotate", "", map[string]string{
		"Origin":         "http://127.0.0.1:3000",
		"Sec-Fetch-Site": "same-site",
	}))
	if rec.Code != http.StatusForbidden {
		t.Errorf("same-site POST = %d, want 403", rec.Code)
	}
}

// The dashboard's own requests and a script's must be untouched: one says it is
// same-origin, the other sends neither header.
func TestOwnRequestsPass(t *testing.T) {
	s := newOpenTestServer(t)
	for name, headers := range map[string]map[string]string{
		"script":            nil,
		"dashboard":         {"Origin": "http://127.0.0.1:8080", "Sec-Fetch-Site": "same-origin"},
		"dashboard on http": {"Origin": "http://127.0.0.1:8080"},
		"typed address":     {"Sec-Fetch-Site": "none"},
	} {
		rec := serve(s, browserRequest(http.MethodPost, "/api/pool/rotate", "", headers))
		if rec.Code != http.StatusOK {
			t.Errorf("%s: POST /api/pool/rotate = %d, want 200: %s", name, rec.Code, rec.Body)
		}
	}
}

// Without Sec-Fetch-Site the only evidence is Origin against Host, and a reverse
// proxy that rewrites Host makes the dashboard's own requests fail that. Listing
// the public name is how an operator says the page is theirs.
func TestOriginIsComparedWithHostAndTheAllowList(t *testing.T) {
	plain := newTestServer(t)
	listed := newTestServerWith(t, func(cfg *config.Config) { cfg.AllowedHosts = "pool.example, other.example" })

	rewritten := map[string]string{"Origin": "http://pool.example"}
	login := `{"user":"admin","password":"` + testPassword + `"}`

	if got := serve(plain, browserRequest(http.MethodPost, "/api/auth/login", login, rewritten)).Code; got != http.StatusForbidden {
		t.Errorf("unlisted origin = %d, want 403", got)
	}
	if got := serve(listed, browserRequest(http.MethodPost, "/api/auth/login", login, rewritten)).Code; got != http.StatusOK {
		t.Errorf("listed origin = %d, want 200", got)
	}

	// A browser that did judge the request is not second-guessed by the list.
	judged := map[string]string{"Origin": "http://pool.example", "Sec-Fetch-Site": "cross-site"}
	if got := serve(listed, browserRequest(http.MethodPost, "/api/auth/login", login, judged)).Code; got != http.StatusForbidden {
		t.Errorf("listed origin the browser called cross-site = %d, want 403", got)
	}
}

// A page whose hostname has been re-pointed at the pool is same-origin to the
// browser, so the Host header is the only thing that gives it away.
func TestOpenPoolAnswersOnlyToItsOwnNames(t *testing.T) {
	open := newOpenTestServer(t)
	for host, want := range map[string]int{
		"127.0.0.1:8080":    http.StatusOK,
		"[::1]:8080":        http.StatusOK,
		"localhost:8080":    http.StatusOK,
		"LOCALHOST":         http.StatusOK,
		"tor-pool:8080":     http.StatusOK,
		"192.168.1.20":      http.StatusOK,
		"evil.example:8080": http.StatusForbidden,
		"evil.example":      http.StatusForbidden,
		"127.0.0.1.nip.io":  http.StatusForbidden,
		"":                  http.StatusForbidden,
	} {
		rec := serve(open, browserRequest(http.MethodGet, "/api/sessions", "", map[string]string{"Host": host}))
		if rec.Code != want {
			t.Errorf("Host %q = %d, want %d", host, rec.Code, want)
		}
	}

	listed := newTestServerWith(t, func(cfg *config.Config) {
		cfg.AuthDisabled = true
		cfg.AllowedHosts = "Pool.Example."
	})
	for host, want := range map[string]int{
		"pool.example:8080": http.StatusOK,
		"POOL.example":      http.StatusOK,
		"evil.example":      http.StatusForbidden,
	} {
		rec := serve(listed, browserRequest(http.MethodGet, "/api/sessions", "", map[string]string{"Host": host}))
		if rec.Code != want {
			t.Errorf("listed: Host %q = %d, want %d", host, rec.Code, want)
		}
	}

	any := newTestServerWith(t, func(cfg *config.Config) {
		cfg.AuthDisabled = true
		cfg.AllowedHosts = "*"
	})
	rec := serve(any, browserRequest(http.MethodGet, "/api/sessions", "", map[string]string{"Host": "evil.example"}))
	if rec.Code != http.StatusOK {
		t.Errorf("ALLOWED_HOSTS=* = %d, want 200", rec.Code)
	}
}

// With authentication on the credential is the defence, and a pool behind a
// public name must not need a setting to keep working.
func TestHostIsNotCheckedWhenACredentialIs(t *testing.T) {
	s := newTestServer(t)
	req := browserRequest(http.MethodGet, "/api/pool", "", map[string]string{"Host": "pool.example"})
	req.Header.Set("Authorization", "Bearer "+s.jwt)
	if got := serve(s, req).Code; got != http.StatusOK {
		t.Errorf("authenticated request under a public name = %d, want 200", got)
	}
}

// Probes and scrapers reach these by whatever name the orchestrator gave them.
func TestPublicRoutesIgnoreTheHostCheck(t *testing.T) {
	s := newOpenTestServer(t)
	for _, path := range []string{"/metrics", "/"} {
		rec := serve(s, browserRequest(http.MethodGet, path, "", map[string]string{"Host": "pool.svc.cluster.local"}))
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s under a dotted name = %d, want 200", path, rec.Code)
		}
	}
}

func TestResponsesForbidFramingAndSniffing(t *testing.T) {
	s := newTestServer(t)
	for _, path := range []string{"/", "/api/auth/status", "/metrics"} {
		h := do(t, s, http.MethodGet, path, "").Header()
		if got := h.Get("X-Frame-Options"); got != "DENY" {
			t.Errorf("%s: X-Frame-Options = %q", path, got)
		}
		if got := h.Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("%s: X-Content-Type-Options = %q", path, got)
		}
		if got := h.Get("Content-Security-Policy"); !strings.Contains(got, "frame-ancestors 'none'") {
			t.Errorf("%s: Content-Security-Policy = %q", path, got)
		}
	}
}

// A token is the one thing an open pool could hand out that would still be there
// after the flag is cleared.
func TestOpenPoolIssuesNoTokens(t *testing.T) {
	s := newOpenTestServer(t)
	rec := doAs(t, s, "", http.MethodPost, "/api/tokens", `{"name":"later","scope":"admin"}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("mint with AUTH_DISABLED = %d, want 409: %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), "tp_") {
		t.Errorf("the refusal carries a secret: %s", rec.Body)
	}
}

func TestRequestBodiesAreBounded(t *testing.T) {
	s := newTestServer(t)

	padded := `{"size":3,"pad":"` + strings.Repeat("a", maxBody) + `"}`
	if got := do(t, s, http.MethodPost, "/api/pool/resize", padded).Code; got != http.StatusBadRequest {
		t.Errorf("oversized resize = %d, want 400", got)
	}

	// An oversized failure report is still a report: invariant 20 has the
	// endpoint accept anything, so it reaches the session lookup like any other.
	report := `{"kind":"captcha","reason":"` + strings.Repeat("a", 1<<20) + `"}`
	rec := doAs(t, s, s.token, http.MethodPost, "/api/sessions/nobody/failure", report)
	if rec.Code != http.StatusNotFound {
		t.Errorf("oversized failure report = %d, want the usual 404 for an unknown session", rec.Code)
	}
}
