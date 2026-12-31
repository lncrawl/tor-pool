package server

import (
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func decoded(t *testing.T, s *testServer, method, path, body string) map[string]any {
	t.Helper()
	rec := do(t, s, method, path, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("%s %s = %d: %s", method, path, rec.Code, rec.Body)
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode %s: %v", rec.Body, err)
	}
	return out
}

func TestAReportAndARotationCarryTheHost(t *testing.T) {
	// Every fake tor leaves through the same relay, so an exit burnt in one place is
	// burnt everywhere and the answers below do not depend on the choice made.
	s := newSessionPortServer(t, 2)
	if body := decoded(t, s, http.MethodPost, "/api/sessions/a/rotate?host=strict.test", ""); body["burnt"] != false {
		t.Fatalf("burnt = %v before anything was reported", body["burnt"])
	}
	// A connection through each, because only that confirms which exit they use.
	for id := range 2 {
		port, _ := s.sessionPort(id)
		conn, err := net.Dial("tcp", localAddr(port))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		_, _ = conn.Write([]byte("\x05\x01\x00\x05\x01\x00\x03\x0bexample.com\x01\xbb"))
	}
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		confirmed := 0
		for _, view := range s.instanceViews() {
			s.pool.SampleExit(view.ID)
			if view.ExitConfirmed {
				confirmed++
			}
		}
		if confirmed == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the exits were not confirmed")
		}
	}

	report := decoded(t, s, http.MethodPost, "/api/sessions/a/failure",
		`{"kind":"captcha","host":"Strict.test:443"}`)
	if report["host"] != "strict.test" || report["kind"] != "captcha" {
		t.Errorf("report answered %v, want the host and kind as they were read", report)
	}
	for path, want := range map[string]any{
		"/api/sessions/a/rotate?host=strict.test":          true,
		"/api/sessions/b/rotate?host=calm.test":            false,
		"/api/sessions/c/rotate":                           nil,
		"/api/sessions/d/rotate?host=https://strict.test/": nil,
	} {
		if got := decoded(t, s, http.MethodPost, path, "")["burnt"]; got != want {
			t.Errorf("%s: burnt = %v, want %v", path, got, want)
		}
	}

	metrics := do(t, s, http.MethodGet, "/metrics", "").Body.String()
	if !strings.Contains(metrics, "torpool_instance_burnt_sites{instance=\"0\"} ") {
		t.Error("metrics do not say how many sites refuse an exit")
	}
}

func TestAHostThatCannotBeReadCostsNoReport(t *testing.T) {
	s := newSessionPortServer(t, 1)
	decoded(t, s, http.MethodPost, "/api/sessions/a/rotate", "")
	for _, host := range []string{`"https://example.com/a"`, `""`, `"` + strings.Repeat("a", 300) + `"`} {
		report := decoded(t, s, http.MethodPost, "/api/sessions/a/failure", `{"kind":"rate_limited","host":`+host+`}`)
		if _, echoed := report["host"]; echoed || report["kind"] != "rate_limited" {
			t.Errorf("host %.30s answered %v, want the report without a host", host, report)
		}
	}
}

func TestTheWholeAuditLogCanBeRead(t *testing.T) {
	s := newTestServer(t)
	for range 500 {
		s.pool.Events().Instance("test", 1, "something happened", "")
	}
	for query, want := range map[string]int{"": 200, "?limit=450": 450, "?limit=99999": 500, "?limit=-1": 200} {
		var events []map[string]any
		if err := json.Unmarshal(do(t, s, http.MethodGet, "/api/events"+query, "").Body.Bytes(), &events); err != nil {
			t.Fatal(err)
		}
		if len(events) != want {
			t.Errorf("%q returned %d events, want %d", query, len(events), want)
		}
	}
}
