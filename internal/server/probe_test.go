package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lncrawl/tor-pool/internal/pool"
)

func TestSharedExitsAreNamedOnBothSides(t *testing.T) {
	views := []InstanceView{
		{ID: 0, ExitIP: "192.0.2.1", ExitConfirmed: true},
		{ID: 1, ExitIP: "192.0.2.2", ExitConfirmed: true},
		{ID: 2, ExitIP: "192.0.2.1", ExitConfirmed: true},
		{ID: 3, ExitIP: "192.0.2.1"}, // a guess
		{ID: 4, ExitConfirmed: true}, // the relay's address could not be looked up
		{ID: 5, ExitConfirmed: true},
	}
	markSharedExits(views)
	for id, want := range [][]int{{2}, nil, {0}, nil, nil, nil} {
		if got := views[id].ExitSharedWith; !slices.Equal(got, want) {
			t.Errorf("instance %d shares its exit with %v, want %v", id, got, want)
		}
	}
}

func TestProbesAreReported(t *testing.T) {
	// Every fake tor leaves through the same relay, so two of them share an exit as
	// soon as something has gone through both.
	const size = 2
	s := newSessionPortServer(t, size)
	if body := do(t, s, http.MethodGet, "/metrics", "").Body.String(); strings.Contains(body, "torpool_instance_probe_success{") {
		t.Error("a probe is reported before there was one")
	}

	go s.pool.Run(t.Context())
	var views []struct {
		ID         int             `json:"id"`
		Confirmed  bool            `json:"exit_confirmed"`
		SharedWith []int           `json:"exit_shared_with"`
		Probe      *pool.ProbeView `json:"probe"`
	}
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		views = nil
		rec := do(t, s, http.MethodGet, "/api/instances", "")
		if err := json.Unmarshal(rec.Body.Bytes(), &views); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if len(views) == size && views[0].Probe != nil && views[1].Probe != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("instances = %+v, want both probed", views)
		}
	}
	for _, view := range views {
		if !view.Confirmed || !view.Probe.OK || view.Probe.LatencyMS <= 0 {
			t.Errorf("instance %d = %+v, probe %+v; want a confirmed exit and a latency", view.ID, view, view.Probe)
		}
		if want := []int{1 - view.ID}; !slices.Equal(view.SharedWith, want) {
			t.Errorf("instance %d shares its exit with %v, want %v", view.ID, view.SharedWith, want)
		}
	}

	body := do(t, s, http.MethodGet, "/metrics", "").Body.String()
	for _, want := range []string{
		"torpool_distinct_exits 1\n",
		`torpool_instance_probe_success{instance="1"} 1`,
		`torpool_instance_probe_latency_ms{instance="1"} `,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics are missing %q", want)
		}
	}
}
