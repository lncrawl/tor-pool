package server

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/lncrawl/tor-pool/internal/pool"
)

// handleMetrics writes the Prometheus text exposition format.
//
// Hand-written rather than pulling in the client library: the metric set is
// small and fixed, and the module has no third-party dependencies, which is
// part of why the image is as small as it is.
func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	var b strings.Builder

	instances := s.instanceViews()
	view := s.poolView()

	metric(&b, "torpool_instances_total", "gauge",
		"Number of tor instances in the pool.")
	fmt.Fprintf(&b, "torpool_instances_total %d\n", view.Size)

	metric(&b, "torpool_instances_routable", "gauge",
		"Instances currently able to take traffic.")
	fmt.Fprintf(&b, "torpool_instances_routable %d\n", view.Routable)

	metric(&b, "torpool_sessions_active", "gauge",
		"Sessions currently pinned to an instance.")
	fmt.Fprintf(&b, "torpool_sessions_active %d\n", view.Sessions)

	metric(&b, "torpool_requests_total", "counter",
		"Connections proxied since start.")
	fmt.Fprintf(&b, "torpool_requests_total %d\n", view.Totals.Requests)

	metric(&b, "torpool_failures_total", "counter",
		"Connections that failed since start.")
	fmt.Fprintf(&b, "torpool_failures_total %d\n", view.Totals.Failures)

	metric(&b, "torpool_bytes_total", "counter",
		"Bytes relayed since start, by direction.")
	fmt.Fprintf(&b, "torpool_bytes_total{direction=\"up\"} %d\n", view.Totals.BytesUp)
	fmt.Fprintf(&b, "torpool_bytes_total{direction=\"down\"} %d\n", view.Totals.BytesDown)

	metric(&b, "torpool_instance_state", "gauge",
		"1 for the state an instance is currently in, 0 otherwise.")
	for i := range instances {
		inst := &instances[i]
		// One series per state rather than an opaque number, so a query can ask
		// "how many are quarantined" without decoding an enum.
		for _, state := range []string{"starting", "healthy", "degraded", "probation", "quarantined", "remediating"} {
			value := 0
			if string(inst.Health.State) == state {
				value = 1
			}
			fmt.Fprintf(&b, "torpool_instance_state{instance=\"%d\",state=\"%s\"} %d\n",
				inst.ID, state, value)
		}
	}

	metric(&b, "torpool_instance_bootstrap_percent", "gauge",
		"Tor bootstrap progress per instance.")
	for i := range instances {
		inst := &instances[i]
		fmt.Fprintf(&b, "torpool_instance_bootstrap_percent{instance=\"%d\"} %d\n",
			inst.ID, inst.Bootstrap)
	}

	metric(&b, "torpool_instance_sessions", "gauge",
		"Sessions pinned to each instance.")
	for i := range instances {
		inst := &instances[i]
		fmt.Fprintf(&b, "torpool_instance_sessions{instance=\"%d\"} %d\n", inst.ID, inst.Sessions)
	}

	metric(&b, "torpool_instance_requests_total", "counter",
		"Connections proxied per instance.")
	for i := range instances {
		inst := &instances[i]
		fmt.Fprintf(&b, "torpool_instance_requests_total{instance=\"%d\"} %d\n",
			inst.ID, inst.Totals.Requests)
	}

	metric(&b, "torpool_instance_failures_total", "counter",
		"Failures per instance, by which side observed them.")
	for i := range instances {
		inst := &instances[i]
		fmt.Fprintf(&b, "torpool_instance_failures_total{instance=\"%d\",source=\"transport\"} %d\n",
			inst.ID, inst.Health.TransportFailures)
		fmt.Fprintf(&b, "torpool_instance_failures_total{instance=\"%d\",source=\"client\"} %d\n",
			inst.ID, inst.Health.ClientFailures)
	}

	metric(&b, "torpool_instance_failure_kinds_total", "counter",
		"Failures per instance, by what the report said went wrong.")
	for i := range instances {
		inst := &instances[i]
		// Every kind, seen or not: a label that only appears after the first
		// captcha is one no alert can be written against.
		for _, kind := range pool.FailureKinds {
			fmt.Fprintf(&b, "torpool_instance_failure_kinds_total{instance=\"%d\",kind=\"%s\"} %d\n",
				inst.ID, kind, inst.Health.FailuresByKind[kind])
		}
	}

	metric(&b, "torpool_instance_failure_score", "gauge",
		"Weighted failure score inside the window, where kinds count for more or less than one report.")
	for i := range instances {
		inst := &instances[i]
		fmt.Fprintf(&b, "torpool_instance_failure_score{instance=\"%d\"} %d\n",
			inst.ID, inst.Health.FailureScore)
	}

	metric(&b, "torpool_quarantine_score", "gauge",
		"Failure score at which an instance is quarantined, for comparison with torpool_instance_failure_score.")
	fmt.Fprintf(&b, "torpool_quarantine_score %d\n", s.pool.QuarantineScore())

	metric(&b, "torpool_instance_bytes_total", "counter",
		"Bytes relayed per instance, by direction.")
	for i := range instances {
		inst := &instances[i]
		fmt.Fprintf(&b, "torpool_instance_bytes_total{instance=\"%d\",direction=\"up\"} %d\n",
			inst.ID, inst.Totals.BytesUp)
		fmt.Fprintf(&b, "torpool_instance_bytes_total{instance=\"%d\",direction=\"down\"} %d\n",
			inst.ID, inst.Totals.BytesDown)
	}

	metric(&b, "torpool_instance_connect_latency_ms", "gauge",
		"Mean time to establish a connection through each instance.")
	for i := range instances {
		inst := &instances[i]
		fmt.Fprintf(&b, "torpool_instance_connect_latency_ms{instance=\"%d\"} %.2f\n",
			inst.ID, inst.Totals.LatencyMS)
	}

	exits := make(map[string]bool, len(instances))
	for i := range instances {
		if inst := &instances[i]; inst.ExitConfirmed && inst.ExitIP != "" {
			exits[inst.ExitIP] = true
		}
	}
	metric(&b, "torpool_distinct_exits", "gauge",
		"Different exit IPs that traffic or a probe has confirmed across the pool.")
	fmt.Fprintf(&b, "torpool_distinct_exits %d\n", len(exits))

	metric(&b, "torpool_instance_burnt_sites", "gauge",
		"Sites that have refused the current exit of each instance within BURN_TTL.")
	for i := range instances {
		inst := &instances[i]
		fmt.Fprintf(&b, "torpool_instance_burnt_sites{instance=\"%d\"} %d\n", inst.ID, inst.BurntSites)
	}

	// Both probe series start with the first probe of an exit. A 0 before that would
	// read as a failure.
	metric(&b, "torpool_instance_probe_success", "gauge",
		"1 if the latest probe of the current exit got through, 0 if it failed.")
	for i := range instances {
		if inst := &instances[i]; inst.Probe != nil {
			value := 0
			if inst.Probe.OK {
				value = 1
			}
			fmt.Fprintf(&b, "torpool_instance_probe_success{instance=\"%d\"} %d\n", inst.ID, value)
		}
	}

	metric(&b, "torpool_instance_probe_latency_ms", "gauge",
		"Time the latest successful probe took to connect through each instance.")
	for i := range instances {
		if inst := &instances[i]; inst.Probe != nil && inst.Probe.OK {
			fmt.Fprintf(&b, "torpool_instance_probe_latency_ms{instance=\"%d\"} %.2f\n",
				inst.ID, inst.Probe.LatencyMS)
		}
	}

	metric(&b, "torpool_instance_remediations_total", "counter",
		"Remediations applied per instance.")
	for i := range instances {
		inst := &instances[i]
		fmt.Fprintf(&b, "torpool_instance_remediations_total{instance=\"%d\"} %d\n",
			inst.ID, inst.Health.Remediations)
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write([]byte(b.String()))
}

func metric(b *strings.Builder, name, kind, help string) {
	fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, kind)
}
