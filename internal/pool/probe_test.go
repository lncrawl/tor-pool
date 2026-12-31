package pool

import (
	"testing"
	"time"

	"github.com/lncrawl/tor-pool/internal/config"
	"github.com/lncrawl/tor-pool/internal/stats"
	"github.com/lncrawl/tor-pool/internal/tor"
	"github.com/lncrawl/tor-pool/internal/tortest"
)

func newProbedPool(t *testing.T, size int) *Pool {
	t.Helper()
	p := newFakePool(t, size, func(cfg *config.Config) { cfg.ProbeInterval = time.Hour })
	// Asking is what moves an instance on from starting, and only one in service can
	// be quarantined.
	if n := p.RoutableCount(); n != size {
		t.Fatalf("routable = %d, want %d", n, size)
	}
	return p
}

func instanceOf(t *testing.T, p *Pool, index int) *tor.Instance {
	t.Helper()
	inst, ok := p.fleet.Get(index)
	if !ok {
		t.Fatalf("no instance %d", index)
	}
	return inst
}

func killExit(t *testing.T, inst *tor.Instance) {
	t.Helper()
	if err := tortest.KillExit(inst.Config().DataDirectory); err != nil {
		t.Fatal(err)
	}
}

func quarantines(p *Pool, instance int) int {
	n := 0
	for _, event := range p.events.Recent(eventLogSize) {
		if event.Type == stats.EventQuarantine && event.Instance != nil && *event.Instance == instance {
			n++
		}
	}
	return n
}

func TestAProbeConfirmsTheExitOfAnIdleInstance(t *testing.T) {
	// Nothing but a live connection makes tor say which exit it is using, so an
	// instance no caller had reached yet reported a guess, or nothing.
	t.Parallel()
	p := newProbedPool(t, 1)
	inst := instanceOf(t, p, 0)
	if inst.ExitConfirmed() {
		t.Fatal("the exit is confirmed before anything went through it")
	}

	p.probe(t.Context(), inst)

	if !inst.ExitConfirmed() {
		t.Error("the exit is still a guess after a probe")
	}
	if got := p.Probes()[0]; !got.OK || got.LatencyMS <= 0 || got.At.IsZero() {
		t.Errorf("probe = %+v, want a success with a latency", got)
	}
	// What a probe must not look like: a caller, or a request that was served.
	if n := p.SessionCount(); n != 0 {
		t.Errorf("sessions = %d after a probe, want none: one would hold up EXIT_TTL", n)
	}
	if n := p.stats.Totals().Requests; n != 0 {
		t.Errorf("requests = %d after a probe, want none", n)
	}
}

func TestAProbeDoesNotEndAProbation(t *testing.T) {
	t.Parallel()
	p := newProbedPool(t, 1)
	p.healthFor(0).remediated(time.Now())
	p.probe(t.Context(), instanceOf(t, p, 0))
	if got := stateOf(p, 0); got != StateProbation {
		t.Errorf("state = %s, want probation until a caller's request survives", got)
	}
}

func TestFailuresToConnectAreExcusedWhenTheExitWorks(t *testing.T) {
	// A caller working through a list of dead hosts quarantined every instance it
	// was moved to, and a healthy pool was left with nothing to route to.
	t.Parallel()
	for name, prepare := range map[string]func(*Pool){
		"healthy":      func(*Pool) {},
		"on probation": func(p *Pool) { p.healthFor(0).remediated(time.Now()) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newProbedPool(t, 1)
			prepare(p)
			before := stateOf(p, 0)

			quarantineByFailures(p, 0)
			waitFor(t, "the failures to be excused", func() bool {
				view := p.healthFor(0).snapshot(time.Now(), p.policy())
				return view.FailuresInWindow == 0 && view.ConsecutiveFails == 0
			})
			if got := stateOf(p, 0); got != before {
				t.Errorf("state = %s, want it back at %s", got, before)
			}
			if n := quarantines(p, 0); n != 0 {
				t.Errorf("quarantined %d time(s) for destinations that were down", n)
			}
		})
	}
}

func TestADeadExitIsStillQuarantinedForFailuresToConnect(t *testing.T) {
	t.Parallel()
	p := newProbedPool(t, 1)
	killExit(t, instanceOf(t, p, 0))

	quarantineByFailures(p, 0)
	waitFor(t, "the quarantine", func() bool { return quarantines(p, 0) == 1 })
	waitFor(t, "the repair", func() bool { return stateOf(p, 0) == StateProbation })
}

func TestWhatACallerReportsIsNotProbed(t *testing.T) {
	// The page came back through the exit, so a probe that gets through as well
	// proves nothing about whether a site has blocked it.
	t.Parallel()
	p := newProbedPool(t, 1)
	inst := instanceOf(t, p, 0)
	for range p.cfg.QuarantineConsecutive {
		p.RecordFailure(0, SourceClient, KindBlocked, "403")
	}
	if n := quarantines(p, 0); n != 1 {
		t.Errorf("quarantined %d time(s), want 1 at once", n)
	}
	if n := tortest.Connects(inst.Config().DataDirectory); n != 0 {
		t.Errorf("%d probe(s) sent, want none", n)
	}
}

func TestOneProbeAnswersForABurstOfFailures(t *testing.T) {
	t.Parallel()
	p := newProbedPool(t, 1)
	inst := instanceOf(t, p, 0)

	// Held as running, so the burst is over before anything can answer it.
	pr, ok := p.beginProbe(inst)
	if !ok {
		t.Fatal("the instance cannot be probed")
	}
	for range 50 {
		p.RecordFailure(0, SourceTransport, KindTransport, "dial_error")
	}
	if got := p.preferSettled([]*tor.Instance{inst}); len(got) != 1 {
		t.Error("the only instance must stay routable while it is under suspicion")
	}
	if _, suspicion, ok := p.endProbe(inst, pr, time.Millisecond, nil); !ok || suspicion == "" {
		t.Errorf("endProbe = (%q, %v), want the suspicion raised while it ran", suspicion, ok)
	}
	if n := tortest.Connects(inst.Config().DataDirectory); n != 0 {
		t.Errorf("%d more probe(s) sent, want the one already running to answer", n)
	}
}

func TestNewSessionsAvoidAnInstanceUnderSuspicion(t *testing.T) {
	t.Parallel()
	p := newProbedPool(t, 2)
	p.mu.Lock()
	p.stateLocked(0).probe.suspicion = "transport"
	p.mu.Unlock()
	for _, key := range []string{"a", "b", "c", "d"} {
		if inst, err := p.Route(key); err != nil || inst.Index() != 1 {
			t.Errorf("session %s = %v, %v; want instance 1", key, inst, err)
		}
	}
}

func TestADeadExitIsFoundWithoutTraffic(t *testing.T) {
	t.Parallel()
	p := newProbedPool(t, 2)
	inst := instanceOf(t, p, 0)
	killExit(t, inst)

	p.probe(t.Context(), inst)
	if got := p.Probes()[0]; got.OK || got.Failures != 1 || got.Error == "" {
		t.Errorf("probe = %+v, want one failure with its reason", got)
	}
	if view := p.healthFor(0).snapshot(time.Now(), p.policy()); view.FailuresInWindow != 0 || view.State != StateHealthy {
		t.Errorf("health = %+v, want a failed probe kept out of the score", view)
	}

	p.probe(t.Context(), inst)
	if n := quarantines(p, 0); n != 1 {
		t.Fatalf("quarantined %d time(s) after %d failed probes, want 1", n, maxFailedProbes)
	}
	waitFor(t, "the repair", func() bool { return stateOf(p, 0) == StateProbation })
	waitFor(t, "the new exit to start with a clean record", func() bool {
		_, probed := p.Probes()[0]
		return !probed
	})
}

func TestADeadProbeTargetBlamesNobody(t *testing.T) {
	t.Parallel()
	for name, size := range map[string]int{"every instance fails": 3, "there is only one": 1} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newProbedPool(t, size)
			for _, inst := range p.fleet.Instances() {
				killExit(t, inst)
			}
			for range maxFailedProbes + 1 {
				for _, inst := range p.fleet.Instances() {
					p.probe(t.Context(), inst)
				}
			}
			// Counted and not read from the state, which a repair puts right again.
			for index := range size {
				if n := quarantines(p, index); n != 0 {
					t.Errorf("instance %d quarantined %d time(s) for a target that is down", index, n)
				}
			}
		})
	}
}

func TestDeadInstancesAreNotEachOthersWitnesses(t *testing.T) {
	t.Parallel()
	p := newProbedPool(t, 4)
	for index := range 3 {
		killExit(t, instanceOf(t, p, index))
		p.probe(t.Context(), instanceOf(t, p, index))
	}
	p.probe(t.Context(), instanceOf(t, p, 0))
	if n := quarantines(p, 0); n != 1 {
		t.Errorf("quarantined %d time(s), want 1: instance 3 still reaches the target", n)
	}
}

func TestAProbeOfADiscardedExitChangesNothing(t *testing.T) {
	// A probe outlasting a rotation is about the exit that is gone, and blaming the
	// instance for it is how a rotation used to lead to a quarantine.
	t.Parallel()
	p := newProbedPool(t, 1)
	inst := instanceOf(t, p, 0)
	for name, replace := range map[string]func(){
		"rotated":   func() { p.beginRotation(0); p.endRotation(0) },
		"rotating":  func() { p.beginRotation(0) },
		"restarted": func() { p.resetExitAge(0) },
		"retired":   func() { p.forgetInstance(0) },
	} {
		p.forgetInstance(0)
		pr, ok := p.beginProbe(inst)
		if !ok {
			t.Fatalf("%s: the instance cannot be probed", name)
		}
		replace()
		if _, _, ok := p.endProbe(inst, pr, time.Second, nil); ok {
			t.Errorf("%s: the result was taken for the exit that followed", name)
		}
		if got := p.Probes(); len(got) != 0 {
			t.Errorf("%s: probes = %+v, want none on record", name, got)
		}
	}
}

func TestAVerdictLapsesWhileTheWitnessesAreAsked(t *testing.T) {
	// The witnesses can take as long as two probes, and an instance that was rotated
	// or served a caller in that time was quarantined for the exit it had before.
	t.Parallel()
	p := newProbedPool(t, 1)
	for name, tc := range map[string]struct {
		meanwhile func()
		want      bool
	}{
		"nothing happened":     {func() {}, true},
		"rotated":              {func() { p.beginRotation(0); p.endRotation(0) }, false},
		"rotating":             {func() { p.beginRotation(0) }, false},
		"restarted":            {func() { p.resetExitAge(0) }, false},
		"retired":              {func() { p.forgetInstance(0) }, false},
		"a caller got through": {func() { p.SampleExit(0) }, false},
	} {
		p.forgetInstance(0)
		p.mu.Lock()
		pr := p.stateLocked(0).probe
		pr.last.Failures = maxFailedProbes
		p.mu.Unlock()
		tc.meanwhile()
		if got := p.stillFailing(0, pr); got != tc.want {
			t.Errorf("%s: stillFailing = %v, want %v", name, got, tc.want)
		}
	}
}

func TestProbeDue(t *testing.T) {
	now, interval := time.Now(), 5*time.Minute
	ago := func(d time.Duration) time.Time { return now.Add(-d) }

	for name, tc := range map[string]struct {
		st        instanceState
		probe     probeState
		confirmed bool
		want      bool
	}{
		"never probed": {want: true},
		"probed lately": {
			probe: probeState{last: ProbeView{At: ago(time.Minute), OK: true}}, confirmed: true},
		"idle since": {
			probe: probeState{last: ProbeView{At: ago(6 * time.Minute), OK: true}}, confirmed: true, want: true},
		"carrying traffic": {
			st:    instanceState{lastExitSample: ago(time.Minute)},
			probe: probeState{last: ProbeView{At: ago(6 * time.Minute), OK: true}}, confirmed: true},
		"traffic did not confirm the exit": {
			st:    instanceState{lastExitSample: ago(time.Second)},
			probe: probeState{last: ProbeView{At: ago(time.Minute), OK: true}}, want: true},
		"one failure is checked soon": {
			probe: probeState{last: ProbeView{At: ago(probeRetry), Failures: 1}}, confirmed: true, want: true},
		"but not at once": {
			probe: probeState{last: ProbeView{At: ago(time.Second), Failures: 1}}, confirmed: true},
		"a target that is down is not hammered": {
			probe: probeState{last: ProbeView{At: ago(time.Minute), Failures: maxFailedProbes}}},
		"nor given up on": {
			probe: probeState{last: ProbeView{At: ago(interval), Failures: maxFailedProbes}}, want: true},
		"already running": {probe: probeState{running: true}},
		"rotating":        {st: instanceState{rotating: 1}},
		"just rotated":    {st: instanceState{quietUntil: now.Add(time.Second)}},
		"being repaired":  {st: instanceState{job: &job{}}},
	} {
		tc.st.probe = &tc.probe
		if got := tc.st.probeDue(now, interval, tc.confirmed); got != tc.want {
			t.Errorf("%s: due = %v, want %v", name, got, tc.want)
		}
	}
}

func TestTheProbeLoopCoversEveryInstance(t *testing.T) {
	t.Parallel()
	p := newProbedPool(t, 3)
	go p.runProbes(t.Context())
	waitFor(t, "every exit to be confirmed", func() bool {
		for _, inst := range p.fleet.Instances() {
			if !inst.ExitConfirmed() {
				return false
			}
		}
		return len(p.Probes()) == 3
	})
	if due := p.probesDue(time.Now()); len(due) != 0 {
		t.Errorf("%d instance(s) due again at once", len(due))
	}
}

func TestExcuseKeepsWhatCallersReported(t *testing.T) {
	h, p, now := newHealth(), testPolicy(), time.Now()
	p.ProbeFirst = true
	h.markReady()

	h.recordFailure(SourceClient, KindBlocked, now, p)
	h.recordFailure(SourceTransport, KindTransport, now, p)
	if !h.recordFailure(SourceTransport, KindTransport, now, p) {
		t.Fatal("three failures in a row should call for a quarantine")
	}
	if state := h.snapshot(now, p).State; state != StateDegraded {
		t.Fatalf("state = %s, want the decision left to the probe", state)
	}

	h.excuse()
	view := h.snapshot(now, p)
	if view.FailuresInWindow != 1 || view.ConsecutiveFails != 1 || view.State != StateDegraded {
		t.Errorf("health = %+v, want the block still counted", view)
	}
	// The lifetime counters are a record of what happened, not a score.
	if view.TransportFailures != 2 {
		t.Errorf("TransportFailures = %d, want 2", view.TransportFailures)
	}
}
