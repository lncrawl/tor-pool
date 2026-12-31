package pool

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/lncrawl/tor-pool/internal/tor"
)

const (
	// probeTick is how often the pool looks for an instance that is due a probe.
	// Nothing is sent on a tick that finds none, so it can be much finer than any
	// PROBE_INTERVAL: an instance back from a rotation is probed on the next one.
	probeTick = 5 * time.Second

	// probeTimeout bounds one probe. An idle tor has no circuit to spare, so this
	// has to cover building one.
	probeTimeout = 20 * time.Second

	// probeRetry is how soon an instance is probed again when the last probe did
	// not settle the matter.
	probeRetry = 30 * time.Second

	// maxFailedProbes is how many probes in a row have to fail before an instance
	// is judged by them. One can be lost to a slow circuit.
	maxFailedProbes = 2

	// maxWitnesses is how many other instances are asked whether PROBE_TARGET is up.
	maxWitnesses = 2

	// probeParallel bounds the probes in flight. A pool bootstraps together, so its
	// instances fall due together.
	probeParallel = 8
)

// ProbeView is the outcome of the latest probe of an instance.
type ProbeView struct {
	At time.Time `json:"at"`
	OK bool      `json:"ok"`
	// LatencyMS is the time to connect through tor, or 0 when the probe failed.
	LatencyMS float64 `json:"latency_ms"`
	// Failures counts the failed probes since something last got through.
	Failures int    `json:"consecutive_failures"`
	Error    string `json:"error,omitempty"`
}

// probeState is what probing knows about one exit identity.
//
// A new identity gets a new record instead of a reset one. A probe still running
// through the old exit then reports to a record nobody reads, which is where a
// verdict on a discarded exit belongs.
type probeState struct {
	last    ProbeView
	running bool
	// suspicion is why the instance was about to be quarantined when a probe was
	// asked for instead. Empty when nothing hangs on the next result.
	suspicion string
}

// runProbes probes each instance that has carried nothing for PROBE_INTERVAL.
//
// An idle tor holds no confirmed exit, and a dead one looks the same as a healthy
// one, so without this both are found out by a caller's request.
func (p *Pool) runProbes(ctx context.Context) {
	ticker := time.NewTicker(probeTick)
	defer ticker.Stop()

	slots := make(chan struct{}, probeParallel)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		for _, inst := range p.probesDue(time.Now()) {
			select {
			case <-ctx.Done():
				return
			case slots <- struct{}{}:
			}
			go func() {
				defer func() { <-slots }()
				p.probe(ctx, inst)
			}()
		}
	}
}

// probesDue lists the instances to probe now.
func (p *Pool) probesDue(now time.Time) []*tor.Instance {
	var due []*tor.Instance
	for _, inst := range p.readyInstances() {
		confirmed := inst.ExitConfirmed()
		p.mu.Lock()
		if p.stateLocked(inst.Index()).probeDue(now, p.cfg.ProbeInterval, confirmed) {
			due = append(due, inst)
		}
		p.mu.Unlock()
	}
	return due
}

// probeDue reports whether a probe would learn something. Traffic answers the same
// questions for free, so an instance that is carrying some is left alone.
func (st *instanceState) probeDue(now time.Time, interval time.Duration, confirmed bool) bool {
	pr := st.probe
	if pr.running || st.job != nil || st.rotating > 0 || now.Before(st.quietUntil) {
		return false
	}
	// Once enough probes have failed the instance has been judged. If it is still
	// here, PROBE_TARGET is what is down, and there is no hurry to ask again.
	settled := confirmed && pr.last.Failures == 0 || pr.last.Failures >= maxFailedProbes
	if !settled {
		return now.Sub(pr.last.At) >= min(probeRetry, interval)
	}
	seen := pr.last.At
	if st.lastExitSample.After(seen) {
		seen = st.lastExitSample
	}
	return now.Sub(seen) >= interval
}

// probesFirst reports whether an instance that has failed enough is probed before
// it is quarantined.
//
// Only for failures to connect. A dial that failed is as likely the destination as
// the exit, and a caller working through a list of dead hosts could empty the pool.
// A captcha or a 403 did come back through the exit, so a probe adds nothing.
func (p healthPolicy) probesFirst(kind FailureKind) bool {
	return p.ProbeFirst && kind == KindTransport
}

// suspect has a probe decide whether an instance is quarantined. The answer comes
// later, because the failure that led here was recorded on a request path.
func (p *Pool) suspect(instance int, detail string) {
	inst, ok := p.fleet.Get(instance)
	if !ok || !inst.Ready() {
		// Retired, or its process is down and the supervisor has it.
		return
	}
	p.mu.Lock()
	pr := p.stateLocked(instance).probe
	raised := pr.suspicion == ""
	pr.suspicion = detail
	p.mu.Unlock()

	// Every failure while the probe runs lands here too. The first one is enough,
	// and a probe that was already running picks the suspicion up when it ends.
	if !raised {
		return
	}
	p.log.Info("instance keeps failing to connect, probing it before quarantine",
		"instance", instance, "reason", detail)
	go p.probe(p.poolCtx(), inst)
}

// probe sends one connection through an instance and acts on the result.
//
// It is neither a session nor a request. As a session it would hold up EXIT_TTL,
// as a success it would end a probation no caller has tested, and as a failure it
// would count PROBE_TARGET being down against every instance at once.
func (p *Pool) probe(ctx context.Context, inst *tor.Instance) {
	pr, ok := p.beginProbe(inst)
	if !ok {
		return
	}
	latency, err := p.reach(ctx, inst)
	view, suspicion, ok := p.endProbe(inst, pr, latency, err)
	if !ok || ctx.Err() != nil {
		return
	}

	instance := inst.Index()
	log := p.log.With("instance", instance)
	switch {
	case err == nil && suspicion != "":
		// Not an event. A caller can cause these as fast as it can name dead hosts,
		// and the audit log is a bounded ring.
		p.healthFor(instance).excuse()
		log.Info("the probe got through, so the failures are not held against the instance",
			"latency", latency, "reason", suspicion)

	case err == nil:
		log.Debug("probe got through", "latency", latency)

	case suspicion != "":
		p.condemn(instance, "quarantined after repeated failures", suspicion+", and a probe failed: "+view.Error)

	default:
		log.Info("probe failed", "failures", view.Failures, "error", err)
		if view.Failures >= maxFailedProbes && p.targetAnswers(ctx, instance) && p.stillFailing(instance, pr) {
			p.condemn(instance, "quarantined after failed probes", view.Error)
		}
	}
}

// beginProbe marks an instance as being probed, or reports false if it already is.
func (p *Pool) beginProbe(inst *tor.Instance) (*probeState, bool) {
	if !inst.Ready() {
		return nil, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	pr := p.stateLocked(inst.Index()).probe
	if pr.running {
		return nil, false
	}
	pr.running = true
	return pr, true
}

// endProbe records a result and takes the suspicion that was waiting for it. It
// reports false when the result says nothing about the instance any more: it was
// rotated, restarted or retired while the probe ran.
func (p *Pool) endProbe(
	inst *tor.Instance, pr *probeState, latency time.Duration, err error,
) (view ProbeView, suspicion string, ok bool) {
	ready := inst.Ready()

	p.mu.Lock()
	defer p.mu.Unlock()
	suspicion, pr.suspicion, pr.running = pr.suspicion, "", false

	st := p.states[inst.Index()]
	if !ready || st == nil || st.probe != pr || st.rotating > 0 || st.job != nil {
		return ProbeView{}, "", false
	}
	view = ProbeView{At: time.Now(), OK: err == nil}
	if err != nil {
		view.Failures = pr.last.Failures + 1
		view.Error = err.Error()
	} else {
		view.LatencyMS = float64(latency) / float64(time.Millisecond)
	}
	pr.last = view
	return view, suspicion, true
}

// reach connects to PROBE_TARGET through an instance and reports how long that
// took. Nothing is sent: a connection the exit opened is all the proof there is.
func (p *Pool) reach(ctx context.Context, inst *tor.Instance) (time.Duration, error) {
	host, port, err := p.cfg.ProbeAddress()
	if err != nil {
		return 0, err
	}
	dialCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()

	start := time.Now()
	conn, err := tor.DialThrough(dialCtx, inst.Config().SocksAddr(), host, port)
	if err != nil {
		return 0, err
	}
	latency := time.Since(start)
	defer func() { _ = conn.Close() }()

	// While the connection is open: tor only names the exit it is using for as long
	// as something is using it.
	p.confirmExit(ctx, inst)
	return latency, nil
}

// confirmExit reads the exit relay a live connection is leaving through, trying a
// few times because the control connection may be busy.
func (p *Pool) confirmExit(ctx context.Context, inst *tor.Instance) {
	const attempts, pause = 4, 250 * time.Millisecond
	for range attempts {
		_, err := inst.TryRefreshExitNode()
		if err == nil && inst.ExitConfirmed() {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
	}
	p.log.Debug("probe could not confirm the exit", "instance", inst.Index())
}

// targetAnswers reports whether PROBE_TARGET can be reached through some other
// instance. Without that, a failed probe says as much about the target, or about
// this host's own network, as about the instance.
func (p *Pool) targetAnswers(ctx context.Context, except int) bool {
	witnesses := p.witnesses(except)
	for _, inst := range witnesses {
		if _, err := p.reach(ctx, inst); err == nil {
			return true
		}
	}
	p.log.Warn("no other instance reached the probe target either, so the instance is not blamed",
		"instance", except, "target", p.cfg.ProbeTarget, "asked", len(witnesses))
	return false
}

// stillFailing reports whether the failed probes on a record still stand. Asking the
// witnesses takes a while, and meanwhile the instance may have been given a new exit
// or a caller may have got through the one it has.
func (p *Pool) stillFailing(instance int, pr *probeState) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	st := p.states[instance]
	return st != nil && st.probe == pr && st.rotating == 0 && st.job == nil &&
		pr.last.Failures >= maxFailedProbes
}

// witnesses picks the instances to check PROBE_TARGET through, those that last
// reached it first. In any other order a few dead instances could be each other's
// witnesses, and none of them would ever be blamed.
func (p *Pool) witnesses(except int) []*tor.Instance {
	var others []*tor.Instance
	for _, inst := range p.preferSettled(p.readyInstances()) {
		if inst.Index() != except {
			others = append(others, inst)
		}
	}
	probes := p.Probes()
	slices.SortStableFunc(others, func(a, b *tor.Instance) int {
		return cmp.Compare(probes[a.Index()].Failures, probes[b.Index()].Failures)
	})
	return others[:min(len(others), maxWitnesses)]
}

// condemn quarantines an instance on the strength of a probe, unless something
// else took it out of service in the meantime.
func (p *Pool) condemn(instance int, message, detail string) {
	if p.healthFor(instance).condemn(time.Now()) {
		p.takeOutOfService(instance, message, detail)
	}
}

// Probes returns the latest probe of every instance that has had one since it got
// its current exit.
func (p *Pool) Probes() map[int]ProbeView {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make(map[int]ProbeView, len(p.states))
	for index, st := range p.states {
		if !st.probe.last.At.IsZero() {
			out[index] = st.probe.last
		}
	}
	return out
}
