package pool

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/lncrawl/tor-pool/internal/stats"
	"github.com/lncrawl/tor-pool/internal/tor"
)

// RecordFailure scores a failure against an instance and starts remediation if
// it has now failed enough.
//
// Both signals land here so one ladder governs them: an instance blocked at the
// HTTP level and an instance whose TCP connections reset are equally unusable,
// and mixing the two counts is deliberate. What is *not* mixed is the kind — a
// captcha and a rate limit are both failures and say opposite things about the
// exit, so the weighing happens in health.recordFailure.
//
// Failures inside an instance's own rotation window are not scored at all. A
// rotation deliberately destroys the circuits in-flight requests were using, so
// those requests fail because of the rotation, not because of the instance —
// blaming it turned every few rotations into a quarantine, whose remediation
// rotated it again.
//
// Failures to connect do not decide on their own while probing is on. The
// destination may be what is broken, so a probe settles it: see suspect.
func (p *Pool) RecordFailure(instance int, source FailureSource, kind FailureKind, reason string) {
	p.recordFailure(instance, source, kind, "", reason)
}

// recordFailure is RecordFailure for a report that may name the site it is about.
func (p *Pool) recordFailure(instance int, source FailureSource, kind FailureKind, site, reason string) {
	now := time.Now()
	if p.rotationWindow(instance, now) {
		p.log.Debug("failure during rotation is not scored",
			"instance", instance, "source", source, "kind", kind, "reason", reason)
		return
	}

	policy := p.policy()
	var enough bool
	if exit := p.refusedExit(instance, kind, site); exit != "" {
		enough = p.recordRefusal(instance, source, kind, site, exit, now)
	} else {
		enough = p.healthFor(instance).recordFailure(source, kind, now, policy)
	}
	if !enough {
		return
	}
	detail := failureDetail(source, kind, site, reason)
	if policy.probesFirst(kind) {
		p.suspect(instance, detail)
		return
	}
	p.takeOutOfService(instance, "quarantined after repeated failures", detail)
}

// takeOutOfService moves the sessions off an instance that has just been
// quarantined and sets about repairing it.
func (p *Pool) takeOutOfService(instance int, message, detail string) {
	p.log.Warn("instance quarantined", "instance", instance, "reason", detail)
	p.events.Instance(stats.EventQuarantine, instance, message, detail)

	// Sessions are unpinned now rather than when they next ask, so a caller
	// never gets handed an instance already known to be bad.
	if moved := p.sessions.unpinInstance(instance); moved > 0 {
		p.log.Info("sessions moved off quarantined instance",
			"instance", instance, "sessions", moved)
	}

	p.startRemediation(instance)
}

// failureDetail renders a failure for the audit log.
//
// The reason is free text a caller chose, so it may be empty and it may say
// nothing the kind does not already say.
func failureDetail(source FailureSource, kind FailureKind, site, reason string) string {
	detail := string(source) + " " + string(kind)
	if site != "" {
		detail += " on " + site
	}
	if reason != "" && reason != string(kind) {
		detail += ": " + reason
	}
	return detail
}

// RecordSuccess decays an instance's failure score.
func (p *Pool) RecordSuccess(instance int) {
	h := p.healthFor(instance)
	h.recordSuccess(time.Now(), p.cfg.FailureWindow)
	// Surviving a request is what earns a probationary instance its place back.
	h.clearProbation()
}

// startRemediation launches the ladder for an instance, unless something is
// already working on it.
func (p *Pool) startRemediation(instance int) {
	ctx, j, finish, ok := p.beginJob(instance)
	if !ok {
		return
	}
	go func() {
		defer finish()
		p.remediate(ctx, j, instance)
	}()
}

// remediate climbs the ladder until a rung works, then returns the instance to
// service on probation.
//
// It does not stop at a rung that fails. A quarantined instance takes no traffic,
// so it reports no failures, and nothing else would ever come back for it: the
// pool would run one short from then on, with a healthy-looking process.
func (p *Pool) remediate(ctx context.Context, j *job, instance int) {
	inst, ok := p.fleet.Get(instance)
	if !ok {
		return
	}

	h := p.healthFor(instance)
	log := p.log.With("instance", instance)
	for {
		rung, delay := h.nextRung(time.Now(), p.policy())
		p.events.Instance(stats.EventRemediation, instance,
			"remediating with "+rung.String(), "")
		if delay > 0 {
			log.Warn("instance keeps failing, backing off", "rung", rung.String(), "delay", delay)
			if !p.waitBackoff(ctx, j, delay) {
				return
			}
		}

		err := p.applyRung(ctx, inst, rung)
		if ctx.Err() != nil || errors.Is(err, tor.ErrInstanceClosed) {
			return
		}
		if err == nil {
			h.remediated(time.Now())
			log.Info("instance back in service on probation", "rung", rung.String())
			p.events.Instance(stats.EventRemediation, instance,
				"back in service on probation after "+rung.String(), "")
			return
		}
		log.Error("remediation failed, escalating", "rung", rung.String(), "error", err)
		if !p.waitBackoff(ctx, j, failedRungPause) {
			return
		}
	}
}

// failedRungPause separates one rung failing from the next one starting. The
// ladder's own backoff only begins at its last rung and may be configured to
// nothing, and a rung can fail instantly.
const failedRungPause = time.Second

// applyRung does what one step of the ladder calls for.
func (p *Pool) applyRung(ctx context.Context, inst *tor.Instance, rung Rung) error {
	log := p.log.With("instance", inst.Index(), "rung", rung.String())

	// Both kinds of rung destroy the circuits any in-flight request is using, so
	// the instance spends it inside a rotation window and is not blamed for the
	// failures that follow from it.
	p.beginRotation(inst.Index())
	defer p.endRotation(inst.Index())

	if rung == RungNewnym {
		// Cheap and enough when only the exit IP was blocked. Waits out tor's
		// cooldown internally.
		log.Info("requesting a new circuit")
		return p.finishRotation(ctx, inst)
	}

	// A wipe discards guards and cached consensus, which is the difference
	// between a new exit and a genuinely new identity.
	log.Warn("restarting tor with wiped state")
	if err := p.relaunch(ctx, inst, true); err != nil {
		return err
	}
	// The exit relay is stale after a restart, and tor needs a moment to build the
	// circuit that replaces it.
	p.settleExit(ctx, inst)
	return nil
}

// errBootstrapStalled means a relaunch was abandoned because tor stopped making
// progress.
var errBootstrapStalled = errors.New("bootstrap stalled")

// stallCheckInterval is how often a relaunch is checked for progress.
const stallCheckInterval = time.Second

// relaunch restarts an instance, giving up if its bootstrap stalls.
//
// Whoever restarts an instance has to watch it: the supervisor leaves one alone
// while an operation owns it, so a relaunch that stalled used to hold its
// instance, waiting, for good.
func (p *Pool) relaunch(ctx context.Context, inst *tor.Instance, wipe bool) error {
	began := time.Now()
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)

	go func() {
		ticker := time.NewTicker(stallCheckInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				// Until this launch begins, the progress on record is the last one's.
				if _, since := inst.BootstrapProgress(); since.After(began) && p.bootstrapStalled(inst, now) {
					cancel(errBootstrapStalled)
					return
				}
			}
		}
	}()

	err := inst.Restart(ctx, wipe)
	if err != nil && errors.Is(context.Cause(ctx), errBootstrapStalled) {
		pct, _ := inst.BootstrapProgress()
		return fmt.Errorf("%w at %d%%", errBootstrapStalled, pct)
	}
	return err
}

// superviseProcesses recovers the two ways an instance drops out of the pool
// without anything else noticing.
//
// A crashed or OOM-killed tor is reaped and then simply sits there, unroutable,
// silently shrinking the pool. A tor that stalls part-way through bootstrap is
// worse: the process is alive, so nothing looks wrong, and it never becomes ready.
// The failure ladder catches neither, because an instance that takes no traffic
// records no failures.
func (p *Pool) superviseProcesses() {
	now := time.Now()
	for _, inst := range p.fleet.Instances() {
		var reason string
		var stalled bool
		switch {
		case inst.Running() && inst.Ready():
			continue
		case !inst.Running() && !inst.Starting():
			reason = "tor process died"
		case p.bootstrapStalled(inst, now):
			pct, _ := inst.BootstrapProgress()
			reason = fmt.Sprintf("bootstrap stalled at %d%%", pct)
			stalled = true
		case inst.Running() && !inst.Starting():
			// A launch that was given up on. The process lives, but nothing is left
			// waiting for it to become ready.
			reason = "bootstrap was abandoned"
		default:
			// Starting normally, or already being restarted.
			continue
		}

		p.restartUnhealthy(inst, reason, stalled)
	}
}

// bootstrapStalled reports whether an instance has stopped making progress
// towards being usable.
func (p *Pool) bootstrapStalled(inst *tor.Instance, now time.Time) bool {
	timeout := p.cfg.BootstrapStallTimeout
	if timeout <= 0 {
		return false
	}
	pct, since := inst.BootstrapProgress()
	if pct >= 100 || since.IsZero() {
		return false
	}
	return now.Sub(since) > timeout
}

// restartUnhealthy relaunches an instance in the background, wiping its state if
// its bootstrap stalled or if keeping it has already been tried.
func (p *Pool) restartUnhealthy(inst *tor.Instance, reason string, stalled bool) {
	index := inst.Index()

	ctx, _, finish, ok := p.beginJob(index)
	if !ok {
		// A restart is already under way; the process is down on purpose.
		return
	}
	p.mu.Lock()
	st := p.stateLocked(index)
	st.startAttempts++
	attempt := st.startAttempts
	p.mu.Unlock()

	// The first attempt keeps the state directory of a process that died: it was
	// not judged bad, so its guards and cached consensus are still worth reusing
	// for a faster restart. A bootstrap that stalled has already tried them, and
	// they are the most likely thing wrong with it. Keeping them once more took
	// longer than a healthcheck waits, so the container was restarted before the
	// wipe, and the pool stayed down for good.
	wipe := stalled || attempt > 1

	p.log.Warn("restarting instance", "instance", index, "reason", reason,
		"attempt", attempt, "wiped", wipe)
	p.events.Instance(stats.EventInstance, index, reason+", restarting", detailForWipe(wipe))
	p.healthFor(index).markStarting()
	p.sessions.unpinInstance(index)

	go func() {
		defer finish()

		if err := p.relaunch(ctx, inst, wipe); err != nil {
			if ctx.Err() == nil && !errors.Is(err, tor.ErrInstanceClosed) {
				p.log.Error("restart failed", "instance", index, "error", err)
			}
			return
		}

		p.mu.Lock()
		st.startAttempts = 0
		p.mu.Unlock()

		p.resetExitAge(index)
		p.healthFor(index).release()
		p.log.Info("instance restarted", "instance", index, "reason", reason)
	}()
}

func detailForWipe(wipe bool) string {
	if wipe {
		return "state wiped"
	}
	return "state kept"
}

// QuarantineInstance takes an instance out of rotation on request.
func (p *Pool) QuarantineInstance(instance int) bool {
	if _, ok := p.fleet.Get(instance); !ok {
		return false
	}
	p.cancelBackoff(instance)
	p.healthFor(instance).quarantine(time.Now())
	moved := p.sessions.unpinInstance(instance)
	p.log.Info("instance quarantined by request", "instance", instance, "sessions_moved", moved)
	p.events.Instance(stats.EventQuarantine, instance, "quarantined by request", "")
	return true
}

// ReleaseInstance clears a quarantine and its accumulated failures.
func (p *Pool) ReleaseInstance(instance int) bool {
	if _, ok := p.fleet.Get(instance); !ok {
		return false
	}
	p.cancelBackoff(instance)
	p.healthFor(instance).release()
	p.log.Info("instance released", "instance", instance)
	p.events.Instance(stats.EventQuarantine, instance, "released back into rotation", "")
	return true
}

// RotateInstance asks an instance for a fresh circuit and waits for it.
//
// Takes no context: NEWNYM waits out tor's cooldown, which can outlast the
// request that asked for it. Callers on a request path want StartRotateInstance.
func (p *Pool) RotateInstance(instance int) error {
	inst, err := p.quiesceForRotation(instance)
	if err != nil {
		if errors.Is(err, errRotationInProgress) {
			return nil
		}
		return err
	}
	defer p.endRotation(instance)
	return p.finishRotation(p.poolCtx(), inst)
}

// StartRotateInstance takes an instance out of service for rotation and returns
// as soon as it has, finishing in the background.
//
// The part callers care about is immediate: the instance stops taking new
// sessions and its current ones move away. What is left is tor's NEWNYM cooldown
// — up to ten seconds it will not shorten and cannot be asked about — and there
// is nothing to be gained by holding an HTTP request open for it.
func (p *Pool) StartRotateInstance(instance int) error {
	inst, err := p.quiesceForRotation(instance)
	if err != nil {
		if errors.Is(err, errRotationInProgress) {
			// Someone is already doing exactly this. Reporting success is honest:
			// the instance is rotating.
			return nil
		}
		return err
	}

	go func() {
		defer p.endRotation(instance)
		if err := p.finishRotation(p.poolCtx(), inst); err != nil &&
			!errors.Is(err, context.Canceled) {
			p.log.Warn("rotation failed", "instance", instance, "error", err)
		}
	}()
	return nil
}

// errRotationInProgress means another rotation already owns this instance.
var errRotationInProgress = errors.New("rotation already in progress")

// quiesceForRotation marks an instance as rotating and moves its sessions off.
//
// Order matters. The mark goes up first so nothing new is pinned here while the
// circuits are gone, then the sitting sessions are moved off, and only then does
// the instance lose its circuits. Rotating first would fail the requests that
// arrive in between.
func (p *Pool) quiesceForRotation(instance int) (*tor.Instance, error) {
	inst, ok := p.fleet.Get(instance)
	if !ok {
		return nil, ErrNoSuchInstance
	}
	if !inst.Ready() {
		// Signalling a tor that has no circuits changes nothing and still spends
		// the cooldown, so the rotation asked for once it is ready would be
		// coalesced away.
		return nil, ErrInstanceNotReady
	}
	if !p.beginRotationExclusive(instance) {
		return nil, errRotationInProgress
	}

	if p.cfg.DrainOnRotate {
		if moved := p.divertSessions(instance); moved > 0 {
			p.log.Info("sessions diverted off rotating instance",
				"instance", instance, "sessions_moved", moved)
		}
	}
	return inst, nil
}

// finishRotation does the slow half: retire the circuits and settle on the exit
// that replaces them.
func (p *Pool) finishRotation(ctx context.Context, inst *tor.Instance) error {
	previousExit := inst.ExitNode().Fingerprint
	if p.cfg.PinExitRelay {
		// Tor cannot choose a new exit while it is pinned to the old one, and
		// keeping it out of the running is what stops a rotation from handing
		// back the relay the caller just declared burnt.
		if err := inst.UnpinExit(ctx, previousExit); err != nil {
			return fmt.Errorf("releasing the exit pin: %w", err)
		}
	}
	if err := inst.Newnym(ctx); err != nil {
		return err
	}
	p.settleExit(ctx, inst)
	return nil
}

// settleExit waits for the circuit that replaces the retired one and, when
// pinning is on, locks the instance to its exit.
func (p *Pool) settleExit(ctx context.Context, inst *tor.Instance) {
	node, err := inst.AwaitExitNode(ctx, exitSettleTimeout)
	if err != nil {
		p.log.Debug("exit node not resolvable yet after rotate",
			"instance", inst.Index(), "error", err)
		return
	}
	if !p.cfg.PinExitRelay || node.Fingerprint == "" {
		return
	}
	if err := inst.PinExit(ctx, node.Fingerprint); err != nil {
		p.log.Warn("pinning the exit relay failed",
			"instance", inst.Index(), "error", err)
	}
}

// RestartInstance restarts an instance's tor process, optionally wiping its
// state for a completely new identity.
func (p *Pool) RestartInstance(instance int, wipe bool) error {
	inst, ok := p.fleet.Get(instance)
	if !ok {
		return ErrNoSuchInstance
	}

	ctx, finish := p.takeOver(instance)
	defer finish()

	h := p.healthFor(instance)
	h.markStarting()
	p.sessions.unpinInstance(instance)

	if err := p.relaunch(ctx, inst, wipe); err != nil {
		switch {
		case errors.Is(err, tor.ErrInstanceClosed):
			return ErrNoSuchInstance
		case ctx.Err() != nil && p.poolCtx().Err() == nil:
			return ErrSuperseded
		}
		return err
	}
	p.resetExitAge(instance)
	h.release()
	p.log.Info("instance restarted", "instance", instance, "wiped", wipe)
	p.events.Instance(stats.EventRestart, instance, "restarted by request", detailForWipe(wipe))
	return nil
}

// RotateAll asks every instance for a new circuit, one at a time, and returns
// straight away.
//
// Serial rather than concurrent. Rotating the whole pool at once left every
// instance without circuits for the same second or two, so there was nothing to
// route to and requests failed — the opposite of what a pool is for. One at a
// time the rest keep serving throughout; the sweep takes roughly tor's NEWNYM
// cooldown per instance.
//
// It reports how many instances the sweep will cover, and whether one was
// already running — in which case nothing new is started.
func (p *Pool) RotateAll() (queued int, alreadyRunning bool) {
	instances := p.fleet.Instances()

	if !p.beginSweep() {
		return 0, true
	}
	ctx := p.poolCtx()
	go func() {
		defer p.endSweep()

		for _, inst := range instances {
			if ctx.Err() != nil {
				return
			}
			index := inst.Index()
			switch err := p.RotateInstance(index); {
			case err == nil,
				errors.Is(err, context.Canceled),
				// Retired mid-sweep, or not bootstrapped yet: neither is worth
				// reporting as a failed rotation.
				errors.Is(err, ErrNoSuchInstance),
				errors.Is(err, ErrInstanceNotReady):
			default:
				p.log.Warn("rotate failed", "instance", index, "error", err)
			}
		}
		p.log.Info("pool-wide rotation finished", "instances", len(instances))
	}()
	return len(instances), false
}

// beginSweep claims the pool for a pool-wide action, unless one already has it.
func (p *Pool) beginSweep() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.sweeping {
		return false
	}
	p.sweeping = true
	return true
}

func (p *Pool) endSweep() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sweeping = false
}

// RestartAll restarts every instance and returns straight away, with the same
// answer as RotateAll.
//
// Instances that take no traffic go first and together, as nobody is waiting for
// them and a pool that is down should not recover one bootstrap at a time. The
// others follow one by one, so that the pool keeps serving.
func (p *Pool) RestartAll(wipe bool) (queued int, alreadyRunning bool) {
	if !p.beginSweep() {
		return 0, true
	}
	now := time.Now()
	var down, serving []int
	for _, inst := range p.fleet.Instances() {
		if routable, _ := p.condition(inst, now); routable {
			serving = append(serving, inst.Index())
		} else {
			down = append(down, inst.Index())
		}
	}

	go func() {
		defer p.endSweep()
		p.restartTogether(down, wipe)
		for _, index := range serving {
			if p.poolCtx().Err() != nil {
				return
			}
			if err := p.restartInSweep(index, wipe); err != nil {
				// What stopped this one would stop the next, and those still serve.
				p.log.Warn("pool-wide restart stopped, the other instances keep serving",
					"instance", index, "error", err)
				return
			}
		}
		p.log.Info("pool-wide restart finished", "instances", len(down)+len(serving))
	}()
	return len(down) + len(serving), false
}

// restartTogether restarts instances at once, staggered like at boot, and waits
// for all of them.
func (p *Pool) restartTogether(instances []int, wipe bool) {
	ctx := p.poolCtx()
	var wg sync.WaitGroup
	defer wg.Wait()
	for n, index := range instances {
		if n > 0 && p.cfg.SpawnStagger > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(p.cfg.SpawnStagger):
			}
		}
		wg.Go(func() {
			if err := p.restartInSweep(index, wipe); err != nil && ctx.Err() == nil {
				p.log.Warn("restart failed", "instance", index, "error", err)
			}
		})
	}
}

// restartInSweep is RestartInstance for a sweep, which an instance that was retired
// or taken over by an operator meanwhile does not fail.
func (p *Pool) restartInSweep(instance int, wipe bool) error {
	err := p.RestartInstance(instance, wipe)
	if errors.Is(err, ErrNoSuchInstance) || errors.Is(err, ErrSuperseded) {
		return nil
	}
	return err
}

// Resize grows or shrinks the pool at runtime.
//
// Shrinking retires the highest-numbered instances and unpins their sessions, so
// callers move rather than fail.
func (p *Pool) Resize(size int) error {
	// The same bounds boot validation applies. A size the port layout cannot
	// accommodate is not a big pool, it is thousands of tor processes that all
	// fail to bind — asking for one used to take the whole pool down.
	if err := p.cfg.ValidatePoolSize(size); err != nil {
		return err
	}

	p.resizing.Lock()
	defer p.resizing.Unlock()

	// New instances take tens of seconds to bootstrap, far longer than the
	// request that asked for them.
	ctx := p.poolCtx()
	current := p.fleet.Size()
	switch {
	case size > current:
		for n := range size - current {
			if n > 0 && p.cfg.SpawnStagger > 0 {
				// The same reason boot staggers: N simultaneous consensus
				// fetches compete for the same CPU and sockets, and the ones
				// that lose stall part-way through bootstrap.
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(p.cfg.SpawnStagger):
				}
			}
			if _, err := p.fleet.Add(ctx); err != nil {
				return err
			}
		}
		p.log.Info("pool grown", "from", current, "to", size)
		p.events.Add(stats.Event{Type: stats.EventResize,
			Message: fmt.Sprintf("pool grown from %d to %d", current, size)})

	case size < current:
		if err := p.retire(p.fleet.Instances()[size:]); err != nil {
			return err
		}
		p.log.Info("pool shrunk", "from", current, "to", size)
		p.events.Add(stats.Event{Type: stats.EventResize,
			Message: fmt.Sprintf("pool shrunk from %d to %d", current, size)})
	}
	return nil
}

// retire removes instances from the pool, all at once because each waits for its
// tor to shut down cleanly.
func (p *Pool) retire(instances []*tor.Instance) error {
	var (
		wg   sync.WaitGroup
		errs = make([]error, len(instances))
	)
	for n, inst := range instances {
		wg.Go(func() {
			index := inst.Index()
			p.cancelJob(index)
			errs[n] = p.fleet.Remove(index)
			// Last: until the fleet lets go of it, a request can still be routed
			// there and pin a session to it.
			p.sessions.unpinInstance(index)
			p.forgetInstance(index)
		})
	}
	wg.Wait()
	return errors.Join(errs...)
}
