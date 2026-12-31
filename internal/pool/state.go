package pool

import (
	"context"
	"errors"
	"time"
)

// instanceState is everything the pool knows about one instance beyond the
// process itself. Pool.mu guards all of it except the health record, which has a
// lock of its own because every request updates it.
//
// One record rather than a map per field, so that retiring an instance forgets
// all of it at once. Indexes are reused, and a field left behind is inherited by
// whichever instance takes the index next.
type instanceState struct {
	health *health

	// lastExitSample is when a connection last had the exit relay re-read.
	lastExitSample time.Time

	// startAttempts counts consecutive failed launches, so a second attempt can
	// wipe the state a first one preserved.
	startAttempts int

	// rotating counts the rotations in flight, so assignment can steer new callers
	// away from an instance that has no circuits right now.
	rotating int

	// quietUntil is when the instance stops being excused for failures caused by
	// its own rotation.
	quietUntil time.Time

	// exitSince is when the current exit identity began, which is what EXIT_TTL is
	// measured against.
	exitSince time.Time

	// probe is what probing has found out about the current exit identity. Never nil.
	probe *probeState

	// job is the lifecycle operation that owns the tor process, if there is one.
	job *job
}

// stateLocked returns an instance's record, creating it on first sight. Callers
// must hold p.mu.
func (p *Pool) stateLocked(instance int) *instanceState {
	st, ok := p.states[instance]
	if !ok {
		st = &instanceState{health: newHealth(), probe: &probeState{}}
		p.states[instance] = st
	}
	return st
}

// newIdentity notes that the instance goes out through a different exit from now
// on, so nothing learned about the last one applies. Callers must hold p.mu.
func (st *instanceState) newIdentity(now time.Time) {
	st.exitSince = now
	st.lastExitSample = time.Time{}
	st.probe = &probeState{}
}

// healthFor returns an instance's health record, creating it on first sight.
func (p *Pool) healthFor(instance int) *health {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.stateLocked(instance).health
}

// forgetInstance drops everything known about a retired instance.
func (p *Pool) forgetInstance(instance int) {
	p.mu.Lock()
	delete(p.states, instance)
	p.mu.Unlock()

	p.stats.Forget(instance)
}

// job is one lifecycle operation: a remediation, a relaunch or a requested
// restart. An instance has at most one, because two of them would restart tor
// underneath each other.
type job struct {
	cancel context.CancelFunc
	done   chan struct{}
	// waiting is set while the job is only sitting out a backoff, which is when it
	// can be called off without leaving tor half-started.
	waiting bool
}

// ErrSuperseded means an operator's request took the instance over from the job
// that was working on it.
var ErrSuperseded = errors.New("superseded by another operation on this instance")

// beginJob claims an instance's tor process, or reports false if another
// operation has it. The returned finish releases it and must be called.
func (p *Pool) beginJob(instance int) (ctx context.Context, j *job, finish func(), ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()

	st := p.stateLocked(instance)
	if st.job != nil {
		return nil, nil, nil, false
	}
	ctx, cancel := context.WithCancel(p.ctxLocked())
	j = &job{cancel: cancel, done: make(chan struct{})}
	st.job = j
	return ctx, j, func() {
		cancel()
		p.mu.Lock()
		// The record this job claimed, not whichever one holds the index now.
		if st.job == j {
			st.job = nil
		}
		p.mu.Unlock()
		close(j.done)
	}, true
}

// takeOver claims an instance's tor process for an operator, calling off whatever
// the pool was doing to it. A remediation can be half an hour into a backoff, and
// someone asking for a restart means now.
func (p *Pool) takeOver(instance int) (ctx context.Context, finish func()) {
	for {
		ctx, _, finish, ok := p.beginJob(instance)
		if ok {
			return ctx, finish
		}
		if running := p.runningJob(instance); running != nil {
			running.cancel()
			<-running.done
		}
	}
}

func (p *Pool) runningJob(instance int) *job {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.stateLocked(instance).job
}

// cancelJob calls off an instance's operation without waiting for it.
func (p *Pool) cancelJob(instance int) {
	if running := p.runningJob(instance); running != nil {
		running.cancel()
	}
}

// cancelBackoff calls off a remediation that is only waiting its turn, so that an
// operator's decision about the instance is not undone when the wait ends.
func (p *Pool) cancelBackoff(instance int) {
	p.mu.Lock()
	running := p.stateLocked(instance).job
	if running == nil || !running.waiting {
		p.mu.Unlock()
		return
	}
	running.cancel()
	p.mu.Unlock()
	<-running.done
}

// waitBackoff sits out a remediation's delay, reporting whether the job should
// still go ahead.
func (p *Pool) waitBackoff(ctx context.Context, j *job, delay time.Duration) bool {
	p.setWaiting(j, true)
	defer p.setWaiting(j, false)

	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
	return ctx.Err() == nil
}

func (p *Pool) setWaiting(j *job, waiting bool) {
	p.mu.Lock()
	j.waiting = waiting
	p.mu.Unlock()
}

// poolCtx returns the context every lifecycle operation runs under.
//
// It is the pool's own lifetime, never a request's. A restart, a resize or a
// NEWNYM outlives the HTTP call that asked for it: tying them to the request
// means the work is cancelled the moment the response is written, which
// silently leaves instances half-started or tor stopped and not restarted.
func (p *Pool) poolCtx() context.Context {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ctxLocked()
}

func (p *Pool) ctxLocked() context.Context {
	if p.ctx != nil {
		return p.ctx
	}
	return context.Background()
}
