package tor

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"
)

// FleetOptions configures a Fleet. It mirrors the subset of the process
// configuration that every instance shares.
type FleetOptions struct {
	Size                int
	Binary              string
	DataDir             string
	SocksPortFor        func(index int) int
	ControlPortFor      func(index int) int
	SpawnStagger        time.Duration
	MinReady            int
	ExitNodes           string
	ExcludeExitNodes    string
	StrictNodes         bool
	MaxCircuitDirtiness time.Duration
	ConfluxEnabled      bool
	ExtraTorConfig      string
}

// Fleet supervises a set of tor instances.
//
// It answers "which instances exist and are they usable", and nothing else:
// routing, sessions and health scoring live a layer up. Instances may be added
// and removed while it runs, so callers must never cache the slice returned by
// Instances.
type Fleet struct {
	opts FleetOptions
	log  *slog.Logger

	mu        sync.RWMutex
	instances map[int]*Instance
	// ordered is instances sorted by index. It is replaced, never modified, so a
	// reader keeps a consistent view without copying it.
	ordered []*Instance
	// retiring holds the indexes whose tor is still shutting down. Their ports are
	// in use until it exits, so they cannot be handed out yet.
	retiring map[int]bool
	closed   bool
}

// ErrFleetClosed means the fleet is shutting down and takes no new instances.
var ErrFleetClosed = errors.New("tor: fleet is shutting down")

// NewFleet creates an empty fleet. Call Start to bring instances up.
func NewFleet(opts FleetOptions, log *slog.Logger) *Fleet {
	return &Fleet{
		opts:      opts,
		log:       log,
		instances: make(map[int]*Instance, opts.Size),
		retiring:  make(map[int]bool),
	}
}

// Start brings up the configured number of instances and returns once MinReady
// of them have bootstrapped.
//
// It deliberately does not wait for all of them: bootstrapping is
// network-bound and largely parallel, so a pool of 10 is usable in about the
// time one instance takes. The rest join as they finish.
func (f *Fleet) Start(ctx context.Context) error {
	for n := range f.opts.Size {
		if n > 0 && f.opts.SpawnStagger > 0 {
			// Staggering keeps N simultaneous consensus fetches from
			// competing for the same CPU and sockets at boot.
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(f.opts.SpawnStagger):
			}
		}
		inst, err := f.Add(ctx)
		if err != nil {
			return err
		}
		f.log.Debug("instance spawned", "instance", inst.Index())
	}

	need := f.opts.MinReady
	if need > f.opts.Size {
		need = f.opts.Size
	}
	// Asked rather than told: an instance whose first launch failed becomes ready
	// through a restart, and that one counts too.
	ticker := time.NewTicker(readyPoll)
	defer ticker.Stop()
	for f.ReadyCount() < need {
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for %d ready instance(s): %w", need, ctx.Err())
		case <-ticker.C:
		}
	}
	return nil
}

// readyPoll is how often Start checks whether enough instances are up.
const readyPoll = 200 * time.Millisecond

// Add creates and starts one more instance, returning as soon as the process is
// launched. It bootstraps in the background; ask Ready to find out when it can
// carry traffic.
func (f *Fleet) Add(ctx context.Context) (*Instance, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil, ErrFleetClosed
	}
	index := f.freeIndexLocked()
	cfg := InstanceConfig{
		Index:               index,
		DataDirectory:       filepath.Join(f.opts.DataDir, strconv.Itoa(index)),
		SocksPort:           f.opts.SocksPortFor(index),
		ControlPort:         f.opts.ControlPortFor(index),
		ExitNodes:           f.opts.ExitNodes,
		ExcludeExitNodes:    f.opts.ExcludeExitNodes,
		StrictNodes:         f.opts.StrictNodes,
		MaxCircuitDirtiness: f.opts.MaxCircuitDirtiness,
		ConfluxEnabled:      f.opts.ConfluxEnabled,
		ExtraConfig:         f.opts.ExtraTorConfig,
	}
	inst := NewInstance(f.opts.Binary, cfg, f.log)
	// Before anyone can see it: an instance that is neither running nor starting
	// reads as one whose process died.
	inst.starting = true
	f.instances[index] = inst
	f.reorderLocked()

	// Start blocks until bootstrapped, so it runs in the background and the
	// caller learns about readiness through the channel.
	go func() {
		if err := inst.Start(ctx); err != nil {
			if ctx.Err() == nil && !inst.isClosed() {
				f.log.Error("instance failed to start", "instance", index, "error", err)
			}
			return
		}
		// The exit relay is only knowable once a circuit exists.
		if _, err := inst.RefreshExitNode(); err != nil {
			f.log.Debug("exit node not resolvable yet", "instance", index, "error", err)
		}
	}()

	return inst, nil
}

// freeIndexLocked returns the lowest index no instance currently holds. Callers
// must hold the lock.
//
// Indexes are reused rather than handed out from an ever-growing counter. Each
// one maps to a fixed pair of ports inside two blocks a fixed distance apart, so
// a counter that only goes up eventually hands an instance a SOCKS port that is
// another instance's control port — after enough resizes, a pool that had always
// been within its configured bounds.
func (f *Fleet) freeIndexLocked() int {
	for index := 0; ; index++ {
		if _, taken := f.instances[index]; !taken && !f.retiring[index] {
			return index
		}
	}
}

func (f *Fleet) reorderLocked() {
	f.ordered = slices.SortedFunc(maps.Values(f.instances), func(a, b *Instance) int {
		return cmp.Compare(a.Index(), b.Index())
	})
}

// Remove stops an instance and drops it from the fleet.
func (f *Fleet) Remove(index int) error {
	f.mu.Lock()
	inst, ok := f.instances[index]
	if ok {
		delete(f.instances, index)
		f.retiring[index] = true
		f.reorderLocked()
	}
	f.mu.Unlock()

	if !ok {
		return fmt.Errorf("no instance %d", index)
	}
	err := inst.Close()

	f.mu.Lock()
	delete(f.retiring, index)
	f.mu.Unlock()
	return err
}

// Instances returns a snapshot of the current instances, ordered by index. The
// slice is shared with every other caller and must not be modified.
func (f *Fleet) Instances() []*Instance {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.ordered
}

// Get returns one instance by index.
func (f *Fleet) Get(index int) (*Instance, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	inst, ok := f.instances[index]
	return inst, ok
}

// Size reports how many instances exist, ready or not.
func (f *Fleet) Size() int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return len(f.instances)
}

// ReadyCount reports how many instances have bootstrapped and are routable.
func (f *Fleet) ReadyCount() int {
	var n int
	for _, inst := range f.Instances() {
		if inst.Ready() {
			n++
		}
	}
	return n
}

// Stop shuts every instance down for good. Instances stop in parallel because
// each one waits out its own SIGTERM grace period.
func (f *Fleet) Stop() error {
	f.mu.Lock()
	f.closed = true
	instances := f.ordered
	f.instances = make(map[int]*Instance)
	f.ordered = nil
	f.mu.Unlock()

	var (
		wg   sync.WaitGroup
		errs = make([]error, len(instances))
	)
	for n, inst := range instances {
		wg.Go(func() { errs[n] = inst.Close() })
	}
	wg.Wait()

	return errors.Join(errs...)
}
