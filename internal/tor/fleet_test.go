package tor

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
)

func TestFreeIndexReusesRetiredSlots(t *testing.T) {
	// Every index maps to a fixed pair of ports drawn from two blocks a fixed
	// distance apart. Handing them out from an ever-growing counter eventually
	// gives an instance a SOCKS port that is another instance's control port, in
	// a pool that never exceeded its configured size — it just resized a lot.
	f := NewFleet(FleetOptions{}, slog.New(slog.NewTextHandler(io.Discard, nil)))

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, index := range []int{0, 1, 2} {
		f.instances[index] = NewInstance("tor", InstanceConfig{Index: index}, log)
	}
	if got := f.freeIndexLocked(); got != 3 {
		t.Errorf("free index = %d, want 3", got)
	}

	delete(f.instances, 1)
	if got := f.freeIndexLocked(); got != 1 {
		t.Errorf("free index = %d, want the retired slot 1 back", got)
	}
}

func TestOnChangeFollowsAnIndexThroughItsInstances(t *testing.T) {
	// What follows an instance is keyed by its index, and indexes are reused. An
	// index free to be handed out while its last owner is still being cleaned up
	// would have the successor's port closed as the predecessor's.
	f := NewFleet(FleetOptions{
		Binary: "no-such-tor", DataDir: t.TempDir(),
		SocksPortFor: func(int) int { return 0 }, ControlPortFor: func(int) int { return 0 },
	}, slog.New(slog.DiscardHandler))

	var seen []string
	record := func(what string, index int) {
		seen = append(seen, fmt.Sprint(what, " ", index))
		if _, listed := f.Get(index); listed {
			t.Errorf("%s %d: the instance is already visible", what, index)
		}
		f.mu.RLock()
		defer f.mu.RUnlock()
		if next := f.freeIndexLocked(); next == index {
			t.Errorf("%s %d: the index could be handed out again", what, index)
		}
	}
	f.OnChange(
		func(_ context.Context, index int) { record("add", index) },
		func(index int) { record("remove", index) },
	)

	for range 2 {
		inst, err := f.Add(t.Context())
		if err != nil {
			t.Fatalf("add: %v", err)
		}
		if err := f.Remove(inst.Index()); err != nil {
			t.Fatalf("remove: %v", err)
		}
	}
	if got, want := strings.Join(seen, ", "), "add 0, remove 0, add 0, remove 0"; got != want {
		t.Errorf("saw %q, want %q", got, want)
	}
}
