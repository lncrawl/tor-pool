// Package atomicfile replaces a file so that a reader, or the next boot after a
// crash, finds either the old contents or the new ones and never a part of them.
package atomicfile

import (
	"fmt"
	"os"
	"path/filepath"
)

// Write replaces path with b, or leaves the previous contents untouched.
//
// The directory fsync at the end is the step that is easy to skip and expensive
// to omit: without it a power loss can lose the rename itself, leaving the old
// file in place with the new one orphaned.
func Write(path string, b []byte) error {
	dir := filepath.Dir(path)

	// CreateTemp makes the file 0600, and it lands in the same directory so the
	// rename cannot cross a filesystem boundary.
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+"-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	name := tmp.Name()
	// A no-op once the rename succeeds.
	defer func() { _ = os.Remove(name) }()

	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write %s: %w", name, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync %s: %w", name, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close %s: %w", name, err)
	}
	if err := os.Rename(name, path); err != nil {
		return fmt.Errorf("rename %s: %w", name, err)
	}

	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open %s: %w", dir, err)
	}
	defer func() { _ = d.Close() }()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("sync %s: %w", dir, err)
	}
	return nil
}
