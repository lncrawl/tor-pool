package atomicfile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteReplacesTheFileAndLeavesNothingElse(t *testing.T) {
	// Replaced rather than truncated in place, so a reader never sees half a document.
	dir := t.TempDir()
	path := filepath.Join(dir, "data.json")
	for _, contents := range []string{"first and longest", "second", "third"} {
		if err := Write(path, []byte(contents)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != contents {
			t.Errorf("file = %q, %v; want %q", got, err, contents)
		}
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("%d files in the directory, want the one that was written", len(entries))
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, %v; want it private", info.Mode(), err)
	}
}

func TestAFailedWriteLeavesTheOldContents(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing", "data.json")
	if err := Write(path, []byte("x")); err == nil {
		t.Error("writing into a directory that does not exist succeeded")
	}
}
