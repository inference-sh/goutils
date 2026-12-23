package fileutil

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	for _, content := range []string{"one", "two"} {
		if err := WriteFileAtomic(path, strings.NewReader(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if b, err := ReadOwnFile(path); err != nil || string(b) != content {
			t.Fatalf("read back %q, %v; want %q", b, err, content)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("temp files left behind: %v", entries)
	}
}

func TestReadOwnFileMissing(t *testing.T) {
	if _, err := ReadOwnFile(filepath.Join(t.TempDir(), "none")); !os.IsNotExist(err) {
		t.Errorf("missing: %v, want not-exist", err)
	}
}

// The directory is synced once the new file is in place, and a sync that
// fails is returned with the new content there.
func TestWriteFileAtomicSyncsDirectory(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "f")
	old := syncDir
	t.Cleanup(func() { syncDir = old })
	var synced []string
	syncDir = func(d string) error {
		if raw, err := os.ReadFile(path); err != nil || string(raw) != "new" {
			t.Errorf("the directory was synced before the rename: %q, %v", raw, err)
		}
		synced = append(synced, d)
		return old(d)
	}
	if err := WriteFileAtomic(path, strings.NewReader("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if len(synced) != 1 || synced[0] != dir {
		t.Fatalf("synced %q, want %q once", synced, dir)
	}
	failed := errors.New("no sync")
	syncDir = func(string) error { return failed }
	if err := WriteFileAtomic(path, strings.NewReader("newer"), 0o600); !errors.Is(err, failed) {
		t.Fatalf("a directory sync that fails: %v", err)
	}
	if raw, _ := os.ReadFile(path); string(raw) != "newer" {
		t.Errorf("content %q after a directory sync that failed", raw)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".*.tmp")); len(left) != 0 {
		t.Errorf("temp files left: %q", left)
	}
}
