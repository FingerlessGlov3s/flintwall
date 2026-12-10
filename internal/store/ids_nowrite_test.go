package store

import (
	"os"
	"path/filepath"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// A commit of numbers that changed nothing doesn't rewrite ids.json (or fsync it), as a
// reconcile pass does every thirty seconds. A changed commit does, as the control.
func TestAllocatorCommitOfNoChangeWritesNothing(t *testing.T) {
	dir := t.TempDir()
	d, err := OpenDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	al, err := OpenAllocator(d)
	if err != nil {
		t.Fatal(err)
	}
	pool := schema.PoolName("")
	for name := range schema.Pools {
		pool = name
		break
	}
	commit := func(owners ...string) {
		t.Helper()
		p, err := al.Resolve(map[schema.PoolName][]string{pool: owners})
		if err != nil {
			t.Fatal(err)
		}
		if err := al.Commit(p); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(dir, allocFile)
	stat := func() os.FileInfo {
		t.Helper()
		fi, err := os.Stat(file)
		if err != nil {
			t.Fatal(err)
		}
		return fi
	}
	commit("a", "b")
	before := stat()
	genBefore := al.gen
	commit("a", "b")
	if !os.SameFile(before, stat()) {
		t.Error("an unchanged commit rewrote ids.json")
	}
	if al.gen != genBefore {
		t.Error("an unchanged commit counted as a change")
	}
	commit("a")
	if os.SameFile(before, stat()) {
		t.Error("control: retiring an owner did not rewrite ids.json")
	}
	onDisk, err := OpenAllocator(d)
	if err != nil {
		t.Fatal(err)
	}
	if !onDisk.state.Pools[pool].Owners["b"].Retired {
		t.Error("control: the retirement was not saved")
	}
}
