package host

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/container/spec"
)

func TestReadImageFile(t *testing.T) {
	dir := t.TempDir()
	open := func(name string, size int) *os.File {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(strings.Repeat("a", size)), 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	// Positive control: a normal and an exactly-at-limit file are read whole.
	if b, ok := readImageFile(open("small", 100)); !ok || len(b) != 100 {
		t.Fatalf("small file: ok=%v len=%d", ok, len(b))
	}
	if b, ok := readImageFile(open("edge", maxImageFile)); !ok || len(b) != maxImageFile {
		t.Fatalf("file at the limit: ok=%v len=%d", ok, len(b))
	}
	// Over the limit is absent, and was never read whole.
	if _, ok := readImageFile(open("big", maxImageFile+1)); ok {
		t.Fatal("a file over the limit was read")
	}
	// A directory is not a regular file.
	d, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := readImageFile(d); ok {
		t.Fatal("a directory was read")
	}
}

// volumePropPlan sets only what differs, and inherits only what is set locally: the control is a
// dataset that already matches, which has nothing to do.
func TestVolumePropPlan(t *testing.T) {
	m := spec.Mount{Quota: 1 << 30, NoExec: true, Keep: true, Reservation: 0}
	same := parseProps("refquota\t1073741824\tlocal\nexec\toff\tlocal\nrefreservation\t0\tdefault\nflintwall:keep\ton\tlocal\ncompression\tlz4\tinherited from tank\nrecordsize\t131072\tdefault\n")
	set, inh := volumePropPlan(m, same)
	if len(set) != 0 || len(inh) != 0 {
		t.Fatalf("control: a matching dataset has set %v inherit %v", set, inh)
	}
	drift := parseProps("refquota\t0\tdefault\nexec\ton\tdefault\nrefreservation\t0\tdefault\nflintwall:keep\toff\tlocal\ncompression\tzstd\tlocal\nrecordsize\t131072\tlocal\n")
	set, inh = volumePropPlan(m, drift)
	got := map[string]string{}
	for _, kv := range set {
		got[kv[0]] = kv[1]
	}
	if len(got) != 3 || got["refquota"] != "1073741824" || got["exec"] != "off" || got[VolKeepProp] != "on" {
		t.Fatalf("set %v", set)
	}
	if len(inh) != 2 || inh[0] != "compression" || inh[1] != "recordsize" {
		t.Fatalf("inherit %v", inh)
	}
	// A read that failed knows nothing: everything is set, and every inherited property is inherited.
	set, inh = volumePropPlan(m, nil)
	if len(set) != 4 || len(inh) != 2 {
		t.Fatalf("unknown state: set %v inherit %v", set, inh)
	}
}
