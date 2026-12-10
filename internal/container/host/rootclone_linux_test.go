//go:build linux

package host

import (
	"errors"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/container/spec"
)

// A root clone whose origin could not be read is an error, never "the image changed" (which
// destroys the clone and what the container wrote). Controls: a clone of the image's snapshot is the same,
// one of another snapshot is not, and a clone that is not there is not (so one is made).
func TestRootCloneOriginReadFailureIsNotAChange(t *testing.T) {
	old := zfs
	defer func() { zfs = old }()
	const snap = "zroot/data/container/image/aa@ready"
	var calls []string
	fake := func(origin string, getFails, listFails bool) {
		calls = nil
		zfs = func(args ...string) (string, error) {
			calls = append(calls, strings.Join(args, " "))
			switch args[0] {
			case "get":
				if getFails {
					return "", errors.New("fork failed")
				}
				return origin + "\n", nil
			case "list":
				if listFails {
					return "", errors.New("dataset does not exist")
				}
				return "x\n", nil
			}
			t.Errorf("unexpected zfs %v", args)
			return "", nil
		}
	}
	fake(snap, false, false)
	if same, err := rootIsCloneOf("r", snap); !same || err != nil {
		t.Errorf("control, a clone of the snapshot: %v %v", same, err)
	}
	fake("zroot/data/container/image/bb@ready", false, false)
	if same, err := rootIsCloneOf("r", snap); same || err != nil {
		t.Errorf("a clone of another image: %v %v", same, err)
	}
	fake("", true, true)
	if same, err := rootIsCloneOf("r", snap); same || err != nil {
		t.Errorf("a clone that is not there: %v %v", same, err)
	}
	fake("", true, false)
	if _, err := rootIsCloneOf("r", snap); err == nil {
		t.Errorf("a failed read of a clone that is there was taken for a change")
	}
}

// A shim writes its exit only while the record still names it. Controls: its own record is
// written over; another shim's and a removed one are not.
func TestShimWritesItsExitOnlyOverItsOwnRecord(t *testing.T) {
	path := t.TempDir() + "/shim.json"
	if recordIsMine(path, 7) {
		t.Error("a removed record is taken as the shim's")
	}
	WriteShim(path, ShimRecord{ShimPID: 7})
	if !recordIsMine(path, 7) {
		t.Error("control: the shim's own record is not")
	}
	if recordIsMine(path, 8) {
		t.Error("another shim's record is taken as this one's")
	}
}

// The datasets a removal destroys include those of disabled mount rows, which it shows while it waits.
// Control: a tmpfs mount holds none.
func TestDatasetsOfARemovalIncludeHeldVolumes(t *testing.T) {
	h := &Linux{P: Paths{Pool: "p"}}
	c := spec.Container{ID: "ct1", Mounts: []spec.Mount{{ID: "m1", Type: "dataset"}, {ID: "m2", Type: "tmpfs"}}, HeldVolumes: []string{"m3"}}
	got := strings.Join(h.Datasets(c), ",")
	for _, want := range []string{"/vol/m1", "/vol/m3"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is not in %s", want, got)
		}
	}
	if strings.Contains(got, "m2") {
		t.Errorf("control: a tmpfs mount's name is in %s", got)
	}
}
