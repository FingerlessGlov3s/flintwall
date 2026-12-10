package container

import (
	"testing"

	"flintwall.org/flintwall/internal/container/host"
)

// A restore makes a missing volume where the container host mounts it (A-2720): the two must agree.
func TestVolumeDirIsTheHosts(t *testing.T) {
	l := &LinuxOS{State: "/var/lib/flintwall/container"}
	got, want := l.VolumeDir("01CT", "01MNT"), host.Paths{State: l.State}.VolDir("01CT", "01MNT")
	if got != want || got == "" {
		t.Fatalf("a restore would make the volume at %q, and the host mounts it at %q", got, want)
	}
}
