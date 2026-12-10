package main

import (
	"strings"
	"testing"
)

// A-453: nothing written at runtime can be run, be set-uid or be a device. The metrics and
// IP database datasets were made without those properties. The policy is the test's, not the list's:
// every dataset with a mountpoint other than none says so.
func TestEveryMountedDatasetRunsNothing(t *testing.T) {
	ds := runtimeDatasets("fw-1.0.0", 100<<30, Platform{MetricsMiB: 512, ReservedMiB: 1024})
	mounted := 0
	for _, args := range ds {
		line := strings.Join(args, " ")
		name := args[len(args)-1]
		if strings.Contains(line, "mountpoint=none") {
			// The control: the containers for other datasets mount nothing, and need nothing.
			if strings.Contains(line, "exec=off") {
				t.Errorf("%s: the control list is wrong, a mountpoint=none dataset carries the properties", name)
			}
			continue
		}
		mounted++
		for _, p := range []string{"exec=off", "setuid=off", "devices=off"} {
			if !strings.Contains(" "+line+" ", " "+p+" ") {
				t.Errorf("%s is mounted and lacks %s: %s", name, p, line)
			}
		}
	}
	if mounted < 7 {
		t.Errorf("only %d mounted datasets were checked", mounted)
	}
	for _, want := range []string{"zroot/data/metrics", "zroot/data/ip-database"} {
		found := false
		for _, args := range ds {
			found = found || args[len(args)-1] == want
		}
		if !found {
			t.Errorf("%s is not made", want)
		}
	}
}
