package proc

import "testing"

func TestDaemonEnvIsUTC(t *testing.T) {
	got := DaemonEnv([]string{"PATH=/bin", "TZ=Europe/London"}, []string{"FOO=1"})
	want := []string{"PATH=/bin", "TZ=UTC", "FOO=1"}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%v, want %v", got, want)
		}
	}
	// The daemon's own setting wins when it asks for a zone.
	got = DaemonEnv(nil, []string{"TZ=Etc/GMT+1"})
	if got[len(got)-1] != "TZ=Etc/GMT+1" {
		t.Errorf("an explicit zone is not kept: %v", got)
	}
}
