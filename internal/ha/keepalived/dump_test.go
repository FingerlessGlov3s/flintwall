package keepalived

import (
	"maps"
	"os"
	"testing"
)

// The dumps are keepalived 2.4.3's own, from a pair of instances on both families in the lab (one
// box master, the other backup), with the host name, MAC and paths replaced. Each has interface
// "State = " lines after the instances, which aren't an instance's state.
func TestParseDump(t *testing.T) {
	for file, want := range map[string]map[string]string{
		"testdata/dump-master.data": {"01J0000000000000000000LAN4": "master", "01J0000000000000000000LAN6": "master"},
		"testdata/dump-backup.data": {"01J0000000000000000000LAN4": "backup", "01J0000000000000000000LAN6": "backup"},
	} {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if got := ParseDump(string(data)); !maps.Equal(got, want) {
			t.Errorf("%s: %v, want %v", file, got, want)
		}
	}
	// What isn't an instance of ours, or a state keepalived doesn't have, is left out.
	got := ParseDump(" VRRP Instance = other\n   State = MASTER\n VRRP Instance = fw_x1\n   State = SOMETHING\n VRRP Instance = fw_x2\n   Wantstate = MASTER\n   State = FAULT\n")
	if !maps.Equal(got, map[string]string{"X2": "fault"}) {
		t.Errorf("odd dump: %v", got)
	}
}
