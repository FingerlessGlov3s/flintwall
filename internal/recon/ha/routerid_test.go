package ha

import "testing"

// W-HA-9: the heartbeat carries BIRD's router ids for the active-only BGP peers, one of each
// family here; with no BIRD to ask, the control, it carries none.
func TestHeartbeatCarriesRouterIDs(t *testing.T) {
	ids := map[string]string{"isp4": "192.0.2.250", "isp6": "192.0.2.251"}
	s := New(Options{Dir: t.TempDir(), RunDir: t.TempDir(), RouterIDs: func() map[string]string { return ids }})
	if got := s.LocalView().RouterIDs; len(got) != 2 || got["isp4"] != "192.0.2.250" || got["isp6"] != "192.0.2.251" {
		t.Errorf("the heartbeat's router ids: %v", got)
	}
	if got := New(Options{Dir: t.TempDir(), RunDir: t.TempDir()}).LocalView().RouterIDs; got != nil {
		t.Errorf("with no BIRD: %v", got)
	}
}
