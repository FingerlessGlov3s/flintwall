package iface

import "testing"

// A trigger watches a peer's handshake by its age, a number above= can compare. last-handshake is a
// time, which above=3m could never match, so it isn't watchable.
func TestHandshakeAgeIsWatchable(t *testing.T) {
	var age, at bool
	found := 0
	for _, s := range WireGuardPeer.Status {
		switch s.Name {
		case "last-handshake-age":
			age, found = s.Watchable, found+1
		case "last-handshake":
			at, found = s.Watchable, found+1
		}
	}
	if found != 2 || !age || at {
		t.Errorf("found %d, last-handshake-age watchable %v, last-handshake watchable %v", found, age, at)
	}
}
