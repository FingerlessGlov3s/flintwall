package main

import (
	"flag"
	"path/filepath"
	"strings"
	"testing"
)

// A directory the core gives to a daemon's user holds nothing of root's, nor another
// daemon's directory. The owner of a directory can rename or replace any entry in it, so BIRD's run
// directory must not be the one the core's sockets, other daemons' directories and the health
// checks' state are in, and Kea's forensic log must not be inside the log daemon's directory. The
// policy is read from the flags' defaults, as a box runs them.
func TestDaemonRunDirectoriesHoldNothingOfRoots(t *testing.T) {
	var wo wanOptions
	var dho dhcpOptions
	wo.flags()
	dho.flags()
	def := func(name string) string {
		f := flag.Lookup(name)
		if f == nil {
			t.Fatalf("no flag %s", name)
		}
		return filepath.ToSlash(f.DefValue)
	}
	// Given to a daemon's user. logd's are its init script's (image/overlay/etc/init.d/flintwall-logd),
	// which logd's parent gives to its user, whole, at each start.
	given := map[string]string{"bird-run-dir": def("bird-run-dir"), "kea-run-dir": def("kea-run-dir"), "kea-legal-dir": def("kea-legal-dir"),
		"logd log-dir": "/var/log/flintwall", "logd state-dir": "/var/lib/flintwall/logd"}
	// Root's: the core's own sockets and state. The API socket's default is main's.
	paths := map[string]string{"socket": "/run/flintwall/api.sock", "hook-socket": def("hook-socket"), "kea-hook-socket": def("kea-hook-socket"),
		"check-state-file": def("check-state-file"), "wan-run-dir": def("wan-run-dir")}
	for n, d := range given {
		paths[n] = d
	}
	inside := func(p, dir string) bool {
		return p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/")
	}
	// Positive control: the check sees a path inside a directory, and not one beside it.
	if !inside("/run/flintwall/api.sock", "/run/flintwall") || inside("/run/flintwall/api.sock", "/run/flintwall/bird") || inside("/var/log/flintwall-dhcp", "/var/log/flintwall") {
		t.Fatal("inside() is wrong")
	}
	for gn, gd := range given {
		for pn, p := range paths {
			if pn != gn && inside(p, gd) {
				t.Errorf("%s (%s) is inside %s (%s), which a daemon's user owns", pn, p, gn, gd)
			}
		}
	}
}
