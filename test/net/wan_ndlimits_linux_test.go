//go:build linux

package nettest

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Flintwall's own RFC 4861 limits on a router advertisement (E-ND-2: ra-interval is min-max with a
// max of 4 to 1800 and a min of 3 to 0.75 of the max; E-ND-3: ra-lifetime is 0, or from the max to
// 9000). The advertisement daemon accepts a MaxRtrAdvInterval of 1801 and an AdvDefaultLifetime of
// 9001 without complaint, and the lab's own radvd, the peer's side of the other WAN tests,
// enforces neither, so a limit that is only the daemon's is no limit at all. These tests send
// values past each limit through the API, which is the only door, and read the refusal, then read
// that nothing reached the daemon's file or the wire; each refusal has an in-limit twin of the same
// shape that is applied and does reach both.

var (
	maxIntervalRE = regexp.MustCompile(`MaxRtrAdvInterval\s+([0-9.]+)\s*;`)
	lifetimeRE    = regexp.MustCompile(`AdvDefaultLifetime\s+([0-9]+)\s*;`)
)

// ndLimitsRig is what the checks read: a box with an /ipv6/nd row on a LAN link and a host on
// that link that asks for an advertisement when its link comes up.
type ndLimitsRig struct {
	b    *Box
	row  string // the /ipv6/nd row's id
	host *NS
	dev  string // the host's end
	// fresh asks, and returns the first advertisement from the box that follows.
	fresh func(t *testing.T) raPacket
}

// daemonConf reads the advertisement daemon's file: the interval max and the router lifetime it
// was given, as text, "" when the file doesn't say.
func (r *ndLimitsRig) daemonConf(t *testing.T) (max, lifetime string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(r.b.dir, "wan", "radvd", "radvd.conf"))
	if err != nil {
		t.Fatalf("the advertisement daemon's file: %v", err)
	}
	if m := maxIntervalRE.FindSubmatch(data); m != nil {
		max = string(m[1])
	}
	if m := lifetimeRE.FindSubmatch(data); m != nil {
		lifetime = string(m[1])
	}
	return max, lifetime
}

// freshOn is the usual fresh: the host's link flaps, so its kernel solicits, and the daemon answers.
func freshOn(host *NS, dev string) func(t *testing.T) raPacket {
	return func(t *testing.T) raPacket {
		t.Helper()
		for attempt := 0; attempt < 3; attempt++ {
			stop := captureRAs(t, host, dev)
			host.IP("link", "set", dev, "down")
			host.IP("link", "set", dev, "up")
			time.Sleep(4 * time.Second)
			got := stop()
			if len(got) > 0 {
				return got[len(got)-1]
			}
		}
		t.Fatalf("no router advertisement from the box on %s after the link came up", dev)
		return raPacket{}
	}
}

// set makes the change in one commit.
func (r *ndLimitsRig) set(fields obj) *Report {
	x := r.b.Begin()
	x.Set("/ipv6/nd", r.row, fields)
	return x.commitAcked()
}

// accepted: the change applied, and the daemon and the wire have it.
func (r *ndLimitsRig) accepted(t *testing.T, fields obj, wantMax, wantLifetime string, wireLifetime int) {
	t.Helper()
	rep := r.set(fields)
	if rep.Status != "applied" && rep.Status != "no-change" {
		t.Fatalf("in-limit %v was not applied: %s", fields, rep)
	}
	var max, life string
	eventually(t, 15*time.Second, fmt.Sprintf("the daemon's file to say max %s lifetime %s for %v", wantMax, wantLifetime, fields), func() bool {
		max, life = r.daemonConf(t)
		return max == wantMax && life == wantLifetime
	})
	ra := r.fresh(t)
	if ra.Lifetime != wireLifetime {
		t.Errorf("%v: the advertisement carries router lifetime %d, want %d", fields, ra.Lifetime, wireLifetime)
	}
	if ra.Interval != 0 {
		// The Advertisement Interval option is in milliseconds.
		var want uint32
		fmt.Sscan(wantMax, &want)
		if ra.Interval != want*1000 {
			t.Errorf("%v: the advertisement's interval option is %d ms, want %d", fields, ra.Interval, want*1000)
		}
	}
}

// refused: the change is not applied, the right rule says why, and what was in force still is, in
// the daemon's file and on the wire.
func (r *ndLimitsRig) refused(t *testing.T, fields obj, code, rule, keepMax, keepLifetime string, keepWire int) {
	t.Helper()
	rep := r.set(fields)
	if rep.Status == "applied" || rep.Status == "no-change" {
		t.Fatalf("out-of-limit %v was %s: %s", fields, rep.Status, rep)
	}
	found := false
	for _, p := range rep.Problems {
		if p.Code == code && p.Rule == rule && p.Severity != "" {
			found = true
		}
	}
	if !found {
		t.Errorf("%v: refused, but not by %s (%s): %s", fields, code, rule, rep)
	}
	if max, life := r.daemonConf(t); max != keepMax || life != keepLifetime {
		t.Errorf("%v: refused, and the daemon's file changed to max %q lifetime %q (was %s, %s)", fields, max, life, keepMax, keepLifetime)
	}
	if ra := r.fresh(t); ra.Lifetime != keepWire {
		t.Errorf("%v: refused, and the advertisement now carries router lifetime %d (was %d)", fields, ra.Lifetime, keepWire)
	}
}

// checkLimits runs every limit against a rig whose row is in force with ra-interval 3-5 and
// ra-lifetime 600.
func (r *ndLimitsRig) checkLimits(t *testing.T) {
	t.Helper()
	// In force first, so a refusal has something to leave alone.
	r.accepted(t, obj{"ra-interval": "3-5", "ra-lifetime": 600}, "5", "600", 600)

	t.Run("interval-max-above-1800", func(t *testing.T) {
		r.refused(t, obj{"ra-interval": "1000-1801"}, "E-ND-2", "max", "5", "600", 600)
		r.refused(t, obj{"ra-interval": "3-1801", "ra-lifetime": 9000}, "E-ND-2", "max", "5", "600", 600)
	})
	t.Run("interval-max-below-4", func(t *testing.T) {
		r.refused(t, obj{"ra-interval": "3-3"}, "E-ND-2", "max", "5", "600", 600)
	})
	t.Run("interval-min-too-big-or-small", func(t *testing.T) {
		r.refused(t, obj{"ra-interval": "80-100"}, "E-ND-2", "min", "5", "600", 600) // above 0.75 of the max
		r.refused(t, obj{"ra-interval": "2-4"}, "E-ND-2", "min", "5", "600", 600)   // below 3
	})
	t.Run("lifetime-above-9000", func(t *testing.T) {
		r.refused(t, obj{"ra-lifetime": 9001}, "E-ND-3", "above-9000", "5", "600", 600)
		r.refused(t, obj{"ra-interval": "1000-1800", "ra-lifetime": 65535}, "E-ND-3", "above-9000", "5", "600", 600)
	})
	t.Run("lifetime-below-interval-max", func(t *testing.T) {
		r.refused(t, obj{"ra-interval": "1000-1800", "ra-lifetime": 1799}, "E-ND-3", "below-interval", "5", "600", 600)
	})

	// The twins, each at the edge the refusals above stop at: they apply, and the daemon and the
	// wire have what was asked.
	t.Run("in-limit-edges", func(t *testing.T) {
		r.accepted(t, obj{"ra-interval": "1000-1800", "ra-lifetime": 1800}, "1800", "1800", 1800)
		r.accepted(t, obj{"ra-interval": "1000-1800", "ra-lifetime": 9000}, "1800", "9000", 9000)
		// And past it again, with the edge in force: it still holds.
		r.refused(t, obj{"ra-lifetime": 9001}, "E-ND-3", "above-9000", "1800", "9000", 9000)
		r.refused(t, obj{"ra-interval": "1000-1801"}, "E-ND-2", "max", "1800", "9000", 9000)
		r.accepted(t, obj{"ra-interval": "3-4", "ra-lifetime": 0}, "4", "0", 0)
	})
	if strings.Contains(r.b.Log(), "panic") {
		t.Errorf("the core panicked:\n%s", r.b.Log())
	}
}

// T-ND-LIMITS-1: the limits, on a box that advertises on a LAN link. IPv6 only: a router
// advertisement has no IPv4 form.
func TestNDLimitsAreFlintwallsOwn(t *testing.T) {
	l := newRALab(t)
	x := l.b.Begin()
	x.Add("/ipv6/address", obj{"address": "2001:db8:5:1::1/64", "interface": "lan0"})
	row := x.Add("/ipv6/nd", obj{"interface": "lan0", "ra-interval": "3-5", "ra-lifetime": 600, "default-router": "always"})
	x.Commit()
	r := &ndLimitsRig{b: l.b, row: row, host: l.host, dev: "h0", fresh: freshOn(l.host, "h0")}
	r.checkLimits(t)
}
