//go:build linux

package nettest

import (
	"regexp"
	"strings"
	"testing"
	"time"
)

var routeSrcRE = regexp.MustCompile(`\bsrc (\S+)`)

// kernelSrc is the source address the kernel's route lookup gives the box for an address, from `ip route get`.
func (e *bgpEnv) kernelSrc(f family) string {
	flag := f.pick("-4", "-6")
	out, _ := e.b.NS.Try("ip", flag, "route", "get", f.pick(bgpFar4, bgpFar6))
	if m := routeSrcRE.FindStringSubmatch(out); m != nil {
		return m[1]
	}
	return ""
}

// outbound lists the box-side addresses of the established connections between the box and the neighbour on the BGP
// port, whichever end opened them, from ss.
func (e *bgpEnv) outbound(f family) []string {
	out, _ := e.b.NS.Try("ss", "-tnH")
	host := func(hp string) (string, string) {
		i := strings.LastIndex(hp, ":")
		h, _, _ := strings.Cut(hp[:i], "%")
		return strings.Trim(h, "[]"), hp[i+1:]
	}
	var got []string
	for _, ln := range strings.Split(out, "\n") {
		fs := strings.Fields(ln)
		if len(fs) < 4 || fs[0] != "ESTAB" {
			continue
		}
		lh, lp := host(fs[len(fs)-2])
		ph, pp := host(fs[len(fs)-1])
		if ph == f.pick(bgpFar4, bgpFar6) && (lp == "179" || pp == "179") {
			got = append(got, lh)
		}
	}
	return got
}

// TestBGPAutoSource: a peer with local-address auto leaves from the address the kernel's route lookup gives for the
// neighbour, which the core writes as BIRD's source address, with two addresses of the box in one subnet (the lab has two
// on each family). Read from BIRD (Source address) and from the box's sockets, against `ip route get`,
// IPv4 and IPv6. Then a route to the neighbour with the other address as its pref-src moves the source: the core
// notices, BIRD restarts the session, and it comes back from the other address; taking the route away moves it back.
// Control: before the route, the kernel's source is not the other address, so a read that did not change would show it.
func TestBGPAutoSource(t *testing.T) {
	e := newBGPLab(t)
	other := func(f family) string {
		if e.kernelSrc(f) == f.pick(bgpBox4, bgpBox6) {
			return f.pick(bgpBox4b, bgpBox6b)
		}
		return f.pick(bgpBox4, bgpBox6)
	}
	want := map[string]string{}
	alt := map[string]string{}
	for _, f := range both {
		want[f.name] = e.kernelSrc(f)
		alt[f.name] = other(f)
		if want[f.name] == "" || want[f.name] == alt[f.name] {
			t.Fatalf("%s: the kernel's source is %q and the other address %q", f.name, want[f.name], alt[f.name])
		}
	}
	read := func(f family, label string) string { return birdLabel(label)(e, f) }
	// wire is whether the box's connections to the neighbour exist and are all from the address wanted.
	wire := func(f family) bool {
		got := e.outbound(f)
		for _, a := range got {
			if a != want[f.name] {
				return false
			}
		}
		return len(got) > 0
	}
	settle := func(why string) {
		t.Helper()
		ok := poll(90*time.Second, func() bool {
			for _, f := range both {
				if read(f, "Source address") != want[f.name] || read(f, "BGP state") != "Established" || !wire(f) {
					return false
				}
			}
			return true
		})
		for _, f := range both {
			t.Logf("%s, %s: kernel source %s, BIRD source %s, state %s, connections from %v", why, f.name, e.kernelSrc(f), read(f, "Source address"), read(f, "BGP state"), e.outbound(f))
			if !ok {
				t.Errorf("%s, %s: BIRD source %q, state %q, connections from %v, want %q", why, f.name, read(f, "Source address"), read(f, "BGP state"), e.outbound(f), want[f.name])
			}
			for _, a := range e.outbound(f) {
				if a != want[f.name] {
					t.Errorf("%s, %s: a connection to the neighbour leaves from %s, want %s", why, f.name, a, want[f.name])
				}
			}
		}
	}
	settle("first")
	// Move the kernel's choice with a route to the neighbour's host address that names the other address.
	x := e.b.Begin()
	ids := map[string]string{}
	for _, f := range both {
		ids[f.name] = x.Add(f.route(), obj{"dst-address": f.pick(bgpFar4+"/32", bgpFar6+"/128"), "gateway": []string{"wan0"}, "pref-src": alt[f.name]})
	}
	x.Commit()
	for _, f := range both {
		want[f.name] = alt[f.name]
		if e.kernelSrc(f) != alt[f.name] {
			t.Errorf("%s: the route did not move the kernel's source: %s", f.name, e.kernelSrc(f))
		}
	}
	settle("after the route")
	y := e.b.Begin()
	for _, f := range both {
		y.Del(f.route(), ids[f.name])
	}
	y.Commit()
	for _, f := range both {
		want[f.name] = e.kernelSrc(f)
		if want[f.name] == alt[f.name] {
			t.Errorf("%s: the kernel's source did not go back after the route left (%s)", f.name, want[f.name])
		}
	}
	settle("after the route left")
}
