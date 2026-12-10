//go:build linux

package nettest

import (
	"os"
	"strings"
	"testing"
	"time"
)

// More of TestEveryFilterSetting: the kernel attributes (read from the kernel's route after the session is restarted,
// since BIRD writes a route's attributes when it installs it), the chain's own settings (default-action, jump-target,
// raw, disabled) and the tags.

// kopt is the word after a key in the kernel's detailed route for the lab's prefix, from BIRD.
func kopt(key string) func(*bgpEnv, family) string {
	return func(e *bgpEnv, f family) string {
		out, _ := e.b.NS.Try("ip", f.flag, "-d", "route", "show", "proto", "bird", f.pick(flPrefix4, flPrefix6))
		w := strings.Fields(out)
		for i := range w {
			if w[i] == key && i+1 < len(w) {
				return w[i+1]
			}
		}
		if strings.Contains(out, f.pick(flPrefix4, flPrefix6)) {
			return "none"
		}
		return "noroute"
	}
}

type flKernel struct {
	field          string
	value          any
	also           obj
	key, want      string
	want6          string
	v4only, v6only bool
	value6         any
}

func flKernelCases() []flKernel {
	return []flKernel{
		{field: "set-pref-src", value: "192.0.2.1", key: "src", want: "192.0.2.1", v4only: true},
		{field: "set-pref-src", value: "2001:db8:1::1", key: "src", want: "2001:db8:1::1", v6only: true},
		{field: "set-distance", value: 77, key: "metric", want: "77006"},
		{field: "set-mtu", value: 1400, key: "mtu", want: "1400"},
		{field: "set-advmss", value: 1200, key: "advmss", want: "1200"},
		{field: "set-window", value: 20000, key: "window", want: "20000"},
		{field: "set-rtt", value: "100ms", key: "rtt", want: "100ms"},
		{field: "set-rttvar", value: "50ms", key: "rttvar", want: "50ms"},
		{field: "set-ssthresh", value: 40, key: "ssthresh", want: "40"},
		{field: "set-cwnd", value: 30, key: "cwnd", want: "30"},
		{field: "set-reordering", value: 7, key: "reordering", want: "7"},
		{field: "set-hoplimit", value: 33, key: "hoplimit", want: "33"},
		{field: "set-rto-min", value: "300ms", key: "rto_min", want: "300ms"},
		{field: "set-initcwnd", value: 12, key: "initcwnd", want: "12"},
		{field: "set-initrwnd", value: 13, key: "initrwnd", want: "13"},
		{field: "set-quickack", value: true, key: "quickack", want: "1"},
		{field: "set-fastopen-no-cookie", value: true, key: "fastopen_no_cookie", want: "1"},
		{field: "set-congctl", value: "reno", key: "congctl", want: "reno"},
		{field: "set-ecn", value: true, key: "features", want: "ecn"},
		{field: "set-realm", value: 5, key: "realm", want: "5", v4only: true},
		{field: "set-kernel-scope", value: "site", key: "scope", want: "site", v4only: true},
		{field: "set-lock", value: []string{"mtu"}, also: obj{"set-mtu": 1400}, key: "mtu", want: "lock"},
	}
}

// restartPeers drops both sessions and brings them back, which makes BIRD install the routes again with the
// attributes the chain gives them now.
func (e *bgpEnv) restartPeers() {
	x := e.b.Begin()
	for _, id := range e.peers {
		x.Set("/routing/bgp/peer", id, obj{"disabled": true})
	}
	x.Commit()
	time.Sleep(3 * time.Second)
	x = e.b.Begin()
	for _, id := range e.peers {
		x.Set("/routing/bgp/peer", id, obj{"disabled": nil})
	}
	x.Commit()
}

func (e *bgpEnv) filterExtra(t *testing.T, base string) {
	lp := bird("bgp_local_pref")
	waitDefault := func(what string) {
		t.Helper()
		if !poll(90*time.Second, func() bool { return lp(e, ipv4) == "100" && lp(e, ipv6) == "100" }) {
			t.Fatalf("%s: the routes have local preference %q and %q before the case", what, lp(e, ipv4), lp(e, ipv6))
		}
	}
	// The kernel attributes.
	for _, c := range flKernelCases() {
		if !devOnly(c.field) {
			continue
		}
		waitDefault(c.field)
		fams := both
		if c.v4only {
			fams = []family{ipv4}
		}
		if c.v6only {
			fams = []family{ipv6}
		}
		read := kopt(c.key)
		for _, f := range fams {
			if got := read(e, f); got == c.want {
				t.Errorf("%s %s: the kernel's route has %s %s before the row, so this case can't fail", c.field, f.name, c.key, got)
			}
		}
		x := e.b.Begin()
		row := obj{"chain": "t", "action": "continue", c.field: c.value}
		for k, v := range c.also {
			row[k] = v
		}
		id := x.AddBefore("/routing/filter", base, row)
		x.Commit()
		e.restartPeers()
		got := map[string]string{}
		if poll(120*time.Second, func() bool {
			ok := true
			for _, f := range fams {
				got[f.name] = read(e, f)
				ok = ok && got[f.name] == c.want
			}
			return ok
		}) {
			seenFL["/routing/filter "+c.field] = true
		} else {
			t.Errorf("%s=%v: the kernel's route has %s %v, not %q; BIRD: %s", c.field, c.value, c.key, got, c.want, e.birdc("show route "+flPrefix4+" all"))
		}
		x = e.b.Begin()
		x.Del("/routing/filter", id)
		x.Commit()
	}
	e.restartPeers()
	waitDefault("kernel attributes put back")

	// A row that gives every route local preference 777, taken off by disabled.
	x := e.b.Begin()
	id := x.AddBefore("/routing/filter", base, obj{"chain": "t", "action": "continue", "set-local-pref": 777})
	x.Commit()
	if !poll(40*time.Second, func() bool { return lp(e, ipv4) == "777" && lp(e, ipv6) == "777" }) {
		t.Errorf("disabled: the control, an enabled row with set-local-pref 777, gives %s and %s", lp(e, ipv4), lp(e, ipv6))
	}
	x = e.b.Begin()
	x.Set("/routing/filter", id, obj{"disabled": true})
	x.Commit()
	if poll(40*time.Second, func() bool { return lp(e, ipv4) == "100" && lp(e, ipv6) == "100" }) {
		seenFL["/routing/filter disabled"] = true
	} else {
		t.Errorf("disabled: a disabled row still gives %s and %s", lp(e, ipv4), lp(e, ipv6))
	}
	x = e.b.Begin()
	x.Del("/routing/filter", id)
	x.Commit()

	// raw: BIRD's own statements.
	x = e.b.Begin()
	id = x.AddBefore("/routing/filter", base, obj{"chain": "t", "action": "raw", "raw": "bgp_local_pref = 888;\naccept;"})
	x.Commit()
	if poll(40*time.Second, func() bool { return lp(e, ipv4) == "888" && lp(e, ipv6) == "888" }) {
		seenFL["/routing/filter raw"] = true
	} else {
		t.Errorf("raw: local preference %s and %s, not 888", lp(e, ipv4), lp(e, ipv6))
	}
	x = e.b.Begin()
	x.Del("/routing/filter", id)
	x.Commit()
	waitDefault("raw")

	// jump-target: a chain j that sets 777, which the row in t jumps to; a chain k that sets 555, which nothing jumps to, is the control.
	x = e.b.Begin()
	x.Add("/routing/filter", obj{"chain": "j", "default-action": "accept", "action": "continue", "set-local-pref": 777})
	x.Add("/routing/filter", obj{"chain": "k", "default-action": "accept", "action": "continue", "set-local-pref": 555})
	id = x.AddBefore("/routing/filter", base, obj{"chain": "t", "action": "jump", "jump-target": "j"})
	x.Commit()
	if poll(40*time.Second, func() bool { return lp(e, ipv4) == "777" && lp(e, ipv6) == "777" }) {
		seenFL["/routing/filter jump-target"] = true
	} else {
		t.Errorf("jump-target: local preference %s and %s, not 777", lp(e, ipv4), lp(e, ipv6))
	}
	x = e.b.Begin()
	x.Set("/routing/filter", id, obj{"jump-target": "k"})
	x.Commit()
	if !poll(40*time.Second, func() bool { return lp(e, ipv4) == "555" && lp(e, ipv6) == "555" }) {
		t.Errorf("jump-target: moved to chain k, local preference is %s and %s, not 555", lp(e, ipv4), lp(e, ipv6))
	}
	x = e.b.Begin()
	x.Del("/routing/filter", id)
	x.Commit()
	waitDefault("jump-target")

	// match-tag and set-tag: one row sets a tag, the next matches it. A tag that the first doesn't set is the control.
	x = e.b.Begin()
	tag := x.AddBefore("/routing/filter", base, obj{"chain": "t", "action": "continue", "set-tag": 5})
	m := x.AddBefore("/routing/filter", base, obj{"chain": "t", "action": "continue", "match-tag": 6, "set-local-pref": 777})
	x.Commit()
	time.Sleep(3 * time.Second)
	if lp(e, ipv4) != "100" || lp(e, ipv6) != "100" {
		t.Errorf("match-tag: the control, a row that matches tag 6 when the tag is 5, gives %s and %s", lp(e, ipv4), lp(e, ipv6))
	}
	x = e.b.Begin()
	x.Set("/routing/filter", m, obj{"match-tag": 5})
	x.Commit()
	if poll(40*time.Second, func() bool { return lp(e, ipv4) == "777" && lp(e, ipv6) == "777" }) {
		seenFL["/routing/filter match-tag"] = true
		seenFL["/routing/filter set-tag"] = true
	} else {
		t.Errorf("match-tag 5 after set-tag 5: local preference %s and %s, not 777", lp(e, ipv4), lp(e, ipv6))
	}
	x = e.b.Begin()
	x.Del("/routing/filter", tag)
	x.Del("/routing/filter", m)
	x.Commit()
	waitDefault("tags")

	// default-action: a chain d with one row that continues, which the peers' import filter calls. Accept lets the routes in, reject takes them out.
	dl := e.b.Begin()
	d := dl.Add("/routing/filter", obj{"chain": "d", "default-action": "accept", "action": "continue"})
	dl.Set("/routing/bgp/template", e.tmpl, obj{"in-filter": "d"})
	dl.Commit()
	waitDefault("default-action accept")
	dl = e.b.Begin()
	dl.Set("/routing/filter", d, obj{"default-action": "reject"})
	dl.Commit()
	if poll(60*time.Second, func() bool { return lp(e, ipv4) == "noroute" && lp(e, ipv6) == "noroute" }) {
		seenFL["/routing/filter default-action"] = true
	} else {
		t.Errorf("default-action reject: local preference %s and %s, the route is still in", lp(e, ipv4), lp(e, ipv6))
	}
	dl = e.b.Begin()
	dl.Set("/routing/bgp/template", e.tmpl, obj{"in-filter": "t"})
	dl.Del("/routing/filter", d)
	dl.Commit()
	waitDefault("default-action put back")
	// set-kernel-scope link or host is refused on a chain the peers' import goes through, since the kernel would refuse
	// every route with a gateway at that scope and the route would be left out; site, the control, is accepted (the kernel
	// case above reads it).
	if devOnly("set-kernel-scope") {
		for _, sc := range []string{"link", "host"} {
			x = e.b.Begin()
			x.AddBefore("/routing/filter", base, obj{"chain": "t", "action": "continue", "set-kernel-scope": sc})
			r := x.CommitRaw()
			refused := false
			for _, p := range r.Problems {
				if p.Code == "E-FILTER-SCOPE" {
					refused = true
				}
			}
			if r.Status == "applied" || !refused {
				t.Errorf("set-kernel-scope %s on the chain the peers import through: status %q, not refused with E-FILTER-SCOPE: %s", sc, r.Status, r.raw)
			}
		}
		waitDefault("set-kernel-scope refusal")
	}
	// chain: every row above named chain t and the template's in-filter named it.
	seenFL["/routing/filter chain"] = true
	for _, c := range flKernelCases() {
		if os.Getenv("FW_ES_ONLY") != "" {
			break
		}
		if !seenFL["/routing/filter "+c.field] {
			t.Errorf("/routing/filter %s was not read back", c.field)
		}
	}
	for _, f := range []string{"disabled", "raw", "jump-target", "match-tag", "set-tag", "default-action", "chain"} {
		if !seenFL["/routing/filter "+f] {
			t.Errorf("/routing/filter %s was not read back", f)
		}
	}
}

func init() {
	for _, c := range flKernelCases() {
		coveredBy(map[string]string{"/routing/filter " + c.field: "set in a row and read from the kernel's detailed route (ip -d route) after the sessions are restarted, with the kernel's value before the row as the control, in TestEveryFilterSetting; IPv4 and IPv6 unless the kernel's IPv6 routes have no such attribute (realm, scope)"})
	}
	for _, f := range []string{"disabled", "raw", "jump-target", "match-tag", "set-tag", "default-action", "chain"} {
		coveredBy(map[string]string{"/routing/filter " + f: "the row, chain or tag changes BIRD's local preference on the route taken from FRR and the control leaves it, in TestEveryFilterSetting, IPv4 and IPv6"})
	}
}
