//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

// TestEveryBGPSetting sets BGP peer settings one at a time, on a peer and again on the template the
// peer inherits them from, and reads each back from the two daemons that are not the product's own
// code: BIRD's own account of its session (birdc show protocols all, show route), FRR's account of
// what BIRD sent it (vtysh show bgp neighbors and what it received), and the kernel's routes. Each case
// first reads the same value with the setting at its default, so a case that could not fail says so. The
// fields it covers are the ones in bgpCases, and the coverage list in TestEverySetting takes them from
// there, so a case that is removed or skipped is a field that fails the coverage loop again.

const (
	bgpBox4, bgpBox6 = "203.0.113.2", "2001:db8:a::2"
	bgpFar4, bgpFar6 = "203.0.113.1", "2001:db8:a::1"
	bgpNet4, bgpNet6 = "198.18.0.0/24", "2001:db8:ff00::/48"
	// A second source address for the box on each family, which the neighbour also takes sessions from.
	bgpBox4b, bgpBox6b = "203.0.113.3", "2001:db8:a::3"
)

type bgpEnv struct {
	t     *testing.T
	b     *Box
	fa    *frr
	peers map[string]string // by family name
	tmpl  string
	inst  string
	bfd   string
	alt   string // the /routing/table row alt
	// carrier is what linkCarrier read for each family in its last outage.
	carrier map[string]string
	// extra are peer rows a case has added beside the lab's two, which take the setting under test as well.
	extra []bgpRow
	// roaIDs are the static ROA rows a case has added.
	roaIDs []string
	// bhIDs are the blackhole route rows a case has added.
	bhIDs []string
}

// withExtra is the rows with the case's extra peers, for the peer object.
func (e *bgpEnv) withExtra(path string, rows []bgpRow) []bgpRow {
	if path != "/routing/bgp/peer" || len(e.extra) == 0 {
		return rows
	}
	return append(append([]bgpRow(nil), rows...), e.extra...)
}

// bgpCase is one setting, set to a value, and the value a daemon shows for it.
type bgpCase struct {
	field string
	value any
	// value6 is the IPv6 peer's, when it differs.
	value6 any
	// also is set in the same commit.
	also obj
	// read gives the daemon's value for a family.
	read func(e *bgpEnv, f family) string
	// want is what read gives with the setting made, for both families unless want6 says otherwise.
	want, want6 string
	// restore is what a down case is put back to, when it is not unset.
	restore any
	// down says the session is not established with this set: it is read and put back.
	down bool
	// restoreOnTemplate says restore is the template's baseline (the lab's template says no), and a peer's own value
	// goes back to unset, so it inherits the template's again.
	restoreOnTemplate bool
	// only names the one object the case is for, when it is not the peer and the template.
	only string
	// templateOnly says the peer's own value is a finding, not a pass: set on the peer row it doesn't take
	// effect (the debt file says what was seen), and set on the template it does.
	templateOnly bool
	// peerOnly says the template can't carry this one: the peer has to say it itself.
	peerOnly bool
	// v4only and v6only say only one family's peer shows it.
	v4only, v6only bool
	// prep and unprep change the neighbour (or the link) before the case reads its default and after the
	// case is put back.
	prep, unprep func(e *bgpEnv)
	// noSettle says what the case reads has no default to go back to, so only the sessions are waited for.
	noSettle bool
	// base is set before the default is read, so a setting that needs another to show can be told from it, and
	// baseBack is what it goes back to when it is not unset.
	base, baseBack obj
	// noUp says the neighbour is changed so the sessions are down, and they are not waited for.
	noUp bool
	// baseUp says the sessions are waited for after base is set, even with noUp.
	baseUp bool
	// explain is what a failed case keeps, given the system log's line count before the commit.
	explain func(e *bgpEnv, f family, from int) string
}

// bgpBlock is BIRD's account of one session, from its control socket.
func (e *bgpEnv) birdc(cmd string) string {
	sock := filepath.Join(e.b.dir, "bird-run", "bird.ctl")
	raw, _ := e.b.NS.Try("sh", "-c", fmt.Sprintf("printf '%%s\\n' %q | nc -U -w 3 %s", cmd, sock))
	return raw
}

var birdCode = regexp.MustCompile(`^\d{4}[- ]`)

// bgpBlock is the lines of one peer's section of show protocols all.
func (e *bgpEnv) block(f family) []string { return blockOf(e.birdc("show protocols all"), f) }

// blockOf is block over an answer already read.
func blockOf(raw string, f family) []string {
	var out []string
	in := false
	for _, ln := range strings.Split(raw, "\n") {
		if strings.HasPrefix(ln, "1002-") {
			in = false
		}
		clean := strings.TrimSpace(birdCode.ReplaceAllString(ln, ""))
		if in {
			out = append(out, clean)
		}
		if strings.HasPrefix(clean, "Description:") && strings.TrimSpace(strings.TrimPrefix(clean, "Description:")) == f.pick("a4", "a6") {
			in = true
			out = append(out, clean)
		}
	}
	return out
}

// label is the value of the first "Label: value" line in a section of BIRD's output.
func label(lines []string, name string) string {
	for _, l := range lines {
		if v, ok := strings.CutPrefix(l, name+":"); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func birdLabel(name string) func(*bgpEnv, family) string {
	return func(e *bgpEnv, f family) string { return label(e.block(f), name) }
}

// birdLimit reads the right-hand number of a timer BIRD prints as elapsed/configured.
func birdTimer(name string) func(*bgpEnv, family) string {
	return func(e *bgpEnv, f family) string {
		v := label(e.block(f), name)
		if i := strings.Index(v, "/"); i >= 0 {
			return v[i+1:]
		}
		return v
	}
}

// birdChannel reads a label inside one family's channel of the session.
func birdChannel(name string) func(*bgpEnv, family) string {
	return func(e *bgpEnv, f family) string {
		lines := e.block(f)
		for i, l := range lines {
			if l == "Channel "+f.pick("ipv4", "ipv6") {
				return label(lines[i:], name)
			}
		}
		return ""
	}
}

// birdLocalCaps are the lines of what BIRD announced in its OPEN.
func (e *bgpEnv) localCaps(f family) []string {
	var out []string
	in := false
	for _, l := range e.block(f) {
		switch {
		case l == "Local capabilities":
			in = true
		case l == "Neighbor capabilities" || strings.HasPrefix(l, "Session:"):
			in = false
		case in:
			out = append(out, l)
		}
	}
	return out
}

// birdAddPath is what BIRD announced for ADD-PATH, as one string.
func birdAddPath(e *bgpEnv, f family) string {
	caps := e.localCaps(f)
	for i, l := range caps {
		if l == "ADD-PATH" {
			return strings.Join(caps[i:min(i+3, len(caps))], " ")
		}
	}
	return "none"
}

// birdChannelNext reads the line after a label in one family's channel, under the label's own.
func birdChannelNext(name, next string) func(*bgpEnv, family) string {
	return func(e *bgpEnv, f family) string {
		lines := e.block(f)
		for i, l := range lines {
			if strings.HasPrefix(l, name+":") {
				return label(lines[i+1:min(i+3, len(lines))], next)
			}
		}
		return "none"
	}
}

// frrNeighbour is FRR's neighbour entry for the box.
func (e *bgpEnv) frrNeighbour(f family) map[string]any {
	var m map[string]map[string]any
	if json.Unmarshal([]byte(e.fa.vtysh("show bgp neighbors "+f.pick(bgpBox4, bgpBox6)+" json")), &m) != nil {
		return nil
	}
	for _, v := range m {
		return v
	}
	return nil
}

func jpath(m any, keys ...string) string {
	for _, k := range keys {
		mm, ok := m.(map[string]any)
		if !ok {
			return ""
		}
		m = mm[k]
	}
	switch v := m.(type) {
	case nil:
		return ""
	case float64:
		return show(v)
	case string:
		return v
	}
	b, _ := json.Marshal(m)
	return string(b)
}

func frrNeigh(keys ...string) func(*bgpEnv, family) string {
	return func(e *bgpEnv, f family) string { return jpath(e.frrNeighbour(f), keys...) }
}

// frrReceived is the path FRR has from the box for a prefix, from its detail of the prefix.
func (e *bgpEnv) frrReceived(f family, prefix string) map[string]any {
	af := f.pick("ipv4", "ipv6")
	var out struct {
		Paths []map[string]any `json:"paths"`
	}
	if json.Unmarshal([]byte(e.fa.vtysh("show bgp "+af+" unicast "+prefix+" json")), &out) != nil {
		return nil
	}
	for _, p := range out.Paths {
		if jpath(p, "peer", "peerId") == f.pick(bgpBox4, bgpBox6) {
			return p
		}
	}
	return nil
}

func frrRoute(prefix4, prefix6 string, keys ...string) func(*bgpEnv, family) string {
	return func(e *bgpEnv, f family) string {
		r := e.frrReceived(f, f.pick(prefix4, prefix6))
		if r == nil {
			return "absent"
		}
		if len(keys) == 0 {
			return "present"
		}
		return jpath(r, keys...)
	}
}

// birdRoute reads one attribute of the route BIRD took from the peer for a prefix.
func birdRoute(prefix4, prefix6, attr string) func(*bgpEnv, family) string {
	return func(e *bgpEnv, f family) string { return e.routeAttrOf(f, f.pick(prefix4, prefix6), attr) }
}

// birdStatus is the rest of a line of show status after a prefix.
func birdStatus(prefix string) func(*bgpEnv, family) string {
	return func(e *bgpEnv, f family) string {
		for _, ln := range strings.Split(e.birdc("show status"), "\n") {
			l := strings.TrimSpace(birdCode.ReplaceAllString(ln, ""))
			if v, ok := strings.CutPrefix(l, prefix); ok {
				return strings.TrimSpace(v)
			}
		}
		return ""
	}
}

// kernelBGP says whether the kernel has a BGP route for a prefix.
func kernelBGP(prefix4, prefix6 string) func(*bgpEnv, family) string {
	return func(e *bgpEnv, f family) string {
		out := e.b.NS.IP(f.flag, "route", "show", "proto", "bird", f.pick(prefix4, prefix6))
		if strings.Contains(out, f.pick(prefix4, prefix6)) {
			return "present"
		}
		return "absent"
	}
}

var metricRE = regexp.MustCompile(`metric (\d+)`)

// kernelMetric is the metric of every route the main table has for a prefix, joined by commas, so a stale
// route beside the new one reads as two and not as one unchanged route.
func kernelMetric(prefix4, prefix6 string) func(*bgpEnv, family) string {
	return func(e *bgpEnv, f family) string { return kernelMetrics(e, f, f.pick(prefix4, prefix6)) }
}

// kernelExplain is what a failed kernel-metric case keeps: the kernel's lines, BIRD's route and export, and
// the kernel protocol's log from the commit on (kernelMetricState).
func kernelExplain(prefix4, prefix6 string) func(*bgpEnv, family, int) string {
	return func(e *bgpEnv, f family, from int) string {
		return kernelMetricState(e, f, f.pick(prefix4, prefix6), from)
	}
}

func kernelBlackhole(prefix4, prefix6 string) func(*bgpEnv, family) string {
	return func(e *bgpEnv, f family) string {
		out := e.b.NS.IP(f.flag, "route", "show", "type", "blackhole")
		if strings.Contains(out, f.pick(prefix4, prefix6)) {
			return "present"
		}
		return "absent"
	}
}

func bgpCases() []bgpCase {
	return append([]bgpCase{
		{field: "hold-time", value: 6, read: birdTimer("Hold timer"), want: "6"},
		{field: "keepalive-time", value: 1, read: birdTimer("Keepalive timer"), want: "1"},
		// BIRD 3.4.0 scales the send hold time by the negotiated hold time over the configured one (200 at a
		// configured 180 and a negotiated 9 reads 10), so the case sets the hold time the neighbour will accept
		// and the number read back is the number written.
		{field: "send-hold-time", value: 200, base: obj{"hold-time": 9, "keepalive-time": 3}, baseBack: obj{"hold-time": nil, "keepalive-time": nil}, read: birdTimer("Send hold timer"), want: "200"},
		{field: "extended-messages", value: true, read: frrNeigh("neighborCapabilities", "extendedMessage"), want: "advertisedAndReceived"},
		{field: "enhanced-route-refresh", value: false, read: frrNeigh("neighborCapabilities", "enhancedRouteRefresh"), want: "advertised"},
		{field: "route-refresh", value: false, read: frrNeigh("neighborCapabilities", "routeRefresh"), want: "advertised"},
		{field: "enable-as4", value: false, read: frrNeigh("neighborCapabilities", "4byteAs"), want: "advertised"},
		{field: "advertise-hostname", value: true, read: frrNeigh("neighborCapabilities", "hostName", "rcvHostName"), want: "flintwall"},
		{field: "long-lived-graceful-restart", value: "yes", read: frrNeigh("neighborCapabilities", "longLivedGracefulRestart"), want: "advertisedAndReceived"},
		{field: "graceful-restart", value: "no", also: obj{"long-lived-graceful-restart": nil}, read: frrNeigh("neighborCapabilities", "gracefulRestart"), want: "advertised"},
		{field: "role", value: "customer", read: frrNeigh("remoteRole"), want: "customer"},
		{field: "network", value: []string{bgpNet4, "198.51.100.128/25"}, value6: []string{bgpNet6, "2001:db8:101::/48"}, peerOnly: true, read: frrRoute("198.51.100.128/25", "2001:db8:101::/48"), want: "present"},
		{field: "network-require-route", value: true, down: true, restore: false, restoreOnTemplate: true, read: frrRoute(bgpNet4, bgpNet6), want: "absent"},
		{field: "output-med", value: 77, read: frrRoute(bgpNet4, bgpNet6, "metric"), want: "77"},
		{field: "output-prepend", value: 2, read: frrRoute(bgpNet4, bgpNet6, "aspath", "string"), want: "64512 64512 64512"},
		{field: "output-communities", value: []string{"64512:100"}, read: frrRoute(bgpNet4, bgpNet6, "community", "string"), want: "64512:100"},
		{field: "output-large-communities", value: []string{"64512:1:2"}, read: frrRoute(bgpNet4, bgpNet6, "largeCommunity", "string"), want: "64512:1:2"},
		{field: "network-blackhole", value: true, read: kernelBlackhole(bgpNet4, bgpNet6), want: "present"},
		{field: "default-originate", value: "always", read: frrRoute("0.0.0.0/0", "::/0"), want: "present"},
		{field: "default-local-pref", value: 150, read: birdRoute("192.0.2.0/24", "2001:db8:300::/48", "bgp_local_pref"), want: "150"},
		{field: "input-local-pref", value: 250, read: birdRoute("192.0.2.0/24", "2001:db8:300::/48", "bgp_local_pref"), want: "250"},
		{field: "source-interface", value: "wan0", read: func(e *bgpEnv, f family) string {
			_, dev, _ := strings.Cut(label(e.block(f), "Neighbor address"), "%")
			return dev
		}, want: "wan0"},
		{field: "multihop", value: "yes", also: obj{"source-interface": nil}, read: func(e *bgpEnv, f family) string { return strings.TrimSuffix(label(e.block(f), "Session"), " AS4") }, want: "external multihop"},
		{field: "add-paths", value: "yes", read: birdAddPath, want: "ADD-PATH RX: ipv4 TX: ipv4", want6: "ADD-PATH RX: ipv6 TX: ipv6"},
		{field: "receive-limit", value: 50, v4only: true, read: birdChannel("Receive limit"), want: "50"},
		{field: "receive-limit-ipv6", value: 60, v6only: true, read: birdChannel("Receive limit"), want: "60"},
		{field: "receive-limit-action", value: "warn", read: birdChannelNext("Receive limit", "Action"), want: "warn"},
		{field: "input-limit", value: 70, read: birdChannel("Import limit"), want: "70"},
		{field: "input-limit-action", value: "block", also: obj{"input-limit": 70}, read: birdChannelNext("Import limit", "Action"), want: "block"},
		{field: "export-limit", value: 80, read: birdChannel("Export limit"), want: "80"},
		{field: "export-limit-action", value: "block", also: obj{"export-limit": 80}, read: birdChannelNext("Export limit", "Action"), want: "block"},
		{field: "guard-special-purpose", value: true, restore: false, restoreOnTemplate: true, read: kernelBGP("192.0.2.0/24", "2001:db8:300::/48"), want: "absent"},
		{field: "max-prefix-length", value: 23, v4only: true, read: kernelBGP("192.0.2.0/24", "2001:db8:300::/48"), want: "absent"},
		{field: "max-prefix-length-ipv6", value: 47, v6only: true, read: kernelBGP("192.0.2.0/24", "2001:db8:300::/48"), want: "absent"},
		{field: "remote-as", value: 64501, peerOnly: true, down: true, restore: 64500, read: birdLabel("Neighbor AS"), want: "64501"},
		{field: "disabled", value: true, peerOnly: true, down: true, read: func(e *bgpEnv, f family) string {
			if jpath(e.frrNeighbour(f), "bgpState") == "Established" {
				return "up"
			}
			return "down"
		}, want: "down"},
		// The daemon's own, from show status.
		{field: "router-id", value: "192.0.2.99", only: "/routing/bird", read: birdStatus("Router ID is"), want: "192.0.2.99"},
		{field: "hostname", value: "edge1", only: "/routing/bird", read: birdStatus("Hostname is"), want: "edge1"},
		// The instance's own.
		{field: "router-id", value: "192.0.2.77", only: "/routing/bgp/instance", read: frrNeigh("remoteRouterId"), want: "192.0.2.77"},
		{field: "as", value: 64599, restore: 64512, only: "/routing/bgp/instance", down: true, read: birdLabel("Local AS"), want: "64599"},
		{field: "disabled", value: true, only: "/routing/bgp/instance", down: true, read: func(e *bgpEnv, f family) string {
			if jpath(e.frrNeighbour(f), "bgpState") == "Established" {
				return "up"
			}
			return "down"
		}, want: "down"},
	}, append(bgpCases2(), append(bgpCases3(), append(bgpCases4(), bgpCases5()...)...)...)...)
}

// bgpLab is a box and one FRR neighbour, a session per family, every peer under one template that
// holds the settings the sessions need, and the instance and the chain that takes everything.
func newBGPLab(t *testing.T) *bgpEnv {
	requireBIRD(t)
	b := newBox(t, "fw")
	isp := newNS(t, "isp")
	veth(t, b.NS, "wan0", isp, "isp0")
	isp.Run("sysctl", "-w", "net.ipv6.conf.isp0.keep_addr_on_down=1")
	isp.IP("addr", "add", bgpFar4+"/29", "dev", "isp0")
	isp.IP("-6", "addr", "add", bgpFar6+"/64", "dev", "isp0", "nodad")
	var n4, n6 []string
	for _, r := range rtRoutes {
		if r.v6 {
			n6 = append(n6, r.prefix)
		} else {
			n4 = append(n4, r.prefix)
		}
	}
	fa := startFRR(t, isp, map[string]string{"bgpd": bgpFRRConf(false, n4, n6), "bfdd": bgpBFDConf()})
	for _, a := range []struct{ addr, af string }{{bgpBox4b, "ipv4"}, {bgpBox6b, "ipv6"}} {
		fa.vtyshAll("configure terminal", "router bgp 64500", "neighbor "+a.addr+" remote-as 64512", "neighbor "+a.addr+" timers 3 9",
			"address-family "+a.af+" unicast", "neighbor "+a.addr+" activate", "exit-address-family")
	}
	b.Start()
	e := &bgpEnv{t: t, b: b, fa: fa, peers: map[string]string{}}
	x := b.Begin()
	x.Add("/interface/loopback", obj{"name": "lo0"})
	x.Add("/ip/address", obj{"address": "192.0.2.1/32", "interface": "lo0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:1::1/128", "interface": "lo0"})
	x.Add("/ip/address", obj{"address": bgpBox4 + "/29", "interface": "wan0"})
	x.Add("/ip/address", obj{"address": bgpBox4b + "/29", "interface": "wan0"})
	x.Add("/ip/address", obj{"address": bgpBox6b + "/64", "interface": "wan0"})
	x.Add("/routing/filter", obj{"chain": "none", "action": "reject"})
	altID := x.Add("/routing/table", obj{"name": "alt"})
	x.Add("/ip/address", obj{"address": bgpBox6 + "/64", "interface": "wan0"})
	e.inst = x.Add("/routing/bgp/instance", obj{"name": "edge", "as": 64512})
	e.bfd = x.Add("/routing/bfd", obj{"name": "wan", "scope": "interface", "interfaces": []string{"wan0"}})
	x.Add("/routing/filter", obj{"chain": "all", "action": "accept"})
	// The guard's special-purpose part would reject every documentation prefix the neighbour sends:
	// off in the template, and a case turns it on.
	e.tmpl = x.Add("/routing/bgp/template", obj{"name": "base", "instance": e.inst, "in-filter": "all", "guard-special-purpose": false, "network-require-route": false})
	for _, p := range []struct{ name, fam, addr, net string }{{"a4", "ipv4", bgpFar4, bgpNet4}, {"a6", "ipv6", bgpFar6, bgpNet6}} {
		e.peers[p.fam] = x.Add("/routing/bgp/peer", obj{"name": p.name, "template": e.tmpl, "remote-address": p.addr, "remote-as": 64500, "network": []string{p.net}})
	}
	x.Commit()
	e.alt = altID
	e.up(t, 90*time.Second)
	return e
}

// up waits for both sessions to be established, on BIRD's account and FRR's.
func (e *bgpEnv) up(t *testing.T, d time.Duration) bool {
	t.Helper()
	return poll(d, func() bool {
		for _, f := range both {
			if label(e.block(f), "BGP state") != "Established" || jpath(e.frrNeighbour(f), "bgpState") != "Established" {
				return false
			}
			// The session is the peer row's: BIRD names its neighbour and AS, and the instance's AS, as the rows say.
			b := e.block(f)
			if n, _, _ := strings.Cut(label(b, "Neighbor address"), "%"); n != f.pick(bgpFar4, bgpFar6) || label(b, "Neighbor AS") != "64500" || label(b, "Local AS") != "64512" {
				t.Errorf("%s: BIRD has neighbour %q AS %q, local AS %q", f.name, label(b, "Neighbor address"), label(b, "Neighbor AS"), label(b, "Local AS"))
			}
		}
		return true
	})
}

type bgpRow struct{ id, fam string }

// restoreTo is what a case's field goes back to: its own restore value, the peer's network, or unset.
func (c bgpCase) restoreTo(path string) any {
	if c.restore != nil && !(c.restoreOnTemplate && path == "/routing/bgp/peer") {
		return c.restore
	}
	if c.field == "network" && path == "/routing/bgp/peer" {
		return "@network"
	}
	return nil
}

func (e *bgpEnv) setKeys(path string, rows []bgpRow, o obj) {
	rows = e.withExtra(path, rows)
	x := e.b.Begin()
	for _, r := range rows {
		x.Set(path, r.id, o)
	}
	x.Commit()
}

func (e *bgpEnv) clearKeys(path string, rows []bgpRow, o obj) {
	back := obj{}
	for k := range o {
		back[k] = nil
	}
	e.setKeys(path, rows, back)
}

// applyBack puts a case's field back, and what was set with it, in one commit.
func (e *bgpEnv) applyBack(path string, rows []bgpRow, c bgpCase) {
	rows = e.withExtra(path, rows)
	x := e.b.Begin()
	for _, r := range rows {
		v := c.restoreTo(path)
		if v == "@name" {
			v = map[string]string{"ipv4": "a4", "ipv6": "a6"}[r.fam]
		}
		if v == "@network" {
			v = []string{map[string]string{"ipv4": bgpNet4, "ipv6": bgpNet6}[r.fam]}
		}
		back := obj{c.field: v}
		for k := range c.also {
			if k != c.field {
				back[k] = nil
			}
		}
		x.Set(path, r.id, back)
	}
	x.Commit()
}

func (e *bgpEnv) apply(path string, rows []bgpRow, c bgpCase, value any) {
	rows = e.withExtra(path, rows)
	x := e.b.Begin()
	for _, r := range rows {
		v := value
		if r.fam == "ipv6" && c.value6 != nil && value != nil && value != "@network" && value != "@name" {
			v = c.value6
		}
		if v == "@name" {
			v = r.fam[:0] + map[string]string{"ipv4": "a4", "ipv6": "a6"}[r.fam]
		}
		if v == "@network" {
			v = []string{map[string]string{"ipv4": bgpNet4, "ipv6": bgpNet6}[r.fam]}
		}
		x.Set(path, r.id, obj{c.field: v})
		if c.also != nil && value != nil {
			x.Set(path, r.id, c.also)
		}
	}
	x.Commit()
}

// TestEveryBGPSetting is every case on every path, one after the other: about 4 hours. The shards run it as the
// TestEveryBGPSetting<Part> tests below instead (bgpShards), each a pass of one path or a share of the peer pass's
// cases, in a lab of its own, so no shard has more than about an hour of it. The share of a case is its place in
// the pass's list modulo the part count, and every case still runs in exactly one part (the unit test below).
func TestEveryBGPSetting(t *testing.T) { everyBGPSetting(t, "", 0, 1) }

// bgpShard is one part of TestEveryBGPSetting for the shards: path is the pass it runs, and the cases whose place
// in the pass modulo chunks is chunk.
type bgpShard struct {
	name         string
	path         string
	chunk, chunks int
}

var bgpShards = []bgpShard{
	{"Peer0", "/routing/bgp/peer", 0, 4}, {"Peer1", "/routing/bgp/peer", 1, 4}, {"Peer2", "/routing/bgp/peer", 2, 4}, {"Peer3", "/routing/bgp/peer", 3, 4},
	{"Template0", "/routing/bgp/template", 0, 4}, {"Template1", "/routing/bgp/template", 1, 4}, {"Template2", "/routing/bgp/template", 2, 4}, {"Template3", "/routing/bgp/template", 3, 4},
	{"Instance", "/routing/bgp/instance", 0, 1}, {"Bird", "/routing/bird", 0, 1},
	{"Bfd", "/routing/bfd", 0, 1}, {"Table", "/routing/table", 0, 1},
}

func TestEveryBGPSettingPeer0(t *testing.T)    { runBGPShard(t, "Peer0") }
func TestEveryBGPSettingPeer1(t *testing.T)    { runBGPShard(t, "Peer1") }
func TestEveryBGPSettingPeer2(t *testing.T)    { runBGPShard(t, "Peer2") }
func TestEveryBGPSettingPeer3(t *testing.T)    { runBGPShard(t, "Peer3") }
func TestEveryBGPSettingTemplate0(t *testing.T) { runBGPShard(t, "Template0") }
func TestEveryBGPSettingTemplate1(t *testing.T) { runBGPShard(t, "Template1") }
func TestEveryBGPSettingTemplate2(t *testing.T) { runBGPShard(t, "Template2") }
func TestEveryBGPSettingTemplate3(t *testing.T) { runBGPShard(t, "Template3") }
func TestEveryBGPSettingInstance(t *testing.T) { runBGPShard(t, "Instance") }
func TestEveryBGPSettingBird(t *testing.T)     { runBGPShard(t, "Bird") }
func TestEveryBGPSettingBfd(t *testing.T)      { runBGPShard(t, "Bfd") }
func TestEveryBGPSettingTable(t *testing.T)    { runBGPShard(t, "Table") }

// runBGPShard runs the part of that name from bgpShards, the one place a part's path and chunk are written.
func runBGPShard(t *testing.T, name string) {
	for _, s := range bgpShards {
		if s.name == name {
			everyBGPSetting(t, s.path, s.chunk, s.chunks)
			return
		}
	}
	t.Fatalf("no part %s in bgpShards", name)
}

// everyBGPSetting runs the passes of one path (all of them when only is empty), and of those, the cases that fall
// to this chunk.
func everyBGPSetting(t *testing.T, only string, chunk, chunks int) {
	e := newBGPLab(t)
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	for _, pass := range []struct {
		path string
		ids  []bgpRow
	}{
		{"/routing/bgp/peer", []bgpRow{{e.peers["ipv4"], "ipv4"}, {e.peers["ipv6"], "ipv6"}}},
		{"/routing/bgp/template", []bgpRow{{e.tmpl, ""}}},
		{"/routing/bgp/instance", []bgpRow{{e.inst, ""}}},
		{"/routing/bird", []bgpRow{{"", ""}}},
		{"/routing/bfd", []bgpRow{{e.bfd, ""}}},
		{"/routing/table", []bgpRow{{e.alt, ""}}},
	} {
		pass := pass
		if only != "" && pass.path != only {
			continue
		}
		t.Run(strings.NewReplacer("/routing/bgp/", "", "/routing/", "", "/", "-").Replace(pass.path), func(t *testing.T) {
			e.t = t
			e.b.t, e.b.NS.t = t, t
			if pass.path == "/routing/bgp/template" {
				// The peer pass puts in-filter back as the peer's own row ("all"), which would hide every
				// template value of it: the template pass starts with the peers inheriting it, as the lab made them.
				e.clearKeys("/routing/bgp/peer", []bgpRow{{e.peers["ipv4"], "ipv4"}, {e.peers["ipv6"], "ipv6"}}, obj{"in-filter": nil})
			}
			place := -1
			for _, c := range bgpCases() {
				if !bgpCovers(reg, pass.path, c) || !devOnly(c.field) {
					continue
				}
				place++
				if place%chunks != chunk {
					continue
				}
				kick := func() {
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
				if !e.up(t, 90*time.Second) {
					// BIRD can call a session established that the neighbour calls Active: restarting the sessions starts it over.
					t.Logf("%s: the sessions are not both established before the case (%s); restarting them", c.field, e.diag())
					kick()
					if !e.up(t, 120*time.Second) {
						t.Fatalf("%s: the sessions are not both established before the case: %s", c.field, e.diag())
					}
				}
				fams := both
				if c.v4only {
					fams = []family{ipv4}
				}
				if c.v6only {
					fams = []family{ipv6}
				}
				want := func(f family) string {
					if f.v == 6 && c.want6 != "" {
						return c.want6
					}
					return c.want
				}
				// What it reads before the neighbour and the base are touched, which it goes back to.
				plain := map[string]string{}
				if c.prep != nil || len(c.base) > 0 {
					for _, f := range fams {
						plain[f.name] = c.read(e, f)
					}
				}
				if c.prep != nil {
					c.prep(e)
					// A change at the neighbour can drop the session, and BIRD waits before it tries again.
					if !c.noUp && !e.up(t, 40*time.Second) {
						// BIRD waits longer to start again after each error: restarting the sessions starts it over.
						kick()
						e.up(t, 120*time.Second)
					}
					time.Sleep(8 * time.Second)
				}
				if len(c.base) > 0 {
					e.setKeys(pass.path, pass.ids, c.base)
					if !c.noUp {
						e.up(t, 60*time.Second)
					} else if c.baseUp && !e.up(t, 40*time.Second) {
						e.restartPeers()
						e.up(t, 90*time.Second)
					}
				}
				defs := map[string]string{}
				for _, f := range fams {
					defs[f.name] = c.read(e, f)
					if defs[f.name] == want(f) {
						t.Errorf("%s %s: reads %q with the setting at its default, so this case can't fail", c.field, f.name, defs[f.name])
					}
				}
				mark := 0
				if c.explain != nil {
					mark = sysLogMark(e)
				}
				e.apply(pass.path, pass.ids, c, c.value)
				got := map[string]string{}
				ok := poll(120*time.Second, func() bool {
					ok := true
					for _, f := range fams {
						got[f.name] = c.read(e, f)
						ok = ok && got[f.name] == want(f)
					}
					return ok
				})
				if !ok {
					t.Errorf("%s=%v on %s: the daemons show %v, not %q", c.field, c.value, pass.path, got, c.want)
					if c.explain != nil {
						for _, f := range fams {
							t.Logf("%s %s:\n%s", c.field, f.name, c.explain(e, f, mark))
						}
					}
				} else {
					seenBGP[pass.path+" "+c.field] = true
				}
				// Put everything back, and wait until the daemons say so, so the next case starts from the default.
				if len(plain) == 0 {
					plain = defs
				}
				// The field and what went with it go back in one commit, since the rules on a row can need both gone together.
				e.applyBack(pass.path, pass.ids, c)
				if len(c.base) > 0 {
					if c.baseBack != nil {
						e.setKeys(pass.path, pass.ids, c.baseBack)
					} else {
						e.clearKeys(pass.path, pass.ids, c.base)
					}
				}
				if c.unprep != nil {
					c.unprep(e)
				}
				back := func(d time.Duration) bool {
					return poll(d, func() bool {
						for _, f := range fams {
							if c.read(e, f) != plain[f.name] {
								return false
							}
						}
						return true
					})
				}
				if !c.noSettle && !back(60*time.Second) {
					// Some changes leave a session that BIRD calls established and the neighbour calls Active, until
					// it is restarted: the case says so and restarts it.
					t.Logf("%s on %s: put back, and the daemons still show %s; restarting the sessions", c.field, pass.path, e.diag())
					kick()
					if !back(120 * time.Second) {
						t.Errorf("%s on %s: after it was put back the daemons did not return to %v", c.field, pass.path, plain)
						t.Logf("  kernel: %s %s  bird: %s", e.b.NS.IP("-4", "route", "show", "table", "all", "proto", "bird"), e.b.NS.IP("-6", "route", "show", "table", "all", "proto", "bird"), e.birdc("show protocols"))
					}
				}
				if !e.up(t, 45*time.Second) {
					t.Logf("%s on %s: put back, and the neighbour still shows %s; restarting the sessions", c.field, pass.path, e.diag())
					kick()
				}
			}
		})
	}
	// The coverage list below is built from the table, so it is only true if every case it lists ran.
	for _, p := range bgpPaths {
		if os.Getenv("FW_ES_ONLY") != "" {
			break
		}
		if only != "" && p != only {
			continue
		}
		place := -1
		for _, c := range bgpCases() {
			if !bgpCovers(reg, p, c) {
				continue
			}
			place++
			if place%chunks == chunk && !seenBGP[p+" "+c.field] {
				t.Errorf("%s %s was not read back", p, c.field)
			}
		}
	}
}

var bgpPaths = []string{"/routing/bgp/peer", "/routing/bgp/template", "/routing/bgp/instance", "/routing/bird", "/routing/bfd", "/routing/table"}

// bgpCovers says a case is run on an object: the template can't carry what only a peer can say.
func bgpCovers(reg *schema.Registry, path string, c bgpCase) bool {
	o := reg.Object(path)
	if o == nil || o.Field(c.field) == nil || path == "/routing/bgp/template" && c.peerOnly || path == "/routing/bgp/peer" && c.templateOnly {
		return false
	}
	if c.only != "" {
		return c.only == path
	}
	return path == "/routing/bgp/peer" || path == "/routing/bgp/template"
}

// The fields TestEverySetting counts as read back, each from the cases above.
func init() {
	reg, err := all.Registry()
	if err != nil {
		panic(err)
	}
	for _, p := range bgpPaths {
		for _, c := range bgpCases() {
			if bgpCovers(reg, p, c) {
				coveredBy(map[string]string{p + " " + c.field: "set and read back from BIRD, FRR and the kernel in TestEveryBGPSetting, on a peer and on the template it inherits from, IPv4 and IPv6"})
			}
		}
	}
}

// seenBGP is what TestEveryBGPSetting has read back in this run.
var seenBGP = map[string]bool{}

// devOnly limits a run to the fields in FW_ES_ONLY, while a case is being worked out. A run with it set
// does not check the coverage.
func devOnly(field string) bool {
	only := os.Getenv("FW_ES_ONLY")
	return only == "" || strings.Contains(","+only+",", ","+field+",")
}

// diag is what both daemons say of the sessions, for a failure to show.
func (e *bgpEnv) diag() string {
	var out []string
	for _, f := range both {
		b := e.block(f)
		out = append(out, f.name+": BIRD "+label(b, "BGP state")+" last error "+label(b, "Last error")+", FRR "+jpath(e.frrNeighbour(f), "bgpState")+" "+jpath(e.frrNeighbour(f), "lastResetDueTo"))
	}
	return strings.Join(out, "; ")
}

// The parts the shards run must be all of TestEveryBGPSetting: each path has its parts, a path's chunks are
// 0 to chunks-1 once each, every part gets cases to run (a
// chunk with none would pass without testing anything). The control: the cases do spread over the peer's
// four chunks, so the loop saw them.
func TestEveryBGPSettingPartsCoverTheWhole(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range bgpPaths {
		chunks, seen := 0, map[int]int{}
		for _, s := range bgpShards {
			if s.path != p {
				continue
			}
			if chunks != 0 && chunks != s.chunks {
				t.Errorf("%s: parts disagree on the chunk count", p)
			}
			chunks = s.chunks
			seen[s.chunk]++
		}
		if chunks == 0 {
			t.Errorf("%s has no part", p)
		}
		for i := 0; i < chunks; i++ {
			if seen[i] != 1 {
				t.Errorf("%s: chunk %d of %d is in %d parts, want 1", p, i, chunks, seen[i])
			}
		}
		n := 0
		for _, c := range bgpCases() {
			if bgpCovers(reg, p, c) {
				n++
			}
		}
		if n < chunks {
			t.Errorf("%s: %d cases over %d chunks leaves a chunk empty", p, n, chunks)
		}
		t.Logf("%s: %d cases in %d chunk(s)", p, n, chunks)
	}
}
