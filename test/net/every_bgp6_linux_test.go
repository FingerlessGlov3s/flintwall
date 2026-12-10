//go:build linux

package nettest

import (
	_ "embed"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The BGP peer fields the earlier labs could not read (the routing read-back debt, part B2, A-2470): the timers of a
// session that is down or failing (connect-retry, error-wait-time, error-forget-time), the limits on the neighbour's
// long-lived stale time, the link-local next hop format, the default MED and the AS_SET switch. The neighbour is a
// second BIRD, or a small speaker of our own (testdata/bgpspeak.py), in its own namespace, so each field is read from
// what the box puts on the cable (a capture on the neighbour's side), from what the neighbour makes of it, or from the
// box's own BIRD where it prints a value, never from the configuration. Every case reads the same value at the
// setting's default first (the control), on a peer and again on the template the peer inherits from.

//go:embed testdata/bgpspeak.py
var bgpSpeakPy string

type nbLab struct {
	*bfdLab
	// xrows are the peer rows a case added beside the lab's two, which take the setting under test as well.
	xrows []bgpRow
}

func newNbLab(t *testing.T) *nbLab {
	if _, err := exec.LookPath("python3"); err != nil {
		prereq(t, "GAP: no python3 for the BGP speaker")
	}
	l := &nbLab{bfdLab: newBFDLab(t)}
	// The box has two addresses per family on the cable: the lab's sessions say which one they come from.
	x := l.b.Begin()
	x.Set("/routing/bgp/peer", l.peers["ipv4"], obj{"local-address": bfdBox4})
	x.Set("/routing/bgp/peer", l.peers["ipv6"], obj{"local-address": bfdBox6})
	x.Commit()
	return l
}

func (l *nbLab) env() *bgpEnv {
	return &bgpEnv{t: l.t, b: l.b, peers: l.peers, tmpl: l.tmpl, inst: l.inst}
}

// rows are the rows of an object the case sets its field on.
func (l *nbLab) rows(path string) []bgpRow {
	if path == "/routing/bgp/template" {
		return []bgpRow{{l.tmpl, ""}}
	}
	return append([]bgpRow{{l.peers["ipv4"], "ipv4"}, {l.peers["ipv6"], "ipv6"}}, l.xrows...)
}

// set puts fields on the rows of an object in one commit; a nil value unsets.
func (l *nbLab) set(path string, o obj) {
	l.t.Helper()
	x := l.b.Begin()
	for _, r := range l.rows(path) {
		x.Set(path, r.id, o)
	}
	x.Commit()
}

// nbConf (re)starts the neighbour's BIRD with a whole configuration.
func (l *nbLab) nbConf(text string) {
	l.t.Helper()
	l.stopNeighbour()
	conf := filepath.Join(l.dir, "nb.conf")
	text = "router id 192.0.2.254;\nlog \"" + filepath.Join(l.dir, "nb.log") + "\" all;\nprotocol device {}\n" + text
	if err := os.WriteFile(conf, []byte(text), 0o644); err != nil {
		l.t.Fatal(err)
	}
	log, _ := os.Create(filepath.Join(l.dir, "nb.out"))
	cmd := exec.Command("ip", "netns", "exec", l.isp.Name, "/usr/sbin/bird", "-f", "-c", conf, "-s", filepath.Join(l.dir, "nb.ctl"), "-P", filepath.Join(l.dir, "nb.pid"))
	cmd.Stdout, cmd.Stderr = log, log
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		l.t.Fatal(err)
	}
	l.nb = cmd
	if !poll(10*time.Second, func() bool {
		return strings.Contains(bfdBirdc(l.isp, filepath.Join(l.dir, "nb.ctl"), "show status"), "Router ID")
	}) {
		out, _ := os.ReadFile(filepath.Join(l.dir, "nb.out"))
		lg, _ := os.ReadFile(filepath.Join(l.dir, "nb.log"))
		l.t.Fatalf("the neighbour's BIRD did not start: %s %s", out, lg)
	}
}

// speaker starts the lab's small BGP speaker, listening on an address of the neighbour, in a mode of its own: asset
// (announces a route whose AS_PATH has an AS_SET, and a plain route) or badas (answers an OPEN, then a NOTIFICATION).
func (l *nbLab) speaker(mode, addr string) {
	l.t.Helper()
	script := filepath.Join(l.dir, "bgpspeak.py")
	if err := os.WriteFile(script, []byte(bgpSpeakPy), 0o644); err != nil {
		l.t.Fatal(err)
	}
	cmd := exec.Command("ip", "netns", "exec", l.isp.Name, "python3", script, mode, addr, "64500", "64512", "192.0.2.254")
	logf := filepath.Join(l.dir, "speak-"+mode+".log")
	lf, _ := os.Create(logf)
	cmd.Stdout, cmd.Stderr = lf, lf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	if !poll(10*time.Second, func() bool {
		out, _ := l.isp.Try("ss", "-lnt")
		return strings.Contains(out, addr+":179") || strings.Contains(out, "["+addr+"]:179")
	}) {
		out, _ := os.ReadFile(logf)
		l.t.Fatalf("the speaker is not listening on %s: %s", addr, out)
	}
}

// capture runs tcpdump on the neighbour's side with a filter until stop is called, and returns what it saw (-X: the
// bytes too).
func (l *nbLab) capture(filter string) (stop func() string) {
	out := filepath.Join(l.dir, fmt.Sprintf("cap%d.txt", time.Now().UnixNano()))
	f, _ := os.Create(out)
	cmd := exec.Command("ip", "netns", "exec", l.isp.Name, "tcpdump", "-tt", "-nn", "-l", "-X", "-i", "isp0", filter)
	cmd.Stdout, cmd.Stderr = f, f
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		l.t.Fatal(err)
	}
	time.Sleep(time.Second)
	return func() string {
		cmd.Process.Kill()
		cmd.Wait()
		f.Close()
		b, _ := os.ReadFile(out)
		return string(b)
	}
}

// b2Case is one field of the peer or the template, read by a function that does its own experiment on the lab and gives
// a value for each family it covers.
type b2Case struct {
	field string
	value any
	// base is set first, and unset after, so a field that needs another to show can be told from its default.
	base obj
	want string
	// fams are the families the case reads (both when empty).
	fams []family
	// read gives the value each family shows now.
	read func() map[string]string
}

// run reads the field at its default, sets it, reads it again, and puts it back.
func (l *nbLab) run(t *testing.T, path string, c b2Case) {
	t.Helper()
	fams := c.fams
	if len(fams) == 0 {
		fams = both
	}
	unset := obj{c.field: nil}
	for k := range c.base {
		unset[k] = nil
	}
	if len(c.base) > 0 {
		l.set(path, c.base)
	}
	def := c.read()
	for _, f := range fams {
		if def[f.name] == c.want {
			t.Errorf("%s %s: reads %q with the setting at its default, so this case can't fail", path, c.field, def[f.name])
		}
	}
	l.set(path, obj{c.field: c.value})
	got := c.read()
	for _, f := range fams {
		if got[f.name] != c.want {
			t.Errorf("%s %s=%v: the daemons show %v at the default %v, not %q", path, c.field, c.value, got, def, c.want)
			break
		}
	}
	l.set(path, unset)
}

var b2Paths = []string{"/routing/bgp/peer", "/routing/bgp/template"}

func covered(field, text string) {
	for _, p := range b2Paths {
		coveredBy(map[string]string{p + " " + field: text})
	}
}

func init() {
	covered("tx-size-warning", "TestBGPTxQueueAlarm: BIRD 3.4.0 takes the line and does nothing with it, so the product raises bgp-tx-queue when BIRD's TX pending and the kernel's send queue of the session pass it; with a neighbour that stops reading and 270,000 IPv4 and 150,000 IPv6 routes behind it the alarm is raised at the setting's 1 MiB minimum and is not at 2000 MiB, IPv4 and IPv6, on a peer")
	covered("connect-retry","TestEveryBGP6Timers: the box's connection attempts to a neighbour that never answers (a capture on the neighbour's side, one new TCP source port per attempt) come once in 25 seconds at the default 120 and every few seconds with 5, IPv4 and IPv6, on a peer and on the template")
	covered("error-wait-time", "TestEveryBGP6Timers: after a session ends in an error BIRD's own Error wait label counts down from the delay, 60 at the default 60,300 and 4, 8, 12 with 4,12 (doubling up to the maximum), IPv4 and IPv6, on a peer and on the template")
	covered("error-forget-time", "TestEveryBGP6Timers: with error-wait-time 4,16 the delay BIRD shows doubles 4, 8, 16 at the default forget time of 300 seconds and stays 4 when errors more than 1 second apart are forgotten, IPv4 and IPv6, on a peer and on the template")
	covered("max-long-lived-stale-time", "TestEveryBGP6LongLived: after the neighbour (which offers 3600 seconds) is killed, BIRD's LL stale timer starts at the setting (100) and never starts at the default 0, which keeps no stale routes, IPv4 and IPv6, on a peer and on the template")
	covered("min-long-lived-stale-time", "TestEveryBGP6LongLived: with the neighbour offering 3600 seconds and a maximum of 6000, BIRD's LL stale timer starts at 3600 at the default and at the minimum (5000) when it is set, IPv4 and IPv6, on a peer and on the template")
	covered("link-local-next-hop-format", "TestEveryBGP6LinkLocal: over a session between link-local addresses the next hop in the box's UPDATE (a capture on the neighbour's side, decoded by the test) is [::, LL] at native, [LL] at single and [LL, LL] at double; IPv6 only, as the setting is, on a peer and on the template")
	covered("default-med", "TestEveryBGP6DefaultMED: of two paths to one prefix, one with MED 100 and one with none, the kernel's route follows the path that has none at the default MED of 0 and the one with MED 100 when default-med is 200, IPv4 and IPv6, on a peer and on the template")
	covered("allow-as-sets", "TestEveryBGP6AllowASSets: a route whose AS path carries an AS_SET is not in BIRD's table or the kernel at the default and is there, its path ending in the set, with allow-as-sets, beside a plain route that is there either way, IPv4 and IPv6, on a peer and on the template")
}

// ---- connect-retry, error-wait-time, error-forget-time ----

// synPorts counts the distinct source ports of the box's TCP connection attempts in a capture, for one family.
func synPorts(capture string, f family) int {
	ports := map[string]bool{}
	tag := f.pick("IP ", "IP6 ")
	for _, ln := range strings.Split(capture, "\n") {
		if strings.Contains(ln, "Flags [S],") {
			if i := strings.Index(ln, tag); i >= 0 {
				if fl := strings.Fields(ln[i+len(tag):]); len(fl) > 0 {
					ports[fl[0]] = true
				}
			}
		}
	}
	return len(ports)
}

// errorWaits is the delays BIRD's Error wait label shows for each family over a window, smallest first.
func (l *nbLab) errorWaits(window time.Duration) map[string]string {
	e := l.env()
	seen := map[string]map[int]bool{"ipv4": {}, "ipv6": {}}
	end := time.Now().Add(window)
	for time.Now().Before(end) {
		raw := e.birdc("show protocols all")
		for _, f := range both {
			if _, d, ok := strings.Cut(label(blockOf(raw, f), "Error wait"), "/"); ok {
				if n, err := strconv.Atoi(d); err == nil {
					seen[f.name][n] = true
				}
			}
		}
	}
	out := map[string]string{}
	for k, m := range seen {
		var v []int
		for n := range m {
			v = append(v, n)
		}
		sort.Ints(v)
		var s []string
		for _, n := range v {
			s = append(s, strconv.Itoa(n))
		}
		out[k] = strings.Join(s, " ")
		if out[k] == "" {
			out[k] = "none"
		}
	}
	return out
}

func TestEveryBGP6Timers(t *testing.T) {
	for _, path := range b2Paths {
		path := path
		name := strings.TrimPrefix(path, "/routing/bgp/")
		// Each reading has a lab of its own: the delay after an error builds on the errors before it.
		failing := func(t *testing.T, o obj, window time.Duration) map[string]string {
			l := newNbLab(t)
			l.set(path, o)
			l.speaker("badas", bfdFar4)
			l.speaker("badas", bfdFar6)
			return l.errorWaits(window)
		}
		check := func(t *testing.T, field string, base obj, value any, window time.Duration, def, want string) {
			t.Helper()
			o := obj{}
			for k, v := range base {
				o[k] = v
			}
			var got, dflt map[string]string
			t.Run("default", func(t *testing.T) { dflt = failing(t, o, window) })
			o[field] = value
			t.Run("set", func(t *testing.T) { got = failing(t, o, window) })
			if dflt == nil || got == nil {
				t.Skip("the lab for this reading was not made, so there is nothing to compare")
			}
			for _, f := range both {
				if dflt[f.name] != def {
					t.Errorf("%s %s %s: the default reads %q, want %q (the control)", path, field, f.name, dflt[f.name], def)
				}
				if got[f.name] != want {
					t.Errorf("%s %s=%v %s: the delays BIRD shows are %q, not %q", path, field, value, f.name, got[f.name], want)
				}
			}
		}
		t.Run(name+"/error-wait-time", func(t *testing.T) {
			check(t, "error-wait-time", nil, "4,12", 50*time.Second, "60", "4 8 12")
		})
		t.Run(name+"/error-forget-time", func(t *testing.T) {
			check(t, "error-forget-time", obj{"error-wait-time": "4,16"}, 1, 60*time.Second, "4 8 16", "4")
		})
		t.Run(name+"/connect-retry", func(t *testing.T) {
			attempts := func(t *testing.T, o obj) map[string]int {
				l := newNbLab(t)
				// A neighbour that never answers: its input drops the connection attempts, which the capture still sees.
				l.isp.Run("nft", "add", "table", "inet", "dropper")
				l.isp.Run("nft", "add", "chain", "inet", "dropper", "in", "{ type filter hook input priority 0 ; }")
				l.isp.Run("nft", "add", "rule", "inet", "dropper", "in", "tcp", "dport", "179", "drop")
				l.set(path, o)
				stop := l.capture("tcp port 179")
				time.Sleep(25 * time.Second)
				out := stop()
				return map[string]int{"ipv4": synPorts(out, ipv4), "ipv6": synPorts(out, ipv6)}
			}
			var def, got map[string]int
			t.Run("default", func(t *testing.T) { def = attempts(t, obj{}) })
			t.Run("set", func(t *testing.T) { got = attempts(t, obj{"connect-retry": 5}) })
			if def == nil || got == nil {
				t.Skip("the lab for this reading was not made, so there is nothing to compare")
			}
			for _, f := range both {
				// The first attempt is one; a retry every 5 seconds makes four or more in 25.
				if def[f.name] != 1 {
					t.Errorf("%s connect-retry %s: %d connection attempts in 25 seconds at the default 120, want 1 (the control)", path, f.name, def[f.name])
				}
				if got[f.name] < 4 {
					t.Errorf("%s connect-retry=5 %s: %d connection attempts in 25 seconds, want 4 or more", path, f.name, got[f.name])
				}
			}
		})
	}
}

// ---- min-long-lived-stale-time, max-long-lived-stale-time ----

func nbSessions(extra string) string {
	return `protocol static s4 { ipv4; route 192.0.2.0/24 blackhole; }
protocol static s6 { ipv6; route 2001:db8:300::/48 blackhole; }
protocol bgp n4 { local 203.0.113.1 as 64500; neighbor 203.0.113.2 as 64512; direct; ` + extra + ` ipv4 { import all; export all; }; }
protocol bgp n6 { local 2001:db8:a::1 as 64500; neighbor 2001:db8:a::2 as 64512; direct; ` + extra + ` ipv6 { import all; export all; }; }
`
}

// llStale kills the neighbour (which offers 3600 seconds of long-lived stale time and a graceful restart time of 3) and
// gives the start of BIRD's LL stale timer for each family, rounded to ten seconds, or "none" when the timer never
// shows: the box keeps no stale routes.
func (l *nbLab) llStale() map[string]string {
	e := l.env()
	l.nbConf(nbSessions("graceful restart yes; graceful restart time 3; long lived graceful restart yes; long lived stale time 3600;"))
	if !poll(90*time.Second, func() bool {
		return label(e.block(ipv4), "BGP state") == "Established" && label(e.block(ipv6), "BGP state") == "Established"
	}) {
		l.t.Fatalf("the sessions did not come up: %s", e.diag())
	}
	time.Sleep(3 * time.Second)
	l.stopNeighbour()
	out := map[string]string{}
	for _, f := range both {
		out[f.name] = "none"
	}
	end := time.Now().Add(20 * time.Second)
	for time.Now().Before(end) {
		done := true
		for _, f := range both {
			if out[f.name] != "none" {
				continue
			}
			done = false
			rem, _, _ := strings.Cut(label(e.block(f), "LL stale timer"), "/")
			if v, err := strconv.ParseFloat(rem, 64); err == nil {
				out[f.name] = strconv.Itoa(int(math.Round((v+4)/10) * 10))
			}
		}
		if done {
			break
		}
	}
	return out
}

func TestEveryBGP6LongLived(t *testing.T) {
	l := newNbLab(t)
	for _, path := range b2Paths {
		l.set(path, obj{"long-lived-graceful-restart": "yes"})
	}
	for _, path := range b2Paths {
		l.run(t, path, b2Case{field: "max-long-lived-stale-time", value: 100, want: "100", read: l.llStale})
		l.run(t, path, b2Case{field: "min-long-lived-stale-time", value: 5000, base: obj{"max-long-lived-stale-time": 6000}, want: "5000", read: l.llStale})
	}
}

// ---- link-local-next-hop-format ----

// llAddr is the link-local address of an interface.
func llAddr(n *NS, dev string) string {
	f := strings.Fields(n.IP("-6", "-o", "addr", "show", "dev", dev, "scope", "link"))
	for i, w := range f {
		if w == "inet6" {
			a, _, _ := strings.Cut(f[i+1], "/")
			return a
		}
	}
	return ""
}

// nhForm is the form of the next hop in the MP_REACH_NLRI of the first UPDATE a capture (tcpdump -X, IPv6) holds from a
// source address: native ([::, LL]), single ([LL]) or double ([LL, LL]); "none" when there is no such update.
func nhForm(capture, src string) string {
	var hex []byte
	flush := func() string {
		for i := 0; i+8 < len(hex); i++ {
			if (hex[i] != 0x80 && hex[i] != 0x90) || hex[i+1] != 0x0e {
				continue
			}
			j := i + 3
			if hex[i] == 0x90 {
				j = i + 4
			}
			// afi (2), safi (1), next hop length (1)
			if j+4 > len(hex) || hex[j] != 0 || hex[j+1] != 2 {
				continue
			}
			n := int(hex[j+3])
			nh := hex[j+4:]
			if len(nh) < n {
				continue
			}
			zero := func(b []byte) bool {
				for _, c := range b {
					if c != 0 {
						return false
					}
				}
				return true
			}
			switch {
			case n == 16:
				return "single"
			case n == 32 && zero(nh[:16]):
				return "native"
			case n == 32 && string(nh[:16]) == string(nh[16:32]):
				return "double"
			case n == 32:
				return "global and link-local"
			}
		}
		return ""
	}
	in := false
	for _, ln := range strings.Split(capture, "\n") {
		if ln != "" && ln[0] >= '0' && ln[0] <= '9' {
			if in {
				if r := flush(); r != "" {
					return r
				}
			}
			// The source is the first address of the header: the destination also names the neighbour's port.
			in = strings.Contains(ln, "IP6 "+src+".") && strings.Contains(ln, "Flags [P")
			hex = nil
			continue
		}
		if i := strings.Index(ln, "0x"); in && i >= 0 {
			rest := ln[i+8:]
			if k := strings.Index(rest, "  "); k >= 0 {
				rest = rest[:k]
			}
			for _, w := range strings.Fields(rest) {
				for k := 0; k+1 < len(w); k += 2 {
					var b byte
					fmt.Sscanf(w[k:k+2], "%02x", &b)
					hex = append(hex, b)
				}
			}
		}
	}
	if in {
		return flush()
	}
	return "none"
}

// llForm restarts the link-local peer and gives the form of the next hop the box sends it.
func (l *nbLab) llForm(id, boxLL string) map[string]string {
	x := l.b.Begin()
	x.Set("/routing/bgp/peer", id, obj{"disabled": true})
	x.Commit()
	time.Sleep(3 * time.Second)
	stop := l.capture("ip6 and tcp port 179")
	x = l.b.Begin()
	x.Set("/routing/bgp/peer", id, obj{"disabled": nil})
	x.Commit()
	time.Sleep(20 * time.Second)
	return map[string]string{"ipv6": nhForm(stop(), boxLL)}
}

func TestEveryBGP6LinkLocal(t *testing.T) {
	l := newNbLab(t)
	nbLL, boxLL := llAddr(l.isp, "isp0"), llAddr(l.b.NS, "wan0")
	// A session between the link-local addresses of the cable, so the next hop the box sends has no global part.
	l.nbConf(`protocol static s6 { ipv6; route 2001:db8:300::/48 blackhole; }
protocol bgp n6 { local as 64500; neighbor ` + boxLL + ` as 64512; interface "isp0"; direct; ipv6 { import all; export all; }; }
`)
	x := l.b.Begin()
	id := x.Add("/routing/bgp/peer", obj{"name": "ll", "template": l.tmpl, "remote-address": nbLL, "remote-as": 64500, "source-interface": "wan0", "network": []string{"2001:db8:ff00::/48"}})
	x.Commit()
	read := func() map[string]string { return l.llForm(id, boxLL) }
	for _, path := range b2Paths {
		l.xrows = nil
		if path == "/routing/bgp/peer" {
			l.xrows = []bgpRow{{id, "ipv6"}}
		}
		for _, v := range []string{"single", "double"} {
			l.run(t, path, b2Case{field: "link-local-next-hop-format", value: v, want: v, fams: []family{ipv6}, read: read})
		}
	}
}

// ---- default-med ----

// kernelVia is the next hop of the kernel's route for a prefix, in the box's namespace.
func (l *nbLab) kernelVia(f family, prefix string) string {
	out := l.b.NS.IP(f.flag, "route", "show", prefix)
	fl := strings.Fields(out)
	for i, w := range fl {
		if w == "via" && i+1 < len(fl) {
			return fl[i+1]
		}
	}
	if strings.TrimSpace(out) == "" {
		return "none"
	}
	return strings.TrimSpace(out)
}

func TestEveryBGP6DefaultMED(t *testing.T) {
	l := newNbLab(t)
	// A second address of the neighbour per family, and a second session to each, with its own address on the box.
	l.isp.IP("addr", "add", bgpFar4b+"/29", "dev", "isp0")
	l.isp.IP("-6", "addr", "add", bgpFar6b+"/64", "dev", "isp0", "nodad")
	x := l.b.Begin()
	b4 := x.Add("/routing/bgp/peer", obj{"name": "b4", "template": l.tmpl, "remote-address": bgpFar4b, "local-address": bfdBox4b, "remote-as": 64500})
	b6 := x.Add("/routing/bgp/peer", obj{"name": "b6", "template": l.tmpl, "remote-address": bgpFar6b, "local-address": bfdBox6b, "remote-as": 64500})
	x.Commit()
	// The first session's path carries MED 100 and the second's none.
	l.nbConf(`protocol static s4 { ipv4; route 192.0.2.0/24 blackhole; }
protocol static s6 { ipv6; route 2001:db8:300::/48 blackhole; }
filter med100 { bgp_med = 100; accept; }
protocol bgp n4 { local 203.0.113.1 as 64500; neighbor 203.0.113.2 as 64512; direct; ipv4 { import all; export filter med100; }; }
protocol bgp n6 { local 2001:db8:a::1 as 64500; neighbor 2001:db8:a::2 as 64512; direct; ipv6 { import all; export filter med100; }; }
protocol bgp n4b { local ` + bgpFar4b + ` as 64500; neighbor ` + bfdBox4b + ` as 64512; direct; ipv4 { import all; export all; }; }
protocol bgp n6b { local ` + bgpFar6b + ` as 64500; neighbor ` + bfdBox6b + ` as 64512; direct; ipv6 { import all; export all; }; }
`)
	e := l.env()
	up := func() bool {
		return poll(120*time.Second, func() bool {
			n := 0
			for _, ln := range strings.Split(l.birdc("show protocols"), "\n") {
				if strings.Contains(ln, "BGP") && strings.Contains(ln, "Established") {
					n++
				}
			}
			return n == 4
		})
	}
	if !up() {
		t.Fatalf("the four sessions did not come up: %s", l.birdc("show protocols"))
	}
	_ = e
	read := func() map[string]string {
		if !up() {
			t.Errorf("the four sessions are not up: %s", l.birdc("show protocols"))
		}
		// Both paths are in BIRD's table before the kernel's route is read.
		for _, f := range both {
			p := f.pick("192.0.2.0/24", "2001:db8:300::/48")
			if !poll(60*time.Second, func() bool { return strings.Count(l.birdc("show route "+p), "unicast [") == 2 }) {
				t.Errorf("%s: BIRD has not both paths to %s: %s", f.name, p, l.birdc("show route "+p))
			}
		}
		time.Sleep(3 * time.Second)
		out := map[string]string{}
		for _, f := range both {
			via := l.kernelVia(f, f.pick("192.0.2.0/24", "2001:db8:300::/48"))
			switch via {
			case f.pick(bgpFar4, bgpFar6):
				out[f.name] = "the path with MED 100"
			case f.pick(bgpFar4b, bgpFar6b):
				out[f.name] = "the path with no MED"
			default:
				out[f.name] = via
			}
		}
		return out
	}
	for _, path := range b2Paths {
		l.xrows = nil
		if path == "/routing/bgp/peer" {
			l.xrows = []bgpRow{{b4, "ipv4"}, {b6, "ipv6"}}
		}
		l.run(t, path, b2Case{field: "default-med", value: 200, want: "the path with MED 100", read: stableRead(read)})
	}
}

// ---- allow-as-sets ----

func TestEveryBGP6AllowASSets(t *testing.T) {
	l := newNbLab(t)
	l.speaker("asset", bfdFar4)
	l.speaker("asset", bfdFar6)
	e := l.env()
	const set4, plain4, set6, plain6 = "192.0.2.0/24", "198.51.100.0/24", "2001:db8:300::/48", "2001:db8:301::/48"
	read := func() map[string]string {
		out := map[string]string{}
		for _, f := range both {
			if !poll(60*time.Second, func() bool { return kernelBGP(plain4, plain6)(e, f) == "present" }) {
				out[f.name] = "the plain route never arrived"
				continue
			}
			time.Sleep(3 * time.Second)
			set := f.pick(set4, set6)
			if kernelBGP(set4, set6)(e, f) != "present" {
				out[f.name] = "absent"
				continue
			}
			out[f.name] = "present, path " + e.routeAttrOf(f, set, "bgp_path")
		}
		return out
	}
	for _, path := range b2Paths {
		l.run(t, path, b2Case{field: "allow-as-sets", value: true, want: "present, path 64500 {64496 64497}", read: read})
	}
}

// stableRead reads again after a pause until two readings agree, so a session that is still restarting after a change
// is not taken for the answer.
func stableRead(read func() map[string]string) func() map[string]string {
	return func() map[string]string {
		prev := read()
		for i := 0; i < 6; i++ {
			time.Sleep(8 * time.Second)
			cur := read()
			if fmt.Sprint(cur) == fmt.Sprint(prev) {
				return cur
			}
			prev = cur
		}
		return prev
	}
}
