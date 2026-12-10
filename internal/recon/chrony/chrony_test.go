package chrony

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

type row struct {
	path, id string
	fields   map[string]any
}

func effective(t *testing.T, rows ...row) *schema.Effective {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	for i, r := range rows {
		o := reg.Object(r.path)
		id := r.id
		if o.Kind == schema.Singleton {
			id = schema.SingletonID
		} else if id == "" {
			id = "01J0000000000000000000010" + string(rune('A'+i))
		}
		rw := schema.NewRow(id, "")
		for k, v := range r.fields {
			if ss, ok := v.([]string); ok {
				as := make([]any, len(ss))
				for i, s := range ss {
					as[i] = s
				}
				v = as
			}
			val, err := o.Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s: %v", r.path, k, err)
			}
			rw = rw.With(k, val)
		}
		b.Put(r.path, rw)
	}
	return &schema.Effective{Registry: reg, Config: b.Done(), Running: true} // as a pass builds it
}

func desired(t *testing.T, rows ...row) State {
	t.Helper()
	st, err := New(Options{Dir: "/var/lib/flintwall/ntp"}).Desired(effective(t, rows...))
	if err != nil {
		t.Fatal(err)
	}
	return st.(State)
}

func has(t *testing.T, text string, lines ...string) {
	t.Helper()
	for _, l := range lines {
		if !strings.Contains("\n"+text, "\n"+l+"\n") {
			t.Errorf("missing %q in\n%s", l, text)
		}
	}
}

// What services.md fixes and sets, read from it rather than from this code.
func TestChronyConfig(t *testing.T) {
	// No source and no server: chronyd doesn't run.
	if st := desired(t); st.Run || st.Conf != "" {
		t.Errorf("with nothing to do: %+v", st)
	}
	src := row{path: "/system/ntp/client/server", fields: map[string]any{"address": "2001:DB8::123"}}
	pool := row{path: "/system/ntp/client/server", fields: map[string]any{"address": "pool.ntp.example", "pool": true, "maxsources": 2, "iburst": false, "nts": true, "prefer": true, "minpoll": 4, "maxpoll": 8}}
	off := row{path: "/system/ntp/client/server", fields: map[string]any{"address": "192.0.2.123", "disabled": true}}
	st := desired(t, src, pool, off)
	if !st.Run {
		t.Fatal("a source and no chronyd")
	}
	has(t, st.Sources, "server 2001:db8::123 minpoll 6 maxpoll 10 iburst", "pool pool.ntp.example minpoll 4 maxpoll 8 nts prefer maxsources 2")
	if strings.Contains(st.Sources, "192.0.2.123") {
		t.Error("a disabled source is in")
	}
	has(t, st.Conf, "cmdport 0", "bindcmdaddress /var/lib/flintwall/ntp/chronyd/chronyd.sock", "ntsdumpdir /var/lib/flintwall/ntp/nts",
		"sourcedir /var/lib/flintwall/ntp/sources", "leapseclist /usr/share/zoneinfo/leap-seconds.list", "logchange 0.5",
		"makestep 1 3", "rtcsync", "nocerttimecheck 1", "authselectmode mix", "port 0")
	if strings.Contains(st.Conf, "leapsectz") {
		t.Error("leapsectz, which Alpine's tzdata can't serve")
	}
	// The client's settings, and serving to a zone, which expands to its interfaces' prefixes.
	zone := row{path: "/firewall/zone", id: "01J00000000000000000000Z01", fields: map[string]any{"name": "LAN", "interfaces": []string{"lan"}}}
	addrs := []row{{path: "/ip/address", fields: map[string]any{"address": "192.0.2.1/24", "interface": "lan"}},
		{path: "/ipv6/address", fields: map[string]any{"address": "2001:db8:1::1/64", "interface": "lan"}},
		{path: "/ipv6/address", fields: map[string]any{"address": "fe80::1/64", "interface": "lan"}}}
	client := row{path: "/system/ntp/client", fields: map[string]any{"makestep-threshold": "500ms", "makestep-limit": -1, "rtcsync": false, "authselectmode": "require", "nocerttimecheck": 0}}
	server := row{path: "/system/ntp/server", fields: map[string]any{"disabled": false, "allowed-zones": []string{"01J00000000000000000000Z01"},
		"allowed-prefixes": []string{"198.51.100.0/24"}, "listen-address": []string{"192.0.2.1", "2001:db8:1::1"}, "ratelimit-interval": 1,
		"ratelimit-burst": 16, "local-clock": true, "local-stratum": 7}}
	st = desired(t, append(addrs, zone, client, server, src)...)
	has(t, st.Conf, "makestep 0.5 -1", "nocerttimecheck 0", "authselectmode require", "port 123", "bindaddress 192.0.2.1",
		"bindaddress 2001:db8:1::1", "ratelimit interval 1 burst 16", "local stratum 7")
	if strings.Contains(st.Conf, "\nrtcsync") || strings.Contains(st.Conf, "allow") {
		t.Errorf("rtcsync with rtcsync=no, or allow lines in the part that restarts:\n%s", st.Conf)
	}
	if got := strings.Join(st.Allow, " "); got != "192.0.2.0/24 198.51.100.0/24 2001:db8:1::/64" {
		t.Errorf("allowed %q: the zone's prefixes, no link-local, and the prefix", got)
	}
	has(t, st.full(), "allow 192.0.2.0/24", "allow 2001:db8:1::/64")
	// A server with no source still runs, to serve its local clock.
	if st := desired(t, append(addrs, zone, server)...); !st.Run || st.Sources != "" {
		t.Errorf("a server alone: %+v", st)
	}
}

func TestChronyPlan(t *testing.T) {
	s := New(Options{Dir: "/x"})
	d := State{Run: true, Conf: "c", Sources: "server a\n", Allow: []string{"192.0.2.0/24"}}
	running := State{Run: true, Conf: "c", Sources: "server a\n", Allow: []string{"192.0.2.0/24"}, Running: true}
	if ops := s.Plan(d, running); len(ops) != 0 {
		t.Errorf("nothing changed: %v", ops)
	}
	b := running
	b.Sources = "server b\n"
	if ops := s.Plan(d, b); len(ops) != 1 || ops[0].Kind != "reload" || ops[0].Impact != schema.Live {
		t.Errorf("a source changed is a reload, live: %v", ops)
	}
	b = running
	b.Allow = nil
	if ops := s.Plan(d, b); len(ops) != 1 || ops[0].Kind != "update" || ops[0].Impact != schema.Live {
		t.Errorf("a client prefix changed is chronyc, live: %v", ops)
	}
	b = running
	b.Conf = "other"
	if ops := s.Plan(d, b); len(ops) != 1 || ops[0].Kind != "restart" {
		t.Errorf("the config changed is a restart: %v", ops)
	}
	b = running
	b.Running = false
	if ops := s.Plan(d, b); len(ops) != 1 || ops[0].Kind != "restart" {
		t.Errorf("not running is a restart: %v", ops)
	}
	if ops := s.Plan(State{}, running); len(ops) != 1 || ops[0].Kind != "stop" {
		t.Errorf("nothing to do is a stop: %v", ops)
	}
}

// chronyd's own words, from its source: logchange writes "System clock wrong by %.6f seconds".
func TestClockStepsAreRead(t *testing.T) {
	log := "2026-11-06T07:00:00Z chronyd version 4.8 starting\n2026-11-06T07:00:05Z System clock wrong by 2.500000 seconds\n2026-11-06T07:01:05Z System clock wrong by -0.750000 seconds\n"
	all := stepRE.FindAllStringSubmatch(log, -1)
	if len(all) != 2 || all[1][2] != "-0.750000" {
		t.Errorf("%v", all)
	}
}

// The source and clock-safety options services.md lists as chrony's are written. The
// expected lines are chrony.conf(5)'s directive names, written by hand.
func TestChronyGuardOptions(t *testing.T) {
	plain := row{path: "/system/ntp/client/server", fields: map[string]any{"address": "192.0.2.123"}}
	full := row{path: "/system/ntp/client/server", fields: map[string]any{"address": "2001:db8::123", "noselect": true, "trust": true, "require": true,
		"xleave": true, "port": 1123, "version": 3, "minstratum": 2, "maxdelay": "500ms"}}
	client := row{path: "/system/ntp/client", fields: map[string]any{"minsources": 3, "maxdistance": 1}}
	st := desired(t, plain, full, client)
	has(t, st.Sources,
		"server 192.0.2.123 minpoll 6 maxpoll 10 iburst",
		"server 2001:db8::123 minpoll 6 maxpoll 10 iburst noselect trust require xleave port 1123 version 3 minstratum 2 maxdelay 0.5")
	has(t, st.Conf, "minsources 3", "maxdistance 1")
	// Control: the defaults write nothing, so an unchanged config doesn't restart chronyd.
	st = desired(t, plain)
	for _, no := range []string{"minsources", "maxdistance", "noselect", "trust", "require", "xleave", "port 123", "version", "minstratum", "maxdelay"} {
		if strings.Contains(st.Conf+st.Sources, no) {
			t.Errorf("defaults write %q:\n%s%s", no, st.Conf, st.Sources)
		}
	}
}

// The service-options round: every new client and server option is written as set, and left out at
// its default, which is the near miss for each.
func TestChronyServiceOptions(t *testing.T) {
	src := row{path: "/system/ntp/client/server", fields: map[string]any{"address": "192.0.2.123"}}
	base := desired(t, src)
	for _, no := range []string{"maxchange", "maxclockerror", "leapsecmode", "dscp", "refresh", "acquisitionport", "bindacqdevice", "bindacqaddress", "hwtimestamp"} {
		if strings.Contains(base.Conf, "\n"+no+" ") {
			t.Errorf("%s is written at its default:\n%s", no, base.Conf)
		}
	}
	client := row{path: "/system/ntp/client", fields: map[string]any{"maxchange-offset": "1000s", "maxchange-start": 2, "maxchange-ignore": 3, "maxclockerror": "0.5",
		"leapsecmode": "slew", "dscp": 46, "refresh": "1d", "acquisition-port": 1123, "acquisition-device": "wan0", "source-address": []string{"192.0.2.9", "2001:db8::9"},
		"hwtimestamp": []string{"eth1", "eth2"}}}
	st := desired(t, src, client)
	has(t, st.Conf, "maxchange 1000 2 3", "maxclockerror 0.5", "leapsecmode slew", "dscp 46", "refresh 86400", "acquisitionport 1123", "bindacqdevice wan0",
		"bindacqaddress 192.0.2.9", "bindacqaddress 2001:db8::9", "hwtimestamp eth1", "hwtimestamp eth2")
	// maxchange has its start and ignore only with an offset.
	if c := desired(t, src, row{path: "/system/ntp/client", fields: map[string]any{"maxchange-start": 5}}); strings.Contains(c.Conf, "maxchange") {
		t.Error("maxchange written with no offset")
	}
	server := row{path: "/system/ntp/server", fields: map[string]any{"disabled": false, "allowed-prefixes": []string{"198.51.100.0/24", "2001:db8:7::/48"},
		"denied-prefixes": []string{"198.51.100.128/25", "2001:db8:7:1::/64"}, "ratelimit-leak": 3, "ratelimit-kod": 2, "client-log-limit": "1M", "bind-device": "lan0",
		"local-clock": true, "local-distance": "2.5", "local-orphan": true}}
	st = desired(t, src, server)
	has(t, st.Conf, "ratelimit interval 3 burst 8 leak 3 kod 2", "clientloglimit 1048576", "binddevice lan0", "local stratum 10 distance 2.5 orphan")
	if got := strings.Join(st.Deny, " "); got != "198.51.100.128/25 2001:db8:7:1::/64" {
		t.Errorf("denied %q", got)
	}
	has(t, st.full(), "allow 198.51.100.0/24", "deny 198.51.100.128/25", "deny 2001:db8:7:1::/64")
	def := desired(t, src, row{path: "/system/ntp/server", fields: map[string]any{"disabled": false}})
	has(t, def.Conf, "ratelimit interval 3 burst 8", "port 123")
	for _, no := range []string{"leak", "kod", "clientloglimit", "binddevice", "distance", "orphan"} {
		if strings.Contains(def.Conf, no) {
			t.Errorf("%s is written at its default:\n%s", no, def.Conf)
		}
	}
	// A change of a deny is a live update, by chronyc, and not a restart.
	s := New(Options{Dir: "/x"})
	a := State{Run: true, Conf: "c", Allow: []string{"198.51.100.0/24"}, Running: true}
	d := a
	d.Deny = []string{"198.51.100.128/25"}
	if ops := s.Plan(d, a); len(ops) != 1 || ops[0].Kind != "update" || ops[0].Impact != schema.Live {
		t.Errorf("a deny changed: %v", ops)
	}
}

// A source with a family of its own is looked up in the control plane, and chronyd is given the
// address of that family: the first of a name, up to maxsources of a pool, and nothing when the name
// has none, with the alarm that says so. Each case has its control: the same name with no family.
func TestChronySourceFamily(t *testing.T) {
	answers := map[string][]netip.Addr{"time.example.net": {netip.MustParseAddr("2001:db8::7"), netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("192.0.2.8"), netip.MustParseAddr("2001:db8::8")},
		"v6only.example.net": {netip.MustParseAddr("2001:db8::6")}}
	var looked []string
	mk := func(rows ...row) State {
		s := New(Options{Dir: "/var/lib/flintwall/ntp", Resolve: func(_ context.Context, name string) ([]netip.Addr, error) {
			looked = append(looked, name)
			return answers[name], nil
		}})
		eff := effective(t, rows...)
		if _, err := s.Desired(eff); err != nil {
			t.Fatal(err)
		}
		// Desired looks nothing up: the run does, and the next Desired reads the answer.
		s.lookupDue(context.Background())
		st, err := s.Desired(eff)
		if err != nil {
			t.Fatal(err)
		}
		return st.(State)
	}
	srv := func(f map[string]any) row { return row{path: "/system/ntp/client/server", fields: f} }
	st := mk(srv(map[string]any{"address": "time.example.net", "family": "ipv4"}))
	has(t, st.Sources, "server 192.0.2.7 minpoll 6 maxpoll 10 iburst")
	if strings.Contains(st.Sources, "2001:db8") || strings.Contains(st.Sources, "192.0.2.8") {
		t.Errorf("ipv4 gave more than the first IPv4 address:\n%s", st.Sources)
	}
	st = mk(srv(map[string]any{"address": "time.example.net", "family": "ipv6"}))
	has(t, st.Sources, "server 2001:db8::7 minpoll 6 maxpoll 10 iburst")
	if strings.Contains(st.Sources, "192.0.2") {
		t.Errorf("ipv6 gave an IPv4 address:\n%s", st.Sources)
	}
	// The control: no family leaves the name to chronyd, and the box doesn't look it up.
	looked = nil
	st = mk(srv(map[string]any{"address": "time.example.net"}))
	has(t, st.Sources, "server time.example.net minpoll 6 maxpoll 10 iburst")
	if len(looked) != 0 {
		t.Errorf("a source with no family was looked up: %v", looked)
	}
	// A pool is the family's addresses, up to maxsources, as servers.
	st = mk(srv(map[string]any{"address": "time.example.net", "pool": true, "maxsources": 2, "family": "ipv4"}))
	has(t, st.Sources, "server 192.0.2.7 minpoll 6 maxpoll 10 iburst", "server 192.0.2.8 minpoll 6 maxpoll 10 iburst")
	if strings.Contains(st.Sources, "maxsources") || strings.Contains(st.Sources, "pool ") {
		t.Errorf("a server line with pool words:\n%s", st.Sources)
	}
	// A name with no address of the family has no source, says so, and raises the alarm; a literal
	// address of the family stands for itself.
	st = mk(srv(map[string]any{"address": "v6only.example.net", "family": "ipv4"}))
	if strings.Contains(st.Sources, "server") || len(st.Unresolved) != 1 {
		t.Errorf("a name with no IPv4 address: %q %v", st.Sources, st.Unresolved)
	}
	if al := New(Options{Dir: "/x"}).Alerts(context.Background(), st); len(al) == 0 {
		t.Error("no alert for an unresolved source")
	} else {
		found := false
		for _, a := range al {
			found = found || a.Kind == "ntp-source-unresolved"
		}
		if !found {
			t.Errorf("alerts %v lack ntp-source-unresolved", al)
		}
	}
	st = mk(srv(map[string]any{"address": "192.0.2.5", "family": "ipv4"}))
	has(t, st.Sources, "server 192.0.2.5 minpoll 6 maxpoll 10 iburst")
}
